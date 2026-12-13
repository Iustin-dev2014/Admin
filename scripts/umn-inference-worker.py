#!/usr/bin/env python3
"""UMN CUDA inference worker for a private, owner-controlled Tailscale GPU host.

Run one instance per model. The worker starts llama.cpp, verifies its health,
and renews its Admin lease every 20 seconds. It never advertises a GPU unless
nvidia-smi reports a device and the configured llama-server is CUDA-enabled.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

MODEL_PORTS = {"qwen3:4b": 11435, "gemma4:e2b": 11436, "qwen35:4b": 11437}
STOP = threading.Event()


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def command_output(args: list[str], timeout: int = 8) -> str:
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=timeout).strip()


def json_request(url: str, payload: dict, timeout: int = 12) -> dict:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode())


def gpu_info() -> tuple[str, str]:
    nvidia_smi = shutil.which("nvidia-smi")
    if not nvidia_smi:
        raise RuntimeError("nvidia-smi not found; refusing to advertise CUDA.")
    output = command_output([nvidia_smi, "--query-gpu=name", "--format=csv,noheader"])
    names = [line.strip() for line in output.splitlines() if line.strip()]
    if not names:
        raise RuntimeError("No NVIDIA GPU detected.")
    return "cuda", names[0]


def wait_ready(url: str, process: subprocess.Popen, timeout: int = 240) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not STOP.is_set():
        if process.poll() is not None:
            raise RuntimeError(f"llama-server exited with code {process.returncode}")
        try:
            with urllib.request.urlopen(url + "/health", timeout=3) as response:
                if response.status == 200:
                    return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("llama-server did not become healthy before timeout")


def verify_cuda_process(process: subprocess.Popen, timeout: int = 30) -> None:
    """Fail closed unless nvidia-smi sees this exact llama-server process using GPU memory."""
    nvidia_smi = shutil.which("nvidia-smi")
    if not nvidia_smi:
        raise RuntimeError("nvidia-smi disappeared; refusing to register a GPU worker.")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not STOP.is_set():
        if process.poll() is not None:
            raise RuntimeError(f"llama-server exited with code {process.returncode}")
        try:
            output = command_output([
                nvidia_smi, "--query-compute-apps=pid,used_memory",
                "--format=csv,noheader,nounits"
            ], timeout=8)
            for line in output.splitlines():
                fields = [part.strip() for part in line.split(",", 1)]
                if len(fields) == 2 and fields[0] == str(process.pid):
                    if fields[1].isdigit() and int(fields[1]) > 0:
                        return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError(
        "llama-server is healthy, but nvidia-smi did not confirm GPU memory use "
        "by that process; refusing to advertise GPU inference."
    )


def main() -> int:
    model = env("UMN_WORKER_MODEL", "qwen3:4b")
    if model not in MODEL_PORTS:
        raise SystemExit(f"Unsupported UMN_WORKER_MODEL: {model}")
    instance_id = env("UMN_INSTANCE_ID")
    admin_url = env("UMN_ADMIN_URL").rstrip("/")
    model_path = env("UMN_MODEL_PATH")
    binary = env("LLAMA_SERVER_BIN", "llama-server")
    token = env("UMN_WORKER_TOKEN")
    if not instance_id or not admin_url or not model_path or not token:
        raise SystemExit("Set UMN_INSTANCE_ID, UMN_ADMIN_URL, UMN_MODEL_PATH and UMN_WORKER_TOKEN.")
    if not shutil.which(binary) and not os.path.isfile(binary):
        raise SystemExit(f"llama-server binary not found: {binary}")
    if not os.path.isfile(model_path):
        raise SystemExit(f"Model GGUF not found: {model_path}")
    backend, gpu_name = gpu_info()
    port = int(env("UMN_WORKER_PORT", str(MODEL_PORTS[model])))
    threads = max(1, int(env("UMN_CPU_THREADS", str(os.cpu_count() or 4))))
    ctx = max(2048, int(env("UMN_CONTEXT_SIZE", "8192")))
    local_url = f"http://127.0.0.1:{port}"
    args = [binary, "--model", model_path, "--alias", model, "--host", "0.0.0.0",
            "--port", str(port), "--n-gpu-layers", env("UMN_GPU_LAYERS", "99"),
            "--ctx-size", str(ctx), "--threads", str(threads), "--api-key", token]
    extra = env("UMN_LLAMA_EXTRA_ARGS")
    if extra:
        import shlex
        args.extend(shlex.split(extra))
    log_path = env("UMN_LLAMA_LOG", "/var/log/umn-llama-server.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    log = open(log_path, "a", buffering=1)
    process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    def stop(*_):
        STOP.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        wait_ready(local_url, process)
        verify_cuda_process(process)
        payload = {"model": model, "port": port, "worker_token": token,
                   "cpu_percent": 0, "memory_available_mb": _available_memory_mb(),
                   "cpu_cores": os.cpu_count() or 1, "gpu_backend": backend, "gpu_name": gpu_name}
        register_url = f"{admin_url}/api/v1/ai/worker/register/{instance_id}"
        while not STOP.is_set():
            result = json_request(register_url, payload)
            if not result.get("ok") or not result.get("registered"):
                raise RuntimeError(f"Admin rejected worker registration: {result}")
            STOP.wait(20)
        try:
            json_request(register_url, {"state": "offline", "model": model})
        except Exception:
            pass
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
        log.close()
    return 0


def _available_memory_mb() -> int:
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemAvailable:"):
                return max(512, int(line.split()[1]) // 1024)
    except OSError:
        pass
    return 512


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"UMN inference worker failed: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
