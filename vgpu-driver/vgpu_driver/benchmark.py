"""Real llama.cpp + Qwen 1.5B benchmark for the UMN software VGPU runtime.

The execution backend is deliberately CPU-only. VGPU owns device identity,
thread scheduling, runtime policy and benchmark telemetry; llama.cpp executes
its upstream GGML CPU backend. No CUDA/PCI device is fabricated or required.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request

from . import require_driver
from .runtime import capabilities, configure

MODEL_REPO = "bartowski/Qwen2.5-1.5B-Instruct-GGUF"
MODEL_FILE = "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf"
MODEL_URL = f"https://huggingface.co/{MODEL_REPO}/resolve/main/{MODEL_FILE}?download=true"
LLAMA_REPO = "https://github.com/ggerganov/llama.cpp.git"


class VGPUModeRequired(RuntimeError):
    """Raised when a benchmark is requested from a CPU-selected NEXORA session."""


def _run(command: list[str], *, cwd: pathlib.Path | None = None,
         env: dict[str, str] | None = None, timeout: int = 3600) -> str:
    result = subprocess.run(
        command, cwd=str(cwd) if cwd else None, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=timeout, check=False,
    )
    if result.returncode:
        tail = (result.stdout or "")[-5000:]
        raise RuntimeError(
            f"Command failed ({result.returncode}): {' '.join(command)}\n{tail}"
        )
    return result.stdout or ""


def _download(url: str, destination: pathlib.Path) -> None:
    if destination.is_file() and destination.stat().st_size > 100_000_000:
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + ".part")
    request = urllib.request.Request(
        url, headers={"User-Agent": "UMN-VGPU/2.2 benchmark"}
    )
    try:
        with urllib.request.urlopen(request, timeout=90) as response, partial.open("wb") as output:
            total = int(response.headers.get("Content-Length", "0") or 0)
            received = 0
            while True:
                chunk = response.read(8 * 1024 * 1024)
                if not chunk:
                    break
                output.write(chunk)
                received += len(chunk)
                if total:
                    print(f"[VGPU] Model download: {received * 100 // total}%", flush=True)
        if partial.stat().st_size < 100_000_000:
            raise RuntimeError(
                "Hugging Face returned an incomplete file or an LFS pointer, not a GGUF model."
            )
        partial.replace(destination)
    except Exception:
        partial.unlink(missing_ok=True)
        raise


def _build_llama(cache: pathlib.Path, *, rebuild: bool = False) -> pathlib.Path:
    if not shutil.which("git") or not shutil.which("cmake"):
        raise RuntimeError("The VGPU benchmark requires git and cmake in the NEXORA image.")
    source = cache / "llama.cpp"
    build = source / "build"
    binary = build / "bin" / "llama-server"
    if not (source / "CMakeLists.txt").is_file():
        source.parent.mkdir(parents=True, exist_ok=True)
        _run(["git", "clone", "--depth", "1", LLAMA_REPO, str(source)], timeout=900)
    if rebuild or not binary.is_file():
        build.mkdir(parents=True, exist_ok=True)
        _run([
            "cmake", "-S", str(source), "-B", str(build),
            "-DCMAKE_BUILD_TYPE=Release",
            "-DGGML_NATIVE=OFF",
            "-DGGML_OPENMP=ON",
            "-DGGML_BLAS=ON",
            "-DGGML_BLAS_VENDOR=OpenBLAS",
            "-DLLAMA_BUILD_SERVER=ON",
            "-DLLAMA_BUILD_TESTS=OFF",
            "-DLLAMA_BUILD_EXAMPLES=OFF",
        ], timeout=900)
        threads = max(1, min(4, int(capabilities()["thread_budget"])))
        _run([
            "cmake", "--build", str(build), "--config", "Release",
            "--target", "llama-server", "-j", str(threads),
        ], timeout=2400)
    if not binary.is_file():
        raise RuntimeError("llama.cpp build finished without producing build/bin/llama-server.")
    version = _run([str(binary), "--version"], timeout=30)
    print("[VGPU] llama.cpp: " + version.strip().splitlines()[0], flush=True)
    return binary


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def benchmark_llama(*, tokens: int = 64, context: int = 2048,
                    rebuild: bool = False, cache_dir: str | None = None) -> dict:
    """Download/build llama.cpp, fetch Qwen 1.5B GGUF and measure real inference."""
    if os.environ.get("UMN_VGPU_MODE", "cpu").lower() != "vgpu":
        raise VGPUModeRequired(
            "VGPU is not selected for this notebook. In JupyterLab open "
            "Settings -> Accelerator -> select a VGPU instance. NEXORA will "
            "restart the notebook automatically; then run vgpu benchmark-ai again."
        )
    driver = require_driver()
    if driver.get("protocol") != "umn-vgpu/1":
        raise RuntimeError("The installed UMN VGPU driver protocol is incompatible.")
    tokens = max(8, min(int(tokens), 256))
    context = max(512, min(int(context), 8192))
    policy = configure()
    default_cache = pathlib.Path("/workspace/.cache/umn-vgpu") if pathlib.Path("/workspace").is_dir() else pathlib.Path.home() / ".cache" / "umn-vgpu"
    root = pathlib.Path(cache_dir or os.environ.get("UMN_VGPU_CACHE", str(default_cache))).expanduser()
    model_path = root / "models" / MODEL_FILE
    log_path = root / "logs" / "llama-server.log"
    root.mkdir(parents=True, exist_ok=True)

    print("[VGPU] Preparing the software accelerator runtime…", flush=True)
    print("[VGPU] Building upstream llama.cpp with OpenBLAS + OpenMP CPU kernels…", flush=True)
    binary = _build_llama(root, rebuild=rebuild)
    print("[VGPU] Downloading Qwen2.5-1.5B-Instruct Q4_K_M (GGUF)…", flush=True)
    _download(MODEL_URL, model_path)

    port = _free_port()
    command = [
        str(binary), "--model", str(model_path),
        "--ctx-size", str(context), "--n-gpu-layers", "0",
        "--threads", str(policy["effective_threads"]),
        "--threads-batch", str(policy["effective_threads"]),
        "--host", "127.0.0.1", "--port", str(port), "--no-webui",
    ]
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            command, stdout=log, stderr=subprocess.STDOUT,
            env=os.environ.copy(),
        )
        try:
            health_url = f"http://127.0.0.1:{port}/health"
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(
                        "llama-server exited during startup. Log tail:\n"
                        + log_path.read_text(encoding="utf-8", errors="replace")[-5000:]
                    )
                try:
                    with urllib.request.urlopen(health_url, timeout=2) as response:
                        if response.status == 200:
                            break
                except (OSError, urllib.error.URLError):
                    time.sleep(1)
            else:
                raise TimeoutError(
                    "llama-server did not become healthy within 180 seconds. Log tail:\n"
                    + log_path.read_text(encoding="utf-8", errors="replace")[-5000:]
                )
            load_seconds = time.perf_counter() - started
            payload = json.dumps({
                "prompt": "Explain in three concise sentences what a software-defined virtual GPU is.",
                "n_predict": tokens,
                "temperature": 0.0,
                "top_k": 1,
                "cache_prompt": False,
                "stream": False,
            }).encode("utf-8")
            request = urllib.request.Request(
                f"http://127.0.0.1:{port}/completion",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            inference_started = time.perf_counter()
            with urllib.request.urlopen(request, timeout=600) as response:
                result = json.loads(response.read().decode("utf-8"))
            wall_seconds = time.perf_counter() - inference_started
            timings = result.get("timings") or {}
            prompt_tokens = int(timings.get("prompt_n", 0) or 0)
            prompt_ms = float(timings.get("prompt_ms", 0) or 0)
            generated_tokens = int(timings.get("predicted_n", 0) or 0)
            generated_ms = float(timings.get("predicted_ms", 0) or 0)
            if generated_tokens <= 0 or generated_ms <= 0:
                raise RuntimeError(
                    "llama.cpp completed but did not return valid generation timing metrics."
                )
            return {
                "benchmark": "umn-vgpu-llama.cpp-qwen2.5-1.5b",
                "status": "passed",
                "vendor": "Iustin's Corporation",
                "device": "vGPU MTX 2080",
                "runtime": "UMN VGPU software runtime",
                "execution_backend": "llama.cpp GGML CPU + OpenBLAS/OpenMP",
                "physical_gpu_used": False,
                "cuda_used": False,
                "model": MODEL_REPO + "/" + MODEL_FILE,
                "model_bytes": model_path.stat().st_size,
                "llama_cpp_binary": str(binary),
                "llama_cpp_build": "Release; GGML_NATIVE=OFF; OpenBLAS; OpenMP; GPU layers=0",
                "context_tokens": context,
                "requested_generation_tokens": tokens,
                "prompt_tokens": prompt_tokens,
                "generated_tokens": generated_tokens,
                "model_load_seconds": round(load_seconds, 3),
                "prompt_processing_ms": round(prompt_ms, 2),
                "generation_ms": round(generated_ms, 2),
                "generation_tokens_per_second": round(generated_tokens / (generated_ms / 1000), 3),
                "request_wall_seconds": round(wall_seconds, 3),
                "thread_policy": policy,
                "response": str(result.get("content", ""))[:2000],
                "server_log": str(log_path),
                "measured_at_unix": time.time(),
                "note": "Real Qwen inference was executed by llama.cpp. VGPU supplied the software device identity and runtime policy; no physical GPU or CUDA backend was used.",
            }
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
