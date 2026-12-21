#!/usr/bin/env python3
"""Owner-controlled Google Colab Tesla T4 pull worker for UMN DASHBIRD.

The Colab runtime exposes no public HTTP server. It keeps llama-server bound to
127.0.0.1 and pulls authenticated inference jobs over the outbound DASHBIRD
session tunnel. One model is loaded at a time to fit a 16 GB Tesla T4.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import site
import threading
import time
import urllib.request
import tarfile
from pathlib import Path

import requests
import re

def driver_library_dirs(ldconfig_output: str | None = None) -> list[str]:
    """Find host-driver libcuda locations; deliberately exclude CUDA compat shims."""
    if ldconfig_output is None:
        try:
            ldconfig_output = subprocess.check_output(
                ["ldconfig", "-p"], stderr=subprocess.DEVNULL,
                text=True, timeout=8,
            )
        except Exception:
            ldconfig_output = ""
    found = []
    for line in str(ldconfig_output or "").splitlines():
        if "libcuda.so.1" not in line or "=>" not in line:
            continue
        target = line.split("=>", 1)[1].strip().split()[0]
        directory = str(Path(target).resolve().parent)
        if "compat" not in directory.lower() and Path(target).exists():
            found.append(directory)
    return list(dict.fromkeys(found))


def _is_compat_path(value: str) -> bool:
    normalized = str(value or "").replace("\\", "/").lower().rstrip("/")
    return "compat" in normalized.split("/")


def compose_cuda_library_path(
    runtime_dirs: list[str] | tuple[str, ...],
    extra_dirs: list[str] | tuple[str, ...] = (),
    existing: str | None = None,
    driver_dirs: list[str] | tuple[str, ...] | None = None,
) -> str:
    """Prioritize the active host driver, then CUDA runtime/cuBLAS, omit stale compat."""
    inherited = os.environ.get("LD_LIBRARY_PATH", "") if existing is None else existing
    drivers = list(driver_library_dirs() if driver_dirs is None else driver_dirs)
    ordered = drivers + list(runtime_dirs or ()) + list(extra_dirs or ())
    ordered.extend(str(item) for item in str(inherited or "").split(os.pathsep) if item)
    result = []
    for item in ordered:
        path = str(item).strip()
        if not path or _is_compat_path(path):
            continue
        if path not in result:
            result.append(path)
    return os.pathsep.join(result)


def probe_cuda_driver(environment: dict[str, str] | None = None) -> dict:
    """Call cuInit and enumerate devices in a fresh process using the selected libcuda."""
    source = r'''
import ctypes, json, sys
try:
    cuda = ctypes.CDLL("libcuda.so.1")
    init = cuda.cuInit
    init.argtypes = [ctypes.c_uint]
    init.restype = ctypes.c_int
    rc = int(init(0))
    if rc:
        raise RuntimeError("cuInit returned CUDA error " + str(rc))
    count = ctypes.c_int()
    get_count = cuda.cuDeviceGetCount
    get_count.argtypes = [ctypes.POINTER(ctypes.c_int)]
    get_count.restype = ctypes.c_int
    rc = int(get_count(ctypes.byref(count)))
    if rc:
        raise RuntimeError("cuDeviceGetCount returned CUDA error " + str(rc))
    version = ctypes.c_int()
    get_version = cuda.cuDriverGetVersion
    get_version.argtypes = [ctypes.POINTER(ctypes.c_int)]
    get_version.restype = ctypes.c_int
    version_rc = int(get_version(ctypes.byref(version)))
    print(json.dumps({"devices": int(count.value),
                      "driver_cuda_version": int(version.value) if not version_rc else 0}))
    if count.value < 1:
        raise RuntimeError("CUDA driver initialized but reported zero devices")
except Exception as exc:
    print(json.dumps({"error": str(exc)}))
    sys.exit(2)
'''
    try:
        result = subprocess.run(
            [sys.executable, "-c", source],
            env=dict(environment or os.environ),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=25, check=False,
        )
    except Exception as exc:
        raise RuntimeError("CUDA driver probe could not run: " + str(exc)) from exc
    output = (result.stdout or "").strip()
    try:
        payload = json.loads(output.splitlines()[-1])
    except Exception:
        payload = {"error": output[-1200:]}
    if result.returncode or payload.get("error") or int(payload.get("devices", 0)) < 1:
        raise RuntimeError("CUDA driver initialization failed: " + json.dumps(payload))
    return payload


def evaluate_cuda_usage_evidence(
    offload: dict,
    server_vram_mb: int | float = 0,
    device_memory_delta_mb: int | float = 0,
) -> dict:
    """Accept independent, measured proof from llama.cpp logs or NVIDIA VRAM accounting."""
    process_vram = max(0, int(server_vram_mb or 0))
    device_delta = max(0, int(device_memory_delta_mb or 0))
    log_verified = bool((offload or {}).get("verified"))
    if log_verified:
        method = "llama_cpp_cuda_offload"
        verified_vram = int(round(float((offload or {}).get("cuda_buffer_mb", 0))))
    elif process_vram > 0:
        method = "process"
        verified_vram = process_vram
    elif device_delta >= 512:
        method = "device_memory_delta"
        verified_vram = device_delta
    else:
        method = ""
        verified_vram = 0
    return {
        "verified": bool(method),
        "method": method,
        "verified_vram_mb": verified_vram,
        "server_process_vram_mb": process_vram,
        "device_memory_delta_mb": device_delta,
        "log_verified": log_verified,
    }


def parse_cuda_offload_evidence(log_text: str) -> dict:
    """Require both positive GPU-layer offload and a non-empty CUDA model buffer."""
    text = str(log_text or "")
    layer_pairs = re.findall(
        r"offloaded\s+(\d+)\s*/\s*(\d+)\s+layers\s+to\s+GPU",
        text, flags=re.IGNORECASE,
    )
    if layer_pairs:
        offloaded = max(int(pair[0]) for pair in layer_pairs)
        total = max(int(pair[1]) for pair in layer_pairs)
    else:
        simple = re.findall(
            r"offloaded\s+(\d+)\s+layers\s+to\s+GPU",
            text, flags=re.IGNORECASE,
        )
        offloaded = max((int(value) for value in simple), default=0)
        total = 0
    buffers = [
        float(value) for value in re.findall(
            r"CUDA\d+\s+model\s+buffer\s+size\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*MiB",
            text, flags=re.IGNORECASE,
        )
    ]
    cuda_buffer_mb = round(sum(buffers), 2)
    return {
        "verified": bool(offloaded > 0 and cuda_buffer_mb > 0),
        "offloaded_layers": offloaded,
        "total_layers": total,
        "cuda_buffer_mb": cuda_buffer_mb,
        "cuda_devices_with_model_buffers": len(buffers),
    }


MODEL_CONFIGS = {
    "qwen3:4b": {
        "file": "Qwen3-4B-Q4_K_M.gguf",
        "url": "https://huggingface.co/ggml-org/Qwen3-4B-GGUF/resolve/main/Qwen3-4B-Q4_K_M.gguf?download=true",
        "sha256": "ab27b9bfa375a178d6cba48f3ad892b94b7739659dcc7aae8058ce0ffed6b328",
    },
    "gemma4:e2b": {
        "file": "gemma-4-E2B-it-Q4_0.gguf",
        "url": "https://huggingface.co/ggml-org/gemma-4-E2B-it-GGUF/resolve/main/gemma-4-E2B-it-Q4_0.gguf?download=true",
        "sha256": "8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52",
    },
    "qwen35:4b": {
        "file": "Qwen3.5-4B-Q4_K_M.gguf",
        "url": "https://huggingface.co/ggml-org/Qwen3.5-4B-GGUF/resolve/main/Qwen3.5-4B-Q4_K_M.gguf?download=true",
        "sha256": "217002fa8008ef4fc6d548353a3aebef055a96e6ff8e0e2c0953ef8254a89c14",
        "mmproj": "mmproj-Qwen3.5-4B-BF16.gguf",
        "mmproj_sha256": "aebc8a348f0be53d0eb7efc28fd2a42aa224c800a6c83fc9d42d5b96c7fa47c0",
        "mmproj_url": "https://huggingface.co/ggml-org/Qwen3.5-4B-GGUF/resolve/main/mmproj-Qwen3.5-4B-BF16.gguf?download=true",
    },
}
MODEL_PORT = 11435
RUNTIME_PROVIDER = "Kaggle" if (os.environ.get("KAGGLE_KERNEL_RUN_TYPE") or os.environ.get("KAGGLE_URL_BASE") or Path("/kaggle/working").is_dir()) else "Google Colab"
ROOT = Path("/kaggle/working/umn-dashbird") if RUNTIME_PROVIDER == "Kaggle" else Path("/content/umn-dashbird")
MODEL_DIR = ROOT / "models"
LLAMA_DIR = ROOT / "llama.cpp"
PREBUILT_DIR = ROOT / "llama-prebuilt-v1.1.1-cuda12.8"
PREBUILT_ARCHIVE = ROOT / "llama.cpp-v1.1.1-cuda-12.8-amd64.tar.gz"
PREBUILT_URL = "https://github.com/ai-dock/llama.cpp-cuda/releases/download/v1.1.1/llama.cpp-v1.1.1-cuda-12.8-amd64.tar.gz"
SERVER = LLAMA_DIR / "build" / "bin" / "llama-server"
MODEL_TEST_RESULTS = []
STOP = threading.Event()
SERVER_PROCESS = None
SERVER_MODEL = ""
SESSION_TOKEN = ""
BASE_URL = ""
PROGRESS_LOCK = threading.RLock()
PROGRESS = {"progress_percent": 0, "progress_step": "Starting worker", "progress_detail": "Preparing the Colab runtime.", "progress_status": "running", "progress_error": "", "progress_updated_at": time.time()}
CPU_PREV = None
CURRENT_MODEL_RANGE = (20, 45)
API_FAILURE_GRACE_SECONDS = 30
IDLE_SHUTDOWN_SECONDS = 270


def _set_progress(percent, step, detail, status="running", error=""):
    with PROGRESS_LOCK:
        PROGRESS.update({"progress_percent": round(max(0, min(100, float(percent))), 1), "progress_step": str(step)[:120], "progress_detail": str(detail)[:500], "progress_status": str(status)[:24], "progress_error": str(error)[:800], "progress_updated_at": time.time()})


def _system_metrics():
    global CPU_PREV
    result = {"cpu_count": os.cpu_count() or 0, "cpu_percent": 0.0, "cpu_load_1m": 0.0, "ram_total_mb": 0, "ram_used_mb": 0, "ram_available_mb": 0, "disk_total_gb": 0.0, "disk_free_gb": 0.0, "process_count": 0}
    try:
        if hasattr(os, "getloadavg"): result["cpu_load_1m"] = round(os.getloadavg()[0], 2)
        with open("/proc/stat", "r", encoding="ascii") as f: fields = f.readline().split()[1:]
        current = [int(x) for x in fields]; idle = current[3] + (current[4] if len(current)>4 else 0); total = sum(current)
        if CPU_PREV:
            dt=total-CPU_PREV[0]; di=idle-CPU_PREV[1]
            if dt>0: result["cpu_percent"]=round(max(0.0,min(100.0,100.0*(dt-di)/dt)),1)
        CPU_PREV=(total,idle)
    except Exception: pass
    try:
        mem={}
        with open("/proc/meminfo","r",encoding="ascii") as f:
            for line in f:
                key,value=line.split(":",1); mem[key]=int(value.strip().split()[0])
        total=mem.get("MemTotal",0)//1024; available=mem.get("MemAvailable",mem.get("MemFree",0))//1024
        result.update({"ram_total_mb":total,"ram_available_mb":available,"ram_used_mb":max(0,total-available)})
    except Exception: pass
    try:
        usage=shutil.disk_usage("/content"); result["disk_total_gb"]=round(usage.total/(1024**3),2); result["disk_free_gb"]=round(usage.free/(1024**3),2)
    except Exception: pass
    try: result["process_count"]=len([x for x in os.listdir("/proc") if x.isdigit()])
    except Exception: pass
    return result


def _run(args, timeout=1800, cwd=None):
    return subprocess.run(
        args, cwd=str(cwd) if cwd else None, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=timeout,
    ).stdout


def _cmd(args):
    try:
        return subprocess.check_output(
            args, stderr=subprocess.DEVNULL, text=True, timeout=8
        ).strip()
    except Exception:
        return ""


def _gpu_metrics(models=None, state="verifying"):
    with PROGRESS_LOCK: progress = dict(PROGRESS)
    data = {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "runtime": RUNTIME_PROVIDER,
        "gpu_count": 0,
        "gpu_name": "",
        "gpu_uuid": "",
        "driver_version": "",
        "cuda_version": "",
        "memory_total_mb": 0,
        "memory_used_mb": 0,
        "utilization_gpu_percent": 0,
        "utilization_memory_percent": 0,
        "temperature_c": 0,
        "compute_capability": "",
        "torch_version": "",
        "gpu_backend": "cuda",
        "models_supported": list(models or []),
        "model_test_results": list(MODEL_TEST_RESULTS),
        "inference_verified": bool(models),
        "worker_state": state,
        "active_model": SERVER_MODEL,
    }
    data.update(progress)
    data.update(_system_metrics())
    query = _cmd([
        "nvidia-smi",
        "--query-gpu=name,uuid,driver_version,memory.total,memory.used,utilization.gpu,utilization.memory,temperature.gpu",
        "--format=csv,noheader,nounits",
    ])
    gpu_rows = []
    for line in query.splitlines():
        fields = [part.strip() for part in line.split(",")]
        if len(fields) >= 8:
            try:
                gpu_rows.append({
                    "name": fields[0], "uuid": fields[1], "driver": fields[2],
                    "total": int(float(fields[3])), "used": int(float(fields[4])),
                    "util": float(fields[5]), "mem_util": float(fields[6]),
                    "temp": float(fields[7]),
                })
            except (TypeError, ValueError):
                continue
    if gpu_rows:
        data.update({
            "gpu_name": " + ".join(row["name"] for row in gpu_rows)[:160],
            "gpu_uuid": ",".join(row["uuid"] for row in gpu_rows)[:100],
            "driver_version": gpu_rows[0]["driver"],
            "memory_total_mb": sum(row["total"] for row in gpu_rows),
            "memory_used_mb": sum(row["used"] for row in gpu_rows),
            "utilization_gpu_percent": max(row["util"] for row in gpu_rows),
            "utilization_memory_percent": max(row["mem_util"] for row in gpu_rows),
            "temperature_c": max(row["temp"] for row in gpu_rows),
            "gpu_count": len(gpu_rows),
        })
    try:
        import torch
        data["torch_version"] = str(torch.__version__)
        data["cuda_version"] = str(torch.version.cuda or "")
        if torch.cuda.is_available():
            data["gpu_count"] = max(data["gpu_count"], torch.cuda.device_count())
            capabilities = [
                ".".join(map(str, torch.cuda.get_device_capability(index)))
                for index in range(torch.cuda.device_count())
            ]
            data["compute_capability"] = ",".join(capabilities)[:40]
    except Exception:
        pass
    return data


def _auth():
    return {"Authorization": "Bearer " + SESSION_TOKEN}


def _heartbeat(models, state):
    response = requests.post(
        BASE_URL + "/heartbeat",
        headers=_auth(),
        json={"metrics": _gpu_metrics(models, state)},
        timeout=15,
    )
    if not response.ok:
        # Keep the server's structured auth error visible in Colab output.
        detail = (response.text or "").replace("\\n", " ")[:500]
        raise requests.HTTPError(
            "GPU heartbeat HTTP {}: {}".format(response.status_code, detail),
            response=response,
        )
    return response.json()


def _heartbeat_loop(models, state_getter):
    failure_since = None
    while not STOP.wait(5):
        try:
            _heartbeat(models, state_getter())
            failure_since = None
        except Exception as exc:
            if failure_since is None:
                failure_since = time.monotonic()
            elapsed = time.monotonic() - failure_since
            print("[DASHBIRD] Heartbeat error ({:.1f}s/{}s):".format(
                elapsed, API_FAILURE_GRACE_SECONDS), str(exc)[:600], flush=True)
            if elapsed >= API_FAILURE_GRACE_SECONDS:
                print("[DASHBIRD] API unreachable for 30 seconds; shutting down GPU worker.", flush=True)
                STOP.set()
                try:
                    _stop_server()
                except Exception:
                    pass
                return


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download(url, destination, expected_sha256):
    destination = Path(destination)
    if destination.is_file() and destination.stat().st_size > 100_000_000:
        if _sha256(destination) == expected_sha256:
            return destination
        destination.unlink()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    print("[UMN GPU] Downloading", destination.name, flush=True)
    with requests.get(url, stream=True, timeout=(20, 180)) as response:
        response.raise_for_status()
        total=int(response.headers.get("content-length") or 0); received=0
        with temporary.open("wb") as output:
            for chunk in response.iter_content(chunk_size=16*1024*1024):
                if chunk:
                    output.write(chunk); received+=len(chunk)
                    if total>0:
                        start,end=CURRENT_MODEL_RANGE
                        _set_progress(start+10.0*min(1.0,received/total),"Downloading model files",f"{destination.name}: {received/1e9:.2f}/{total/1e9:.2f} GB ({100*received/total:.1f}%).")
    if _sha256(temporary) != expected_sha256:
        temporary.unlink(missing_ok=True)
        raise RuntimeError("SHA-256 verification failed for " + destination.name)
    temporary.replace(destination)
    return destination



def _ensure_cuda_runtime_libraries():
    """Expose CUDA 12 runtime and cuBLAS shared objects to the prebuilt server.

    Colab's PyTorch wheels may bundle these libraries under site-packages/nvidia,
    which is not necessarily included in the dynamic linker's default search path.
    Install the official NVIDIA CUDA 12 wheels only when the runtime libraries
    are genuinely absent from the active Python environment.
    """
    package_roots = []
    for value in list(sys.path) + list(site.getsitepackages()) + [site.getusersitepackages()]:
        if value and os.path.isdir(value) and value not in package_roots:
            package_roots.append(value)

    def locate_cuda_libs():
        found_dirs = []
        required = ("libcudart.so.12", "libcublas.so.12", "libcublasLt.so.12")
        for root in package_roots:
            for relative in (
                "nvidia/cuda_runtime/lib",
                "nvidia/cublas/lib",
                "torch/lib",
                "nvidia/cuda_nvrtc/lib",
            ):
                candidate = os.path.join(root, relative)
                if os.path.isdir(candidate):
                    try:
                        if any(os.path.exists(os.path.join(candidate, name)) for name in required):
                            found_dirs.append(candidate)
                    except OSError:
                        pass
        # Also include Colab's system CUDA locations when they contain the files.
        for candidate in (
            "/usr/local/cuda/lib64",
            "/usr/local/cuda/targets/x86_64-linux/lib",
            "/usr/lib64-nvidia",
            "/usr/local/nvidia/lib64",
            "/usr/local/nvidia/lib",
        ):
            if os.path.isdir(candidate) and any(
                os.path.exists(os.path.join(candidate, name)) for name in required
            ):
                found_dirs.append(candidate)
        found = {
            name: any(
                os.path.exists(os.path.join(directory, name))
                for directory in found_dirs
            )
            for name in required
        }
        return list(dict.fromkeys(found_dirs)), found

    library_dirs, found = locate_cuda_libs()
    missing = [name for name, present in found.items() if not present]
    if missing:
        _set_progress(
            14, "Installing missing CUDA 12 runtime libraries",
            "The prebuilt engine needs " + ", ".join(missing)
            + "; installing NVIDIA's CUDA 12 runtime/cuBLAS Python wheels."
        )
        print("[UMN GPU] CUDA runtime libraries missing; installing NVIDIA CUDA 12 wheels:", ", ".join(missing), flush=True)
        _run([
            sys.executable, "-m", "pip", "install", "--quiet",
            "--disable-pip-version-check",
            "nvidia-cuda-runtime-cu12>=12.0,<13",
            "nvidia-cublas-cu12>=12.0,<13",
        ], timeout=1200)
        # Re-evaluate site-packages after pip has installed the wheels.
        for value in list(sys.path) + list(site.getsitepackages()) + [site.getusersitepackages()]:
            if value and os.path.isdir(value) and value not in package_roots:
                package_roots.append(value)
        library_dirs, found = locate_cuda_libs()
        missing = [name for name, present in found.items() if not present]

    if missing:
        raise RuntimeError(
            "CUDA 12 runtime installation completed but required shared objects "
            "are still missing: " + ", ".join(missing)
            + ". Python paths checked: " + "; ".join(package_roots[-8:])
        )

    os.environ["LD_LIBRARY_PATH"] = compose_cuda_library_path(library_dirs)
    print("[UMN GPU] CUDA 12 runtime libraries resolved:", ", ".join(library_dirs), flush=True)
    return library_dirs

def _install_prebuilt_cuda():
    """Download a pinned CUDA 12.8 x86_64 release built for T4 (sm75)."""
    global SERVER
    PREBUILT_DIR.mkdir(parents=True, exist_ok=True)
    candidates = list(PREBUILT_DIR.rglob("llama-server"))
    if not candidates:
        if not PREBUILT_ARCHIVE.is_file() or PREBUILT_ARCHIVE.stat().st_size < 10_000_000:
            _set_progress(5, "Downloading prebuilt CUDA engine", "Fetching pinned llama.cpp v1.1.1 CUDA 12.8 Linux AMD64 package (Tesla T4 sm75).")
            temporary = PREBUILT_ARCHIVE.with_suffix(".tar.gz.part")
            with requests.get(PREBUILT_URL, stream=True, timeout=(20, 180)) as response:
                response.raise_for_status()
                total = int(response.headers.get("content-length") or 0)
                received = 0
                with temporary.open("wb") as output:
                    for chunk in response.iter_content(chunk_size=8 * 1024 * 1024):
                        if chunk:
                            output.write(chunk)
                            received += len(chunk)
                            if total:
                                _set_progress(5 + 7 * min(1.0, received / total), "Downloading prebuilt CUDA engine", f"llama.cpp CUDA 12.8: {received/1e6:.0f}/{total/1e6:.0f} MB ({100*received/total:.1f}%).")
            temporary.replace(PREBUILT_ARCHIVE)
        _set_progress(13, "Extracting prebuilt CUDA engine", "Validating archive structure and extracting the pinned Linux AMD64 release.")
        with tarfile.open(PREBUILT_ARCHIVE, "r:gz") as archive:
            root = PREBUILT_DIR.resolve()
            for member in archive.getmembers():
                target = (PREBUILT_DIR / member.name).resolve()
                if target != root and root not in target.parents:
                    raise RuntimeError("Prebuilt CUDA archive contains an unsafe path.")
            archive.extractall(PREBUILT_DIR)
        candidates = list(PREBUILT_DIR.rglob("llama-server"))
    if not candidates:
        raise RuntimeError("Prebuilt CUDA archive did not contain llama-server.")
    SERVER = candidates[0]
    SERVER.chmod(SERVER.stat().st_mode | 0o111)
    # Resolve CUDA runtime/cuBLAS first: Colab often bundles them inside
    # NVIDIA Python wheels rather than in the system CUDA library directories.
    library_dirs = _ensure_cuda_runtime_libraries()
    library_dirs.extend(
        str(path) for path in PREBUILT_DIR.rglob("*")
        if path.is_dir() and any(path.glob("*.so*"))
    )
    library_dirs.extend([
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib64-nvidia",
        "/usr/local/nvidia/lib64",
        "/usr/local/nvidia/lib",
    ])
    library_dirs = [path for path in library_dirs if os.path.isdir(path)]
    # Never load the stale CUDA compatibility libcuda ahead of the active
    # host driver. Kaggle can expose driver 580.178 while cuda/compat contains
    # an older 580.126 shim, which makes llama.cpp silently lose CUDA.
    os.environ["LD_LIBRARY_PATH"] = compose_cuda_library_path(library_dirs)
    driver_probe = probe_cuda_driver(os.environ.copy())
    print("[UMN GPU] CUDA driver API initialized:", json.dumps(driver_probe), flush=True)

    # Diagnose missing shared objects before starting the binary. This gives
    # DASHBIRD the actual missing library instead of the opaque exit code 127.
    ldd = subprocess.run(
        ["ldd", str(SERVER)], stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, timeout=20,
    )
    ldd_report = (ldd.stdout or "").strip()
    driver_link = next((line for line in ldd_report.splitlines()
                        if "libcuda.so.1" in line and "=>" in line), "")
    if driver_link:
        resolved_driver = driver_link.split("=>", 1)[1].strip().split()[0]
        if "/compat/" in resolved_driver.lower():
            raise RuntimeError("Refusing stale CUDA compatibility driver library: " + resolved_driver
                               + " | active driver must come from the host NVIDIA driver package.")
    missing = [line.strip() for line in ldd_report.splitlines() if "not found" in line]
    if missing:
        raise RuntimeError(
            "Prebuilt llama-server has unresolved shared libraries: "
            + "; ".join(missing)[:1800]
            + " | ldd: " + ldd_report[-1800:]
        )
    if ldd.returncode != 0:
        raise RuntimeError("ldd could not validate prebuilt llama-server: " + ldd_report[-2500:])

    try:
        version_output = _run([str(SERVER), "--version"], timeout=20)
    except (subprocess.CalledProcessError, OSError) as exc:
        loader_report = str(getattr(exc, "stdout", "") or getattr(exc, "output", "") or str(exc))
        raise RuntimeError(
            "Prebuilt llama-server failed to launch: " + loader_report[-2200:]
            + " | ldd: " + ldd_report[-1800:]
        ) from exc
    version = version_output.strip().splitlines()[0]
    help_text = _run([str(SERVER), "--help"], timeout=20)
    if "CUDA" not in help_text.upper() and "GPU" not in help_text.upper():
        raise RuntimeError("Downloaded llama-server does not advertise GPU/CUDA support.")
    _set_progress(19, "Prebuilt CUDA engine ready", f"Downloaded cached engine: {version}. Model-specific T4 inference probes are next.")
    print("[UMN GPU] PREBUILT CUDA ENGINE READY:", SERVER, "|", version, flush=True)
    return SERVER


def _build_llama_cpp():
    global SERVER
    _set_progress(2, "Checking NVIDIA runtime", "Validating nvidia-smi, CUDA visibility and Tesla T4 compute capability.")
    if not shutil.which("nvidia-smi"):
        raise RuntimeError("nvidia-smi is unavailable; select a Colab GPU runtime.")
    try:
        _install_prebuilt_cuda()
        return
    except Exception as prebuilt_error:
        SERVER = LLAMA_DIR / "build" / "bin" / "llama-server"
        print("[UMN GPU] Prebuilt CUDA engine unavailable; source-build fallback:", str(prebuilt_error)[:500], flush=True)
        _set_progress(20, "Prebuilt engine unavailable", "The pinned binary could not be used; falling back to a source CUDA build.", "running", str(prebuilt_error)[:700])
    if not LLAMA_DIR.is_dir():
        _set_progress(22, "Downloading llama.cpp source", "Fallback only: cloning source because the prebuilt binary was incompatible.")
        _run(["git", "clone", "--depth", "1", "https://github.com/ggml-org/llama.cpp.git", str(LLAMA_DIR)], timeout=900)
    if not SERVER.is_file():
        _set_progress(28, "Configuring CUDA build", "Fallback CMake configuration for Tesla T4 (compute capability 7.5).")
        _run(["cmake", "-S", str(LLAMA_DIR), "-B", str(LLAMA_DIR / "build"),
              "-DGGML_CUDA=ON", "-DCMAKE_CUDA_ARCHITECTURES=75",
              "-DCMAKE_BUILD_TYPE=Release", "-DGGML_NATIVE=OFF"], timeout=900)
        _set_progress(35, "Compiling CUDA inference engine", "Fallback source compilation; normally skipped when prebuilt download succeeds.")
        _run(["cmake", "--build", str(LLAMA_DIR / "build"), "--config", "Release",
              "--target", "llama-server", "-j", "2"], timeout=2400)
    if not SERVER.is_file():
        raise RuntimeError("CUDA llama-server build did not produce the expected binary.")
    version = _run([str(SERVER), "--version"], timeout=20).strip().splitlines()[0]
    _set_progress(20, "CUDA engine ready", "llama-server binary is present. Starting model-specific checks.")
    print("[UMN GPU] llama.cpp ready:", version, flush=True)


def _model_files(model):
    config = MODEL_CONFIGS.get(model)
    if not config:
        raise RuntimeError("Modelul solicitat nu este permis pe workerul Colab.")
    _set_progress(CURRENT_MODEL_RANGE[0],"Preparing "+model,"Checking local model cache before downloading missing files.")
    model_path = _download(config["url"], MODEL_DIR / config["file"], config["sha256"])
    mmproj_path = None
    if config.get("mmproj"):
        _set_progress(CURRENT_MODEL_RANGE[0]+10,"Downloading vision projector","Qwen3.5 requires a separate mmproj file; cached copies are reused.")
        mmproj_path = _download(config["mmproj_url"], MODEL_DIR / config["mmproj"], config["mmproj_sha256"])
    return model_path, mmproj_path


def _stop_server():
    global SERVER_PROCESS, SERVER_MODEL
    process = SERVER_PROCESS
    SERVER_PROCESS = None
    SERVER_MODEL = ""
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def _start_server(model):
    global SERVER_PROCESS, SERVER_MODEL
    if SERVER_PROCESS and SERVER_PROCESS.poll() is None and SERVER_MODEL == model:
        return
    _stop_server()
    model_path, mmproj_path = _model_files(model)
    _set_progress(CURRENT_MODEL_RANGE[0]+12,"Loading model into T4 VRAM",model+" · starting llama-server with GPU layers enabled.")
    args = [
        str(SERVER), "--model", str(model_path), "--alias", model,
        "--host", "127.0.0.1", "--port", str(MODEL_PORT),
        "--n-gpu-layers", "99", "--ctx-size", "4096",
        "--threads", "4", "--jinja", "--cache-prompt",
        "--api-key", SESSION_TOKEN,
    ]
    if mmproj_path:
        args.extend(["--mmproj", str(mmproj_path)])
    visible_gpu_count = _gpu_metrics().get("gpu_count", 1)
    if visible_gpu_count > 1:
        # llama.cpp's layer split distributes model layers across all visible CUDA devices.
        args.extend(["--split-mode", "layer"])
        print("[UMN GPU] Starting multi-GPU layer split across", visible_gpu_count, "visible devices.", flush=True)
    # Capture VRAM before launch. Kaggle can hide per-process PIDs and llama.cpp
    # log wording varies by build, but a >=512 MiB device-memory increase while
    # this isolated model server loads is direct evidence of real GPU allocation.
    gpu_before = _gpu_device_memory()
    memory_before = sum(item["used_mb"] for item in gpu_before)
    log_path = ROOT / ("llama-" + model.replace(":", "-") + ".log")
    # Start a clean log for each launch; appending can mix evidence from old runs.
    with log_path.open("w", encoding="utf-8") as log:
        SERVER_PROCESS = subprocess.Popen(
            args, stdout=log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    SERVER_MODEL = model
    deadline = time.monotonic() + 240
    health_seen = False
    last_evidence = {}
    while time.monotonic() < deadline:
        if SERVER_PROCESS.poll() is not None:
            tail = log_path.read_text(encoding="utf-8", errors="replace")[-5000:]
            raise RuntimeError("llama-server exited during startup: " + tail[-1800:])
        try:
            response = requests.get("http://127.0.0.1:" + str(MODEL_PORT) + "/health", timeout=3)
            health_seen = health_seen or response.ok
        except requests.RequestException:
            pass

        log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
        offload = parse_cuda_offload_evidence(log_text)
        process_memory = _gpu_process_memory()
        server_vram = max((memory for pid, memory in process_memory if pid == SERVER_PROCESS.pid), default=0)
        gpu_after = _gpu_device_memory()
        memory_delta = max(0, sum(item["used_mb"] for item in gpu_after) - memory_before)
        last_evidence = evaluate_cuda_usage_evidence(offload, server_vram, memory_delta)

        if health_seen and last_evidence["verified"]:
            print(
                "[UMN GPU] CUDA use confirmed during startup:", model,
                json.dumps({**last_evidence, "offload": offload}, ensure_ascii=False),
                flush=True,
            )
            return

        elapsed = max(0.0, 240 - (deadline - time.monotonic()))
        _set_progress(
            CURRENT_MODEL_RANGE[0] + 12 + min(9, elapsed / 240 * 9),
            "Loading model into T4 VRAM",
            model + " · waiting for health plus measured CUDA/VRAM evidence.",
        )
        time.sleep(2)

    tail = log_path.read_text(encoding="utf-8", errors="replace")[-3500:] if log_path.is_file() else "(llama-server log is empty)"
    _stop_server()
    raise RuntimeError(
        model + (" server became healthy" if health_seen else " llama-server health check timed out")
        + " but CUDA use was not verified"
        + "; cuda_usage_evidence=" + json.dumps(last_evidence)
        + "; offload_evidence=" + json.dumps(parse_cuda_offload_evidence(log_text))
        + "; gpu_memory_before_mb=" + str(memory_before)
        + "; gpu_memory_after_mb=" + str(sum(item["used_mb"] for item in gpu_after))
        + "; gpu_process_memory=" + json.dumps(process_memory)
        + "; llama-server log tail: " + tail
    )


def _gpu_process_memory():
    output = _cmd([
        "nvidia-smi", "--query-compute-apps=pid,used_memory",
        "--format=csv,noheader,nounits",
    ])
    return [
        (int(parts[0].strip()), int(parts[1].strip()))
        for line in output.splitlines()
        if len(parts := line.split(",", 1)) == 2
        and parts[0].strip().isdigit() and parts[1].strip().isdigit()
    ]


def _gpu_device_memory():
    output = _cmd([
        "nvidia-smi", "--query-gpu=index,name,memory.used,memory.total",
        "--format=csv,noheader,nounits",
    ])
    rows = []
    for line in output.splitlines():
        fields = [part.strip() for part in line.split(",")]
        if len(fields) >= 4:
            try:
                rows.append({"index": int(fields[0]), "name": fields[1],
                             "used_mb": int(float(fields[2])),
                             "total_mb": int(float(fields[3]))})
            except (TypeError, ValueError):
                continue
    return rows


def _probe_model(model):
    test_started = time.monotonic()
    _set_progress(CURRENT_MODEL_RANGE[0]+22,"Running real CUDA inference test",model+" · one short response with thinking disabled and a generous output budget.")
    # Sample before starting llama-server: model loading itself is the strongest
    # device-memory signal on Kaggle, where containerized nvidia-smi may hide PIDs.
    gpu_before = _gpu_device_memory()
    before = sum(item["used_mb"] for item in gpu_before)
    _start_server(model)
    server_pid = SERVER_PROCESS.pid if SERVER_PROCESS else -1
    request_payload = {
        "model": model,
        "messages": [{"role": "user", "content": "Reply with exactly: UMN GPU READY"}],
        "temperature": 0,
        # Qwen/Gemma reasoning templates can spend a 12-token budget on
        # internal thinking and return an empty user-facing message. Disable
        # thinking where the model template supports it and allow a short
        # final answer to complete.
        "chat_template_kwargs": {"enable_thinking": False},
        "max_tokens": 96,
        "stream": False,
    }
    try:
        response = requests.post(
            "http://127.0.0.1:" + str(MODEL_PORT) + "/v1/chat/completions",
            headers=_auth(),
            json=request_payload,
            timeout=(10, 180),
        )
    except requests.RequestException as exc:
        process_memory = _gpu_process_memory()
        log_path = ROOT / ("llama-" + model.replace(":", "-") + ".log")
        log_tail = log_path.read_text(encoding="utf-8", errors="replace")[-3500:] if log_path.is_file() else "(llama-server log missing)"
        raise RuntimeError(
            model + " inference HTTP request failed: " + repr(exc)
            + "; server_pid=" + str(server_pid)
            + "; gpu_process_memory=" + json.dumps(process_memory)
            + "; llama-server log tail: " + log_tail[-1800:]
        ) from exc
    response_text = response.text[:5000]
    try:
        result = response.json()
    except ValueError as exc:
        process_memory = _gpu_process_memory()
        raise RuntimeError(
            model + " inference returned non-JSON HTTP " + str(response.status_code)
            + "; body=" + response_text[:1800]
            + "; gpu_process_memory=" + json.dumps(process_memory)
        ) from exc
    if not response.ok:
        process_memory = _gpu_process_memory()
        raise RuntimeError(
            model + " inference returned HTTP " + str(response.status_code)
            + "; response=" + json.dumps(result, ensure_ascii=False)[:2200]
            + "; gpu_process_memory=" + json.dumps(process_memory)
        )
    choices = result.get("choices") or []
    message = (choices[0].get("message") or {}) if choices else {}
    content = message.get("content")
    if isinstance(content, list):
        content = " ".join(
            str(part.get("text") or "") for part in content if isinstance(part, dict)
        ).strip()
    if not isinstance(content, str) or not content.strip():
        process_memory = _gpu_process_memory()
        after_empty = _gpu_metrics()["memory_used_mb"]
        log_path = ROOT / ("llama-" + model.replace(":", "-") + ".log")
        log_tail = log_path.read_text(encoding="utf-8", errors="replace")[-3500:] if log_path.is_file() else "(llama-server log missing)"
        raise RuntimeError(
            model + " returned no user-facing message content"
            + "; HTTP=" + str(response.status_code)
            + "; finish_reason=" + str((choices[0] if choices else {}).get("finish_reason"))
            + "; message_fields=" + json.dumps(sorted(message.keys()))
            + "; reasoning_content=" + str(message.get("reasoning_content") or "")[:500]
            + "; response=" + json.dumps(result, ensure_ascii=False)[:2200]
            + "; server_pid=" + str(server_pid)
            + "; gpu_process_memory=" + json.dumps(process_memory)
            + "; gpu_memory_used_before_after_mb=" + str(before) + "/" + str(after_empty)
            + "; llama-server log tail: " + log_tail[-1800:]
        )
    process_memory = _gpu_process_memory()
    gpu_after = _gpu_device_memory()
    after = sum(item["used_mb"] for item in gpu_after)
    server_vram = max((memory for pid, memory in process_memory if pid == server_pid), default=0)
    memory_delta = max(0, after - before)
    log_path = ROOT / ("llama-" + model.replace(":", "-") + ".log")
    log_text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
    offload = parse_cuda_offload_evidence(log_text)
    # Use the same independent proof policy as startup: parsed llama.cpp
    # offload, the server PID's VRAM, or a >=512 MiB device-memory increase.
    cuda_evidence = evaluate_cuda_usage_evidence(offload, server_vram, memory_delta)
    if not cuda_evidence["verified"]:
        raise RuntimeError(
            model + " answered, but GPU usage could not be verified"
            + "; server_pid=" + str(server_pid)
            + "; gpu_process_memory=" + json.dumps(process_memory)
            + "; gpu_memory_by_device_before=" + json.dumps(gpu_before)
            + "; gpu_memory_by_device_after=" + json.dumps(gpu_after)
            + "; gpu_memory_used_before_after_mb=" + str(before) + "/" + str(after)
            + "; cuda_offload_evidence=" + json.dumps(offload)
            + "; cuda_usage_evidence=" + json.dumps(cuda_evidence)
            + "; required_memory_delta_mb=512"
        )
    verified_vram = cuda_evidence["verified_vram_mb"]
    verification_method = cuda_evidence["method"]
    elapsed = round(time.monotonic() - test_started, 2)
    test_record = {"model": model, "status": "passed", "elapsed_seconds": elapsed,
                   "response": content[:120], "gpu_process_memory_mb": verified_vram,
                   "gpu_verification_method": verification_method,
                   "gpu_memory_delta_mb": memory_delta,
                   "gpu_count": len(gpu_after),
                   "tested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    MODEL_TEST_RESULTS[:] = [item for item in MODEL_TEST_RESULTS if item.get("model") != model] + [test_record]
    _set_progress(CURRENT_MODEL_RANGE[0]+25,"Model verified on NVIDIA T4",model+" · response received and CUDA device memory confirms model allocation.","success")
    _heartbeat([model], "verifying")
    print("[UMN GPU] REAL CUDA INFERENCE VERIFIED:", json.dumps(test_record, ensure_ascii=False), flush=True)
    # Keep the verified llama-server and model resident in VRAM. _start_server()
    # already reuses this process for the same model and switches only when needed.


def _pull_job():
    response = requests.post(
        BASE_URL + "/job/next",
        headers=_auth(),
        json={"wait_seconds": 12},
        timeout=18,
    )
    if response.status_code == 204:
        return None
    response.raise_for_status()
    data = response.json()
    return data.get("job") if data.get("ok") else None


def _send_result(job_id, result=None, error=None):
    response = requests.post(
        BASE_URL + "/job/result",
        headers=_auth(),
        json={"job_id": job_id, "result": result, "error": str(error)[:1200] if error else ""},
        timeout=20,
    )
    response.raise_for_status()


def run_colab_worker(base_url, pairing_code):
    global BASE_URL, SESSION_TOKEN, CURRENT_MODEL_RANGE
    STOP.clear()
    BASE_URL = str(base_url).rstrip("/")
    ROOT.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    initial = _gpu_metrics()
    if initial["gpu_count"] < 1 or "T4" not in initial["gpu_name"].upper():
        raise RuntimeError("DASHBIRD requires at least one NVIDIA Tesla T4. Detected: " + (initial["gpu_name"] or "no GPU"))
    if initial["gpu_count"] > 1:
        print("[DASHBIRD] Multi-GPU runtime detected:", initial["gpu_count"], "devices |", initial["gpu_name"], flush=True)
    print("[DASHBIRD] Provider detected:", RUNTIME_PROVIDER, "| visible CUDA GPUs:", initial["gpu_count"], flush=True)

    paired = requests.post(
        BASE_URL + "/pair",
        json={"pairing_code": pairing_code, "metrics": initial},
        timeout=20,
    )
    paired.raise_for_status()
    pair_data = paired.json()
    SESSION_TOKEN = pair_data["session_token"]
    print("[DASHBIRD] GPU paired:", pair_data["device_id"], "|", initial["gpu_name"], "| provider:", RUNTIME_PROVIDER, "| devices:", initial["gpu_count"], flush=True)

    supported = []
    worker_state = {"value": "verifying"}
    _set_progress(1,"GPU paired · starting checks","Telemetry is connected. CUDA engine and model checks are next.")
    heartbeat_thread = threading.Thread(
        target=_heartbeat_loop,
        args=(supported, lambda: worker_state["value"]),
        daemon=True,
    )
    heartbeat_thread.start()
    try:
        try:
            _build_llama_cpp()
        except Exception as exc:
            _set_progress(100,"CUDA engine build failed","Could not prepare the CUDA inference engine.","error",str(exc))
            try: _heartbeat(supported,"error")
            except Exception: pass
            raise
        for model_index, model in enumerate(MODEL_CONFIGS):
            CURRENT_MODEL_RANGE=(20+model_index*26,45+model_index*26)
            try:
                _probe_model(model)
                supported.append(model)
                _heartbeat(supported, "verifying")
            except Exception as exc:
                failed_record = {"model": model, "status": "failed", "error": str(exc)[:700], "tested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
                MODEL_TEST_RESULTS[:] = [item for item in MODEL_TEST_RESULTS if item.get("model") != model] + [failed_record]
                _set_progress(CURRENT_MODEL_RANGE[0]+25,"Model verification failed",model+" did not pass its CUDA inference check.","error",str(exc))
                try: _heartbeat(supported,"verifying")
                except Exception: pass
                print("[UMN GPU] Model verification failed:", model, str(exc)[:300], flush=True)
                _stop_server()
        if not supported:
            _set_progress(100,"Verification failed","No model passed the real CUDA inference probe.","error","Inspect the detailed notebook output.")
            _heartbeat(supported,"error")
            raise RuntimeError("Tesla T4 did not pass a real llama.cpp CUDA inference test for any configured model.")
        _set_progress(100,"Verification complete",str(len(supported))+" model(s) passed real CUDA inference and process-level VRAM checks.","success")
        worker_state["value"] = "ready"
        _heartbeat(supported, "ready")
        print("[DASHBIRD] OPERATIONAL — models verified:", ", ".join(supported), flush=True)
        print("[DASHBIRD] Worker pulls private Tailscale jobs; llama-server remains bound to 127.0.0.1.", flush=True)

        last_job_activity = time.monotonic()
        poll_failure_since = None
        while not STOP.is_set():
            try:
                job = _pull_job()
                poll_failure_since = None
                if not job:
                    idle_for = time.monotonic() - last_job_activity
                    if idle_for >= IDLE_SHUTDOWN_SECONDS:
                        print("[DASHBIRD] No Admin/Hosting GPU jobs for {:.0f}s; releasing GPU resources.".format(idle_for), flush=True)
                        STOP.set()
                        break
                    continue
                last_job_activity = time.monotonic()
                job_id = str(job.get("job_id") or "")
                payload = job.get("payload") or {}
                model = str(payload.get("model") or "")
                if not job_id or model not in supported:
                    _send_result(job_id, error="Invalid job or model is not verified on this GPU.")
                    continue
                worker_state["value"] = "busy"
                _heartbeat(supported, "busy")
                try:
                    _start_server(model)
                    payload["stream"] = False
                    # Reasoning-capable templates can spend a short output budget
                    # internally and leave message.content empty. Ask for a final
                    # user-facing answer where the template supports this setting.
                    payload.setdefault("chat_template_kwargs", {"enable_thinking": False})
                    response = requests.post(
                        "http://127.0.0.1:" + str(MODEL_PORT) + "/v1/chat/completions",
                        headers=_auth(),
                        json=payload,
                        timeout=(10, 240),
                    )
                    response.raise_for_status()
                    _send_result(job_id, result=response.json())
                except Exception as exc:
                    _send_result(job_id, error=exc)
                    if model in supported:
                        supported.remove(model)
                        _heartbeat(supported, "ready" if supported else "verifying")
                    if not supported:
                        STOP.set()
                        raise RuntimeError("All previously verified models failed during live inference.")
                finally:
                    worker_state["value"] = "ready"
                    _heartbeat(supported, "ready" if supported else "verifying")
            except KeyboardInterrupt:
                break
            except Exception as exc:
                if poll_failure_since is None:
                    poll_failure_since = time.monotonic()
                elapsed = time.monotonic() - poll_failure_since
                print("[DASHBIRD] Job polling error ({:.1f}s/{}s):".format(
                    elapsed, API_FAILURE_GRACE_SECONDS), str(exc)[:240], flush=True)
                if elapsed >= API_FAILURE_GRACE_SECONDS:
                    print("[DASHBIRD] GPU API unavailable for 30 seconds; terminating this worker session.", flush=True)
                    STOP.set()
                    break
                time.sleep(2)
    finally:
        STOP.set()
        _stop_server()
        try:
            requests.post(
                BASE_URL + "/stop",
                headers=_auth(),
                json={"reason": "cell_interrupted"},
                timeout=8,
            )
        except Exception as exc:
            print("[DASHBIRD] Shutdown confirmation unavailable; lease timeout will mark the GPU offline:", str(exc)[:160], flush=True)
        print("[DASHBIRD] Colab worker stopped.", flush=True)


if __name__ == "__main__":
    raise SystemExit("Import run_colab_worker() from the DASHBIRD-generated Colab cell.");
