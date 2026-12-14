"""Reliable CUDA driver and llama.cpp offload evidence for Kaggle/Colab workers."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path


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
    return "/compat" in normalized.split("/") or "/compat/" in normalized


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


def parse_cuda_offload_evidence(log_text: str) -> dict:
    """Require both positive GPU-layer offload and a non-empty CUDA model buffer."""
    text = str(log_text or "")
    layer_pairs = re.findall(
        r"offloaded\\s+(\\d+)\\s*/\\s*(\\d+)\\s+layers\\s+to\\s+GPU",
        text, flags=re.IGNORECASE,
    )
    if layer_pairs:
        offloaded = max(int(pair[0]) for pair in layer_pairs)
        total = max(int(pair[1]) for pair in layer_pairs)
    else:
        simple = re.findall(
            r"offloaded\\s+(\\d+)\\s+layers\\s+to\\s+GPU",
            text, flags=re.IGNORECASE,
        )
        offloaded = max((int(value) for value in simple), default=0)
        total = 0
    buffers = [
        float(value) for value in re.findall(
            r"CUDA\\d+\\s+model\\s+buffer\\s+size\\s*=\\s*([0-9]+(?:\\.[0-9]+)?)\\s*MiB",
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
