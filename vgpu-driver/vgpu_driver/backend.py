"""Native compute backend discovery for UMN VGPU.

This module discovers real CPU execution facilities and optional optimized
libraries. It never turns a device name into a hardware capability claim.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import platform


_CPU_FLAGS = (
    "sse4_2", "avx", "avx2", "avx_vnni", "avx512f", "avx512dq",
    "avx512bw", "avx512vl", "avx512_vnni", "fma", "neon", "asimd",
    "sve", "sve2", "amx_tile", "amx_int8", "amx_bf16",
)


def cpu_features() -> list[str]:
    """Return CPU features exposed by the running kernel to this process."""
    flags: set[str] = set()
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("flags", "features")) and ":" in line:
                flags.update(line.split(":", 1)[1].lower().split())
    except OSError:
        pass
    return [feature for feature in _CPU_FLAGS if feature in flags]


def cpu_count() -> int:
    """Respect process affinity and cgroup CPU quota, not host-wide os.cpu_count."""
    try:
        count = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        count = os.cpu_count() or 1
    try:
        quota = pathlib.Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota and quota[0] != "max":
            q, period = int(quota[0]), int(quota[1])
            if period > 0:
                count = min(count, max(1, (q + period - 1) // period))
    except (OSError, ValueError, IndexError, ZeroDivisionError):
        pass
    return max(1, count)


def _numpy_blas() -> list[dict]:
    if importlib.util.find_spec("numpy") is None:
        return []
    try:
        from threadpoolctl import threadpool_info
        return [
            {
                "internal_api": str(item.get("internal_api", "unknown")),
                "prefix": str(item.get("prefix", "")),
                "version": str(item.get("version", "")),
                "num_threads": int(item.get("num_threads", 0) or 0),
                "architecture": str(item.get("architecture", "")),
            }
            for item in threadpool_info()
            if item.get("user_api") in {"blas", "openmp"}
        ]
    except (ImportError, RuntimeError, ValueError, TypeError):
        return []


def discover_backends() -> dict:
    """Describe usable native compute libraries without fabricating GPU devices."""
    numpy_available = importlib.util.find_spec("numpy") is not None
    torch_available = importlib.util.find_spec("torch") is not None
    onnx_available = importlib.util.find_spec("onnxruntime") is not None
    blas = _numpy_blas()
    torch_mkldnn = False
    if torch_available:
        try:
            import torch
            torch_mkldnn = bool(torch.backends.mkldnn.is_available())
        except Exception:
            torch_available = False
    providers: list[str] = []
    if onnx_available:
        try:
            import onnxruntime
            providers = list(onnxruntime.get_available_providers())
        except Exception:
            onnx_available = False
    primary = "numpy-blas" if numpy_available and blas else (
        "numpy" if numpy_available else "unavailable"
    )
    return {
        "primary": primary,
        "execution_class": "native-cpu",
        "cpu_native": True,
        "hardware_gpu": False,
        "software_gpu_emulation": False,
        "cpu": {
            "architecture": platform.machine(),
            "logical_cpus": cpu_count(),
            "features": cpu_features(),
        },
        "libraries": {
            "numpy": numpy_available,
            "blas_openmp": blas,
            "pytorch_cpu": torch_available,
            "pytorch_mkldnn": torch_mkldnn,
            "onnxruntime": onnx_available,
            "onnxruntime_providers": providers,
        },
        "selection_policy": "prefer optimized native CPU libraries; expose only installed and probed backends",
    }
