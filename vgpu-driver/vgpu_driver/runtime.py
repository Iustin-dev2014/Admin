"""UMN VGPU hybrid runtime: optimized native CPU compute and adaptive scheduling."""
from __future__ import annotations

from . import require_driver
require_driver()

import contextlib
import importlib.util
import os
import pathlib
import threading
import time
import concurrent.futures

from .backend import cpu_count, cpu_features, discover_backends


def cpu_pressure() -> float:
    try:
        for line in pathlib.Path("/proc/pressure/cpu").read_text().splitlines():
            if line.startswith("some "):
                return float(dict(item.split("=") for item in line.split()[1:])["avg10"])
    except (OSError, ValueError, KeyError):
        pass
    return 0.0


def _thread_budget(precision=None) -> int:
    count = cpu_count()
    requested_raw = os.environ.get("UMN_VGPU_THREADS", os.environ.get("OMP_NUM_THREADS", "auto"))
    try:
        requested = int(requested_raw)
        count = min(count, max(1, requested))
    except (ValueError, TypeError):
        # AMX BF16 reaches peak throughput with fewer worker threads on the
        # validated AMX runner; AVX-512 BF16 keeps the full cgroup CPU budget.
        if str(requested_raw).strip().lower() in {"auto", ""} and precision in {"bf16", "bfloat16"} and "amx_bf16" in cpu_features():
            count = min(count, 2)
    if os.environ.get("UMN_VGPU_PRIORITY_POLICY", "normal") == "low":
        count = max(1, count // 2)
    # PSI avg10 is the percentage of time tasks were stalled waiting for CPU.
    # Scale the budget gradually under contention instead of switching abruptly.
    pressure = max(0.0, min(100.0, cpu_pressure()))
    if pressure >= 10.0:
        count = max(1, int(count * max(0.25, 1.0 - pressure / 100.0)))
    return max(1, count)


def _thread_context(threads=None):
    try:
        from threadpoolctl import threadpool_limits
        return threadpool_limits(limits=threads or _thread_budget())
    except ImportError:
        return contextlib.nullcontext()


_AUTO_FP32_BACKENDS = {}
_AUTO_FP32_LOCK = threading.Lock()


def _auto_fp32_backend(size: int = 512) -> str:
    """Calibrate NumPy BLAS versus PyTorch CPU matmul for a matrix-size bucket."""
    size = int(size)
    bucket = 256 if size <= 256 else 512 if size <= 512 else 1024 if size <= 1024 else 2048
    if bucket in _AUTO_FP32_BACKENDS:
        return _AUTO_FP32_BACKENDS[bucket]
    with _AUTO_FP32_LOCK:
        if bucket in _AUTO_FP32_BACKENDS:
            return _AUTO_FP32_BACKENDS[bucket]
        np = _np()
        size = bucket
        rng = np.random.default_rng(20261226)
        a = rng.standard_normal((size, size), dtype=np.float32)
        b = rng.standard_normal((size, size), dtype=np.float32)

        with _thread_context():
            np.matmul(a, b)
            numpy_samples = []
            for _ in range(2):
                tick = time.perf_counter()
                np.matmul(a, b)
                numpy_samples.append(time.perf_counter() - tick)
        best_time = sorted(numpy_samples)[len(numpy_samples) // 2]
        selected = "numpy"

        try:
            import torch
            threads = _thread_budget("fp32")
            torch.set_num_threads(threads)
            left = torch.from_numpy(a)
            right = torch.from_numpy(b)
            with _thread_context(threads):
                torch.matmul(left, right)
                torch_samples = []
                for _ in range(2):
                    tick = time.perf_counter()
                    torch.matmul(left, right)
                    torch_samples.append(time.perf_counter() - tick)
            torch_time = sorted(torch_samples)[len(torch_samples) // 2]
            if torch_time < best_time:
                selected = "torch"
        except (ImportError, RuntimeError, NotImplementedError):
            pass
        _AUTO_FP32_BACKENDS[bucket] = selected
        return selected


def capabilities() -> dict:
    require_driver()
    from .device import device_info
    backend = discover_backends()
    return {
        "runtime": "umn-vgpu-hybrid-v3",
        "execution_device": "cpu-native",
        "device": device_info(),
        "accelerator_profile": __import__("vgpu_driver.profiles", fromlist=["profile_info"]).profile_info(),
        "generation": __import__("vgpu_driver.generation", fromlist=["generation_capabilities"]).generation_capabilities(),
        "compute": backend,
        "cpu": {
            "logical_cpus": cpu_count(),
            "simd": cpu_features(),
            "adaptive_threads": True,
        },
        "profile": os.environ.get("UMN_VGPU_PROFILE", "ai"),
        "thread_budget": _thread_budget(),
        "selected_fp32_backend": dict(_AUTO_FP32_BACKENDS) or "auto-not-calibrated",
        "fp32_backend_policy": "per-matrix-size calibration: NumPy/BLAS vs PyTorch CPU",
        "memory_budget_bytes": int(os.environ.get("UMN_VGPU_MEMORY_BUDGET_BYTES", "0") or 0),
        "precision_policy": os.environ.get("UMN_VGPU_PRECISION_POLICY", "auto"),
        "ai": {
            "numpy": importlib.util.find_spec("numpy") is not None,
            "pytorch_detected": importlib.util.find_spec("torch") is not None,
            "onnxruntime_detected": importlib.util.find_spec("onnxruntime") is not None,
            "reference_kernels": ["gemm", "softmax", "attention", "int8-quantization"],
            "optimized_library_dispatch": True,
        },
        "graphics": {
            "backend": "native-cpu-image-kernels",
            "hardware_gpu": False,
        },
        "physical_gpu": False,
        "software_gpu_emulation": False,
        "note": "UMN vGPU schedules native CPU instructions and installed optimized compute libraries. No physical GPU is claimed; GPU APIs are reported only when a real adapter is implemented.",
    }


def configure() -> dict:
    threads = _thread_budget()
    for key in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS",
                "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS"):
        os.environ[key] = str(threads)
    limited = []
    try:
        from threadpoolctl import threadpool_limits
        threadpool_limits(limits=threads)
        limited.append("threadpoolctl")
    except ImportError:
        pass
    try:
        import torch
        torch.set_num_threads(threads)
        torch.set_num_interop_threads(max(1, min(threads, 4)))
        limited.append("pytorch")
    except (ImportError, RuntimeError):
        pass
    return {
        "logical_cpus": cpu_count(),
        "effective_threads": threads,
        "profile": os.environ.get("UMN_VGPU_PROFILE", "ai"),
        "thread_limits": limited,
        "backend": discover_backends(),
        "selected_fp32_backend": dict(_AUTO_FP32_BACKENDS) or "auto-not-calibrated",
        "wait_policy": "passive",
        "idle_workers": 0,
    }


def _np():
    try:
        import numpy as np
        return np
    except ImportError as exc:
        raise RuntimeError("UMN VGPU AI kernels require NumPy. Install the optional 'ai' dependencies or use the prewarmed wheel cache.") from exc


def gemm(a, b, precision="fp32", backend="auto"):
    """Measured CPU GEMM paths; low-precision paths require real native dispatch."""
    np = _np()
    mode = str(precision).strip().lower()
    normalized_backend = str(backend).strip().lower()
    if mode in {"fp32", "float32"}:
        if normalized_backend == "auto":
            matrix_size = max(np.asarray(a).shape[-2:], np.asarray(b).shape[-2:])
            normalized_backend = _auto_fp32_backend(matrix_size)
        if normalized_backend in {"torch", "onednn", "pytorch"}:
            try:
                import torch
            except ImportError as exc:
                raise RuntimeError("PyTorch FP32 GEMM requires the optional CPU backend.") from exc
            threads = _thread_budget(mode)
            torch.set_num_threads(threads)
            with _thread_context(threads):
                left = torch.as_tensor(a, dtype=torch.float32).contiguous()
                right = torch.as_tensor(b, dtype=torch.float32).contiguous()
                return torch.matmul(left, right).numpy()
        if normalized_backend not in {"numpy", "blas", "openblas"}:
            raise ValueError(f"Unsupported FP32 GEMM backend: {backend}")
    if mode in {"bf16", "bfloat16", "fp16", "float16", "int8", "i8"}:
        if str(backend).strip().lower() not in {"auto", "torch", "onednn", "pytorch"}:
            raise ValueError(f"{mode.upper()} requires the PyTorch/oneDNN CPU backend.")
        try:
            import torch
        except ImportError as exc:
            raise RuntimeError(f"{mode.upper()} GEMM requires the optional PyTorch CPU backend.") from exc
        threads = _thread_budget(mode)
        torch.set_num_threads(threads)
        with _thread_context(threads):
            if mode in {"bf16", "bfloat16"}:
                left = torch.as_tensor(a, dtype=torch.bfloat16).contiguous()
                right = torch.as_tensor(b, dtype=torch.bfloat16).contiguous()
                result = torch.matmul(left, right)
            elif mode in {"fp16", "float16"}:
                left = torch.as_tensor(a, dtype=torch.float16).contiguous()
                right = torch.as_tensor(b, dtype=torch.float16).contiguous()
                result = torch.matmul(left, right)
            else:
                left = torch.as_tensor(a, dtype=torch.int8).contiguous()
                right = torch.as_tensor(b, dtype=torch.int8).contiguous()
                if left.ndim != 2 or right.ndim != 2 or left.shape[1] != right.shape[0]:
                    raise ValueError("INT8 GEMM requires compatible two-dimensional matrices.")
                int_mm = getattr(torch, "_int_mm", None)
                if int_mm is None:
                    raise RuntimeError("This PyTorch CPU build does not expose the native INT8 matmul kernel.")
                result = int_mm(left, right)
            return result.to(dtype=torch.float32).numpy() if result.is_floating_point() else result.to(dtype=torch.int32).numpy()
    if mode not in {"fp32", "float32"}:
        raise ValueError(f"Unsupported GEMM precision: {precision}")
    with _thread_context():
        return np.matmul(np.asarray(a, dtype=np.float32), np.asarray(b, dtype=np.float32))


def benchmark_precision_suite(size=2048, repeats=5):
    """Compare FP32/BF16/FP16/INT8 CPU GEMM without mixing precision results."""
    np = _np()
    size = max(128, min(int(size), 4096))
    repeats = max(1, min(int(repeats), 30))
    rng = np.random.default_rng(20261226)
    floats_a = rng.standard_normal((size, size), dtype=np.float32)
    floats_b = rng.standard_normal((size, size), dtype=np.float32)
    inputs = [
        ("FP32", "NumPy/BLAS", "fp32", "numpy", floats_a, floats_b),
        ("FP32", "PyTorch CPU", "fp32", "torch", floats_a, floats_b),
        ("BF16", "PyTorch CPU (oneDNN if available)", "bf16", "torch", floats_a, floats_b),
        ("FP16", "PyTorch CPU", "fp16", "torch", floats_a, floats_b),
        ("INT8", "PyTorch native int_mm", "int8", "torch",
         rng.integers(-8, 8, (size, size), dtype=np.int8),
         rng.integers(-8, 8, (size, size), dtype=np.int8)),
    ]
    report = {"benchmark": "umn-vgpu-cpu-gemm-precision-suite", "matrix": f"{size}x{size}",
              "logical_cpus": cpu_count(), "cpu_features": cpu_features(),
              "available_backends": discover_backends(), "measurements": []}
    for precision, backend_name, mode, backend, a, b in inputs:
        try:
            gemm(a, b, precision=mode, backend=backend)
            samples = []
            for _ in range(repeats):
                started = time.perf_counter()
                result = gemm(a, b, precision=mode, backend=backend)
                samples.append(time.perf_counter() - started)
            median = sorted(samples)[len(samples) // 2]
            report["measurements"].append({
                "precision": precision, "backend": backend_name, "status": "measured",
                "median_seconds": round(median, 6), "samples_seconds": [round(x, 6) for x in samples],
                "gflops": round(2.0 * size**3 / max(median, 1e-12) / 1e9, 3),
                "threads": _thread_budget(mode),
                "result_finite": bool(np.isfinite(result).all()),
                "accumulation": "int32" if mode == "int8" else "fp32",
            })
        except (RuntimeError, NotImplementedError, TypeError, ValueError) as exc:
            report["measurements"].append({"precision": precision, "backend": backend_name,
                                            "status": "unsupported", "reason": str(exc)[:500]})
    measured = [item for item in report["measurements"] if item["status"] == "measured"]
    report["best"] = max(measured, key=lambda item: item["gflops"]) if measured else None
    report["note"] = "GFLOPS are reported per precision; do not compare as equivalent-quality work without considering precision and accumulation."
    return report


def softmax(x, axis=-1):
    """Stable in-place-on-temporary softmax with fewer full-tensor allocations."""
    np = _np()
    values = np.asarray(x, dtype=np.float32)
    shifted = values - np.max(values, axis=axis, keepdims=True)
    np.exp(shifted, out=shifted)
    denominator = shifted.sum(axis=axis, keepdims=True)
    np.divide(shifted, np.maximum(denominator, 1e-30), out=shifted)
    return shifted


def attention(q, k, v, scale=None):
    np = _np()
    q = np.asarray(q, dtype=np.float32)
    k = np.asarray(k, dtype=np.float32)
    v = np.asarray(v, dtype=np.float32)
    with _thread_context():
        weights = softmax(np.matmul(q, np.swapaxes(k, -1, -2)) * float(scale or q.shape[-1] ** -0.5))
        return np.matmul(weights, v)


def quantize_int8(x):
    np = _np()
    values = np.asarray(x, dtype=np.float32)
    scale = max(float(np.max(np.abs(values))), 1e-12) / 127.0
    return np.clip(np.rint(values / scale), -127, 127).astype(np.int8), scale


def benchmark_ai(size=256, repeats=5):
    """Measure optimized native CPU GEMM; this is not a GPU or LLM benchmark."""
    np = _np()
    size = max(32, min(int(size), 2048))
    repeats = max(1, min(int(repeats), 100))
    rng = np.random.default_rng(20261221)
    a = rng.standard_normal((size, size), dtype=np.float32)
    b = rng.standard_normal((size, size), dtype=np.float32)
    gemm(a, b)
    configure()
    timings = []
    for _ in range(repeats):
        started = time.perf_counter()
        result = gemm(a, b)
        timings.append(time.perf_counter() - started)
    elapsed = sum(timings)
    ordered = sorted(timings)
    backend = discover_backends()
    return {
        "benchmark": "umn-vgpu-native-cpu-gemm-fp32",
        "device": __import__("vgpu_driver.device", fromlist=["device_info"]).device_info()["device"],
        "accelerator_model": __import__("vgpu_driver.profiles", fromlist=["current_model"]).current_model(),
        "device_type": "virtual-accelerator",
        "execution_backend": ", ".join(f"{size}:{name}" for size, name in sorted(_AUTO_FP32_BACKENDS.items())) or backend["primary"],
        "selected_fp32_backends": dict(_AUTO_FP32_BACKENDS),
        "physical_gpu": False,
        "software_gpu_emulation": False,
        "matrix": f"{size}x{size}",
        "repeats": repeats,
        "seconds": round(elapsed, 6),
        "seconds_median_per_run": round(ordered[len(ordered) // 2], 6),
        "gflops": round(2 * size**3 * repeats / max(elapsed, 1e-12) / 1e9, 3),
        "max_abs_result": round(float(np.max(np.abs(result))), 5),
        "simd_detected": cpu_features(),
        "cpu_config": configure(),
        "llm_tokens_per_second": None,
        "note": "Measured native CPU GEMM through the detected NumPy/BLAS implementation; not a physical-GPU or LLM inference result.",
    }


class AdaptiveExecutor:
    """Lazily creates workers and applies a pressure-aware execution budget."""
    def __init__(self, workers=None):
        self.workers = max(1, min(int(workers or cpu_count()), cpu_count()))
        self._pool = None
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._running = 0
        self._closed = False

    def _run(self, fn, args, kwargs):
        with self._condition:
            while not self._closed:
                if self._running < min(self.workers, _thread_budget()):
                    self._running += 1
                    break
                self._condition.wait(timeout=0.25)
            if self._closed:
                raise RuntimeError("VGPU executor is closed")
        try:
            return fn(*args, **kwargs)
        finally:
            with self._condition:
                self._running = max(0, self._running - 1)
                self._condition.notify_all()

    def submit(self, fn, *args, **kwargs):
        with self._lock:
            if self._closed:
                raise RuntimeError("VGPU executor is closed")
            if self._pool is None:
                self._pool = concurrent.futures.ThreadPoolExecutor(
                    self.workers, thread_name_prefix="umn-vgpu"
                )
            pool = self._pool
        return pool.submit(self._run, fn, args, kwargs)

    def close(self):
        with self._condition:
            self._closed = True
            pool = self._pool
            self._pool = None
            self._condition.notify_all()
        if pool:
            pool.shutdown(wait=True, cancel_futures=True)
