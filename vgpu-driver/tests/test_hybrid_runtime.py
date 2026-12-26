import os
import sys

os.environ.setdefault("UMN_VGPU_MODE", "vgpu")
import pytest
import numpy as np

sys.path.insert(0, "vgpu-driver")

from vgpu_driver.backend import cpu_count, cpu_features, discover_backends
import vgpu_driver.runtime as runtime
from vgpu_driver.runtime import AdaptiveExecutor, benchmark_ai, configure, gemm, softmax
from vgpu_driver.tensor import conv2d_nchw


def test_backend_discovery_is_bounded_and_truthful():
    result = discover_backends()
    assert result["execution_class"] == "native-cpu"
    assert result["cpu_native"] is True
    assert result["hardware_gpu"] is False
    assert result["software_gpu_emulation"] is False
    assert 1 <= result["cpu"]["logical_cpus"] <= 4096
    assert isinstance(result["cpu"]["features"], list)
    assert result["primary"] in {"numpy-blas", "numpy", "unavailable"}


def test_cpu_features_are_a_list_and_cpu_count_positive():
    assert isinstance(cpu_features(), list)
    assert cpu_count() >= 1


def test_configure_respects_process_cpu_budget(monkeypatch):
    monkeypatch.setenv("UMN_VGPU_THREADS", "1")
    result = configure()
    assert result["effective_threads"] == 1
    assert result["backend"]["cpu_native"] is True


def test_native_gemm_correctness_and_benchmark():
    np = pytest.importorskip("numpy")
    a = np.ones((64, 64), dtype=np.float32)
    b = np.full((64, 64), 2, dtype=np.float32)
    c = gemm(a, b)
    assert c.shape == (64, 64)
    assert np.allclose(c, 128.0)
    result = benchmark_ai(64, 2)
    assert result["physical_gpu"] is False
    assert result["software_gpu_emulation"] is False
    assert result["gflops"] > 0
    assert result["max_abs_result"] >= 0


def test_auto_bf16_budget_prefers_two_threads_on_amx(monkeypatch):
    monkeypatch.setenv("UMN_VGPU_THREADS", "auto")
    monkeypatch.setattr(runtime, "cpu_count", lambda: 8)
    monkeypatch.setattr(runtime, "cpu_features", lambda: ["avx512f", "amx_bf16"])
    monkeypatch.setattr(runtime, "cpu_pressure", lambda: 0.0)
    assert runtime._thread_budget("bf16") == 2
    assert runtime._thread_budget("fp32") == 8


def test_optional_bf16_gemm_uses_torch_backend():
    torch = pytest.importorskip("torch")
    a = np.ones((32, 32), dtype=np.float32)
    b = np.full((32, 32), 2, dtype=np.float32)
    result = gemm(a, b, precision="bf16")
    assert result.shape == (32, 32)
    assert np.allclose(result, 64.0, atol=0.5)
    assert torch.backends.mkldnn.is_available()


def test_optional_fp16_gemm_uses_cpu_torch_backend():
    pytest.importorskip("torch")
    a = np.ones((32, 32), dtype=np.float32)
    b = np.full((32, 32), 2, dtype=np.float32)
    try:
        result = gemm(a, b, precision="fp16")
    except (RuntimeError, NotImplementedError):
        pytest.skip("This CPU/PyTorch build does not expose a working FP16 matmul kernel.")
    assert result.shape == (32, 32)
    assert np.allclose(result, 64.0, atol=1.0)


def test_optional_int8_gemm_uses_int32_accumulation():
    pytest.importorskip("torch")
    a = np.ones((32, 32), dtype=np.int8)
    b = np.full((32, 32), 2, dtype=np.int8)
    try:
        result = gemm(a, b, precision="int8")
    except (RuntimeError, NotImplementedError):
        pytest.skip("This CPU/PyTorch build does not expose a working INT8 matmul kernel.")
    assert result.dtype == np.int32
    assert result.shape == (32, 32)
    assert np.all(result == 64)


def test_fp32_auto_backend_calibrates_once_and_returns_valid_result():
 import numpy as np
 import vgpu_driver.runtime as runtime
 runtime._AUTO_FP32_BACKEND = None
 a = np.eye(64, dtype=np.float32)
 b = np.eye(64, dtype=np.float32)
 result = runtime.gemm(a, b, precision="fp32", backend="auto")
 assert np.allclose(result, np.eye(64, dtype=np.float32))
 assert runtime._AUTO_FP32_BACKEND in {"numpy", "torch"}
 assert runtime._auto_fp32_backend() == runtime._AUTO_FP32_BACKEND


def test_precision_suite_reports_each_dtype_separately():
    report = runtime.benchmark_precision_suite(size=128, repeats=1)
    assert report["benchmark"] == "umn-vgpu-cpu-gemm-precision-suite"
    assert {item["precision"] for item in report["measurements"]} == {"FP32", "BF16", "FP16", "INT8"}
    assert any(item["backend"] == "NumPy/BLAS" for item in report["measurements"])
    assert any(item["backend"] == "PyTorch CPU" for item in report["measurements"])
    assert report["available_backends"]
    assert report["best"] is None or report["best"]["status"] == "measured"


def test_adaptive_executor_runs_and_closes():
    executor = AdaptiveExecutor(workers=2)
    futures = [executor.submit(lambda value: value * value, value) for value in range(5)]
    assert [future.result(timeout=5) for future in futures] == [0, 1, 4, 9, 16]
    executor.close()
    with pytest.raises(RuntimeError, match="closed"):
        executor.submit(lambda: None)


def test_softmax_is_stable_and_normalized_without_changing_input():
    values = np.array([[1000.0, 1001.0, 999.0], [-1000.0, -999.0, -1001.0]], dtype=np.float32)
    original = values.copy()
    result = softmax(values, axis=-1)
    assert np.all(np.isfinite(result))
    assert np.allclose(result.sum(axis=-1), 1.0)
    assert np.array_equal(values, original)


def test_conv2d_nchw_vectorized_contraction_matches_reference():
    rng = np.random.default_rng(20261222)
    x = rng.normal(size=(2, 3, 9, 8)).astype(np.float32)
    weight = rng.normal(size=(4, 3, 3, 2)).astype(np.float32)
    bias = rng.normal(size=(4,)).astype(np.float32)
    actual = conv2d_nchw(x, weight, bias=bias, stride=(2, 1), padding=(1, 0))
    padded = np.pad(x, ((0, 0), (0, 0), (1, 1), (0, 0)))
    expected = np.empty((2, 4, 5, 7), dtype=np.float32)
    for n in range(2):
        for o in range(4):
            for y in range(5):
                for z in range(7):
                    expected[n, o, y, z] = np.sum(
                        padded[n, :, y * 2:y * 2 + 3, z:z + 2] * weight[o]
                    ) + bias[o]
    assert actual.shape == expected.shape
    assert np.allclose(actual, expected, rtol=2e-5, atol=2e-5)


def test_conv2d_rejects_invalid_stride_and_channel_shapes():
    with pytest.raises(ValueError, match="stride must be positive"):
        conv2d_nchw(np.ones((1, 1, 5, 5)), np.ones((1, 1, 3, 3)), stride=0)
    with pytest.raises(ValueError, match="channel counts differ"):
        conv2d_nchw(np.ones((1, 2, 5, 5)), np.ones((1, 1, 3, 3)))
