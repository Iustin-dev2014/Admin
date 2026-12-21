import sys
import pytest

sys.path.insert(0, "vgpu-driver")

from vgpu_driver.backend import cpu_count, cpu_features, discover_backends
from vgpu_driver.runtime import AdaptiveExecutor, benchmark_ai, configure, gemm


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


def test_adaptive_executor_runs_and_closes():
    executor = AdaptiveExecutor(workers=2)
    futures = [executor.submit(lambda value: value * value, value) for value in range(5)]
    assert [future.result(timeout=5) for future in futures] == [0, 1, 4, 9, 16]
    executor.close()
    with pytest.raises(RuntimeError, match="closed"):
        executor.submit(lambda: None)
