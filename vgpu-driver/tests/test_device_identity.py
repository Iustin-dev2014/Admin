import os
import sys
import subprocess
from pathlib import Path

os.environ.setdefault("UMN_VGPU_MODE", "vgpu")

sys.path.insert(0, "vgpu-driver")

import vgpu_driver
from vgpu_driver.device import device_info, is_software_device
from vgpu_driver.runtime import capabilities
from vgpu_driver import cli


def test_virtual_accelerator_identity_is_stable_and_truthful():
    info = device_info()
    assert info["vendor"] == "Iustin's Corporation"
    assert info["device"] == "UMN vGPU MTX 2080"
    assert info["id_namespace"] == "umn-virtual"
    assert info["device_type"] == "virtual-accelerator"
    assert info["virtual"] is True
    assert info["physical_gpu"] is False
    assert info["software_gpu_emulation"] is False
    assert is_software_device(info)


def test_runtime_reports_only_implemented_apis_and_native_cpu_compute():
    info = capabilities()
    assert info["execution_device"] == "cpu-native"
    assert info["compute"]["cpu_native"] is True
    assert info["compute"]["software_gpu_emulation"] is False
    assert info["device"]["api_support"]["umn_vgpu"] == "native"
    assert info["device"]["api_support"]["vulkan"].startswith("not-implemented")
    assert info["device"]["api_support"]["opencl"] == "not-implemented"
    assert info["device"]["api_support"]["cuda"] == "not-implemented"
    assert info["physical_gpu"] is False


def test_cpu_mode_benchmark_requests_accelerator_activation(monkeypatch, capsys):
    monkeypatch.setenv("UMN_VGPU_MODE", "cpu")
    monkeypatch.setattr(sys, "argv", ["vgpu", "benchmark-ai"])
    import pytest
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 3
    output = capsys.readouterr().err
    assert "Settings > Accelerator" in output
    assert "restart the notebook automatically" in output.lower() or "restart" in output.lower()


def test_driver_is_unusable_until_vgpu_is_explicitly_selected(monkeypatch):
    monkeypatch.setenv("UMN_VGPU_MODE", "cpu")
    import pytest
    with pytest.raises(RuntimeError, match="CPU is the selected accelerator"):
        vgpu_driver.require_driver()
    monkeypatch.setenv("UMN_VGPU_MODE", "vgpu")
    assert vgpu_driver.require_driver()["protocol"] == "umn-vgpu/1"


def test_fresh_import_is_rejected_in_cpu_mode():
    env = os.environ.copy()
    env["UMN_VGPU_MODE"] = "cpu"
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    result = subprocess.run(
        [sys.executable, "-c", "import vgpu_driver"],
        env=env, capture_output=True, text=True, timeout=15
    )
    assert result.returncode != 0
    assert "CPU is the selected accelerator" in result.stderr
