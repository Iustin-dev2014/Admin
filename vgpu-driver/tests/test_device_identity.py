import os
import sys
import pytest

sys.path.insert(0, "vgpu-driver")

from vgpu_driver.device import device_info, is_software_device
from vgpu_driver.runtime import capabilities
from vgpu_driver import cli


def test_device_identity_is_software_only():
    info = device_info()
    assert info["vendor"] == "Iustin's Corporation"
    assert info["device"] == "vGPU MTX 2080"
    assert info["id_namespace"] == "umn-software"
    assert info["device_type"] == "software"
    assert info["virtual"] is True
    assert info["physical_gpu"] is False
    assert is_software_device(info)


def test_runtime_reports_only_implemented_apis():
    info = capabilities()
    assert info["execution_device"] == "cpu"
    assert info["device"]["api_support"]["umn_vgpu"] == "native"
    assert "Vulkan apps enumerate vGPU MTX 2080 as VIRTUAL_GPU" in info["device"]["api_support"]["vulkan"]
    assert info["device"]["api_support"]["opencl"] == "not-implemented"
    assert info["device"]["api_support"]["cuda"] == "not-implemented"
    assert info["physical_gpu"] is False


def test_cpu_mode_benchmark_requests_accelerator_activation(monkeypatch, capsys):
    monkeypatch.setenv("UMN_VGPU_MODE", "cpu")
    monkeypatch.setattr(sys, "argv", ["vgpu", "benchmark-ai"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 3
    output = capsys.readouterr().err
    assert "Settings > Accelerator" in output
    assert "restart the notebook automatically" in output.lower() or "restart" in output.lower()
