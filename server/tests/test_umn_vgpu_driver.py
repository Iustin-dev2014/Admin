from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "vgpu-driver"))

import vgpu_driver
from vgpu_driver.benchmark import VGPUModeRequired, benchmark_llama


def test_virtual_device_identity_is_explicit_and_software_only(monkeypatch):
    monkeypatch.setenv("UMN_VGPU_MODE", "vgpu")
    device = vgpu_driver.capabilities()["virtual_device"]
    assert device["vendor"] == "Iustin's Corporation"
    assert device["name"] == "vGPU MTX 2080"
    assert device["device_type"] == "software"
    assert device["physical_device"] is False
    assert device["pci_device"] is False
    assert device["cuda_compatible"] is False


def test_real_ai_benchmark_requires_explicit_vgpu_selection(monkeypatch):
    monkeypatch.setenv("UMN_VGPU_MODE", "cpu")
    with pytest.raises(VGPUModeRequired, match="Settings -> Accelerator"):
        benchmark_llama()


def test_benchmark_model_is_qwen_15b_gguf():
    from vgpu_driver.benchmark import MODEL_FILE, MODEL_REPO, MODEL_URL
    assert "1.5B" in MODEL_FILE
    assert MODEL_FILE.endswith(".gguf")
    assert MODEL_REPO == "bartowski/Qwen2.5-1.5B-Instruct-GGUF"
    assert MODEL_URL.startswith("https://huggingface.co/")
