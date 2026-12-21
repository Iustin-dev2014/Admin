"""Stable UMN virtual-accelerator identity and truthful capability metadata."""
from __future__ import annotations

DEVICE = {
    "vendor": "Iustin's Corporation",
    "virtual_vendor_id": "0x1A57",
    "device": "UMN vGPU MTX 2080",
    "virtual_device_id": "0x2080",
    "id_namespace": "umn-virtual",
    "architecture": "UMN Hybrid Native Compute",
    "device_type": "virtual-accelerator",
    "execution_backend": "cpu-native",
    "physical_gpu": False,
    "virtual": True,
    "software_gpu_emulation": False,
    "api_support": {
        "umn_vgpu": "native",
        "python_tensor": "native",
        "llama_cpp": "native-cpu-optimized",
        "vulkan": "not-implemented-as-a-native-accelerator; legacy identity-layer tests are not acceleration",
        "opencl": "not-implemented",
        "sycl": "not-implemented",
        "cuda": "not-implemented",
        "directx": "not-applicable-in-linux-container",
    },
}


def device_info() -> dict:
    return {**DEVICE, "api_support": dict(DEVICE["api_support"])}


def is_software_device(value: dict | None = None) -> bool:
    """Backward-compatible predicate: this is a virtual device, not a physical GPU."""
    item = value if isinstance(value, dict) else DEVICE
    return item.get("virtual") is True and item.get("physical_gpu") is False
