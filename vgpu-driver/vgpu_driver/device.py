"""Stable identity and query interface for the UMN software virtual device."""
from __future__ import annotations
DEVICE = {
    "vendor": "Iustin's Corporation", "virtual_vendor_id": "0x1A57",
    "device": "vGPU MTX 2080", "virtual_device_id": "0x2080",
    "id_namespace": "umn-software",
    "architecture": "UMN Software Virtual Compute", "device_type": "software",
    "execution_backend": "cpu", "physical_gpu": False, "virtual": True,
    "api_support": {"umn_vgpu":"native","python_tensor":"native",
      "llama_cpp":"cpu-backend-managed-by-vgpu","opencl":"not-implemented",
      "vulkan":"UMN identity layer over Mesa lavapipe CPU software execution; Vulkan apps enumerate vGPU MTX 2080 as VIRTUAL_GPU; no PCI or DRM device", "cuda":"not-implemented",
      "directx":"not-applicable-in-linux-container"}
}
def device_info() -> dict:
    return {**DEVICE, "api_support":dict(DEVICE["api_support"])}
def is_software_device(value: dict | None = None) -> bool:
    item=value if isinstance(value,dict) else DEVICE
    return item.get("virtual") is True and item.get("physical_gpu") is False
