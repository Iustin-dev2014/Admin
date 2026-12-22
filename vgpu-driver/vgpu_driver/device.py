"""Stable UMN virtual-accelerator identity and truthful capabilities."""
from __future__ import annotations
from .profiles import profile_info
def device_info()->dict:
 p=profile_info()
 return {"vendor":"Iustin's Corporation","virtual_vendor_id":"0x1A57","device":p["name"],"virtual_device_id":p["virtual_device_id"],
 "id_namespace":"umn-virtual","architecture":"UMN Hybrid Native Compute","device_type":"virtual-accelerator","execution_backend":"cpu-native",
 "physical_gpu":False,"virtual":True,"software_gpu_emulation":False,"model_id":p["model_id"],"capabilities":list(p["capabilities"]),
 "api_support":{"umn_vgpu":"native","python_tensor":"native","llama_cpp":"native-cpu-optimized",
 "image_generation":"stable-diffusion.cpp-cpu-native" if p["generation"] else "not-available-on-mtx2080",
 "video_generation":"stable-diffusion.cpp-cpu-native" if p["generation"] else "not-available-on-mtx2080",
 "vulkan":"not-implemented-as-a-native-accelerator; legacy identity-layer tests are not acceleration",
 "opencl":"not-implemented","sycl":"not-implemented","cuda":"not-implemented","directx":"not-applicable-in-linux-container"}}
def is_software_device(value:dict|None=None)->bool:
 item=value if isinstance(value,dict) else device_info()
 return item.get("virtual") is True and item.get("physical_gpu") is False
