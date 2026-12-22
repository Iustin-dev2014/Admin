"""CPU-only UMN vGPU SKU contracts."""
from __future__ import annotations
import os
_MODELS={
 "mtx2080":{"name":"UMN vGPU MTX 2080","virtual_device_id":"0x2080","generation":False,"compute_tier":"compute-extreme","capabilities":["tensor","scientific","image-processing","software-graphics"]},
 "mtx3060":{"name":"UMN vGPU MTX 3060","virtual_device_id":"0x3060","generation":True,"compute_tier":"compute-extreme-generative","capabilities":["tensor","scientific","image-processing","software-graphics","text-to-image","image-to-image","text-to-video","image-to-video","video-extension","video-upscaling"]}}
def current_model()->str:
 model=os.environ.get("UMN_VGPU_MODEL","mtx2080").strip().lower()
 if model not in _MODELS: raise RuntimeError(f"Unknown UMN vGPU model {model!r}; choose mtx2080 or mtx3060.")
 return model
def profile_info(model:str|None=None)->dict:
 key=model or current_model()
 if key not in _MODELS: raise ValueError("accelerator model must be mtx2080 or mtx3060")
 item=dict(_MODELS[key]); item.update(model_id=key,virtual=True,physical_gpu=False,execution_backend="cpu-native",compute_speed_multiplier_claimed=None,note="SKU identity does not fabricate a performance multiplier; performance is measured on the selected runner.")
 return item
def require_mtx3060()->None:
 if current_model()!="mtx3060": raise RuntimeError("This operation requires UMN vGPU MTX 3060. Select MTX 3060 in UMN VGPU settings and reconnect NEXORA.")
