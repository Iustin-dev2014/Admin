"""UMN VGPU hybrid virtual-accelerator runtime."""
__version__="3.0.0"
from .protocol import PROTOCOL_NAME,PROTOCOL_VERSION,handshake,healthcheck
from .device import device_info
from .backend import discover_backends
def require_driver():
 # Fail closed: installing the package is not equivalent to selecting the
 # virtual accelerator. The Hub injects this flag only after the user opts in
 # to VGPU and the selected instance has been revalidated for this spawn.
 import os
 mode=os.environ.get("UMN_VGPU_MODE","cpu").strip().lower()
 if mode!="vgpu":
  raise RuntimeError("UMN VGPU driver is disabled: CPU is the selected accelerator. Open JupyterLab > Settings > Accelerator and explicitly select an online UMN VGPU instance; NEXORA will restart the notebook.")
 result=healthcheck()
 if not result.get("ok") or result.get("protocol")!=PROTOCOL_NAME or result.get("protocol_version")!=PROTOCOL_VERSION:
  raise RuntimeError("UMN VGPU driver protocol is unavailable or incompatible.")
 return result
from .runtime import capabilities,configure,gemm,softmax,attention,quantize_int8,benchmark_ai,AdaptiveExecutor
from .graphics import rasterize_triangle,rasterize_triangle_zbuffer,resize_nearest
from . import tensor,profiling,image,nn\nfrom .profiles import current_model,profile_info\nfrom .generation import generation_capabilities,umn_image_generate,umn_image_edit,umn_image_refine,umn_image_upscale,umn_video_generate,umn_video_from_image,umn_video_extend,umn_video_upscale
__all__=["PROTOCOL_NAME","PROTOCOL_VERSION","handshake","healthcheck","require_driver","device_info","discover_backends",
 "capabilities","configure","gemm","softmax","attention","quantize_int8","benchmark_ai","AdaptiveExecutor",
 "rasterize_triangle","rasterize_triangle_zbuffer","resize_nearest","tensor","profiling","image","nn",\n "current_model","profile_info","generation_capabilities","umn_image_generate","umn_image_edit","umn_image_refine","umn_image_upscale",\n "umn_video_generate","umn_video_from_image","umn_video_extend","umn_video_upscale"]
