"""UMN VGPU hybrid virtual-accelerator runtime."""
__version__="3.0.0"
from .protocol import PROTOCOL_NAME,PROTOCOL_VERSION,handshake,healthcheck
from .device import device_info
from .backend import discover_backends
def require_driver():
 result=healthcheck()
 if not result.get("ok") or result.get("protocol")!=PROTOCOL_NAME or result.get("protocol_version")!=PROTOCOL_VERSION:
  raise RuntimeError("UMN VGPU driver protocol is unavailable or incompatible.")
 return result
from .runtime import capabilities,configure,gemm,softmax,attention,quantize_int8,benchmark_ai,AdaptiveExecutor
from .graphics import rasterize_triangle,rasterize_triangle_zbuffer,resize_nearest
from . import tensor,profiling,image,nn
__all__=["PROTOCOL_NAME","PROTOCOL_VERSION","handshake","healthcheck","require_driver","device_info","discover_backends",
 "capabilities","configure","gemm","softmax","attention","quantize_int8","benchmark_ai","AdaptiveExecutor",
 "rasterize_triangle","rasterize_triangle_zbuffer","resize_nearest","tensor","profiling","image","nn"]
