"""UMN VGPU fail-closed driver client."""
__version__ = "2.1.0"

from .protocol import PROTOCOL_NAME, PROTOCOL_VERSION, handshake, healthcheck

def require_driver():
    result = healthcheck()
    if not result.get("ok") or result.get("protocol") != PROTOCOL_NAME or result.get("protocol_version") != PROTOCOL_VERSION:
        raise RuntimeError("UMN VGPU driver protocol is unavailable or incompatible.")
    return result

from .runtime import capabilities, configure, gemm, softmax, attention, quantize_int8, benchmark_ai, AdaptiveExecutor
from .benchmark import benchmark_llama, VGPUModeRequired
from .graphics import rasterize_triangle, resize_nearest
from . import tensor, profiling, image, nn

__all__ = ["PROTOCOL_NAME", "PROTOCOL_VERSION", "handshake", "healthcheck", "require_driver",
           "capabilities", "configure", "gemm", "softmax", "attention", "quantize_int8",
           "benchmark_ai", "benchmark_llama", "VGPUModeRequired", "AdaptiveExecutor", "rasterize_triangle", "resize_nearest", "tensor", "profiling", "image", "nn"]
