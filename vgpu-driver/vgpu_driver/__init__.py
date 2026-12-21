"""UMN VGPU fail-closed driver client."""
__version__ = "2.1.0"

from .protocol import PROTOCOL_NAME, PROTOCOL_VERSION, handshake, healthcheck

def require_driver():
    result = healthcheck()
    if not result.get("ok") or result.get("protocol") != PROTOCOL_NAME or result.get("protocol_version") != PROTOCOL_VERSION:
        raise RuntimeError("UMN VGPU driver protocol is unavailable or incompatible.")
    return result

__all__ = ["PROTOCOL_NAME", "PROTOCOL_VERSION", "handshake", "healthcheck", "require_driver"]
