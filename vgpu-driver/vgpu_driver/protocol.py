"""Fail-closed UMN VGPU driver protocol primitives."""
from __future__ import annotations
import hashlib
import hmac
import secrets

PROTOCOL_VERSION = 1
PROTOCOL_NAME = "umn-vgpu/1"

def _message(version: str, nonce: str) -> bytes:
    return f"UMN-VGPU-HANDSHAKE|{PROTOCOL_VERSION}|{version}|{nonce}".encode("utf-8")

def handshake(token: str, machine: dict) -> dict:
    """Create a one-use proof that the official driver package is present."""
    from . import __version__
    if not isinstance(token, str) or not 24 <= len(token) <= 256:
        raise RuntimeError("UMN VGPU driver: enrollment token missing or invalid.")
    if not isinstance(machine, dict):
        raise TypeError("UMN VGPU driver: machine report must be a mapping.")
    nonce = secrets.token_urlsafe(24)
    proof = hmac.new(token.encode("utf-8"), _message(__version__, nonce), hashlib.sha256).hexdigest()
    return {"protocol": PROTOCOL_NAME, "protocol_version": PROTOCOL_VERSION,
            "driver_version": __version__, "nonce": nonce, "proof": proof}

def healthcheck() -> dict:
    """Return the exact local protocol contract required by the control plane."""
    from . import __version__
    return {"ok": True, "protocol": PROTOCOL_NAME, "protocol_version": PROTOCOL_VERSION,
            "driver_version": __version__, "required": True}
