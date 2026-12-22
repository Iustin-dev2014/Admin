#!/usr/bin/env python3
"""DASHBIRD GPU Manager: private Colab pairing and outbound inference job pull.

The isolated ingress handles pairing, hardware heartbeats and authenticated
job delivery. Colab never exposes a public server; llama-server stays loopback-only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import shutil
import subprocess
import requests
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request
from werkzeug.serving import make_server

_LOCK = threading.RLock()
_STATE: dict[str, Any] = {}
_PAIRING: dict[str, Any] = {}
_ROOT: Path | None = None
_PERSIST = None
_MAX_HEARTBEAT_AGE = 75
_PAIR_TTL = 600
_JOB_LOCK = threading.RLock()
_JOBS: dict[str, dict[str, Any]] = {}
_JOB_QUEUES: dict[str, queue.Queue] = {}
_ALLOWED_MODELS = {"qwen3:4b", "gemma4:e2b", "qwen35:4b"}


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load() -> dict[str, Any]:
    global _STATE
    path = _ROOT / "database" / "gpu-manager.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema_version") != 1 or not isinstance(data.get("devices"), dict):
            raise ValueError("invalid GPU manager state")
    except FileNotFoundError:
        data = {"schema_version": 1, "devices": {}}
    except Exception:
        # Never overwrite an unreadable state file; fail closed instead.
        raise RuntimeError("GPU Manager state is unreadable; refusing to replace it.")
    _STATE = data
    return data


def _save(reason: str, persist: bool = True) -> None:
    path = _ROOT / "database" / "gpu-manager.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(_STATE, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    if persist and callable(_PERSIST):
        _PERSIST([path], reason)


def _online(device: dict[str, Any]) -> bool:
    try:
        seen = datetime.fromisoformat(str(device.get("last_seen", "")).replace("Z", "+00:00"))
        return bool(device.get("session_active", True)) and (datetime.now(timezone.utc) - seen).total_seconds() <= _MAX_HEARTBEAT_AGE
    except Exception:
        return False


def _public_device(device_id: str, item: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in item.items() if k != "token_hash"}
    out["device_id"] = device_id
    out["online"] = _online(item)
    out["status"] = "online" if out["online"] else "offline"
    out["inference_ready"] = bool(out["online"] and item.get("inference_verified") is True
                                  and item.get("models_supported"))
    out["inference_status"] = (
        "operational" if out["inference_ready"] and item.get("worker_state") in {"ready", "busy"}
        else ("partially_verified" if out["inference_ready"] else
              ("verifying" if out["online"] else "offline"))
    )
    return out


def _json_safe(value: Any, limit: int = 160) -> str:
    return str(value or "").strip()[:limit]


def _metrics(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("Invalid telemetry payload.")
    allowed_strings = {
        "gpu_name": 160, "gpu_uuid": 100, "driver_version": 80,
        "cuda_version": 80, "python_version": 40, "platform": 120,
        "torch_version": 80, "compute_capability": 40, "runtime": 60,
    }
    out: dict[str, Any] = {}
    for key, limit in allowed_strings.items():
        out[key] = _json_safe(payload.get(key), limit)
    models = payload.get("models_supported", [])
    out["models_supported"] = [str(model) for model in models[:3]
                               if isinstance(model, str) and model in _ALLOWED_MODELS] if isinstance(models, list) else []
    out["inference_verified"] = payload.get("inference_verified") is True
    raw_tests = payload.get("model_test_results", [])
    out["model_test_results"] = []
    if isinstance(raw_tests, list):
        for item in raw_tests[:3]:
            if not isinstance(item, dict) or item.get("model") not in _ALLOWED_MODELS:
                continue
            out["model_test_results"].append({
                "model": item["model"],
                "status": _json_safe(item.get("status"), 16),
                "elapsed_seconds": round(max(0.0, min(3600.0, float(item.get("elapsed_seconds", 0) or 0))), 2),
                "response": _json_safe(item.get("response"), 120),
                "gpu_process_memory_mb": int(max(0, min(2000000, float(item.get("gpu_process_memory_mb", 0) or 0)))),
                "gpu_verification_method": _json_safe(item.get("gpu_verification_method"), 32),
                "gpu_memory_delta_mb": int(max(0, min(2000000, float(item.get("gpu_memory_delta_mb", 0) or 0)))),
                "gpu_count": int(max(0, min(16, float(item.get("gpu_count", 0) or 0)))),
                "error": _json_safe(item.get("error"), 700),
                "tested_at": _json_safe(item.get("tested_at"), 40),
            })
    out["worker_state"] = _json_safe(payload.get("worker_state") or "verifying", 24)
    out["active_model"] = _json_safe(payload.get("active_model"), 40)
    out["gpu_backend"] = "cuda" if str(payload.get("gpu_backend") or "").lower() == "cuda" else "none"
    for key,limit in (("progress_step",120),("progress_detail",500),("progress_status",24),("progress_error",800)):
        out[key]=_json_safe(payload.get(key),limit)
    try: out["progress_percent"]=round(max(0.0,min(100.0,float(payload.get("progress_percent",0) or 0))),1)
    except (TypeError,ValueError): out["progress_percent"]=0.0
    try: out["progress_updated_at"]=float(payload.get("progress_updated_at",0) or 0)
    except (TypeError,ValueError): out["progress_updated_at"]=0.0
    for key, low, high in (
        ("gpu_count", 0, 16), ("memory_total_mb", 0, 2_000_000),
        ("memory_used_mb", 0, 2_000_000), ("utilization_gpu_percent", 0, 100),
        ("utilization_memory_percent", 0, 100), ("temperature_c", -20, 150),
        ("cpu_count",0,512),("cpu_percent",0,100),("cpu_load_1m",0,10000),("ram_total_mb",0,4000000),("ram_used_mb",0,4000000),("ram_available_mb",0,4000000),("disk_total_gb",0,1000000),("disk_free_gb",0,1000000),("process_count",0,100000),
    ):
        try:
            val = float(payload.get(key, 0) or 0)
            if val < low or val > high:
                val = 0
            out[key] = int(val) if key == "gpu_count" else round(val, 1)
        except (TypeError, ValueError):
            out[key] = 0
    return out


def _ingress_app() -> Flask:
    ingress = Flask("umn_gpu_telemetry_ingress")
    ingress.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

    @ingress.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @ingress.get("/health")
    def health():
        return jsonify(ok=True, service="umn-gpu-telemetry", mode="telemetry-only")

    @ingress.post("/pair")
    def pair():
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify(ok=False, error="invalid_pairing_payload"), 400
        code = str(payload.get("pairing_code") or "")
        if not re.fullmatch(r"[A-F0-9]{8}", code):
            return jsonify(ok=False, error="invalid_pairing_code"), 400
        with _LOCK:
            pending = _PAIRING
            if not pending or pending.get("expires_at", 0) < time.time():
                return jsonify(ok=False, error="pairing_code_expired"), 410
            if pending.get("used"):
                return jsonify(ok=False, error="pairing_code_invalid_or_used"), 403
            if not hmac.compare_digest(
                str(pending.get("code_hash", "")), hashlib.sha256(code.encode()).hexdigest()
            ):
                pending["attempts"] = int(pending.get("attempts", 0)) + 1
                if pending["attempts"] >= 8:
                    pending["expires_at"] = 0
                return jsonify(ok=False, error="pairing_code_invalid_or_used"), 403
            try:
                data = _metrics(payload.get("metrics") or {})
            except ValueError:
                return jsonify(ok=False, error="invalid_telemetry"), 400
            expected_provider = str(pending.get("provider") or "").lower()
            detected_runtime = str(data.get("runtime") or "").lower()
            if expected_provider in {"colab", "kaggle"} and expected_provider not in detected_runtime:
                return jsonify(ok=False, error="provider_runtime_mismatch_expected_" + expected_provider), 422
            if data.get("gpu_count", 0) < 1 or not data.get("gpu_name"):
                return jsonify(ok=False, error="no_gpu_detected_select_a_colab_gpu_runtime"), 422
            device_id = "gpu-" + secrets.token_hex(8)
            token = secrets.token_urlsafe(36)
            record = {
                **data, "provider": str(pending.get("provider") or ("Kaggle" if "kaggle" in data.get("runtime","").lower() else "Google Colab")), "environment": "Python 3",
                "account_id": str(pending.get("account_id") or ""),
                "created_at": _utc(), "last_seen": _utc(),
                "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                "session_active": True, "inference_verified": False,
                "models_supported": [], "worker_state": "verifying",
                "gpu_backend": "cuda",
            }
            replace_id = str(pending.get("replace_id") or "")
            devices = _STATE.setdefault("devices", {})
            if replace_id:
                old = devices.get(replace_id)
                if not isinstance(old, dict) or _online(old):
                    return jsonify(ok=False, error="replace_target_must_be_offline"), 409
                devices.pop(replace_id, None)
            devices[device_id] = record
            pending["used"] = True
            _save("DASHBIRD GPU Manager: Colab GPU paired " + device_id)
        return jsonify(ok=True, device_id=device_id, session_token=token, heartbeat_seconds=20)

    @ingress.post("/stop")
    def stop():
        auth = str(request.headers.get("Authorization") or "")
        if not auth.startswith("Bearer "):
            return jsonify(ok=False, error="missing_session_token"), 401
        token_hash = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
        payload = request.get_json(silent=True) or {}
        reason = str(payload.get("reason") or "cell_interrupted")
        if reason not in {"cell_interrupted", "user_stopped", "runtime_shutdown"}:
            reason = "cell_interrupted"
        with _LOCK:
            match = next(
                ((device_id, item) for device_id, item in _STATE.get("devices", {}).items()
                 if item.get("token_hash") and hmac.compare_digest(str(item.get("token_hash", "")), token_hash)),
                None,
            )
            if not match:
                return jsonify(ok=False, error="session_revoked"), 401
            device_id, item = match
            stopped_at = _utc()
            item["session_active"] = False
            item["last_seen"] = stopped_at
            item["stopped_at"] = stopped_at
            item["stop_reason"] = reason
            item["token_hash"] = ""
            _save("DASHBIRD GPU Manager: Colab cell shutdown confirmed for " + device_id)
        return jsonify(ok=True, stopped=True, device_id=device_id,
                       stopped_at=stopped_at, reason=reason)

    @ingress.post("/heartbeat")
    def heartbeat():
        auth = str(request.headers.get("Authorization") or "")
        if not auth.startswith("Bearer "):
            return jsonify(ok=False, error="missing_session_token"), 401
        token = auth[7:].strip()
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify(ok=False, error="invalid_telemetry"), 400
        try:
            data = _metrics(payload.get("metrics") or {})
        except ValueError:
            return jsonify(ok=False, error="invalid_telemetry"), 400
        with _LOCK:
            match = next(
                ((device_id, item) for device_id, item in _STATE.get("devices", {}).items()
                 if hmac.compare_digest(str(item.get("token_hash", "")), token_hash)),
                None,
            )
            if not match:
                return jsonify(ok=False, error="session_revoked"), 401
            device_id, item = match
            item.update(data)
            item["last_seen"] = _utc()
            item["session_active"] = True
            _save("DASHBIRD GPU Manager: telemetry heartbeat " + device_id, persist=False)
        return jsonify(ok=True, device_id=device_id, received_at=_utc())

    def _session_device():
        auth = str(request.headers.get("Authorization") or "")
        if not auth.startswith("Bearer "):
            return None
        token_hash = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
        with _LOCK:
            return next(((device_id, item) for device_id, item in _STATE.get("devices", {}).items()
                         if item.get("token_hash") and hmac.compare_digest(
                             str(item.get("token_hash", "")), token_hash)), None)

    @ingress.post("/job/next")
    def job_next():
        match = _session_device()
        if not match:
            return jsonify(ok=False, error="session_revoked"), 401
        device_id, item = match
        if not _online(item) or item.get("inference_verified") is not True:
            return jsonify(ok=False, error="gpu_not_inference_ready"), 409
        payload = request.get_json(silent=True) or {}
        try:
            wait_seconds = max(0, min(15, int(payload.get("wait_seconds", 12))))
        except (TypeError, ValueError):
            wait_seconds = 12
        with _JOB_LOCK:
            jobs = _JOB_QUEUES.setdefault(device_id, queue.Queue(maxsize=8))
        try:
            job = jobs.get(timeout=wait_seconds)
        except queue.Empty:
            return jsonify(ok=True, job=None)
        return jsonify(ok=True, job={"job_id": job["job_id"], "payload": job["payload"]})

    @ingress.post("/job/result")
    def job_result():
        match = _session_device()
        if not match:
            return jsonify(ok=False, error="session_revoked"), 401
        device_id, _ = match
        payload = request.get_json(silent=True) or {}
        job_id = str(payload.get("job_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,80}", job_id):
            return jsonify(ok=False, error="invalid_job_id"), 400
        result = payload.get("result")
        error = str(payload.get("error") or "")[:1200]
        if result is not None and not isinstance(result, dict):
            return jsonify(ok=False, error="invalid_job_result"), 400
        with _JOB_LOCK:
            job = _JOBS.get(job_id)
            if not isinstance(job, dict) or job.get("device_id") != device_id:
                return jsonify(ok=False, error="job_not_found"), 404
            if job.get("event").is_set():
                return jsonify(ok=False, error="job_already_completed"), 409
            job["result"] = result
            job["error"] = error
            job["event"].set()
        return jsonify(ok=True, accepted=True, job_id=job_id)

    return ingress


def _validate_gpu_ca_pem(pem: str) -> str:
    """Validate a PEM CA certificate before embedding it in an external GPU runtime."""
    value = str(pem or "").strip()
    if not value.startswith("-----BEGIN CERTIFICATE-----") or "-----END CERTIFICATE-----" not in value:
        raise RuntimeError("UMN GPU Root CA certificate is missing or is not valid PEM.")
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        certificate = x509.load_pem_x509_certificate(value.encode("ascii"))
        constraints = certificate.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        if not constraints.ca:
            raise ValueError("certificate is not a CA")
        now = datetime.now(timezone.utc)
        not_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
        if now < not_before or now > not_after:
            raise ValueError("certificate is outside its validity period")
    except Exception as exc:
        raise RuntimeError(
            "UMN GPU Root CA certificate failed validation; refusing to disable TLS verification."
        ) from exc
    return value + "\n" if not value.endswith("\n") else value


def _load_gpu_ca_certificate() -> str:
    """Load the public UMN Root CA from explicit config or the persistent Admin CA record."""
    configured = os.environ.get("UMN_GPU_CA_CERT_PEM", "").strip()
    if configured:
        return _validate_gpu_ca_pem(configured)

    if _ROOT is None:
        raise RuntimeError("UMN Admin data root is unavailable; cannot load the UMN GPU Root CA.")
    database_record = _ROOT / "database" / "umn-root-ca.json"
    try:
        record = json.loads(database_record.read_text(encoding="utf-8"))
    except FileNotFoundError:
        record = {}
    except Exception as exc:
        raise RuntimeError("Persistent UMN Root CA database record is unreadable.") from exc

    if record:
        if record.get("schema_version") != 1 or record.get("state") != "created":
            raise RuntimeError("Persistent UMN Root CA record is not in the created state.")
        pem = str(record.get("certificate_pem") or "")
        if not pem:
            raise RuntimeError("Persistent UMN Root CA record contains no public certificate.")
        return _validate_gpu_ca_pem(pem)

    runtime_certificate = _ROOT / "runtime" / "umn-root-ca.crt"
    try:
        pem = runtime_certificate.read_text(encoding="ascii")
    except FileNotFoundError as exc:
        raise RuntimeError(
            "UMN Root CA certificate is unavailable. Expected database/umn-root-ca.json "
            "or runtime/umn-root-ca.crt; refusing to disable TLS verification."
        ) from exc
    except Exception as exc:
        raise RuntimeError("Installed UMN Root CA certificate is unreadable.") from exc
    return _validate_gpu_ca_pem(pem)


def _make_tailscale_authkey(provider: str, target_tag: str | None = None) -> str:
    """Mint a one-use, pre-authorized ephemeral key with the existing UMN OAuth client."""
    client_id = os.environ.get("UMN_TS_ADMIN_CLIENT_ID", "").strip()
    client_secret = os.environ.get("UMN_TS_ADMIN_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        raise RuntimeError(
            "Automatic private GPU pairing is not configured. The existing "
            "UMN_TS_ADMIN_CLIENT_ID / UMN_TS_ADMIN_CLIENT_SECRET OAuth credentials "
            "are not available to the Admin API process."
        )

    # The existing OAuth credential registers the Admin node with tag:umn-admin.
    # It may mint a distinct GPU tag only when the tailnet policy grants tag:umn-admin
    # ownership of tag:umn-gpu (or the OAuth client is explicitly allowed that tag).
    oauth_tag = os.environ.get("UMN_GPU_TAILSCALE_OAUTH_TAG", "tag:umn-admin").strip()
    gpu_tag = (target_tag or os.environ.get("UMN_GPU_TAILSCALE_TAG", "tag:umn-gpu")).strip()
    if not oauth_tag.startswith("tag:") or not gpu_tag.startswith("tag:"):
        raise RuntimeError(
            "UMN_GPU_TAILSCALE_OAUTH_TAG and UMN_GPU_TAILSCALE_TAG must be valid Tailscale tags."
        )
    if oauth_tag == gpu_tag:
        raise RuntimeError(
            "GPU workers must use a dedicated tag, not the privileged Admin tag. "
            "Set UMN_GPU_TAILSCALE_TAG to a separate tag such as tag:umn-gpu."
        )

    token_response = requests.post(
        "https://api.tailscale.com/api/v2/oauth/token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": "auth_keys",
            # Restrict the token to the tag assigned to the existing OAuth client.
            "tags": oauth_tag,
        },
        timeout=15,
    )
    if not token_response.ok:
        detail = str(getattr(token_response, "text", "") or "").strip()[:700]
        raise RuntimeError(
            "Tailscale OAuth could not grant auth_keys for " + oauth_tag
            + " (HTTP " + str(token_response.status_code) + "). "
            + ("Tailscale response: " + detail if detail else
               "Verify the existing OAuth client's auth_keys write permission and tag assignment.")
        )
    access_token = str(token_response.json().get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("Tailscale OAuth returned no access token for auth_keys.")

    payload = {
        "capabilities": {"devices": {"create": {
            "reusable": False, "ephemeral": True, "preauthorized": True,
            "tags": [gpu_tag],
        }}},
        "expirySeconds": 3600,
        "description": ("UMN " + provider + " GPU runtime")[:50],
    }
    response = requests.post(
        "https://api.tailscale.com/api/v2/tailnet/-/keys",
        headers={"Authorization": "Bearer " + access_token},
        json=payload,
        timeout=15,
    )
    access_token = ""
    if not response.ok:
        detail = str(getattr(response, "text", "") or "").strip()[:700]
        raise RuntimeError(
            "Tailscale OAuth could not issue an ephemeral GPU auth key for "
            + gpu_tag + " using OAuth tag " + oauth_tag + " (HTTP "
            + str(response.status_code) + "). "
            + ("Tailscale response: " + detail if detail else
               "The OAuth tag must own the GPU tag in the tailnet tagOwners policy, "
               "or the GPU tag must be explicitly assigned to this OAuth client.")
        )
    key = str(response.json().get("key") or "").strip()
    if not key.startswith("tskey-"):
        raise RuntimeError("Tailscale returned no valid ephemeral auth key.")
    return key
def _start_private_session(replace_id: str = "", provider: str = "colab") -> tuple[str, str]:
    """Create a short-lived pairing code and one-use Tailscale key; no public tunnel."""
    global _PAIRING
    tailscale_key = _make_tailscale_authkey(provider)
    code = secrets.token_hex(4).upper()
    with _LOCK:
        _PAIRING.clear()
        _PAIRING.update({
            "code_hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires_at": time.time() + _PAIR_TTL,
            "replace_id": replace_id,
            "provider": provider,
            "used": False,
            "attempts": 0,
            "tailscale_key_issued": True,
        })
    return tailscale_key, code


def _stop_private_sessions(mark_devices_offline: bool = True) -> None:
    """Revoke all current worker leases; ephemeral Tailscale nodes expire independently."""
    global _PAIRING
    with _LOCK:
        _PAIRING = {}
        if mark_devices_offline:
            changed = False
            for item in _STATE.get("devices", {}).values():
                if item.get("session_active"):
                    item["session_active"] = False
                    item["token_hash"] = ""
                    changed = True
            if changed:
                _save("DASHBIRD GPU Manager: private GPU sessions stopped")

def get_colab_gpu_inventory(account_id: str | None = None) -> list[dict[str, Any]]:
    """Return owner-scoped Colab devices, including offline/verifying entries for UI status."""
    with _LOCK:
        result = []
        for device_id, item in _STATE.get("devices", {}).items():
            if account_id is not None and str(item.get("account_id") or "") != str(account_id):
                continue
            online = _online(item)
            models = [model for model in item.get("models_supported", []) if model in _ALLOWED_MODELS]
            verified = bool(online and item.get("inference_verified") is True and models)
            result.append({
                "device_id": device_id,
                "provider": str(item.get("provider") or item.get("runtime") or "GPU provider"),
                "runtime": str(item.get("runtime") or ""),
                "gpu_count": int(item.get("gpu_count") or 1),
                "gpu_name": str(item.get("gpu_name") or "NVIDIA GPU"),
                "gpu_backend": "cuda" if item.get("gpu_backend") == "cuda" else "none",
                "models": models,
                "online": online,
                "inference_ready": verified,
                "worker_state": (str(item.get("worker_state") or "verifying") if online else "offline"),
            })
        return result


def get_colab_gpu_workers(account_id: str | None = None) -> list[dict[str, Any]]:
    """Return only fresh Colab GPUs that passed real CUDA inference verification."""
    with _LOCK:
        result = []
        for device_id, item in _STATE.get("devices", {}).items():
            if not _online(item) or item.get("inference_verified") is not True:
                continue
            if account_id is not None and str(item.get("account_id") or "") != str(account_id):
                continue
            models = [model for model in item.get("models_supported", []) if model in _ALLOWED_MODELS]
            if not models:
                continue
            result.append({
                "device_id": device_id,
                "account_id": str(item.get("account_id") or ""),
                "provider": str(item.get("provider") or item.get("runtime") or "GPU provider"),
                "runtime": str(item.get("runtime") or ""),
                "gpu_count": int(item.get("gpu_count") or 1),
                "gpu_name": str(item.get("gpu_name") or "NVIDIA GPU"),
                "gpu_backend": "cuda",
                "models": models,
                "online": True,
                "worker_state": str(item.get("worker_state") or "ready"),
                "last_seen": item.get("last_seen"),
            })
        return result


def submit_colab_inference(device_id: str, account_id: str, model: str,
                           payload: dict[str, Any], timeout: float = 240) -> dict[str, Any]:
    """Queue one private inference request for the Colab worker to pull and execute."""
    if model not in _ALLOWED_MODELS or not isinstance(payload, dict):
        raise RuntimeError("Invalid Colab inference request.")
    with _LOCK:
        device = _STATE.get("devices", {}).get(device_id)
        if (not isinstance(device, dict) or not _online(device)
                or device.get("inference_verified") is not True
                or str(device.get("account_id") or "") != str(account_id)
                or model not in device.get("models_supported", [])):
            raise RuntimeError("The selected Colab GPU is offline or not verified for this model.")
    job_id = secrets.token_urlsafe(24)
    job = {"job_id": job_id, "device_id": device_id, "payload": dict(payload),
           "event": threading.Event(), "result": None, "error": ""}
    with _JOB_LOCK:
        jobs = _JOB_QUEUES.setdefault(device_id, queue.Queue(maxsize=8))
        _JOBS[job_id] = job
        try:
            jobs.put(job, timeout=2)
        except queue.Full:
            _JOBS.pop(job_id, None)
            raise RuntimeError("The selected Colab GPU job queue is full.")
    try:
        if not job["event"].wait(max(1, min(float(timeout), 300))):
            raise TimeoutError("The Colab GPU did not return an inference result before timeout.")
        if job.get("error"):
            raise RuntimeError(job["error"])
        result = job.get("result")
        if not isinstance(result, dict) or not result.get("choices"):
            raise RuntimeError("The Colab GPU returned an invalid inference response.")
        return result
    finally:
        with _JOB_LOCK:
            _JOBS.pop(job_id, None)


def register_gpu_manager_routes(app, root: Path, dashboard_authenticated, dashboard_csrf_ok,
                                persist_paths, owner_account_provider=None):
    global _ROOT, _PERSIST
    _ROOT = Path(root)
    _PERSIST = persist_paths
    with _LOCK:
        _load()
        for item in _STATE.get("devices", {}).values():
            item["session_active"] = False
            item["token_hash"] = ""
        if _STATE.get("devices"):
            _save("DASHBIRD GPU Manager: Admin restarted; prior telemetry sessions marked offline", persist=False)

    ingress = _ingress_app()

    def forward_gpu_request(provider: str, endpoint: str):
        if provider not in {"colab", "kaggle"}:
            return jsonify(ok=False, error="unsupported_gpu_provider"), 404
        # The Admin API is threaded. Never share one Flask test client between
        # concurrent Colab/Kaggle requests: each request gets an isolated client
        # and an explicit copy of the Bearer credential.
        forwarded_headers = {}
        authorization = request.headers.get("Authorization")
        if authorization:
            forwarded_headers["Authorization"] = authorization
        if request.content_type:
            forwarded_headers["Content-Type"] = request.content_type
        response = ingress.test_client().open(
            "/" + endpoint, method=request.method,
            headers=forwarded_headers,
            data=request.get_data(cache=True), content_type=request.content_type,
        )
        return app.response_class(
            response.get_data(), status=response.status_code,
            content_type=response.content_type,
        )

    for endpoint in ("pair", "heartbeat", "stop", "job/next", "job/result"):
        def _make_proxy(path):
            def _proxy(provider):
                return forward_gpu_request(provider, path)
            return _proxy
        app.add_url_rule(
            "/GPU/<provider>/" + endpoint, "umn_gpu_private_" + endpoint.replace("/", "_"),
            _make_proxy(endpoint), methods=["POST"],
        )

    @app.get("/dashboard/gpus/data")
    def dashboard_gpus_data():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        with _LOCK:
            devices = [_public_device(k, v) for k, v in _STATE.get("devices", {}).items()]
            devices.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return jsonify(ok=True, devices=devices, private_transport="tailscale")

    @app.post("/dashboard/gpus/session/start")
    def dashboard_gpus_start():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        provider = str(payload.get("provider") or "").strip().lower()
        environment = str(payload.get("environment") or "python3").strip().lower()
        if provider not in {"colab", "kaggle"} or environment not in {"python3", "r", "julia"}:
            return jsonify(ok=False, error="unsupported_provider_or_environment"), 400
        owner_account = str(owner_account_provider() if callable(owner_account_provider) else "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", owner_account):
            return jsonify(ok=False, error="A single verified Owner account is required for private Colab GPU pairing."), 403
        replace_id = str(payload.get("replace_id") or "")
        if replace_id:
            with _LOCK:
                target = _STATE.get("devices", {}).get(replace_id)
                if not isinstance(target, dict) or _online(target):
                    return jsonify(ok=False, error="replacement_target_must_be_offline"), 409
        # Resolve and validate the trust anchor BEFORE minting a Tailscale key or pairing code.
        try:
            ca_pem = _load_gpu_ca_certificate()
        except RuntimeError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        try:
            tailscale_key, code = _start_private_session(replace_id, provider)
            with _LOCK:
                _PAIRING["account_id"] = owner_account
        except RuntimeError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        api_base = os.environ.get("UMN_GPU_API_BASE_URL", "https://api.umn.internal:8443").rstrip("/")
        # The private UMN HTTPS listener is bound to 8443, not the public/default 443.
        # Normalize the canonical hostname even when an older environment variable omits the port.
        if re.match(r"^https://api\.umn\.internal(?=/|$)", api_base):
            api_base = re.sub(r"^https://api\.umn\.internal(?=/|$)", "https://api.umn.internal:8443", api_base)
        snippet = _colab_snippet(api_base + "/GPU/" + provider, code, provider, environment,
                                 tailscale_key, ca_pem)
        return jsonify(ok=True, private_api=api_base + "/GPU/" + provider,
                       pairing_code=code, code=snippet, provider=provider,
                       environment=environment, expires_in_seconds=_PAIR_TTL,
                       inference_worker=True, owner_only=True, public_colab_server=False,
                       transport="tailscale_ephemeral")

    @app.post("/dashboard/gpus/session/stop")
    def dashboard_gpus_stop():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        _stop_private_sessions(mark_devices_offline=True)
        return jsonify(ok=True, stopped=True)

    @app.post("/dashboard/gpus/delete")
    def dashboard_gpus_delete():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        device_id = str(payload.get("device_id") or "")
        with _LOCK:
            if device_id not in _STATE.get("devices", {}):
                return jsonify(ok=False, error="gpu_not_found"), 404
            _STATE["devices"].pop(device_id, None)
            _save("DASHBIRD GPU Manager: deleted " + device_id)
        return jsonify(ok=True, deleted=True)

    @app.get("/dashboard/gpus/pairing")
    def dashboard_gpus_pairing_status():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        with _LOCK:
            pending = bool(_PAIRING and not _PAIRING.get("used") and _PAIRING.get("expires_at", 0) > time.time())
            return jsonify(ok=True, waiting=pending, paired=bool(_PAIRING.get("used")),
                           expires_at=int(_PAIRING.get("expires_at", 0)) if _PAIRING else 0)


def _colab_snippet(base_url: str, pairing_code: str, provider: str = "colab",
                   environment: str = "python3", tailscale_key: str = "",
                   ca_pem: str = "") -> str:
    """Generate Python/R/Julia launch cells; each uses the same Python GPU worker process."""
    worker_path = (_ROOT / "scripts" / "umn-colab-t4-worker.py") if _ROOT else None
    if not worker_path or not worker_path.is_file():
        raise RuntimeError("The Colab T4 inference worker script is missing from this Admin release.")
    source = base64.b64encode(worker_path.read_bytes()).decode("ascii")
    bootstrap = r'''import base64, os, pathlib, subprocess, sys, time
BASE_URL = __BASE_URL__
PAIR_CODE = __PAIR_CODE__
TAILSCALE_KEY = __TAILSCALE_KEY__
CA_PEM = __CA_PEM__
WORKER_B64 = __WORKER_B64__
import certifi
# Keep the standard public Web PKI roots (GitHub, Hugging Face, etc.) and
# append the private UMN Root CA. Requests/curl must trust both namespaces.
public_ca_path = certifi.where()
public_ca_pem = pathlib.Path(public_ca_path).read_text(encoding="utf-8")
ca_path = "/tmp/umn-combined-ca.pem"
pathlib.Path(ca_path).write_text(public_ca_pem.rstrip() + "\n" + CA_PEM, encoding="utf-8")
os.environ["REQUESTS_CA_BUNDLE"] = ca_path
os.environ["CURL_CA_BUNDLE"] = ca_path
# Colab images may place Tailscale binaries in /usr/sbin rather than /usr/bin.
# Download the installer as a checked file: a failed curl|sh pipeline can hide curl errors.
import shutil
for _bin_dir in ("/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"):
    if _bin_dir not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = _bin_dir + os.pathsep + os.environ.get("PATH", "")
def _find_tailscale_binary(name):
    found = shutil.which(name)
    if found:
        return found
    for directory in ("/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"):
        candidate = pathlib.Path(directory) / name
        if candidate.is_file() and os.access(str(candidate), os.X_OK):
            return str(candidate)
    return ""
tailscaled_bin = _find_tailscale_binary("tailscaled")
tailscale_bin = _find_tailscale_binary("tailscale")
if not tailscaled_bin or not tailscale_bin:
    installer = "/tmp/umn-tailscale-install.sh"
    subprocess.run(["curl", "--cacert", ca_path, "-fsSL", "https://tailscale.com/install.sh", "-o", installer], check=True)
    subprocess.run(["bash", installer], check=True)
    tailscaled_bin = _find_tailscale_binary("tailscaled")
    tailscale_bin = _find_tailscale_binary("tailscale")
if not tailscaled_bin or not tailscale_bin:
    raise RuntimeError("Tailscale installation completed but tailscaled/tailscale binaries were not found in PATH or standard sbin/bin directories.")
sock = "/tmp/umn-tailscaled.sock"
daemon = subprocess.Popen([tailscaled_bin, "--tun=userspace-networking",
                            "--socks5-server=127.0.0.1:1055",
                            "--socket=" + sock, "--state=/tmp/umn-tailscale.state"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
for _ in range(40):
    if pathlib.Path(sock).exists(): break
    if daemon.poll() is not None: raise RuntimeError("Tailscale daemon exited.")
    time.sleep(0.5)
subprocess.run([tailscale_bin, "--socket=" + sock, "up", "--authkey=" + TAILSCALE_KEY,
                "--hostname=umn-" + __PROVIDER__ + "-gpu", "--accept-dns=true"], check=True)
# Do not proceed merely because "tailscale up" returned zero: require a live
# Tailscale IPv4 identity and a listening local SOCKS5 endpoint first.
import ipaddress, json, socket, ssl, urllib.parse
tailscale_ip = ""
for attempt in range(30):
    candidate = subprocess.run(
        [tailscale_bin, "--socket=" + sock, "ip", "-4"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
    ).stdout.strip().splitlines()
    for value in candidate:
        try:
            address = ipaddress.ip_address(value.strip())
            if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
                tailscale_ip = str(address)
                break
        except ValueError:
            pass
    if tailscale_ip:
        break
    if daemon.poll() is not None:
        raise RuntimeError("Tailscale daemon exited before obtaining a 100.x.y.z address.")
    time.sleep(1)
if not tailscale_ip:
    status = subprocess.run(
        ["tailscale", "--socket=" + sock, "status"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
    ).stdout[-2500:]
    raise RuntimeError("Tailscale did not obtain a private 100.64.0.0/10 address. Status: " + status)
try:
    with socket.create_connection(("127.0.0.1", 1055), timeout=5):
        pass
except OSError as exc:
    raise RuntimeError("Tailscale SOCKS5 listener 127.0.0.1:1055 is not accepting connections: " + str(exc))
print("[UMN GPU] Tailscale connected:", tailscale_ip, "| userspace SOCKS5: 127.0.0.1:1055", flush=True)
# In Tailscale userspace mode, --accept-dns does not install UMN split DNS
# into Kaggle/Colab's system resolver. Discover the tagged Admin peer from the
# authenticated tailnet status and resolve the private API name locally.
status_result = subprocess.run(
    ["tailscale", "--socket=" + sock, "status", "--json"],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
)
if status_result.returncode != 0:
    raise RuntimeError("Tailscale status --json failed: " + status_result.stdout[-1600:])
try:
    tailnet_status = json.loads(status_result.stdout)
except Exception as exc:
    raise RuntimeError("Tailscale returned invalid peer status JSON: " + repr(exc))
admin_peers = []
for peer in (tailnet_status.get("Peer") or {}).values():
    peer_tags = set(peer.get("Tags") or [])
    peer_name = str(peer.get("HostName") or "").split(".")[0].lower()
    if "tag:umn-admin" in peer_tags or peer_name == "umn-admin":
        for candidate in peer.get("TailscaleIPs") or []:
            try:
                address = ipaddress.ip_address(str(candidate))
                if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
                    admin_peers.append((str(address), peer_name, bool(peer.get("Online", False)), sorted(peer_tags)))
            except ValueError:
                pass
if not admin_peers:
    raise RuntimeError("Tailscale is connected, but the Admin peer (tag:umn-admin / hostname umn-admin) is not visible in tailscale status. Check tailnet peer visibility and Admin node status.")
online_admins = [item for item in admin_peers if item[2]]
if len(online_admins) != 1:
    raise RuntimeError("Expected exactly one online UMN Admin peer; found " + repr(admin_peers))
admin_ip, admin_name, _, admin_tags = online_admins[0]
print("[UMN GPU] Admin peer discovered:", admin_name, admin_ip, "| tags:", admin_tags, flush=True)

subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "PySocks"], check=True)
import requests
# socks5 (not socks5h) makes the notebook resolve locally. Pin only the
# private UMN API hostname to the verified Admin tailnet IP; HTTPS still uses
# api.umn.internal as the URL/SNI and validates the real UMN CA certificate.
proxy = "socks5://127.0.0.1:1055"
original_getaddrinfo = socket.getaddrinfo
def _umn_local_private_dns(host, port, *args, **kwargs):
    if str(host).lower().rstrip(".") == "api.umn.internal":
        host = admin_ip
    return original_getaddrinfo(host, port, *args, **kwargs)
socket.getaddrinfo = _umn_local_private_dns
for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"):
    os.environ[key] = proxy
os.environ.pop("NO_PROXY", None)
os.environ.pop("no_proxy", None)
api = urllib.parse.urlsplit(BASE_URL)
if api.scheme != "https" or api.hostname != "api.umn.internal" or api.port != 8443:
    raise RuntimeError("UMN private API endpoint must be https://api.umn.internal:8443; received " + BASE_URL)
session = requests.Session()
session.trust_env = False
# trust_env=False also disables REQUESTS_CA_BUNDLE; set the UMN CA explicitly.
session.verify = ca_path
session.proxies = {"http": proxy, "https": proxy}
try:
    probe = session.get(BASE_URL + "/pair", timeout=(10, 15), allow_redirects=False)
    if probe.status_code not in (404, 405):
        raise RuntimeError("Unexpected private API preflight HTTP " + str(probe.status_code) + ": " + probe.text[:300])
    print("[UMN GPU] Private API tunnel verified:", api.hostname + ":" + str(api.port), "->", admin_ip, "| HTTP", probe.status_code, flush=True)
except Exception as exc:
    raise RuntimeError("Tailscale is connected (" + tailscale_ip + ") and Admin peer " + admin_ip + " is visible, but HTTPS to api.umn.internal:8443 failed through SOCKS5. This now isolates the fault to peer routing, ACL/firewall, or Admin listener: " + repr(exc)) from exc
finally:
    session.close()
worker = base64.b64decode(WORKER_B64)
namespace = {"__name__": "umn_gpu_worker"}
exec(compile(worker, "umn-colab-t4-worker.py", "exec"), namespace)
namespace["run_colab_worker"](BASE_URL, PAIR_CODE)
'''
    replacements = {
        "__BASE_URL__": json.dumps(base_url),
        "__PAIR_CODE__": json.dumps(pairing_code),
        "__TAILSCALE_KEY__": json.dumps(tailscale_key),
        "__CA_PEM__": json.dumps(ca_pem),
        "__WORKER_B64__": json.dumps(source),
        "__PROVIDER__": json.dumps(provider),
    }
    for key, value in replacements.items():
        bootstrap = bootstrap.replace(key, value)
    encoded_bootstrap = base64.b64encode(bootstrap.encode("utf-8")).decode("ascii")
    python_command = "python3 -c 'import base64;exec(compile(base64.b64decode(\"" + encoded_bootstrap + "\"),\"<umn-gpu-bootstrap>\",\"exec\"))'"
    if environment == "r":
        return (
            "# UMN DASHBIRD · R runtime · private Tailscale GPU worker; same verified Python CUDA engine\n"
            "# Private API: " + base_url + "\n"
            "command <- " + json.dumps(python_command) + "\n"
            "status <- system(command, wait=TRUE)\n"
            "if (status != 0) stop('UMN GPU worker exited with status ', status)\n"
        )
    if environment == "julia":
        return (
            "# UMN DASHBIRD · Julia runtime · private Tailscale GPU worker; same verified Python CUDA engine\n"
            "# Private API: " + base_url + "\n"
            "command = " + json.dumps(python_command) + "\n"
            "run(Cmd([\"bash\", \"-lc\", command]))\n"
        )
    return (
        "# UMN DASHBIRD · Python 3 runtime · private Tailscale GPU worker\n"
        "# Private API: " + base_url + "\n"
        "import base64\n"
        "_umn_bootstrap = base64.b64decode(" + json.dumps(encoded_bootstrap) + ")\n"
        "exec(compile(_umn_bootstrap, '<umn-gpu-bootstrap>', 'exec'))\n"
    )
    """Mint a one-use, pre-authorized ephemeral key with the existing UMN OAuth client."""
    client_id = os.environ.get("UMN_TS_ADMIN_CLIENT_ID", "").strip()
    client_secret = os.environ.get("UMN_TS_ADMIN_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        raise RuntimeError(
            "Automatic private GPU pairing is not configured. The existing "
            "UMN_TS_ADMIN_CLIENT_ID / UMN_TS_ADMIN_CLIENT_SECRET OAuth credentials "
            "are not available to the Admin API process."
        )

    # The existing OAuth credential registers the Admin node with tag:umn-admin.
    # It may mint a distinct GPU tag only when the tailnet policy grants tag:umn-admin
    # ownership of tag:umn-gpu (or the OAuth client is explicitly allowed that tag).
    oauth_tag = os.environ.get("UMN_GPU_TAILSCALE_OAUTH_TAG", "tag:umn-admin").strip()
    gpu_tag = os.environ.get("UMN_GPU_TAILSCALE_TAG", "tag:umn-gpu").strip()
    if not oauth_tag.startswith("tag:") or not gpu_tag.startswith("tag:"):
        raise RuntimeError(
            "UMN_GPU_TAILSCALE_OAUTH_TAG and UMN_GPU_TAILSCALE_TAG must be valid Tailscale tags."
        )
    if oauth_tag == gpu_tag:
        raise RuntimeError(
            "GPU workers must use a dedicated tag, not the privileged Admin tag. "
            "Set UMN_GPU_TAILSCALE_TAG to a separate tag such as tag:umn-gpu."
        )

    token_response = requests.post(
        "https://api.tailscale.com/api/v2/oauth/token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": "auth_keys",
            # Restrict the token to the tag assigned to the existing OAuth client.
            "tags": oauth_tag,
        },
        timeout=15,
    )
    if not token_response.ok:
        detail = str(getattr(token_response, "text", "") or "").strip()[:700]
        raise RuntimeError(
            "Tailscale OAuth could not grant auth_keys for " + oauth_tag
            + " (HTTP " + str(token_response.status_code) + "). "
            + ("Tailscale response: " + detail if detail else
               "Verify the existing OAuth client's auth_keys write permission and tag assignment.")
        )
    access_token = str(token_response.json().get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("Tailscale OAuth returned no access token for auth_keys.")

    payload = {
        "capabilities": {"devices": {"create": {
            "reusable": False, "ephemeral": True, "preauthorized": True,
            "tags": [gpu_tag],
        }}},
        "expirySeconds": 3600,
        "description": ("UMN " + provider + " GPU runtime")[:50],
    }
    response = requests.post(
        "https://api.tailscale.com/api/v2/tailnet/-/keys",
        headers={"Authorization": "Bearer " + access_token},
        json=payload,
        timeout=15,
    )
    access_token = ""
    if not response.ok:
        detail = str(getattr(response, "text", "") or "").strip()[:700]
        raise RuntimeError(
            "Tailscale OAuth could not issue an ephemeral GPU auth key for "
            + gpu_tag + " using OAuth tag " + oauth_tag + " (HTTP "
            + str(response.status_code) + "). "
            + ("Tailscale response: " + detail if detail else
               "The OAuth tag must own the GPU tag in the tailnet tagOwners policy, "
               "or the GPU tag must be explicitly assigned to this OAuth client.")
        )
    key = str(response.json().get("key") or "").strip()
    if not key.startswith("tskey-"):
        raise RuntimeError("Tailscale returned no valid ephemeral auth key.")
    return key
def _start_private_session(replace_id: str = "", provider: str = "colab") -> tuple[str, str]:
    """Create a short-lived pairing code and one-use Tailscale key; no public tunnel."""
    global _PAIRING
    tailscale_key = _make_tailscale_authkey(provider)
    code = secrets.token_hex(4).upper()
    with _LOCK:
        _PAIRING.clear()
        _PAIRING.update({
            "code_hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires_at": time.time() + _PAIR_TTL,
            "replace_id": replace_id,
            "provider": provider,
            "used": False,
            "attempts": 0,
            "tailscale_key_issued": True,
        })
    return tailscale_key, code


def _stop_private_sessions(mark_devices_offline: bool = True) -> None:
    """Revoke all current worker leases; ephemeral Tailscale nodes expire independently."""
    global _PAIRING
    with _LOCK:
        _PAIRING = {}
        if mark_devices_offline:
            changed = False
            for item in _STATE.get("devices", {}).values():
                if item.get("session_active"):
                    item["session_active"] = False
                    item["token_hash"] = ""
                    changed = True
            if changed:
                _save("DASHBIRD GPU Manager: private GPU sessions stopped")

def get_colab_gpu_inventory(account_id: str | None = None) -> list[dict[str, Any]]:
    """Return owner-scoped Colab devices, including offline/verifying entries for UI status."""
    with _LOCK:
        result = []
        for device_id, item in _STATE.get("devices", {}).items():
            if account_id is not None and str(item.get("account_id") or "") != str(account_id):
                continue
            online = _online(item)
            models = [model for model in item.get("models_supported", []) if model in _ALLOWED_MODELS]
            verified = bool(online and item.get("inference_verified") is True and models)
            result.append({
                "device_id": device_id,
                "provider": str(item.get("provider") or item.get("runtime") or "GPU provider"),
                "runtime": str(item.get("runtime") or ""),
                "gpu_count": int(item.get("gpu_count") or 1),
                "gpu_name": str(item.get("gpu_name") or "NVIDIA GPU"),
                "gpu_backend": "cuda" if item.get("gpu_backend") == "cuda" else "none",
                "models": models,
                "online": online,
                "inference_ready": verified,
                "worker_state": (str(item.get("worker_state") or "verifying") if online else "offline"),
            })
        return result


def get_colab_gpu_workers(account_id: str | None = None) -> list[dict[str, Any]]:
    """Return only fresh Colab GPUs that passed real CUDA inference verification."""
    with _LOCK:
        result = []
        for device_id, item in _STATE.get("devices", {}).items():
            if not _online(item) or item.get("inference_verified") is not True:
                continue
            if account_id is not None and str(item.get("account_id") or "") != str(account_id):
                continue
            models = [model for model in item.get("models_supported", []) if model in _ALLOWED_MODELS]
            if not models:
                continue
            result.append({
                "device_id": device_id,
                "account_id": str(item.get("account_id") or ""),
                "provider": str(item.get("provider") or item.get("runtime") or "GPU provider"),
                "runtime": str(item.get("runtime") or ""),
                "gpu_count": int(item.get("gpu_count") or 1),
                "gpu_name": str(item.get("gpu_name") or "NVIDIA GPU"),
                "gpu_backend": "cuda",
                "models": models,
                "online": True,
                "worker_state": str(item.get("worker_state") or "ready"),
                "last_seen": item.get("last_seen"),
            })
        return result


def submit_colab_inference(device_id: str, account_id: str, model: str,
                           payload: dict[str, Any], timeout: float = 240) -> dict[str, Any]:
    """Queue one private inference request for the Colab worker to pull and execute."""
    if model not in _ALLOWED_MODELS or not isinstance(payload, dict):
        raise RuntimeError("Invalid Colab inference request.")
    with _LOCK:
        device = _STATE.get("devices", {}).get(device_id)
        if (not isinstance(device, dict) or not _online(device)
                or device.get("inference_verified") is not True
                or str(device.get("account_id") or "") != str(account_id)
                or model not in device.get("models_supported", [])):
            raise RuntimeError("The selected Colab GPU is offline or not verified for this model.")
    job_id = secrets.token_urlsafe(24)
    job = {"job_id": job_id, "device_id": device_id, "payload": dict(payload),
           "event": threading.Event(), "result": None, "error": ""}
    with _JOB_LOCK:
        jobs = _JOB_QUEUES.setdefault(device_id, queue.Queue(maxsize=8))
        _JOBS[job_id] = job
        try:
            jobs.put(job, timeout=2)
        except queue.Full:
            _JOBS.pop(job_id, None)
            raise RuntimeError("The selected Colab GPU job queue is full.")
    try:
        if not job["event"].wait(max(1, min(float(timeout), 300))):
            raise TimeoutError("The Colab GPU did not return an inference result before timeout.")
        if job.get("error"):
            raise RuntimeError(job["error"])
        result = job.get("result")
        if not isinstance(result, dict) or not result.get("choices"):
            raise RuntimeError("The Colab GPU returned an invalid inference response.")
        return result
    finally:
        with _JOB_LOCK:
            _JOBS.pop(job_id, None)


def register_gpu_manager_routes(app, root: Path, dashboard_authenticated, dashboard_csrf_ok,
                                persist_paths, owner_account_provider=None):
    global _ROOT, _PERSIST
    _ROOT = Path(root)
    _PERSIST = persist_paths
    with _LOCK:
        _load()
        for item in _STATE.get("devices", {}).values():
            item["session_active"] = False
            item["token_hash"] = ""
        if _STATE.get("devices"):
            _save("DASHBIRD GPU Manager: Admin restarted; prior telemetry sessions marked offline", persist=False)

    ingress = _ingress_app()

    def forward_gpu_request(provider: str, endpoint: str):
        if provider not in {"colab", "kaggle"}:
            return jsonify(ok=False, error="unsupported_gpu_provider"), 404
        # The Admin API is threaded. Never share one Flask test client between
        # concurrent Colab/Kaggle requests: each request gets an isolated client
        # and an explicit copy of the Bearer credential.
        forwarded_headers = {}
        authorization = request.headers.get("Authorization")
        if authorization:
            forwarded_headers["Authorization"] = authorization
        if request.content_type:
            forwarded_headers["Content-Type"] = request.content_type
        response = ingress.test_client().open(
            "/" + endpoint, method=request.method,
            headers=forwarded_headers,
            data=request.get_data(cache=True), content_type=request.content_type,
        )
        return app.response_class(
            response.get_data(), status=response.status_code,
            content_type=response.content_type,
        )

    for endpoint in ("pair", "heartbeat", "stop", "job/next", "job/result"):
        def _make_proxy(path):
            def _proxy(provider):
                return forward_gpu_request(provider, path)
            return _proxy
        app.add_url_rule(
            "/GPU/<provider>/" + endpoint, "umn_gpu_private_" + endpoint.replace("/", "_"),
            _make_proxy(endpoint), methods=["POST"],
        )

    @app.get("/dashboard/gpus/data")
    def dashboard_gpus_data():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        with _LOCK:
            devices = [_public_device(k, v) for k, v in _STATE.get("devices", {}).items()]
            devices.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return jsonify(ok=True, devices=devices, private_transport="tailscale")

    @app.post("/dashboard/gpus/session/start")
    def dashboard_gpus_start():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        provider = str(payload.get("provider") or "").strip().lower()
        environment = str(payload.get("environment") or "python3").strip().lower()
        if provider not in {"colab", "kaggle"} or environment not in {"python3", "r", "julia"}:
            return jsonify(ok=False, error="unsupported_provider_or_environment"), 400
        owner_account = str(owner_account_provider() if callable(owner_account_provider) else "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", owner_account):
            return jsonify(ok=False, error="A single verified Owner account is required for private Colab GPU pairing."), 403
        replace_id = str(payload.get("replace_id") or "")
        if replace_id:
            with _LOCK:
                target = _STATE.get("devices", {}).get(replace_id)
                if not isinstance(target, dict) or _online(target):
                    return jsonify(ok=False, error="replacement_target_must_be_offline"), 409
        # The effective (last-defined) route must load the CA from Admin's persistent record.
        try:
            ca_pem = _load_gpu_ca_certificate()
        except RuntimeError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        try:
            tailscale_key, code = _start_private_session(replace_id, provider)
            with _LOCK:
                _PAIRING["account_id"] = owner_account
        except RuntimeError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        api_base = os.environ.get("UMN_GPU_API_BASE_URL", "https://api.umn.internal:8443").rstrip("/")
        # The private UMN HTTPS listener is bound to 8443, not the public/default 443.
        # Normalize the canonical hostname even when an older environment variable omits the port.
        if re.match(r"^https://api\.umn\.internal(?=/|$)", api_base):
            api_base = re.sub(r"^https://api\.umn\.internal(?=/|$)", "https://api.umn.internal:8443", api_base)
        snippet = _colab_snippet(api_base + "/GPU/" + provider, code, provider, environment,
                                 tailscale_key, ca_pem)
        return jsonify(ok=True, private_api=api_base + "/GPU/" + provider,
                       pairing_code=code, code=snippet, provider=provider,
                       environment=environment, expires_in_seconds=_PAIR_TTL,
                       inference_worker=True, owner_only=True, public_colab_server=False,
                       transport="tailscale_ephemeral")

    @app.post("/dashboard/gpus/session/stop")
    def dashboard_gpus_stop():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        _stop_private_sessions(mark_devices_offline=True)
        return jsonify(ok=True, stopped=True)

    @app.post("/dashboard/gpus/delete")
    def dashboard_gpus_delete():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        device_id = str(payload.get("device_id") or "")
        with _LOCK:
            if device_id not in _STATE.get("devices", {}):
                return jsonify(ok=False, error="gpu_not_found"), 404
            _STATE["devices"].pop(device_id, None)
            _save("DASHBIRD GPU Manager: deleted " + device_id)
        return jsonify(ok=True, deleted=True)

    @app.get("/dashboard/gpus/pairing")
    def dashboard_gpus_pairing_status():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        with _LOCK:
            pending = bool(_PAIRING and not _PAIRING.get("used") and _PAIRING.get("expires_at", 0) > time.time())
            return jsonify(ok=True, waiting=pending, paired=bool(_PAIRING.get("used")),
                           expires_at=int(_PAIRING.get("expires_at", 0)) if _PAIRING else 0)


def _colab_snippet(base_url: str, pairing_code: str, provider: str = "colab",
                   environment: str = "python3", tailscale_key: str = "",
                   ca_pem: str = "") -> str:
    """Generate Python/R/Julia launch cells; each uses the same Python GPU worker process."""
    worker_path = (_ROOT / "scripts" / "umn-colab-t4-worker.py") if _ROOT else None
    if not worker_path or not worker_path.is_file():
        raise RuntimeError("The Colab T4 inference worker script is missing from this Admin release.")
    source = base64.b64encode(worker_path.read_bytes()).decode("ascii")
    bootstrap = r'''import base64, os, pathlib, subprocess, sys, time
BASE_URL = __BASE_URL__
PAIR_CODE = __PAIR_CODE__
TAILSCALE_KEY = __TAILSCALE_KEY__
CA_PEM = __CA_PEM__
WORKER_B64 = __WORKER_B64__
import certifi
# Keep the standard public Web PKI roots (GitHub, Hugging Face, etc.) and
# append the private UMN Root CA. Requests/curl must trust both namespaces.
public_ca_path = certifi.where()
public_ca_pem = pathlib.Path(public_ca_path).read_text(encoding="utf-8")
ca_path = "/tmp/umn-combined-ca.pem"
pathlib.Path(ca_path).write_text(public_ca_pem.rstrip() + "\n" + CA_PEM.lstrip(), encoding="utf-8")
# Parse the complete bundle before using it; catch malformed PEM/newline issues immediately.
import ssl
ssl.create_default_context(cafile=ca_path)
os.environ["REQUESTS_CA_BUNDLE"] = ca_path
os.environ["CURL_CA_BUNDLE"] = ca_path
# Colab images may place Tailscale binaries in /usr/sbin rather than /usr/bin.
# Download the installer as a checked file: a failed curl|sh pipeline can hide curl errors.
import shutil
for _bin_dir in ("/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"):
    if _bin_dir not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = _bin_dir + os.pathsep + os.environ.get("PATH", "")
def _find_tailscale_binary(name):
    found = shutil.which(name)
    if found:
        return found
    for directory in ("/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"):
        candidate = pathlib.Path(directory) / name
        if candidate.is_file() and os.access(str(candidate), os.X_OK):
            return str(candidate)
    return ""
tailscaled_bin = _find_tailscale_binary("tailscaled")
tailscale_bin = _find_tailscale_binary("tailscale")
if not tailscaled_bin or not tailscale_bin:
    installer = "/tmp/umn-tailscale-install.sh"
    subprocess.run(["curl", "--cacert", ca_path, "-fsSL", "https://tailscale.com/install.sh", "-o", installer], check=True)
    subprocess.run(["bash", installer], check=True)
    tailscaled_bin = _find_tailscale_binary("tailscaled")
    tailscale_bin = _find_tailscale_binary("tailscale")
if not tailscaled_bin or not tailscale_bin:
    raise RuntimeError("Tailscale installation completed but tailscaled/tailscale binaries were not found in PATH or standard sbin/bin directories.")
sock = "/tmp/umn-tailscaled.sock"
daemon = subprocess.Popen([tailscaled_bin, "--tun=userspace-networking",
                            "--socks5-server=127.0.0.1:1055",
                            "--socket=" + sock, "--state=/tmp/umn-tailscale.state"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
for _ in range(40):
    if pathlib.Path(sock).exists(): break
    if daemon.poll() is not None: raise RuntimeError("Tailscale daemon exited.")
    time.sleep(0.5)
subprocess.run([tailscale_bin, "--socket=" + sock, "up", "--authkey=" + TAILSCALE_KEY,
                "--hostname=umn-" + __PROVIDER__ + "-gpu", "--accept-dns=true"], check=True)
# Do not proceed merely because "tailscale up" returned zero: require a live
# Tailscale IPv4 identity and a listening local SOCKS5 endpoint first.
import ipaddress, json, socket, urllib.parse
tailscale_ip = ""
for attempt in range(30):
    candidate = subprocess.run(
        [tailscale_bin, "--socket=" + sock, "ip", "-4"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
    ).stdout.strip().splitlines()
    for value in candidate:
        try:
            address = ipaddress.ip_address(value.strip())
            if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
                tailscale_ip = str(address)
                break
        except ValueError:
            pass
    if tailscale_ip:
        break
    if daemon.poll() is not None:
        raise RuntimeError("Tailscale daemon exited before obtaining a 100.x.y.z address.")
    time.sleep(1)
if not tailscale_ip:
    status = subprocess.run(
        [tailscale_bin, "--socket=" + sock, "status"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
    ).stdout[-2500:]
    raise RuntimeError("Tailscale did not obtain a private 100.64.0.0/10 address. Status: " + status)
try:
    with socket.create_connection(("127.0.0.1", 1055), timeout=5):
        pass
except OSError as exc:
    raise RuntimeError("Tailscale SOCKS5 listener 127.0.0.1:1055 is not accepting connections: " + str(exc))
print("[UMN GPU] Tailscale connected:", tailscale_ip, "| userspace SOCKS5: 127.0.0.1:1055", flush=True)
# In Tailscale userspace mode, --accept-dns does not install UMN split DNS
# into Kaggle/Colab's system resolver. Discover the tagged Admin peer from the
# authenticated tailnet status and resolve the private API name locally.
status_result = subprocess.run(
    [tailscale_bin, "--socket=" + sock, "status", "--json"],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False
)
if status_result.returncode != 0:
    raise RuntimeError("Tailscale status --json failed: " + status_result.stdout[-1600:])
try:
    tailnet_status = json.loads(status_result.stdout)
except Exception as exc:
    raise RuntimeError("Tailscale returned invalid peer status JSON: " + repr(exc))
admin_peers = []
for peer in (tailnet_status.get("Peer") or {}).values():
    peer_tags = set(peer.get("Tags") or [])
    peer_name = str(peer.get("HostName") or "").split(".")[0].lower()
    if "tag:umn-admin" in peer_tags or peer_name == "umn-admin":
        for candidate in peer.get("TailscaleIPs") or []:
            try:
                address = ipaddress.ip_address(str(candidate))
                if address.version == 4 and address in ipaddress.ip_network("100.64.0.0/10"):
                    admin_peers.append((str(address), peer_name, bool(peer.get("Online", False)), sorted(peer_tags)))
            except ValueError:
                pass
if not admin_peers:
    raise RuntimeError("Tailscale is connected, but the Admin peer (tag:umn-admin / hostname umn-admin) is not visible in tailscale status. Check tailnet peer visibility and Admin node status.")
online_admins = [item for item in admin_peers if item[2]]
if len(online_admins) != 1:
    raise RuntimeError("Expected exactly one online UMN Admin peer; found " + repr(admin_peers))
admin_ip, admin_name, _, admin_tags = online_admins[0]
print("[UMN GPU] Admin peer discovered:", admin_name, admin_ip, "| tags:", admin_tags, flush=True)

subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "PySocks"], check=True)
import requests
# socks5 (not socks5h) makes the notebook resolve locally. Pin only the
# private UMN API hostname to the verified Admin tailnet IP; HTTPS still uses
# api.umn.internal as the URL/SNI and validates the real UMN CA certificate.
proxy = "socks5://127.0.0.1:1055"
original_getaddrinfo = socket.getaddrinfo
def _umn_local_private_dns(host, port, *args, **kwargs):
    if str(host).lower().rstrip(".") == "api.umn.internal":
        host = admin_ip
    return original_getaddrinfo(host, port, *args, **kwargs)
socket.getaddrinfo = _umn_local_private_dns
for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"):
    os.environ[key] = proxy
os.environ.pop("NO_PROXY", None)
os.environ.pop("no_proxy", None)
api = urllib.parse.urlsplit(BASE_URL)
if api.scheme != "https" or api.hostname != "api.umn.internal" or api.port != 8443:
    raise RuntimeError("UMN private API endpoint must be https://api.umn.internal:8443; received " + BASE_URL)
session = requests.Session()
session.trust_env = False
# trust_env=False also disables REQUESTS_CA_BUNDLE; set the UMN CA explicitly.
session.verify = ca_path
session.proxies = {"http": proxy, "https": proxy}
try:
    probe = session.get(BASE_URL + "/pair", timeout=(10, 15), allow_redirects=False)
    if probe.status_code not in (404, 405):
        raise RuntimeError("Unexpected private API preflight HTTP " + str(probe.status_code) + ": " + probe.text[:300])
    print("[UMN GPU] Private API tunnel verified:", api.hostname + ":" + str(api.port), "->", admin_ip, "| HTTP", probe.status_code, flush=True)
except Exception as exc:
    raise RuntimeError("Tailscale is connected (" + tailscale_ip + ") and Admin peer " + admin_ip + " is visible, but HTTPS to api.umn.internal:8443 failed through SOCKS5. This now isolates the fault to peer routing, ACL/firewall, or Admin listener: " + repr(exc)) from exc
finally:
    session.close()
worker = base64.b64decode(WORKER_B64)
namespace = {"__name__": "umn_gpu_worker"}
exec(compile(worker, "umn-colab-t4-worker.py", "exec"), namespace)
namespace["run_colab_worker"](BASE_URL, PAIR_CODE)
'''
    replacements = {
        "__BASE_URL__": json.dumps(base_url),
        "__PAIR_CODE__": json.dumps(pairing_code),
        "__TAILSCALE_KEY__": json.dumps(tailscale_key),
        "__CA_PEM__": json.dumps(ca_pem),
        "__WORKER_B64__": json.dumps(source),
        "__PROVIDER__": json.dumps(provider),
    }
    for key, value in replacements.items():
        bootstrap = bootstrap.replace(key, value)
    encoded_bootstrap = base64.b64encode(bootstrap.encode("utf-8")).decode("ascii")
    python_command = "python3 -c 'import base64;exec(compile(base64.b64decode(\"" + encoded_bootstrap + "\"),\"<umn-gpu-bootstrap>\",\"exec\"))'"
    if environment == "r":
        return (
            "# UMN DASHBIRD · R runtime · private Tailscale GPU worker; same verified Python CUDA engine\n"
            "# Private API: " + base_url + "\n"
            "command <- " + json.dumps(python_command) + "\n"
            "status <- system(command, wait=TRUE)\n"
            "if (status != 0) stop('UMN GPU worker exited with status ', status)\n"
        )
    if environment == "julia":
        return (
            "# UMN DASHBIRD · Julia runtime · private Tailscale GPU worker; same verified Python CUDA engine\n"
            "# Private API: " + base_url + "\n"
            "command = " + json.dumps(python_command) + "\n"
            "run(Cmd([\"bash\", \"-lc\", command]))\n"
        )
    return (
        "# UMN DASHBIRD · Python 3 runtime · private Tailscale GPU worker\n"
        "# Private API: " + base_url + "\n"
        "import base64\n"
        "_umn_bootstrap = base64.b64decode(" + json.dumps(encoded_bootstrap) + ")\n"
        "exec(compile(_umn_bootstrap, '<umn-gpu-bootstrap>', 'exec'))\n"
    )
