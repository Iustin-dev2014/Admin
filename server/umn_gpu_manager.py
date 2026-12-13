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
_TUNNEL_PROCESS: subprocess.Popen | None = None
_INGRESS_SERVER = None
_INGRESS_THREAD: threading.Thread | None = None
_TUNNEL_URL = ""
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


def _stop_tunnel(mark_devices_offline: bool = False) -> None:
    global _TUNNEL_PROCESS, _INGRESS_SERVER, _INGRESS_THREAD, _TUNNEL_URL, _PAIRING
    proc = _TUNNEL_PROCESS
    _TUNNEL_PROCESS = None
    if proc is not None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    server = _INGRESS_SERVER
    _INGRESS_SERVER = None
    if server is not None:
        try:
            server.shutdown()
        except Exception:
            pass
    _INGRESS_THREAD = None
    _TUNNEL_URL = ""
    _PAIRING = {}
    if mark_devices_offline:
        changed = False
        for item in _STATE.get("devices", {}).values():
            if item.get("session_active"):
                item["session_active"] = False
                item["token_hash"] = ""
                changed = True
        if changed:
            _save("DASHBIRD GPU Manager: telemetry tunnel stopped")


def _start_tunnel(replace_id: str = "", provider: str = "colab") -> tuple[str, str]:
    global _TUNNEL_PROCESS, _INGRESS_SERVER, _INGRESS_THREAD, _TUNNEL_URL, _PAIRING
    binary = shutil.which("cloudflared")
    if not binary:
        raise RuntimeError("cloudflared is not installed on the Admin runner. Install the official Cloudflare cloudflared package and restart Admin.")
    with _LOCK:
        if _TUNNEL_PROCESS is not None and _TUNNEL_PROCESS.poll() is None and _TUNNEL_URL:
            code = secrets.token_hex(4).upper()
            _PAIRING.clear()
            _PAIRING.update({"code_hash": hashlib.sha256(code.encode()).hexdigest(), "expires_at": time.time() + _PAIR_TTL, "replace_id": replace_id, "provider": provider, "used": False, "attempts": 0})
            return _TUNNEL_URL, code
        _stop_tunnel(mark_devices_offline=True)
        code = secrets.token_hex(4).upper()
        _PAIRING.clear()
        _PAIRING.update({
            "code_hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires_at": time.time() + _PAIR_TTL,
            "replace_id": replace_id,
            "provider": provider,
            "used": False,
            "attempts": 0,
        })
        _INGRESS_SERVER = make_server("127.0.0.1", 0, _ingress_app(), threaded=True)
        port = _INGRESS_SERVER.server_port
        _INGRESS_THREAD = threading.Thread(target=_INGRESS_SERVER.serve_forever, daemon=True)
        _INGRESS_THREAD.start()
        output: queue.Queue[str] = queue.Queue()

        try:
            _TUNNEL_PROCESS = subprocess.Popen(
                [binary, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
        except Exception:
            _stop_tunnel()
            raise RuntimeError("Unable to start Cloudflare Quick Tunnel on the Admin runner.")

        def read_output():
            proc = _TUNNEL_PROCESS
            if proc and proc.stdout:
                for line in proc.stdout:
                    output.put(line.rstrip())

        threading.Thread(target=read_output, daemon=True).start()
        deadline = time.time() + 25
        url = ""
        while time.time() < deadline:
            if _TUNNEL_PROCESS.poll() is not None:
                break
            try:
                line = output.get(timeout=0.5)
            except queue.Empty:
                continue
            match = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", line, re.I)
            if match:
                url = match.group(0)
                break
        if not url:
            _stop_tunnel()
            raise RuntimeError("Cloudflare Quick Tunnel did not return a trycloudflare.com address within 25 seconds.")
        _TUNNEL_URL = url.rstrip("/")
        return _TUNNEL_URL, code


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

    @app.get("/dashboard/gpus/data")
    def dashboard_gpus_data():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        with _LOCK:
            devices = [_public_device(k, v) for k, v in _STATE.get("devices", {}).items()]
            devices.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return jsonify(ok=True, devices=devices, tunnel_active=bool(_TUNNEL_URL))

    @app.post("/dashboard/gpus/session/start")
    def dashboard_gpus_start():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        provider = str(payload.get("provider") or "").strip().lower()
        if provider not in {"colab", "kaggle"} or payload.get("environment") != "python3":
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
        try:
            url, code = _start_tunnel(replace_id, provider)
            with _LOCK:
                _PAIRING["account_id"] = owner_account
        except RuntimeError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        snippet = _colab_snippet(url, code, provider)
        return jsonify(ok=True, tunnel_url=url, pairing_code=code, code=snippet,
                       provider=provider, expires_in_seconds=_PAIR_TTL, inference_worker=True,
                       owner_only=True, public_colab_server=False)

    @app.post("/dashboard/gpus/session/stop")
    def dashboard_gpus_stop():
        if not dashboard_authenticated():
            return jsonify(ok=False, error="authentication_required"), 401
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            return jsonify(ok=False, error="csrf_validation_failed"), 403
        _stop_tunnel(mark_devices_offline=True)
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


def _colab_snippet(base_url: str, pairing_code: str, provider: str = "colab") -> str:
    """Embed the exact worker source in a provider-specific notebook cell; all calls remain outbound."""
    worker_path = (_ROOT / "scripts" / "umn-colab-t4-worker.py") if _ROOT else None
    if not worker_path or not worker_path.is_file():
        raise RuntimeError("The Colab T4 inference worker script is missing from this Admin release.")
    source = worker_path.read_bytes()
    encoded = base64.b64encode(source).decode("ascii")
    provider_name = "Kaggle" if provider == "kaggle" else "Google Colab"
    return f'''# UMN DASHBIRD · {provider_name} NVIDIA T4 inference worker
# Select GPU T4 x2 in Kaggle (when available), or a Tesla T4 GPU in Colab.
# This cell does not expose a public server: llama-server binds only to 127.0.0.1.
import base64

DASHBIRD_BASE_URL = {json.dumps(base_url)}
DASHBIRD_PAIRING_CODE = {json.dumps(pairing_code)}
_UMN_WORKER_SOURCE = base64.b64decode({json.dumps(encoded)})

_umn_namespace = {{"__name__": "umn_{provider}_gpu_worker"}}
exec(compile(_UMN_WORKER_SOURCE, "umn-colab-t4-worker.py", "exec"), _umn_namespace)
_umn_namespace["run_colab_worker"](DASHBIRD_BASE_URL, DASHBIRD_PAIRING_CODE)
'''
