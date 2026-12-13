#!/usr/bin/env python3
"""DASHBIRD GPU Manager: temporary Cloudflare Quick Tunnel + Colab telemetry only.

The public ingress is a separate, minimal Flask app. It never proxies the Admin
dashboard, accepts remote commands, or schedules GPU work.
"""
from __future__ import annotations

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
    for key, low, high in (
        ("gpu_count", 0, 16), ("memory_total_mb", 0, 2_000_000),
        ("memory_used_mb", 0, 2_000_000), ("utilization_gpu_percent", 0, 100),
        ("utilization_memory_percent", 0, 100), ("temperature_c", -20, 150),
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
    ingress.config["MAX_CONTENT_LENGTH"] = 16 * 1024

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
            if data.get("gpu_count", 0) < 1 or not data.get("gpu_name"):
                return jsonify(ok=False, error="no_gpu_detected_select_a_colab_gpu_runtime"), 422
            device_id = "gpu-" + secrets.token_hex(8)
            token = secrets.token_urlsafe(36)
            record = {
                **data, "provider": "Google Colab", "environment": "Python 3",
                "created_at": _utc(), "last_seen": _utc(),
                "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                "session_active": True,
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
                changed = True
        if changed:
            _save("DASHBIRD GPU Manager: telemetry tunnel stopped")


def _start_tunnel(replace_id: str = "") -> tuple[str, str]:
    global _TUNNEL_PROCESS, _INGRESS_SERVER, _INGRESS_THREAD, _TUNNEL_URL, _PAIRING
    binary = shutil.which("cloudflared")
    if not binary:
        raise RuntimeError("cloudflared is not installed on the Admin runner. Install the official Cloudflare cloudflared package and restart Admin.")
    with _LOCK:
        if _TUNNEL_PROCESS is not None and _TUNNEL_PROCESS.poll() is None and _TUNNEL_URL:
            code = secrets.token_hex(4).upper()
            _PAIRING.clear()
            _PAIRING.update({"code_hash": hashlib.sha256(code.encode()).hexdigest(), "expires_at": time.time() + _PAIR_TTL, "replace_id": replace_id, "used": False, "attempts": 0})
            return _TUNNEL_URL, code
        _stop_tunnel(mark_devices_offline=True)
        code = secrets.token_hex(4).upper()
        _PAIRING.clear()
        _PAIRING.update({
            "code_hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires_at": time.time() + _PAIR_TTL,
            "replace_id": replace_id,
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


def register_gpu_manager_routes(app, root: Path, dashboard_authenticated, dashboard_csrf_ok, persist_paths):
    global _ROOT, _PERSIST
    _ROOT = Path(root)
    _PERSIST = persist_paths
    with _LOCK:
        _load()
        for item in _STATE.get("devices", {}).values():
            item["session_active"] = False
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
        if payload.get("provider") != "colab" or payload.get("environment") != "python3":
            return jsonify(ok=False, error="unsupported_provider_or_environment"), 400
        replace_id = str(payload.get("replace_id") or "")
        if replace_id:
            with _LOCK:
                target = _STATE.get("devices", {}).get(replace_id)
                if not isinstance(target, dict) or _online(target):
                    return jsonify(ok=False, error="replacement_target_must_be_offline"), 409
        try:
            url, code = _start_tunnel(replace_id)
        except RuntimeError as exc:
            return jsonify(ok=False, error=str(exc)), 503
        snippet = _colab_snippet(url, code)
        return jsonify(ok=True, tunnel_url=url, pairing_code=code, code=snippet,
                       expires_in_seconds=_PAIR_TTL, telemetry_only=True)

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


def _colab_snippet(base_url: str, pairing_code: str) -> str:
    # No shell tunnel, SSH server, remote-control endpoint, or job-polling loop.
    return f'''# UMN DASHBIRD · Google Colab GPU telemetry (Python 3)
# This notebook only reports hardware telemetry while this cell is running.
# It does NOT expose SSH, accept commands, or execute remote jobs.
import json, platform, subprocess, time
import requests

DASHBIRD_GPU_TELEMETRY_URL = {json.dumps(base_url)}
DASHBIRD_GPU_PAIRING_CODE = {json.dumps(pairing_code)}
DASHBIRD_GPU_SESSION_TOKEN = None

def _cmd(args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=5).strip()
    except Exception:
        return ""

def _gpu_metrics():
    data = {{
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "runtime": "Google Colab",
        "gpu_count": 0, "gpu_name": "", "gpu_uuid": "",
        "driver_version": "", "cuda_version": "",
        "memory_total_mb": 0, "memory_used_mb": 0,
        "utilization_gpu_percent": 0, "utilization_memory_percent": 0,
        "temperature_c": 0, "compute_capability": "", "torch_version": ""
    }}
    try:
        import torch
        data["torch_version"] = str(torch.__version__)
        data["cuda_version"] = str(torch.version.cuda or "")
        if torch.cuda.is_available():
            data["gpu_count"] = torch.cuda.device_count()
            data["gpu_name"] = torch.cuda.get_device_name(0)
            try:
                data["compute_capability"] = ".".join(map(str, torch.cuda.get_device_capability(0)))
            except Exception:
                pass
    except Exception:
        pass
    query = _cmd(["nvidia-smi", "--query-gpu=name,uuid,driver_version,memory.total,memory.used,utilization.gpu,utilization.memory,temperature.gpu", "--format=csv,noheader,nounits"])
    if query:
        first = query.splitlines()[0].split(",")
        if len(first) >= 8:
            data.update({{
                "gpu_name": first[0].strip(), "gpu_uuid": first[1].strip(),
                "driver_version": first[2].strip()
            }})
            try:
                data["memory_total_mb"] = int(float(first[3].strip()))
                data["memory_used_mb"] = int(float(first[4].strip()))
                data["utilization_gpu_percent"] = float(first[5].strip())
                data["utilization_memory_percent"] = float(first[6].strip())
                data["temperature_c"] = float(first[7].strip())
                data["gpu_count"] = max(1, data["gpu_count"])
            except Exception:
                pass
    return data

_pair = requests.post(
    DASHBIRD_GPU_TELEMETRY_URL + "/pair",
    json={{"pairing_code": DASHBIRD_GPU_PAIRING_CODE, "metrics": _gpu_metrics()}},
    timeout=15
)
_pair.raise_for_status()
DASHBIRD_GPU_SESSION_TOKEN = _pair.json()["session_token"]
print("GPU associated with DASHBIRD. Device:", _pair.json()["device_id"])
print("Telemetry-only session active. Stop this cell to end reporting.")

try:
    while True:
        try:
            _response = requests.post(
                DASHBIRD_GPU_TELEMETRY_URL + "/heartbeat",
                headers={{"Authorization": "Bearer " + DASHBIRD_GPU_SESSION_TOKEN}},
                json={{"metrics": _gpu_metrics()}},
                timeout=15
            )
            if _response.status_code == 401:
                raise RuntimeError("DASHBIRD session was revoked.")
            _response.raise_for_status()
            _m = _response.json()
            print("GPU telemetry updated:", time.strftime("%H:%M:%S"), "|", _gpu_metrics().get("gpu_name") or "No NVIDIA GPU detected")
        except KeyboardInterrupt:
            raise
        except Exception as _exc:
            print("Telemetry connection lost:", str(_exc)[:180])
            break
        time.sleep(20)
except KeyboardInterrupt:
    print("Colab cell interruption received; notifying DASHBIRD…")
finally:
    try:
        _shutdown = requests.post(
            DASHBIRD_GPU_TELEMETRY_URL + "/stop",
            headers={{"Authorization": "Bearer " + DASHBIRD_GPU_SESSION_TOKEN}},
            json={{"reason": "cell_interrupted"}}, timeout=6
        )
        if _shutdown.ok and _shutdown.json().get("stopped") is True:
            print("DASHBIRD shutdown confirmed:", _shutdown.json().get("device_id"))
        else:
            print("DASHBIRD shutdown was not confirmed:", _shutdown.status_code)
    except Exception as _shutdown_error:
        print("DASHBIRD could not confirm shutdown; heartbeat timeout will mark the GPU offline:", str(_shutdown_error)[:160])
    print("Telemetry reporting stopped.")
'''
