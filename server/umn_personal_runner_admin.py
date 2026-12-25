"""Admin-side lifecycle controls for ephemeral UMN Personal Runners."""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import secrets
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

import jwt
import requests

LOGGER = logging.getLogger("umn-personal-runners")
REPOSITORY = "Iustin-dev2014/Admin-Runners"
WORKFLOW_PATH = ".github/workflows/umn-personal-runner.yml"
WORKFLOW_API = f"https://api.github.com/repos/{REPOSITORY}/actions/workflows/umn-personal-runner.yml"
RUN_API = f"https://api.github.com/repos/{REPOSITORY}/actions/runs"
DEVICE_API = "https://api.tailscale.com/api/v2"
RUNNER_HOST_RE = re.compile(r"^umn-personal-runner-(\d+)(?:-avx512)?$")


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
    }


def github_app_token() -> str:
    """Mint a short-lived token limited to Actions operations in Admin-Runners."""
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    private_key = str(os.environ.get("UMN_GH_APP_PRIVATE_KEY", "")).replace("\\r\\n", "\n").replace("\\n", "\n").strip()
    if not app_id.isdigit() or len(private_key) < 64:
        raise RuntimeError("UMN GitHub App credentials are unavailable for Personal Runner lifecycle control.")
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": app_id}, private_key, algorithm="RS256")
    if isinstance(app_jwt, bytes):
        app_jwt = app_jwt.decode("ascii")
    headers = _github_headers(app_jwt)
    installation = requests.get(f"https://api.github.com/repos/{REPOSITORY}/installation", headers=headers, timeout=15)
    if installation.status_code != 200:
        raise RuntimeError(f"GitHub App installation lookup failed (HTTP {installation.status_code}).")
    response = requests.post(
        f"https://api.github.com/app/installations/{installation.json()['id']}/access_tokens",
        headers=headers,
        json={"repositories": ["Admin-Runners"], "permissions": {"actions": "write"}},
        timeout=15,
    )
    if response.status_code != 201 or not response.json().get("token"):
        raise RuntimeError(f"GitHub App could not mint the Admin-Runners Actions token (HTTP {response.status_code}).")
    return str(response.json()["token"])


def tailscale_peer_snapshot() -> dict[str, Any]:
    result = subprocess.run(
        ["tailscale", "status", "--json"], text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=True,
    )
    import json
    payload = json.loads(result.stdout)
    if not isinstance(payload, dict) or not isinstance(payload.get("Peer"), dict):
        raise RuntimeError("Tailscale returned an invalid peer inventory.")
    return payload


def personal_runner_peers(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Return only exact, tagged UMN Personal Runner devices with valid run IDs."""
    found: list[dict[str, Any]] = []
    peers = snapshot.get("Peer", {})
    if not isinstance(peers, dict):
        return found
    for peer in peers.values():
        if not isinstance(peer, dict) or "tag:umn-personal-runner" not in (peer.get("Tags") or []):
            continue
        hostname = str(peer.get("HostName") or "").split(".")[0]
        match = RUNNER_HOST_RE.fullmatch(hostname)
        if not match:
            continue
        addresses = [str(value) for value in (peer.get("TailscaleIPs") or [])]
        ip = next((value for value in addresses if value.startswith("100.")), "")
        if not ip:
            continue
        found.append({
            "run_id": match.group(1),
            "hostname": hostname,
            "ip": ip,
            "online": peer.get("Online") is True,
            "device_id": str(peer.get("ID") or ""),
            "last_seen": str(peer.get("LastSeen") or ""),
            "tags": list(peer.get("Tags") or []),
        })
    found.sort(key=lambda item: int(item["run_id"]), reverse=True)
    return found


def start_personal_runner(admin_ip: str | None = None) -> dict[str, str]:
    address = str(admin_ip or os.environ.get("UMN_ADMIN_TAILSCALE_IP", "")).strip()
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as exc:
        raise RuntimeError("Current Admin Tailscale IPv4 address is unavailable.") from exc
    if parsed.version != 4 or parsed not in ipaddress.ip_network("100.64.0.0/10"):
        raise RuntimeError("Current Admin Tailscale IPv4 address is outside the Tailscale CGNAT range.")
    request_id = secrets.token_hex(8)
    token = github_app_token()
    response = requests.post(
        WORKFLOW_API + "/dispatches",
        headers=_github_headers(token),
        json={"ref": "main", "inputs": {
            "request_id": request_id,
            "admin_tailscale_ip": address,
            "run_minutes": "340",
            "require_avx512": "false",
            "avx512_retries_remaining": "0",
        }},
        timeout=20,
    )
    if response.status_code != 204:
        raise RuntimeError(f"GitHub rejected the Personal Runner start request (HTTP {response.status_code}).")
    return {"request_id": request_id}


def _get_workflow_id(token: str) -> int:
    response = requests.get(WORKFLOW_API, headers=_github_headers(token), timeout=15)
    if response.status_code != 200:
        raise RuntimeError(f"Could not verify the official Personal Runner workflow (HTTP {response.status_code}).")
    payload = response.json()
    if payload.get("path") != WORKFLOW_PATH or not payload.get("id"):
        raise RuntimeError("GitHub workflow identity does not match the official Personal Runner workflow.")
    return int(payload["id"])


def stop_personal_runner(run_id: str, snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    if not re.fullmatch(r"\d{6,20}", str(run_id)):
        raise ValueError("Invalid Personal Runner workflow run ID.")
    token = github_app_token()
    workflow_id = _get_workflow_id(token)
    run_response = requests.get(f"{RUN_API}/{int(run_id)}", headers=_github_headers(token), timeout=15)
    if run_response.status_code != 200:
        raise RuntimeError(f"Could not verify Personal Runner workflow run {run_id} (HTTP {run_response.status_code}).")
    run = run_response.json()
    if int(run.get("workflow_id") or 0) != workflow_id:
        raise ValueError("The selected run does not belong to the official UMN Personal Runner workflow.")
    if run.get("status") == "completed":
        return {"run_id": str(run_id), "stop_signal_sent": False, "cancel_requested": False, "already_completed": True}
    peers = personal_runner_peers(snapshot if snapshot is not None else tailscale_peer_snapshot())
    peer = next((item for item in peers if item["run_id"] == str(run_id) and item["online"]), None)
    stop_signal_sent = False
    if peer:
        try:
            signal_result = subprocess.run(
                ["tailscale", "ssh", f"root@{peer['ip']}", "touch", "/run/umn-personal-runner.stop"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, check=False,
            )
            stop_signal_sent = signal_result.returncode == 0
            if not stop_signal_sent:
                LOGGER.warning("Graceful stop signal could not reach Personal Runner workflow %s.", run_id)
        except Exception:
            LOGGER.exception("Graceful stop signal failed for Personal Runner workflow %s.", run_id)
    response = requests.post(
        f"{RUN_API}/{int(run_id)}/cancel", headers=_github_headers(token), timeout=15,
    )
    if response.status_code not in (202, 409):
        raise RuntimeError(f"GitHub rejected the Personal Runner stop request (HTTP {response.status_code}).")
    return {"run_id": str(run_id), "stop_signal_sent": stop_signal_sent, "cancel_requested": response.status_code == 202, "already_completed": False}


def active_personal_runner_runs() -> list[dict[str, Any]]:
    """Return only active runs of the verified UMN Personal Runner workflow."""
    token = github_app_token()
    workflow_id = _get_workflow_id(token)
    found: list[dict[str, Any]] = []
    for page in range(1, 6):
        response = requests.get(
            RUN_API, headers=_github_headers(token),
            params={"per_page": 100, "page": page}, timeout=20,
        )
        if response.status_code != 200:
            raise RuntimeError(f"Personal Runner Actions inventory failed (HTTP {response.status_code}).")
        items = response.json().get("workflow_runs", [])
        for item in items:
            if int(item.get("workflow_id") or 0) != workflow_id:
                continue
            if str(item.get("status") or "").lower() not in {"queued", "in_progress", "waiting", "requested", "pending"}:
                continue
            found.append({
                "run_id": str(item.get("id") or ""),
                "status": str(item.get("status") or ""),
                "html_url": str(item.get("html_url") or ""),
                "created_at": str(item.get("created_at") or ""),
            })
        if len(items) < 100:
            break
    return found


def _parse_utc(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)
    except Exception:
        return None


def cleanup_stopped_personal_runner_devices() -> dict[str, int]:
    """Delete only offline, tagged runner devices whose exact workflow is confirmed completed."""
    api_key = str(os.environ.get("UMN_TS_USER_API_KEY", "")).strip()
    if not api_key:
        raise RuntimeError("UMN_TS_USER_API_KEY is unavailable; refusing Tailscale device cleanup.")
    token = github_app_token()
    workflow_id = _get_workflow_id(token)
    snapshot = tailscale_peer_snapshot()
    peers_by_hostname = {
        str(peer.get("HostName") or "").split(".")[0]: peer
        for peer in (snapshot.get("Peer") or {}).values() if isinstance(peer, dict)
    }
    inventory = requests.get(f"{DEVICE_API}/tailnet/-/devices", auth=(api_key, ""), timeout=20)
    if inventory.status_code != 200:
        raise RuntimeError(f"Tailscale device inventory failed (HTTP {inventory.status_code}); no devices were changed.")
    payload = inventory.json()
    devices = payload.get("devices", []) if isinstance(payload, dict) else []
    if not isinstance(devices, list):
        raise RuntimeError("Tailscale returned an invalid device inventory; no devices were changed.")
    deleted = kept = 0
    for device in devices:
        if not isinstance(device, dict):
            continue
        tags = {str(value) for value in (device.get("tags") or [])}
        hostname = str(device.get("hostname") or device.get("name") or "").split(".")[0]
        match = RUNNER_HOST_RE.fullmatch(hostname)
        if "tag:umn-personal-runner" not in tags or not match:
            continue
        run_id = match.group(1)
        peer = peers_by_hostname.get(hostname)
        if peer and peer.get("Online") is True:
            kept += 1
            continue
        last_seen = _parse_utc(device.get("lastSeen") or device.get("last_seen"))
        if last_seen is None or (datetime.now(timezone.utc) - last_seen).total_seconds() < 60:
            kept += 1
            continue
        run_response = requests.get(f"{RUN_API}/{int(run_id)}", headers=_github_headers(token), timeout=15)
        if run_response.status_code != 200:
            kept += 1
            continue
        run = run_response.json()
        if int(run.get("workflow_id") or 0) != workflow_id or run.get("status") != "completed":
            kept += 1
            continue
        device_id = str(device.get("id") or device.get("nodeId") or "")
        if not device_id:
            kept += 1
            continue
        removal = requests.delete(f"{DEVICE_API}/device/{device_id}", auth=(api_key, ""), timeout=20)
        if removal.status_code in (200, 204, 404):
            deleted += 1
            LOGGER.warning("Removed stopped ephemeral Personal Runner device %s (workflow run %s) from Tailscale.", hostname, run_id)
        else:
            LOGGER.error("Tailscale refused removal of stopped Personal Runner device %s (HTTP %s).", hostname, removal.status_code)
            kept += 1
    return {"deleted": deleted, "kept": kept}


def personal_runner_cleanup_worker() -> None:
    """Reconcile stopped ephemeral runner devices once per minute; failures fail closed."""
    while True:
        try:
            result = cleanup_stopped_personal_runner_devices()
            if result["deleted"]:
                LOGGER.info("Personal Runner Tailscale cleanup removed %s stale device(s); kept %s.", result["deleted"], result["kept"])
        except Exception:
            LOGGER.exception("Personal Runner Tailscale cleanup pass failed; no unverified device was removed.")
        time.sleep(60)
