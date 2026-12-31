"""Admin-side lifecycle controls for ephemeral UMN Personal Runners."""
from __future__ import annotations

import base64
import io
import ipaddress
import importlib.util
import json
import logging
import os
import threading
import re
import secrets
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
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
RUNNER_LIFECYCLE_PATH = Path(os.environ.get("UMN_PERSONAL_RUNNER_LIFECYCLE_PATH", str(Path(__file__).resolve().parents[1] / "database" / "personal-runner-lifecycle.json")))
_RUNNER_LIFECYCLE_LOCK = threading.RLock()
RUNNER_OFFLINE_GRACE_SECONDS = 15
RUNNER_DELETING_DISPLAY_SECONDS = 8
RUNNER_DELETED_DISPLAY_SECONDS = 10


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
    }


def github_app_token(repository: str = REPOSITORY, permissions: dict[str, str] | None = None) -> str:
    """Mint a short-lived GitHub App token scoped to one approved repository."""
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    private_key = str(os.environ.get("UMN_GH_APP_PRIVATE_KEY", "")).replace("\\r\\n", "\n").replace("\\n", "\n").strip()
    if not app_id.isdigit() or len(private_key) < 64:
        raise RuntimeError("UMN GitHub App credentials are unavailable for Personal Runner lifecycle control.")
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": app_id}, private_key, algorithm="RS256")
    if isinstance(app_jwt, bytes):
        app_jwt = app_jwt.decode("ascii")
    headers = _github_headers(app_jwt)
    installation = requests.get(f"https://api.github.com/repos/{repository}/installation", headers=headers, timeout=15)
    if installation.status_code != 200:
        raise RuntimeError(f"GitHub App installation lookup failed (HTTP {installation.status_code}).")
    response = requests.post(
        f"https://api.github.com/app/installations/{installation.json()['id']}/access_tokens",
        headers=headers,
        json={"repositories": [repository.split("/", 1)[1]], "permissions": permissions or {"actions": "write", "contents": "write"}},
        timeout=15,
    )
    token_data = response.json() if response.content else {}
    if response.status_code != 201 or not token_data.get("token"):
        detail = str(token_data.get("message") or response.text or "").strip()[:500]
        raise RuntimeError(
            f"GitHub App could not mint the repository token (HTTP {response.status_code})."
            + ((" GitHub: " + detail) if detail else "")
        )
    granted = token_data.get("permissions") or {}
    missing = []
    for permission, required in (permissions or {"actions": "write", "contents": "write"}).items():
        actual = str(granted.get(permission) or "").lower()
        sufficient = actual == "write" or (required == "read" and actual == "read")
        if not sufficient:
            missing.append(permission + "=" + required + " (granted " + (actual or "none") + ")")
    if missing:
        raise RuntimeError("GitHub App installation token lacks required permission(s): " + ", ".join(missing)
                           + ". Reauthorize the App installation with these repository permissions.")
    return str(token_data["token"])



RUNNER_REGISTRY_PATH = ".umn/personal-runner-repositories.json"
RUNNER_IDENTITY_PATH = ".umn/personal-runner.json"
RUNNER_MANAGED_MARKER = "UMN_DASHBIRD_MANAGED_PERSONAL_RUNNER"
PC_WORKFLOW_PATH = ".github/workflows/umn-pc-runner.yml"
PC_IDENTITY_PATH = ".umn/personal-pc.json"
PC_MANAGED_MARKER = "UMN_DASHBIRD_MANAGED_PERSONAL_PC"
PC_SOURCE_REPOSITORY = "Iustin-dev2014/Admin"
_REPOSITORY_CONFIG_LOCK = threading.RLock()


def _app_jwt() -> str:
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    private_key = str(os.environ.get("UMN_GH_APP_PRIVATE_KEY", "")).replace("\\r\\n", "\n").replace("\\n", "\n").strip()
    if not app_id.isdigit() or len(private_key) < 64:
        raise RuntimeError("UMN GitHub App credentials are unavailable for repository discovery.")
    now = int(time.time())
    token = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": app_id}, private_key, algorithm="RS256")
    return token.decode("ascii") if isinstance(token, bytes) else str(token)


def _installed_repositories() -> list[dict[str, Any]]:
    headers = _github_headers(_app_jwt())
    installations = requests.get("https://api.github.com/app/installations", headers=headers, params={"per_page": 100}, timeout=20)
    if installations.status_code != 200:
        raise RuntimeError(f"GitHub App installation scan failed (HTTP {installations.status_code}).")
    found: dict[str, dict[str, Any]] = {}
    for installation in installations.json():
        iid = int(installation.get("id") or 0)
        if not iid:
            continue
        token_response = requests.post(f"https://api.github.com/app/installations/{iid}/access_tokens", headers=headers, json={}, timeout=20)
        if token_response.status_code != 201:
            raise RuntimeError(f"Could not authorize repository scan for installation {iid} (HTTP {token_response.status_code}).")
        token = str(token_response.json().get("token") or "")
        for page in range(1, 11):
            response = requests.get("https://api.github.com/installation/repositories", headers=_github_headers(token), params={"per_page": 100, "page": page}, timeout=20)
            if response.status_code != 200:
                raise RuntimeError(f"Installed repository scan failed (HTTP {response.status_code}).")
            items = response.json().get("repositories", [])
            for item in items:
                name = str(item.get("full_name") or "")
                if name:
                    found[name.lower()] = {"repository": name, "default_branch": str(item.get("default_branch") or "main"),
                                           "private": bool(item.get("private")), "html_url": str(item.get("html_url") or "")}
            if len(items) < 100:
                break
    return sorted(found.values(), key=lambda item: item["repository"].lower())


def _read_repo_file(repository: str, path: str, token: str, branch: str = "main") -> tuple[str | None, str | None]:
    response = requests.get(f"https://api.github.com/repos/{repository}/contents/{path}", headers=_github_headers(token), params={"ref": branch}, timeout=20)
    if response.status_code == 404:
        return None, None
    if response.status_code != 200:
        raise RuntimeError(f"Could not inspect {repository}/{path} (HTTP {response.status_code}).")
    item = response.json()
    content = base64.b64decode("".join(str(item.get("content") or "").split())).decode("utf-8")
    return content, str(item.get("sha") or "")


def _write_repo_file(repository: str, path: str, content: str, token: str, branch: str, message: str) -> None:
    _, sha = _read_repo_file(repository, path, token, branch)
    payload: dict[str, Any] = {"message": message, "content": base64.b64encode(content.encode("utf-8")).decode("ascii"), "branch": branch}
    if sha:
        payload["sha"] = sha
    response = requests.put(f"https://api.github.com/repos/{repository}/contents/{path}", headers=_github_headers(token), json=payload, timeout=30)
    if response.status_code not in (200, 201):
        try:
            error_payload = response.json()
            detail = str(error_payload.get("message") or "")
            errors = error_payload.get("errors") or []
            if errors:
                detail += " · " + json.dumps(errors, ensure_ascii=False, sort_keys=True)[:350]
        except Exception:
            detail = str(response.text or "")
        raise RuntimeError(
            f"Could not write {repository}/{path} (HTTP {response.status_code})"
            + ((": " + detail[:650]) if detail else ".")
        )
    saved_content, _ = _read_repo_file(repository, path, token, branch)
    if saved_content != content:
        raise RuntimeError(
            f"GitHub accepted the write for {repository}/{path}, but read-back verification did not match."
        )


def _runner_repo_registry() -> dict[str, Any]:
    token = github_app_token(REPOSITORY, {"contents": "read"})
    content, _ = _read_repo_file(REPOSITORY, RUNNER_REGISTRY_PATH, token)
    if not content:
        return {"schema_version": 1, "repositories": {REPOSITORY.lower(): {"repository": REPOSITORY, "name": "Primary Personal Runner", "managed": True}}}
    payload = json.loads(content)
    if not isinstance(payload, dict) or not isinstance(payload.get("repositories"), dict):
        raise RuntimeError("Personal Runner repository registry has an invalid schema.")
    payload["repositories"].setdefault(REPOSITORY.lower(), {"repository": REPOSITORY, "name": "Primary Personal Runner", "managed": True})
    return payload


def _save_runner_repo_registry(registry: dict[str, Any]) -> None:
    token = github_app_token(REPOSITORY, {"contents": "write"})
    _write_repo_file(REPOSITORY, RUNNER_REGISTRY_PATH, json.dumps(registry, ensure_ascii=False, indent=2), token, "main",
                     "Update DASHBIRD Personal Runner repository registry")


def list_personal_runner_repositories() -> dict[str, Any]:
    installed = _installed_repositories()
    configured = _runner_repo_registry().get("repositories") or {}
    result = []
    for item in installed:
        repository = item["repository"]
        token = github_app_token(repository, {"contents": "read"})
        workflow, _ = _read_repo_file(repository, WORKFLOW_PATH, token, item["default_branch"])
        identity, _ = _read_repo_file(repository, RUNNER_IDENTITY_PATH, token, item["default_branch"])
        try:
            identity_data = json.loads(identity) if identity else {}
        except ValueError:
            identity_data = {}
        registered = configured.get(repository.lower()) or {}
        result.append({**item, "name": str(registered.get("name") or identity_data.get("name") or repository.split("/", 1)[1]),
                       "configured": bool(registered.get("managed") or identity_data.get("managed_by") == RUNNER_MANAGED_MARKER),
                       "workflow_present": workflow is not None, "workflow_managed": bool(workflow and RUNNER_MANAGED_MARKER in workflow),
                       "identity_present": identity is not None})
    return {"ok": True, "repositories": result, "configured_count": sum(bool(item["configured"]) for item in result)}


def configure_personal_runner_repository(repository: str, display_name: str, consent: bool = False) -> dict[str, Any]:
    repository = str(repository or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", repository):
        raise ValueError("Choose exactly one valid owner/repository.")
    if not consent:
        raise ValueError("Explicit confirmation is required before writing repository files.")
    display_name = str(display_name or repository.split("/", 1)[1]).strip()[:80]
    if not display_name:
        raise ValueError("Give this Personal Runner repository a display name.")
    with _REPOSITORY_CONFIG_LOCK:
        selected = next((item for item in _installed_repositories() if item["repository"].lower() == repository.lower()), None)
        if not selected:
            raise ValueError("The GitHub App is not installed on this repository. Install/authorize the bot first.")
        source_token = github_app_token(REPOSITORY, {"contents": "read"})
        workflow, _ = _read_repo_file(REPOSITORY, WORKFLOW_PATH, source_token, "main")
        if not workflow or "workflow_dispatch:" not in workflow or "runner-public-key-" not in workflow:
            raise RuntimeError("The canonical Admin-Runners workflow template failed identity validation.")
        marker = "# " + RUNNER_MANAGED_MARKER + "\\n"
        if not workflow.startswith(marker):
            workflow = marker + workflow
        pc_source_token = github_app_token(PC_SOURCE_REPOSITORY, {"contents": "read"})
        pc_workflow, _ = _read_repo_file(PC_SOURCE_REPOSITORY, PC_WORKFLOW_PATH, pc_source_token, "main")
        if not pc_workflow or "workflow_dispatch:" not in pc_workflow or "runs-on: windows-latest" not in pc_workflow or "tailscale" not in pc_workflow.lower() or "cloudflared" in pc_workflow.lower():
            raise RuntimeError("The canonical Windows PC workflow template failed validation.")
        pc_marker = "# " + PC_MANAGED_MARKER + "\\n"
        if not pc_workflow.startswith(pc_marker):
            pc_workflow = pc_marker + pc_workflow
        target_token = github_app_token(repository, {"contents": "write", "actions": "write", "workflows": "write"})
        existing_workflow, _ = _read_repo_file(repository, WORKFLOW_PATH, target_token, selected["default_branch"])
        if existing_workflow and RUNNER_MANAGED_MARKER not in existing_workflow and repository.lower() != REPOSITORY.lower():
            raise ValueError("This repository already has a workflow at the UMN Personal Runner path that is not marked as DASHBIRD-managed. Rename or review it before continuing.")
        existing_pc_workflow, _ = _read_repo_file(repository, PC_WORKFLOW_PATH, target_token, selected["default_branch"])
        if existing_pc_workflow and PC_MANAGED_MARKER not in existing_pc_workflow and repository.lower() != PC_SOURCE_REPOSITORY.lower():
            raise ValueError("This repository already has an unmanaged workflow at the UMN PC workflow path. Rename or review it before continuing.")
        identity = {"schema_version": 1, "managed_by": RUNNER_MANAGED_MARKER, "repository": repository, "name": display_name,
                    "workflow_path": WORKFLOW_PATH, "pc_workflow_path": PC_WORKFLOW_PATH,
                    "created_at": datetime.now(timezone.utc).isoformat()}
        pc_identity = {"schema_version": 1, "managed_by": PC_MANAGED_MARKER, "repository": repository,
                       "name": display_name, "workflow_path": PC_WORKFLOW_PATH,
                       "created_at": datetime.now(timezone.utc).isoformat()}
        if repository.lower() != REPOSITORY.lower():
            _write_repo_file(repository, WORKFLOW_PATH, workflow, target_token, selected["default_branch"], "Configure UMN Personal Runner workflow")
        if repository.lower() != PC_SOURCE_REPOSITORY.lower():
            _write_repo_file(repository, PC_WORKFLOW_PATH, pc_workflow, target_token, selected["default_branch"], "Configure UMN Windows PC workflow")
        _write_repo_file(repository, RUNNER_IDENTITY_PATH, json.dumps(identity, ensure_ascii=False, indent=2), target_token,
                         selected["default_branch"], "Add UMN Personal Runner repository identity")
        _write_repo_file(repository, PC_IDENTITY_PATH, json.dumps(pc_identity, ensure_ascii=False, indent=2), target_token,
                         selected["default_branch"], "Add UMN Windows PC repository identity")
        registry = _runner_repo_registry()
        registry.setdefault("repositories", {})[repository.lower()] = {"repository": repository, "name": display_name,
                                                                       "managed": True, "workflow_path": WORKFLOW_PATH, "pc_workflow_path": PC_WORKFLOW_PATH,
                                                                       "default_branch": selected["default_branch"]}
        _save_runner_repo_registry(registry)
    return {"ok": True, "repository": repository, "name": display_name, "workflow_path": WORKFLOW_PATH,
            "message": "Workflow and identity files configured successfully."}


def remove_personal_runner_repository(repository: str, delete_repository: bool = False) -> dict[str, Any]:
    repository = str(repository or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", repository):
        raise ValueError("Invalid Personal Runner repository identity.")
    if repository.lower() in {REPOSITORY.lower(), PC_SOURCE_REPOSITORY.lower()}:
        raise ValueError("A canonical UMN runner source repository is protected.")
    with _REPOSITORY_CONFIG_LOCK:
        if delete_repository:
            try:
                token = github_app_token(repository, {"administration": "write"})
                deleted = requests.delete(f"https://api.github.com/repos/{repository}", headers=_github_headers(token), timeout=25)
                if deleted.status_code == 204:
                    registry = _runner_repo_registry()
                    registry.get("repositories", {}).pop(repository.lower(), None)
                    _save_runner_repo_registry(registry)
                    return {"ok": True, "deleted_repository": True, "cleaned_files": 0}
            except Exception:
                LOGGER.info("Repository deletion is not permitted for %s; falling back to managed-file cleanup.", repository, exc_info=True)
        token = github_app_token(repository, {"contents": "write"})
        branch = _runner_repository_branch(repository)
        identity_text, _ = _read_repo_file(repository, RUNNER_IDENTITY_PATH, token, branch)
        if not identity_text:
            raise ValueError("No UMN identity file exists; refusing to remove unrelated repository files.")
        identity = json.loads(identity_text)
        if identity.get("managed_by") != RUNNER_MANAGED_MARKER:
            raise ValueError("Repository identity is not managed by DASHBIRD.")
        pc_identity_text, _ = _read_repo_file(repository, PC_IDENTITY_PATH, token, branch)
        pc_managed = False
        if pc_identity_text:
            try:
                pc_identity = json.loads(pc_identity_text)
                pc_managed = pc_identity.get("managed_by") == PC_MANAGED_MARKER
            except (TypeError, ValueError):
                pc_managed = False
        managed_paths = [WORKFLOW_PATH, RUNNER_IDENTITY_PATH]
        if pc_managed:
            managed_paths.extend((PC_WORKFLOW_PATH, PC_IDENTITY_PATH))
        removed = 0
        for path in managed_paths:
            _, sha = _read_repo_file(repository, path, token, branch)
            if not sha:
                continue
            response = requests.delete(f"https://api.github.com/repos/{repository}/contents/{path}", headers=_github_headers(token),
                                       json={"message": "Remove DASHBIRD-managed Personal Runner configuration", "sha": sha, "branch": branch}, timeout=25)
            if response.status_code not in (200, 201):
                raise RuntimeError(f"Could not clean {repository}/{path} (HTTP {response.status_code}).")
            removed += 1
        registry = _runner_repo_registry()
        registry.get("repositories", {}).pop(repository.lower(), None)
        _save_runner_repo_registry(registry)
    return {"ok": True, "deleted_repository": False, "cleaned_files": removed}


def configured_personal_runner_repositories() -> list[str]:
    try:
        registry = _runner_repo_registry()
    except Exception:
        LOGGER.warning("Could not read the Personal Runner repository registry; retaining the primary repository.", exc_info=True)
        return [REPOSITORY]
    values = [str(item.get("repository") or key) for key, item in (registry.get("repositories") or {}).items()
              if isinstance(item, dict) and item.get("managed", True)]
    if REPOSITORY not in values:
        values.insert(0, REPOSITORY)
    return sorted(set(values), key=lambda value: (value.lower() != REPOSITORY.lower(), value.lower()))


def _runner_repository_branch(repository: str) -> str:
    if repository.lower() == REPOSITORY.lower():
        return "main"
    try:
        item = (_runner_repo_registry().get("repositories") or {}).get(repository.lower()) or {}
        branch = str(item.get("default_branch") or "main")
        return branch if re.fullmatch(r"[A-Za-z0-9._/-]{1,120}", branch) and ".." not in branch else "main"
    except Exception:
        return "main"


def find_personal_runner_repository(run_id: str) -> str:
    if not re.fullmatch(r"\d{6,20}", str(run_id)):
        raise ValueError("Invalid Personal Runner workflow run ID.")
    for repository in configured_personal_runner_repositories():
        try:
            token = github_app_token(repository, {"actions": "read"})
            response = requests.get(f"https://api.github.com/repos/{repository}/actions/runs/{int(run_id)}",
                                    headers=_github_headers(token), timeout=15)
            if response.status_code == 200 and response.json().get("path") == WORKFLOW_PATH:
                return repository
        except Exception:
            LOGGER.debug("Could not locate Personal Runner run %s in %s.", run_id, repository, exc_info=True)
    raise ValueError("Workflow run does not belong to a configured Personal Runner repository.")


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
        if not isinstance(peer, dict) or "tag:umn-instance" not in (peer.get("Tags") or []):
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


def _publish_one_use_runner_key(token: str, request_id: str, repository: str = REPOSITORY) -> None:
    """Wait for the runner's ephemeral public key and publish an encrypted, run-bound Tailscale key."""
    headers = _github_headers(token)
    run_api = f"https://api.github.com/repos/{repository}/actions/runs"
    expected_workflow_id = _get_workflow_id(token, repository)
    deadline = time.monotonic() + 240
    selected_run: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        response = requests.get(run_api, headers=headers, params={"per_page": 50}, timeout=20)
        if response.status_code != 200:
            raise RuntimeError(f"Could not inspect Personal Runner runs for key delivery (HTTP {response.status_code}).")
        matches = [
            item for item in response.json().get("workflow_runs", [])
            if int(item.get("workflow_id") or 0) == expected_workflow_id
            and request_id in str(item.get("display_title") or item.get("name") or "")
            and str(item.get("status") or "").lower() in {"queued", "in_progress", "waiting", "requested", "pending"}
        ]
        if matches:
            selected_run = max(matches, key=lambda item: str(item.get("created_at") or ""))
            run_id = int(selected_run.get("id") or 0)
            artifacts = requests.get(f"{run_api}/{run_id}/artifacts", headers=headers, params={"per_page": 100}, timeout=20)
            if artifacts.status_code != 200:
                raise RuntimeError(f"Could not inspect Personal Runner public-key artifact (HTTP {artifacts.status_code}).")
            expected = "runner-public-key-" + request_id
            artifact = next((item for item in artifacts.json().get("artifacts", [])
                             if item.get("name") == expected and not item.get("expired")), None)
            if artifact:
                archive = requests.get(
                    f"https://api.github.com/repos/{repository}/actions/artifacts/{int(artifact['id'])}/zip",
                    headers=headers, timeout=30,
                )
                if archive.status_code != 200:
                    raise RuntimeError(f"Could not download Personal Runner public-key artifact (HTTP {archive.status_code}).")
                try:
                    with zipfile.ZipFile(io.BytesIO(archive.content)) as bundle:
                        names = [name for name in bundle.namelist() if name.endswith("runner-public-key.json")]
                        if len(names) != 1:
                            raise ValueError("Expected exactly one runner-public-key.json.")
                        public_data = json.loads(bundle.read(names[0]).decode("utf-8"))
                except Exception as exc:
                    raise RuntimeError("Personal Runner public-key artifact is invalid.") from exc
                if public_data.get("request_id") != request_id or int(public_data.get("workflow_run_id") or 0) != run_id:
                    raise RuntimeError("Personal Runner public key does not match the selected workflow run.")
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import padding
                try:
                    from .umn_tailscale_auth import make_tailscale_authkey
                except (ImportError, ValueError):
                    try:
                        from umn_tailscale_auth import make_tailscale_authkey
                    except ImportError:
                        auth_module_path = os.path.join(os.path.dirname(__file__), "umn_tailscale_auth.py")
                        auth_spec = importlib.util.spec_from_file_location("_umn_tailscale_auth_runtime", auth_module_path)
                        if auth_spec is None or auth_spec.loader is None:
                            raise RuntimeError("Admin Tailscale auth-key issuer could not be located beside the runner controller.")
                        auth_module = importlib.util.module_from_spec(auth_spec)
                        auth_spec.loader.exec_module(auth_module)
                        make_tailscale_authkey = auth_module.make_tailscale_authkey
                public_key = serialization.load_pem_public_key(str(public_data.get("public_key_pem") or "").encode("ascii"))
                auth_key = make_tailscale_authkey("Personal Runner", target_tag="tag:umn-instance")
                ciphertext = public_key.encrypt(
                    auth_key.encode("ascii"),
                    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
                auth_key = ""
                branch = "umn-runner-auth-" + request_id
                branch_ref = _runner_repository_branch(repository)
                main_ref = requests.get(f"https://api.github.com/repos/{repository}/git/ref/heads/" + branch_ref, headers=headers, timeout=20)
                if main_ref.status_code != 200:
                    raise RuntimeError(f"Could not read Admin-Runners main ref (HTTP {main_ref.status_code}).")
                created = requests.post(
                    f"https://api.github.com/repos/{repository}/git/refs",
                    headers=headers,
                    json={"ref": "refs/heads/" + branch, "sha": main_ref.json()["object"]["sha"]},
                    timeout=20,
                )
                if created.status_code != 201:
                    raise RuntimeError(f"Could not create one-use runner key branch (HTTP {created.status_code}).")
                payload = {"request_id": request_id, "workflow_run_id": run_id, "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii")}
                published = requests.put(
                    f"https://api.github.com/repos/{repository}/contents/umn-runner-auth/" + request_id + ".json",
                    headers=headers,
                    json={"message": "Publish encrypted one-use Personal Runner enrollment response",
                          "content": base64.b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode(),
                          "branch": branch},
                    timeout=20,
                )
                if published.status_code not in (200, 201):
                    requests.delete(f"https://api.github.com/repos/{repository}/git/refs/heads/" + branch, headers=headers, timeout=15)
                    raise RuntimeError(f"Could not publish encrypted one-use runner key (HTTP {published.status_code}).")
                # Remove the temporary delivery branch as soon as the exact runner is online.
                online_deadline = time.monotonic() + 150
                while time.monotonic() < online_deadline:
                    try:
                        peers = personal_runner_peers(tailscale_peer_snapshot())
                        if any(peer["run_id"] == str(run_id) and peer["online"] for peer in peers):
                            requests.delete(f"https://api.github.com/repos/{repository}/git/refs/heads/" + branch, headers=headers, timeout=15)
                            LOGGER.info("One-use Tailscale key delivered; Personal Runner %s is online.", run_id)
                            return
                    except Exception:
                        LOGGER.debug("Waiting for Personal Runner Tailscale registration.", exc_info=True)
                    time.sleep(4)
                requests.delete(f"https://api.github.com/repos/{repository}/git/refs/heads/" + branch, headers=headers, timeout=15)
                raise TimeoutError("Personal Runner received its encrypted key but did not appear online within 150 seconds.")
        time.sleep(4)
    raise TimeoutError("Personal Runner did not publish its run-bound public-key artifact within four minutes.")


def _schedule_runner_key_delivery(token: str, request_id: str, repository: str = REPOSITORY) -> None:
    def worker() -> None:
        try:
            _publish_one_use_runner_key(token, request_id, repository)
        except Exception:
            LOGGER.exception("Secure one-use key delivery failed for Personal Runner request %s.", request_id)
    threading.Thread(target=worker, name="umn-runner-key-" + request_id, daemon=True).start()


def start_personal_runner(
    admin_ip: str | None = None,
    require_avx512: bool = False,
    avx512_retries_remaining: int = 0,
    require_amx: bool = False,
    repository: str = REPOSITORY,
) -> dict[str, str]:
    address = str(admin_ip or os.environ.get("UMN_ADMIN_TAILSCALE_IP", "")).strip()
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as exc:
        raise RuntimeError("Current Admin Tailscale IPv4 address is unavailable.") from exc
    if parsed.version != 4 or parsed not in ipaddress.ip_network("100.64.0.0/10"):
        raise RuntimeError("Current Admin Tailscale IPv4 address is outside the Tailscale CGNAT range.")
    if not isinstance(require_avx512, bool) or not isinstance(require_amx, bool):
        raise ValueError("CPU admission options must be boolean.")
    retries = int(avx512_retries_remaining)
    if retries < 0 or retries > 10:
        raise ValueError("AVX-512 replacement budget must be between 0 and 10.")
    repository = str(repository or REPOSITORY).strip()
    if repository.lower() != REPOSITORY.lower() and repository not in configured_personal_runner_repositories():
        raise ValueError("Selected repository is not configured for UMN Personal Runners.")
    request_id = secrets.token_hex(8)
    token = github_app_token(repository)
    workflow_api = f"https://api.github.com/repos/{repository}/actions/workflows/umn-personal-runner.yml"
    workflow_ref = _runner_repository_branch(repository)
    response = requests.post(
        workflow_api + "/dispatches",
        headers=_github_headers(token),
        json={"ref": workflow_ref, "inputs": {
            "request_id": request_id,
            "admin_tailscale_ip": address,
            "run_minutes": "340",
            "require_avx512": "true" if require_avx512 else "false",
            "avx512_retries_remaining": str(retries),
            "require_amx": "true" if require_amx else "false",
        }},
        timeout=20,
    )
    if response.status_code != 204:
        raise RuntimeError(f"GitHub rejected the Personal Runner start request (HTTP {response.status_code}).")
    _schedule_runner_key_delivery(token, request_id, repository)
    return {"request_id": request_id, "repository": repository, "key_delivery": "pending", "require_avx512": str(require_avx512).lower(),
            "require_amx": str(require_amx).lower(), "avx512_retries_remaining": str(retries)}


def _get_workflow_id(token: str, repository: str = REPOSITORY) -> int:
    workflow_api = f"https://api.github.com/repos/{repository}/actions/workflows/umn-personal-runner.yml"
    response = requests.get(workflow_api, headers=_github_headers(token), timeout=15)
    if response.status_code != 200:
        raise RuntimeError(f"Could not verify the official Personal Runner workflow (HTTP {response.status_code}).")
    payload = response.json()
    if payload.get("path") != WORKFLOW_PATH or not payload.get("id"):
        raise RuntimeError("GitHub workflow identity does not match the official Personal Runner workflow.")
    return int(payload["id"])


def stop_personal_runner(run_id: str, snapshot: dict[str, Any] | None = None, repository: str = REPOSITORY) -> dict[str, Any]:
    if not re.fullmatch(r"\d{6,20}", str(run_id)):
        raise ValueError("Invalid Personal Runner workflow run ID.")
    token = github_app_token(repository)
    workflow_id = _get_workflow_id(token, repository)
    run_api = f"https://api.github.com/repos/{repository}/actions/runs"
    run_response = requests.get(f"{run_api}/{int(run_id)}", headers=_github_headers(token), timeout=15)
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
        f"{run_api}/{int(run_id)}/cancel", headers=_github_headers(token), timeout=15,
    )
    if response.status_code not in (202, 409):
        raise RuntimeError(f"GitHub rejected the Personal Runner stop request (HTTP {response.status_code}).")
    return {"run_id": str(run_id), "stop_signal_sent": stop_signal_sent, "cancel_requested": response.status_code == 202, "already_completed": False}


def active_personal_runner_runs() -> list[dict[str, Any]]:
    """Return active runs across all registered UMN Personal Runner repositories."""
    found: list[dict[str, Any]] = []
    errors = []
    for repository in configured_personal_runner_repositories():
        try:
            token = github_app_token(repository, {"actions": "read"})
            workflow_id = _get_workflow_id(token, repository)
            run_api = f"https://api.github.com/repos/{repository}/actions/runs"
            for page in range(1, 6):
                response = requests.get(run_api, headers=_github_headers(token),
                                        params={"per_page": 100, "page": page}, timeout=20)
                if response.status_code != 200:
                    raise RuntimeError(f"Actions inventory failed (HTTP {response.status_code}).")
                items = response.json().get("workflow_runs", [])
                for item in items:
                    if int(item.get("workflow_id") or 0) != workflow_id:
                        continue
                    if str(item.get("status") or "").lower() not in {"queued", "in_progress", "waiting", "requested", "pending"}:
                        continue
                    found.append({"run_id": str(item.get("id") or ""), "repository": repository,
                                  "status": str(item.get("status") or ""), "html_url": str(item.get("html_url") or ""),
                                  "created_at": str(item.get("created_at") or "")})
                if len(items) < 100:
                    break
        except Exception as exc:
            errors.append(repository + ": " + str(exc)[:120])
            LOGGER.warning("Could not read Personal Runner workflows in %s.", repository, exc_info=True)
    if not found and errors:
        raise RuntimeError("No configured Personal Runner repository could be read: " + " | ".join(errors[:3]))
    return found

def _decode_github_log_archive(raw: bytes, label: str) -> list[str]:
    """Decode every textual entry in a GitHub Actions log ZIP (or plain-text response)."""
    if not raw:
        return []
    parts: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for name in archive.namelist():
                if name.endswith("/"):
                    continue
                try:
                    data = archive.read(name)
                except (KeyError, OSError, RuntimeError):
                    continue
                if not data:
                    continue
                parts.append(f"===== {label} · {name} =====\n" + data.decode("utf-8", "replace"))
    except zipfile.BadZipFile:
        text = raw.decode("utf-8", "replace").strip()
        if text:
            parts.append(f"===== {label} =====\n" + text)
    return parts


def fetch_github_run_logs(repository: str, run_id: str, expected_workflow_path: str | None = None) -> dict[str, Any]:
    """Fetch run metadata and published log archives from the exact owning repository."""
    if not re.fullmatch(r"\d{6,20}", str(run_id)):
        raise ValueError("Invalid GitHub Actions run ID.")
    token = github_app_token(repository, {"actions": "read"})
    headers = _github_headers(token)
    base = f"https://api.github.com/repos/{repository}/actions"
    response = requests.get(f"{base}/runs/{int(run_id)}", headers=headers, timeout=20)
    if response.status_code != 200:
        raise RuntimeError(f"GitHub workflow run lookup failed (HTTP {response.status_code}).")
    run = response.json()
    if expected_workflow_path and str(run.get("path") or "") != expected_workflow_path:
        raise ValueError("The selected run does not belong to the expected UMN device workflow.")

    jobs_response = requests.get(
        f"{base}/runs/{int(run_id)}/jobs", headers=headers,
        params={"per_page": 100, "filter": "latest"}, timeout=20,
    )
    if jobs_response.status_code != 200:
        raise RuntimeError(f"GitHub workflow job inventory failed (HTTP {jobs_response.status_code}).")

    jobs = []
    for job in jobs_response.json().get("jobs", []):
        jobs.append({
            "id": int(job.get("id") or 0),
            "name": str(job.get("name") or "Unnamed job"),
            "status": str(job.get("status") or "unknown"),
            "conclusion": str(job.get("conclusion") or ""),
            "started_at": str(job.get("started_at") or ""),
            "completed_at": str(job.get("completed_at") or ""),
        })

    log_parts: list[str] = []
    log_errors: list[str] = []
    # GitHub's run-level archive is the most complete source and avoids losing
    # output when an individual job log endpoint is temporarily inconsistent.
    try:
        archive_response = requests.get(
            f"{base}/runs/{int(run_id)}/logs", headers=headers,
            timeout=35, allow_redirects=True,
        )
        if archive_response.status_code == 200 and archive_response.content:
            log_parts.extend(_decode_github_log_archive(archive_response.content, "workflow"))
        elif archive_response.status_code not in (404, 410):
            log_errors.append(f"run archive HTTP {archive_response.status_code}")
    except requests.RequestException as exc:
        log_errors.append("run archive " + type(exc).__name__)

    # If GitHub has not produced the run-level bundle, collect per-job archives.
    if not log_parts:
        for job in jobs:
            job_id = int(job.get("id") or 0)
            if not job_id:
                continue
            try:
                log_response = requests.get(
                    f"{base}/jobs/{job_id}/logs", headers=headers,
                    timeout=35, allow_redirects=True,
                )
                if log_response.status_code == 200 and log_response.content:
                    log_parts.extend(_decode_github_log_archive(log_response.content, str(job.get("name") or job_id)))
                elif log_response.status_code not in (404, 410):
                    log_errors.append(f"job {job_id} HTTP {log_response.status_code}")
            except requests.RequestException as exc:
                log_errors.append(f"job {job_id} {type(exc).__name__}")

    logs = "\n".join(log_parts)
    return {
        "ok": True,
        "run_id": str(run_id),
        "repository": repository,
        "path": str(run.get("path") or ""),
        "name": str(run.get("name") or ""),
        "display_title": str(run.get("display_title") or run.get("name") or ""),
        "status": str(run.get("status") or "unknown"),
        "conclusion": str(run.get("conclusion") or ""),
        "html_url": str(run.get("html_url") or ""),
        "created_at": str(run.get("created_at") or ""),
        "updated_at": str(run.get("updated_at") or ""),
        "jobs": jobs,
        "logs": logs[-24000:],
        "log_errors": log_errors,
        "logs_available": bool(logs),
    }


def _parse_utc(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)
    except Exception:
        return None


def _load_runner_lifecycle_state() -> dict[str, dict[str, Any]]:
    try:
        payload = json.loads(RUNNER_LIFECYCLE_PATH.read_text(encoding="utf-8"))
        entries = payload.get("runners", {}) if isinstance(payload, dict) else {}
        return {str(key): dict(value) for key, value in entries.items() if isinstance(value, dict)}
    except (OSError, ValueError, TypeError):
        return {}


def _save_runner_lifecycle_state(entries: dict[str, dict[str, Any]]) -> None:
    RUNNER_LIFECYCLE_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".personal-runner-lifecycle-", dir=str(RUNNER_LIFECYCLE_PATH.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"schema_version": 1, "runners": entries}, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, RUNNER_LIFECYCLE_PATH)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def personal_runner_lifecycle() -> list[dict[str, Any]]:
    """Expose short-lived Deleting/Deleted states to the live Control Panel."""
    now = time.time()
    with _RUNNER_LIFECYCLE_LOCK:
        entries = _load_runner_lifecycle_state()
        entries = {
            key: value for key, value in entries.items()
            if str(value.get("status") or "") != "deleted"
            or now - float(value.get("updated_at") or 0) < RUNNER_DELETED_DISPLAY_SECONDS
        }
        _save_runner_lifecycle_state(entries)
        return sorted((dict(value) for value in entries.values()), key=lambda item: int(item.get("run_id") or 0), reverse=True)


def cleanup_stopped_personal_runner_devices() -> dict[str, int]:
    """Delete confirmed-offline runner devices after a 15-second grace and exact workflow verification."""
    api_key = str(os.environ.get("UMN_TS_USER_API_KEY", "")).strip()
    if not api_key:
        raise RuntimeError("UMN_TS_USER_API_KEY is unavailable; refusing Tailscale device cleanup.")
    verified_repositories: list[tuple[str, str, int]] = []
    for repository in configured_personal_runner_repositories():
        token = github_app_token(repository, {"actions": "read"})
        workflow_id = _get_workflow_id(token, repository)
        verified_repositories.append((repository, token, workflow_id))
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
    now = time.time()
    with _RUNNER_LIFECYCLE_LOCK:
        lifecycle = _load_runner_lifecycle_state()
        for device in devices:
            if not isinstance(device, dict):
                continue
            tags = {str(value) for value in (device.get("tags") or [])}
            hostname = str(device.get("hostname") or device.get("name") or "").split(".")[0]
            match = RUNNER_HOST_RE.fullmatch(hostname)
            if "tag:umn-instance" not in tags or not match:
                continue
            run_id = match.group(1)
            peer = peers_by_hostname.get(hostname)
            if peer and peer.get("Online") is True:
                lifecycle.pop(run_id, None)
                kept += 1
                continue
            last_seen = _parse_utc(device.get("lastSeen") or device.get("last_seen"))
            offline_seconds = (datetime.now(timezone.utc) - last_seen).total_seconds() if last_seen else -1
            if last_seen is None or offline_seconds < RUNNER_OFFLINE_GRACE_SECONDS:
                kept += 1
                continue
            verified_repository = ""
            for repository, token, workflow_id in verified_repositories:
                run_response = requests.get(
                    f"https://api.github.com/repos/{repository}/actions/runs/{int(run_id)}",
                    headers=_github_headers(token), timeout=15,
                )
                if run_response.status_code != 200:
                    continue
                run = run_response.json()
                if (str(run.get("path") or "") == WORKFLOW_PATH
                        and int(run.get("workflow_id") or 0) == workflow_id
                        and str(run.get("status") or "").lower() == "completed"):
                    verified_repository = repository
                    break
            if not verified_repository:
                kept += 1
                continue
            device_id = str(device.get("id") or device.get("nodeId") or "")
            if not device_id:
                kept += 1
                continue
            previous = lifecycle.get(run_id) or {}
            if str(previous.get("status") or "") != "deleting" or str(previous.get("device_id") or "") != device_id:
                lifecycle[run_id] = {
                    "run_id": run_id, "hostname": hostname, "device_id": device_id,
                    "repository": verified_repository, "status": "deleting",
                    "updated_at": now, "delete_after": now + RUNNER_DELETING_DISPLAY_SECONDS,
                }
                _save_runner_lifecycle_state(lifecycle)
                kept += 1
                LOGGER.info("Personal Runner %s confirmed offline for %.1fs; entering Deleting state.", hostname, offline_seconds)
                continue
            if now < float(previous.get("delete_after") or now):
                kept += 1
                continue
            removal = requests.delete(f"{DEVICE_API}/device/{device_id}", auth=(api_key, ""), timeout=20)
            if removal.status_code in (200, 204, 404):
                lifecycle[run_id] = {
                    "run_id": run_id, "hostname": hostname, "device_id": device_id,
                    "repository": verified_repository, "status": "deleted", "updated_at": now,
                }
                deleted += 1
                LOGGER.warning("Removed stopped ephemeral Personal Runner device %s (workflow run %s) from Tailscale.", hostname, run_id)
            else:
                lifecycle[run_id] = {
                    "run_id": run_id, "hostname": hostname, "device_id": device_id,
                    "repository": verified_repository, "status": "delete_failed", "updated_at": now,
                }
                LOGGER.error("Tailscale refused removal of stopped ephemeral Personal Runner device %s (HTTP %s).", hostname, removal.status_code)
                kept += 1
        for run_id, item in list(lifecycle.items()):
            if str(item.get("status") or "") == "deleted" and now - float(item.get("updated_at") or 0) >= RUNNER_DELETED_DISPLAY_SECONDS:
                lifecycle.pop(run_id, None)
        _save_runner_lifecycle_state(lifecycle)
    return {"deleted": deleted, "kept": kept}


def personal_runner_cleanup_worker() -> None:
    """Reconcile confirmed stopped ephemeral runner devices every five seconds; failures fail closed."""
    while True:
        try:
            result = cleanup_stopped_personal_runner_devices()
            if result["deleted"]:
                LOGGER.info("Personal Runner Tailscale cleanup removed %s stale device(s); kept %s.", result["deleted"], result["kept"])
        except Exception:
            LOGGER.exception("Personal Runner Tailscale cleanup pass failed; no unverified device was removed.")
        time.sleep(5)
