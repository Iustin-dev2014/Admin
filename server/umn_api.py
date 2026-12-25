#!/usr/bin/env python3
import argparse
import io
import zipfile
import base64
import pty
import select
import signal
import sys
import copy
import hashlib
import hmac
import html
import secrets
import ipaddress
import logging
import json
import os
import re
import subprocess
import tempfile
import shutil
import smtplib
import ssl
import imaplib
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Resolve sibling server modules regardless of whether this file is imported as
# `umn_api` or `server.umn_api` and regardless of the process working directory.
_SERVER_MODULE_DIR = str(Path(__file__).resolve().parent)
if _SERVER_MODULE_DIR not in sys.path:
    sys.path.insert(0, _SERVER_MODULE_DIR)

from flask import Flask, abort, jsonify, redirect, request, session, send_file
from werkzeug.serving import make_server
from werkzeug.exceptions import HTTPException
import jwt
import requests
from urllib.parse import urlencode
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography import x509
from umn_v2_updates import build_release, version_tuple, public_key_pem
from umn_dashbird_updates import inspect_package as inspect_dashbird_update_package
from umn_mc_gateway import start_gateway
from umn_finance_email_templates import render_shop_receipt_html, render_shop_decline_html
from umn_premium_entitlements import sync_subscription_snapshot, revoke_subscription
from umn_cloud import register_cloud_routes as _umn_register_cloud_routes
from umn_personal_runner_admin import (
    personal_runner_peers as _personal_runner_peers,
    tailscale_peer_snapshot as _personal_runner_tailscale_snapshot,
    start_personal_runner as _start_personal_runner,
    stop_personal_runner as _stop_personal_runner,
    personal_runner_cleanup_worker as _personal_runner_cleanup_worker,
    active_personal_runner_runs as _active_personal_runner_runs,
)

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "database" / "instances.json"
AI_CAPABILITIES_PATH = ROOT / "database" / "ai-capabilities.json"
REGISTRATION_EPOCH_FLOOR_PATH = ROOT / "runtime" / "umn-registration-epoch.json"
COMMANDS_PATH = ROOT / "database" / "commands.json"
HOSTS_PATH = ROOT / "database" / "hosts.umn.internal"
DOMAINS_PATH = ROOT / "database" / "domains.json"
CREDENTIALS_DIR = ROOT / "database" / "credentials"
MAILBOXES_PATH = ROOT / "database" / "mailboxes.json"
MAIL_NEWSLETTERS_PATH = ROOT / "database" / "mail-newsletters.json"
WEBSITE_LICENSES_PATH = ROOT / "database" / "website-licenses.json"
WEBSITE_SITES_PATH = ROOT / "database" / "website-sites.json"
WEBSITE_SIMPLE_FEATURE_IDS = [
    "custom_title", "custom_description", "seo", "theme", "navigation", "favicon", "contact",
    "images", "links", "minecraft_status", "minecraft_version", "minecraft_players",
    "maintenance", "custom_404", "analytics", "language", "social", "downloads",
    "footer", "cookie_notice", "csp", "compression", "cache", "visibility", "redirects"
]
WEBSITE_ADVANCED_FEATURE_IDS = [
    "visitor_start", "visitor_stop", "visitor_restart", "start_queue", "custom_domain",
    "headers", "nonce_csp", "embeds", "password_pages", "ip_rules", "rate_limit",
    "ddos", "tls_policy", "redirect_rules", "quotas", "scheduled", "versions",
    "forms", "webhooks", "backups", "audit", "errors", "logs", "origin_lock", "security"
]
WEBSITE_TRIAL_FEATURE_IDS = ["visitor_start", "visitor_stop", "visitor_restart", "versions", "audit"]
OWNER_2FA_PATH = ROOT / "database" / "owner-2fa.json"
MAIL_CA_CERT_PATH = ROOT / "runtime" / "umn-mail-ca.crt"
ROOT_CA_PATH = ROOT / "database" / "umn-root-ca.json"
ADMIN_TLS_CERT_PATH = ROOT / "runtime" / "umn-admin-tls.crt"
ADMIN_TLS_KEY_PATH = ROOT / "runtime" / "umn-admin-tls.key"
ROOT_CA_PUBLIC_PATH = ROOT / "runtime" / "umn-root-ca.crt"
PASSWORD_RESETS_PATH = ROOT / "database" / "password_resets.json"
RESET_JOB_PATH = ROOT / "database" / "reset-job.json"
SECURITY_STATE_PATH = ROOT / "database" / "security-state.json"
APPROVED_WORKFLOW_SHAS_PATH = ROOT / "database" / "approved-workflow-shas.json"
RELEASES_DIR = ROOT / "database" / "releases"
RELEASES_INDEX_PATH = ROOT / "database" / "releases" / "index.json"
CURRENT_UMN_VERSION = "beta_v2.2"
PASSWORD_RESET_TTL_SECONDS = 1800
RESET_BASE_URL = os.environ.get("UMN_RESET_BASE_URL", "https://api.umn.internal:8443").rstrip("/")
NEWSLETTER_PUBLIC_BASE_URL = os.environ.get("UMN_NEWSLETTER_PUBLIC_BASE_URL", RESET_BASE_URL).rstrip("/")
DOMAIN = os.environ.get("UMN_DOMAIN", "umn.internal").strip(".")
ADMIN_IP = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "")
BRANCH = os.environ.get("GITHUB_REF_NAME", "main")
LOCK = threading.RLock()
PERSIST_LOCK = threading.RLock()
VAULT_SYNC_LOCK = threading.RLock()
LAST_HEARTBEAT_COMMIT = 0.0
LIVE_LOGS = {}
LIVE_LOGS_LOCK = threading.RLock()
FINANCE_INTERNAL_NONCES = {}
FINANCE_INTERNAL_NONCES_LOCK = threading.Lock()
PENDING_FINANCE_2FA_LOGINS = {}
PENDING_FINANCE_2FA_LOGINS_LOCK = threading.Lock()
USED_FINANCE_2FA_ASSERTIONS = {}
SSH_SESSIONS = {}
SSH_SESSIONS_LOCK = threading.RLock()
SSH_SESSION_TTL_SECONDS = 900
GITHUB_TOKEN_CACHE = {}
GITHUB_TOKEN_LOCK = threading.RLock()
RESET_JOBS = {}
RESET_JOBS_LOCK = threading.RLock()
RESET_ACTIVE_JOB = None
NUCLEAR_PURGE_CHALLENGES = {}
NUCLEAR_PURGE_CHALLENGES_LOCK = threading.RLock()
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 130 * 1024 * 1024
ADMIN_TLS_SERVER = None
ADMIN_TLS_SERVER_LOCK = threading.RLock()
ADMIN_TLS_SERVER_HOST = None
# Reset tokens are bearer credentials in URL paths; suppress Werkzeug access logs so tokens never enter Actions logs.
logging.getLogger("werkzeug").disabled = True
_dashboard_password = os.environ.get("UMN_DASHBOARD_PASSWORD", "")
_dashboard_recovery_password = os.environ.get("UMN_DASHBOARD_RECOVERY_PASSWORD", "")
DASHBOARD_RECOVERY_ATTEMPTS = {}
DASHBOARD_RECOVERY_ATTEMPTS_LOCK = threading.RLock()
DASHBOARD_RECOVERY_WINDOW_SECONDS = 900
DASHBOARD_RECOVERY_MAX_ATTEMPTS = 5
app.secret_key = hashlib.sha256(("UMN-DASHBOARD:" + _dashboard_password).encode()).hexdigest()
# Dashboard is served only over the encrypted Tailscale tailnet (private HTTP endpoint).
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=False, SESSION_COOKIE_SAMESITE="Lax")


@app.before_request
def redirect_admin_dashboard_to_https():
    if request.path.startswith("/dashboard") and not request.is_secure and ADMIN_TLS_CERT_PATH.is_file():
        target = "https://admin.umn.internal:8443" + request.full_path.rstrip("?")
        return redirect(target, code=308)

INSTANCE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{5,100}$")
REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
DASHBOARD_URL_RE = re.compile(r"^https://[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+(?:\:8443)?$")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_json(path, default):
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Refusing to overwrite invalid UMN database file: {path}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"Invalid UMN database structure in {path}")
    return value


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def run_git(*args, check=True):
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=30,
    )


def run_git_at(directory, *args, check=True):
    return subprocess.run(
        ["git", *args],
        cwd=directory,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=45,
    )


def _persist_paths(paths, message):
    relative = [str(path.relative_to(ROOT)) for path in paths]
    last_error = None

    # Start every write from the current remote branch. Never force-push and
    # never reset the live runtime checkout (it contains live database writes).
    for attempt in range(8):
        worktree_root = None
        worktree = None
        try:
            fetched = run_git("fetch", "--prune", "origin", BRANCH, check=False)
            if fetched.returncode != 0:
                detail = (fetched.stderr or fetched.stdout or "git fetch failed").strip()
                raise RuntimeError(f"Unable to refresh Admin database branch: {detail[:700]}")

            # Git creates the actual checkout directory. Keeping a separate
            # parent directory avoids stale path collisions and lets cleanup
            # remove only this transaction's temporary files.
            worktree_root = Path(tempfile.mkdtemp(prefix="umn-db-txn-"))
            worktree = worktree_root / "checkout"
            base_ref = f"refs/remotes/origin/{BRANCH}"
            added = run_git("worktree", "add", "--detach", str(worktree), base_ref, check=False)
            if added.returncode != 0:
                detail = (added.stderr or added.stdout or "git worktree add failed").strip()
                # A stale administrative entry can be left by a runner
                # interruption. Prune only missing worktree metadata, then
                # retry the add once without touching any checked-out files.
                run_git("worktree", "prune", "--expire", "now", check=False)
                added = run_git("worktree", "add", "--detach", str(worktree), base_ref, check=False)
                if added.returncode != 0:
                    detail2 = (added.stderr or added.stdout or detail).strip()
                    raise RuntimeError(
                        f"Unable to create isolated Admin database worktree: {detail2[:700]}"
                    )

            for name in relative:
                source = ROOT / name
                destination = worktree / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                if source.is_file():
                    shutil.copy2(source, destination)
                elif destination.exists():
                    destination.unlink()

            staged = run_git_at(worktree, "add", "--", *relative, check=False)
            if staged.returncode != 0:
                detail = (staged.stderr or staged.stdout or "git add failed").strip()
                raise RuntimeError(f"Unable to stage Admin database update: {detail[:500]}")

            diff = run_git_at(worktree, "diff", "--cached", "--quiet", check=False)
            if diff.returncode == 0:
                return

            run_git_at(worktree, "config", "user.name", "UMN Admin Bot")
            run_git_at(worktree, "config", "user.email",
                       "41898282+github-actions[bot]@users.noreply.github.com")
            run_git_at(worktree, "commit", "-m", message)

            pushed = run_git_at(worktree, "push", "origin",
                                 f"HEAD:refs/heads/{BRANCH}", check=False)
            if pushed.returncode == 0:
                return

            detail = (pushed.stderr or pushed.stdout or "git push failed").strip()
            lowered = detail.lower()
            rejected = any(marker in lowered for marker in (
                "non-fast-forward", "fetch first", "failed to push some refs",
                "rejected", "stale info", "cannot lock ref"
            ))
            transient = any(marker in lowered for marker in (
                "connection reset", "connection timed out", "operation timed out",
                "remote end hung up", "http 500", "http 502", "http 503", "http 504",
                "http 429", "internal server error", "bad gateway",
                "service unavailable", "the requested url returned error: 500",
                "could not resolve host", "network is unreachable", "remote: server error"
            ))
            last_error = RuntimeError(f"GitHub database push failed: {detail[:700]}")
            if not (rejected or transient):
                raise last_error
            if attempt < 7:
                app.logger.warning(
                    "Admin database push retry %s/8 (rejected=%s, transient=%s): %s",
                    attempt + 1, rejected, transient, detail[:300]
                )
                time.sleep(min(attempt + 1, 6))
                continue
            raise last_error
        except Exception as exc:
            last_error = exc
            message_text = str(exc).lower()
            transient = isinstance(exc, subprocess.TimeoutExpired) or any(marker in message_text for marker in (
                "http 500", "http 502", "http 503", "http 504", "http 429",
                "internal server error", "bad gateway", "service unavailable",
                "connection reset", "connection timed out", "could not resolve host",
                "network is unreachable", "unable to refresh admin database branch",
                "remote end hung up", "operation timed out"
            ))
            if transient and attempt < 7:
                app.logger.warning(
                    "Admin database persistence retry %s/8 from latest remote snapshot: %s",
                    attempt + 1, str(exc)[:350]
                )
                time.sleep(min(attempt + 1, 6))
                continue
            app.logger.exception("Database persistence failed for %s", relative)
            raise
        finally:
            if worktree is not None:
                try:
                    run_git("worktree", "remove", "--force", str(worktree), check=False)
                except Exception:
                    # A successful remote push must remain successful even if
                    # local temp-worktree cleanup encounters an OS/timeout error.
                    app.logger.warning("Temporary Admin database worktree cleanup will be completed by prune.", exc_info=True)
            if worktree_root is not None:
                shutil.rmtree(worktree_root, ignore_errors=True)

    raise last_error or RuntimeError("Admin database persistence exhausted all safe retries.")


def persist_paths(paths, message):
    # Serialize all Git pushes from dashboard/API threads to avoid races.
    # A mutation is not considered durable until its complete database snapshot
    # has also been committed to the private Admin-Vault repository.
    with PERSIST_LOCK:
        result = _persist_paths(paths, message)
        sync_admin_vault_snapshot()
        return result


def tailscale_tags(remote_ip):
    # Prefer the local Tailscale peer map: it is already synchronized on this
    # node and avoids a separate WhoIs lookup racing peer registration.
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=True,
        )
        data = json.loads(result.stdout)
        peers = data.get("Peer", {})
        if isinstance(peers, dict):
            for peer in peers.values():
                if not isinstance(peer, dict):
                    continue
                addresses = peer.get("TailscaleIPs", [])
                if isinstance(addresses, list) and remote_ip in {str(item) for item in addresses}:
                    tags = peer.get("Tags", [])
                    if isinstance(tags, list) and tags:
                        return {str(item) for item in tags}
    except Exception as exc:
        app.logger.debug("Local Tailscale peer-map lookup failed for %s: %s", remote_ip, exc)

    # Fallback to the control-plane WhoIs lookup when the peer is not present
    # in the local status snapshot.
    try:
        result = subprocess.run(
            ["tailscale", "whois", "--json", remote_ip],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=True,
        )
        data = json.loads(result.stdout)
    except Exception as exc:
        app.logger.warning("Unable to identify Tailscale tags for peer %s: %s", remote_ip, exc)
        return set()

    found = set()

    def walk(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key.lower() == "tags" and isinstance(child, list):
                    found.update(str(item) for item in child)
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(data)
    return found


def normalized_remote_ip():
    raw = request.remote_addr or ""
    try:
        address = ipaddress.ip_address(raw)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return str(address), address
    except ValueError:
        abort(403, description="Request did not originate from a valid Tailscale peer.")


def security_state():
    return read_json(SECURITY_STATE_PATH, {"schema_version": 1, "status": "clear", "violations": []})


def record_security_violation(reason, claims):
    # Defense in depth: no caller can persist a lock without foreign OIDC repository identity.
    if not is_foreign_repository_identity(claims):
        app.logger.info("Ignoring non-fork security result; persistent lock is reserved for foreign repository identity.")
        return False
    state = security_state()
    try:
        token_iat = float(claims.get("iat", 0) or 0)
        unlocked_at_epoch = float(state.get("unlocked_at_epoch", 0) or 0)
    except (TypeError, ValueError):
        token_iat, unlocked_at_epoch = 0, 0
    if unlocked_at_epoch and token_iat and token_iat <= unlocked_at_epoch:
        app.logger.info("Ignoring pre-Unlock workflow security result: reason=%s", reason)
        return False
    event = {
        "reason": str(reason)[:120],
        "event_name": str(claims.get("event_name", ""))[:40],
        "actor": str(claims.get("actor", ""))[:100],
        "triggering_actor": str(claims.get("triggering_actor", ""))[:100],
        "token_iat": token_iat,
        "repository": str(claims.get("repository", ""))[:200],
        "repository_owner": str(claims.get("repository_owner", ""))[:100],
        "repository_id": str(claims.get("repository_id", ""))[:40],
        "repository_owner_id": str(claims.get("repository_owner_id", ""))[:40],
        "ref": str(claims.get("ref", ""))[:200],
        "workflow_ref": str(claims.get("workflow_ref", ""))[:300],
        "job_workflow_ref": str(claims.get("job_workflow_ref", ""))[:300],
        "workflow_sha": str(claims.get("workflow_sha", ""))[:80],
        "job_workflow_sha": str(claims.get("job_workflow_sha", ""))[:80],
        "observed_at": utc_now(),
    }
    state["status"] = "blocked"
    state["pending_approval"] = True
    state.setdefault("violations", []).append(event)
    state["violations"] = state["violations"][-50:]
    state["updated_at"] = utc_now()
    atomic_json(SECURITY_STATE_PATH, state)
    try:
        persist_paths([SECURITY_STATE_PATH], "UMN Security Violation: " + str(reason)[:80])
    except Exception:
        app.logger.exception("Unable to persist UMN security violation state.")


def _finance_internal_target():
    query = request.query_string.decode("ascii", "ignore")
    return request.path + (("?" + query) if query else "")


def _finance_internal_request_valid():
    if request.environ.get("umn_finance_internal_authenticated") is True:
        return True
    if (str(request.remote_addr or "") != str(ADMIN_IP or "")
            or request.headers.get("X-UMN-Finance-Internal") != "v1"
            or not request.path.startswith(("/api/v1/finance/", "/api/v1/owner-2fa/", "/api/v1/ai/"))):
        return False
    try:
        timestamp = int(request.headers.get("X-UMN-Finance-Timestamp") or "0")
    except (TypeError, ValueError):
        return False
    nonce = str(request.headers.get("X-UMN-Finance-Nonce") or "")
    supplied = str(request.headers.get("X-UMN-Finance-Signature") or "")
    now = int(time.time())
    if abs(now - timestamp) > 60 or not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", nonce):
        return False
    if not re.fullmatch(r"[a-f0-9]{64}", supplied):
        return False
    try:
        key = hashlib.sha256(
            b"UMN-FINANCE-INTERNAL-API-v1\\0" + _finance_persistent_encryption_root()
        ).digest()
        body_hash = hashlib.sha256(request.get_data(cache=True)).hexdigest()
        message = "\\n".join((
            str(timestamp), nonce, request.method.upper(), _finance_internal_target(), body_hash
        )).encode("utf-8")
        expected = hmac.new(key, message, hashlib.sha256).hexdigest()
    except Exception:
        return False
    if not hmac.compare_digest(expected, supplied):
        return False
    with FINANCE_INTERNAL_NONCES_LOCK:
        for old_nonce, expiry in list(FINANCE_INTERNAL_NONCES.items()):
            if expiry < now:
                FINANCE_INTERNAL_NONCES.pop(old_nonce, None)
        if nonce in FINANCE_INTERNAL_NONCES:
            return False
        FINANCE_INTERNAL_NONCES[nonce] = now + 90
    request.environ["umn_finance_internal_authenticated"] = True
    return True


def _finance_internal_runner_ip():
    if not _finance_internal_request_valid():
        return ""
    view_args = request.view_args or {}
    instance_id = str(view_args.get("instance_id") or "")
    instance = load_registry().get("instances", {}).get(instance_id) or {}
    candidate = str(instance.get("tailscale_ip") or "")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return ""
    if not isinstance(address, ipaddress.IPv4Address) or address not in ipaddress.ip_network("100.64.0.0/10"):
        return ""
    request.environ["umn_finance_internal_runner_ip"] = candidate
    return candidate


def require_tag(required_tag):
    if security_state().get("status") == "blocked":
        abort(423, description="UMN security lock is active. Owner approval is required in DASHBIRD.")
    if required_tag == "tag:umn-instance" and _finance_internal_request_valid():
        internal_ip = _finance_internal_runner_ip()
        if internal_ip:
            return internal_ip
        abort(403, description="Signed Admin finance request has no valid registered Hosting instance.")
    remote_text, remote = normalized_remote_ip()
    if not isinstance(remote, ipaddress.IPv4Address) or remote not in ipaddress.ip_network("100.64.0.0/10"):
        abort(403, description="UMN API accepts only Tailscale IPv4 peers.")
    tags = tailscale_tags(remote_text)
    if required_tag not in tags:
        app.logger.warning(
            "Rejected Tailscale peer %s: required=%s observed=%s",
            remote_text, required_tag, sorted(tags)
        )
        abort(403, description=f"Tailscale peer {remote_text} does not have required tag {required_tag}.")
    return remote_text


def load_registry():
    data = read_json(DB_PATH, {"schema_version": 1, "updated_at": None, "instances": {}})
    if not isinstance(data.get("instances"), dict):
        raise RuntimeError("Invalid UMN instance registry: instances must be an object")

    # Nuclear Purge intentionally removes the registry, but it must never reset
    # the signed-policy registration epoch. The workflow loads this small,
    # non-secret floor from the retained Admin main-branch marker.
    floor = 1
    if REGISTRATION_EPOCH_FLOOR_PATH.exists():
        marker = read_json(REGISTRATION_EPOCH_FLOOR_PATH, {})
        try:
            floor = int(marker.get("registration_epoch", 0))
        except (TypeError, ValueError) as exc:
            raise RuntimeError("Invalid persistent registration epoch marker.") from exc
        if floor < 1:
            raise RuntimeError("Persistent registration epoch marker must be positive.")
    try:
        current = int(data.get("registration_epoch", 1))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("Invalid registration_epoch in UMN instance registry.") from exc
    data["registration_epoch"] = max(current, floor)
    return data


def load_domains():
    data = read_json(DOMAINS_PATH, {"schema_version": 1, "updated_at": None, "domains": {}})
    if not isinstance(data.get("domains"), dict):
        raise RuntimeError("Invalid UMN custom-domain registry: domains must be an object")
    return data


def load_commands():
    data = read_json(COMMANDS_PATH, {"schema_version": 1, "updated_at": None, "commands": []})
    if not isinstance(data.get("commands"), list):
        raise RuntimeError("Invalid UMN command queue: commands must be a list")
    return data


def load_password_resets():
    data = read_json(PASSWORD_RESETS_PATH, {"schema_version": 1, "tokens": {}})
    if not isinstance(data.get("tokens"), dict):
        raise RuntimeError("Invalid password reset token database")
    return data


def lookup_password_reset(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{171}", str(token)):
        abort(404)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    store = load_password_resets()
    entry = store.get("tokens", {}).get(digest)
    if not isinstance(entry, dict) or entry.get("used") or int(entry.get("expires_at_epoch", 0)) <= int(time.time()):
        abort(404)
    return digest, store, entry

@app.errorhandler(404)
def custom_not_found(error):
    # Keep reset-link failures uniform: do not reveal whether a token was
    # malformed, unknown, expired, or already consumed.
    if request.path == "/reset" or request.path.startswith("/reset/"):
        response = app.make_response("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><meta name="referrer" content="no-referrer">
<title>Reset link unavailable</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;
font:16px system-ui,-apple-system,Segoe UI,sans-serif;background:#0b1020;color:#edf3ff}
main{width:min(100%,560px);padding:32px;border:1px solid #344968;border-radius:20px;background:#182641}
.mark{width:48px;height:48px;display:grid;place-items:center;border-radius:14px;background:#3a2940;color:#ffb6c2;font-size:25px}
h1{margin:22px 0 10px;font-size:25px}p{color:#b9c9e5;line-height:1.65}
.note{margin-top:22px;padding:14px;border-radius:12px;background:#101b30;color:#d6e2f5;font-size:14px}
</style></head><body><main><div class="mark">!</div><h1>This password reset link is unavailable</h1>
<p>This link does not exist, has expired, or has already been used. For your security, each reset link can be used only once and is valid for 30 minutes.</p>
<div class="note">Return to the DASHBIRD Admin dashboard and generate a new <strong>Reset password</strong> link.</div>
</main></body></html>""")
        response.status_code = 404
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
        return response
    return error


@app.errorhandler(500)
def api_internal_error(error):
    # Keep production debugging safe: log the full traceback server-side, but
    # return a small structured response to private API clients. Never enable
    # Flask's interactive debugger on the Admin node.
    original = getattr(error, "original_exception", None)
    if original is not None:
        app.logger.error(
            "Unhandled UMN API exception on %s %s",
            request.method, request.path,
            exc_info=(type(original), original, original.__traceback__),
        )
    else:
        app.logger.error("HTTP 500 on %s %s", request.method, request.path)
    if request.path.startswith("/api/v1/") or request.path.startswith("/dashboard/"):
        response = jsonify({
            "ok": False,
            "error": "admin_internal_error",
            "message": "The Admin operation failed unexpectedly. The full traceback is recorded in logs/umn-api.log and the Admin Actions diagnostics.",
        })
        response.status_code = 500
        response.headers["Cache-Control"] = "no-store"
        return response
    return error


def admin_state_snapshot(instance):
    fields = (
        "instance_id", "account_login", "account_id", "actor", "actor_id",
        "repository", "repository_id", "run_id", "run_attempt", "workflow",
        "workflow_ref", "ref", "sha", "event_name", "java_version",
        "tailscale_ip", "dns_name", "minecraft_address", "dashboard_url",
        "server_software", "minecraft_version", "status", "registered_at",
        "last_seen", "revoked", "locked", "lock_reason", "lock_updated_at",
        "lock_updated_by", "policy_version", "resetted", "reset_at", "reset_reason",
    )
    return {key: instance.get(key) for key in fields}


def signed_domain_assignment(instance, entry, registry):
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\n", "\n").replace("\\n", "\n")
    if not private_key:
        raise RuntimeError("Domain authorization signing key is not configured.")
    now = int(time.time())
    payload = {
        "iss": "umn-admin-domain",
        "aud": "umn-owner-domain",
        "iat": now,
        "jti": secrets.token_hex(16),
        "instance_id": str(instance.get("instance_id", "")),
        "repository_id": str(instance.get("repository_id", "")),
        "account_id": str(instance.get("account_id", "")),
        "fqdn": str(entry.get("fqdn", "")),
        "registration_epoch": int(registry.get("registration_epoch", 1)),
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


def signed_policy_token(instance, registry):
    # GitHub Actions secrets may be stored either as a real multiline PEM or
    # as a single string containing literal "\n" sequences. Normalize both.
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\n", "\n").replace("\\n", "\n")
    if not private_key:
        raise RuntimeError("Policy signing key is not configured.")
    now = int(time.time())
    state = admin_state_snapshot(instance)
    state_hash = hashlib.sha256(json.dumps(state, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    payload = {
        "iss": "umn-admin-policy", "aud": "umn-runner-policy", "iat": now,
        # A short but practical validity window tolerates brief runner scheduling
        # delays; cached policies still never authorize startup without live Admin.
        "exp": now + 60, "jti": secrets.token_hex(16),
        "instance_id": str(instance.get("instance_id", "")),
        "repository_id": str(instance.get("repository_id", "")),
        "registered": not bool(instance.get("resetted") or instance.get("unregistered")),
        "unregistered": bool(instance.get("unregistered", instance.get("resetted", False))),
        "locked": bool(instance.get("locked", False)),
        "revoked": bool(instance.get("revoked", False)),
        "policy_version": int(instance.get("policy_version", 1)),
        "registration_epoch": int(registry.get("registration_epoch", 1)),
        "lock_reason": str(instance.get("lock_reason", "")),
        "status": str(instance.get("status", "unknown")),
        "resetted": bool(instance.get("resetted", False)),
        "admin_state_sha256": state_hash,
    }
    return jwt.encode(payload, private_key, algorithm="RS256")


def default_dashboard_fqdn(instance_id):
    label = str(instance_id or "").strip().lower()
    if len(label) > 63:
        label = label[:54].rstrip("-") + "-" + hashlib.sha256(label.encode()).hexdigest()[:8]
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
        raise ValueError("The UMN instance cannot be converted into a valid Dashboard DNS label.")
    return f"{label}.dashboard.{DOMAIN.lower()}"


def active_finance_host(registry):
    """Return the canonical Minecraft-Hosting runner that owns UMN Shop DNS/TLS."""
    now = datetime.now(timezone.utc)
    candidates = []
    for instance_id, instance in registry.get("instances", {}).items():
        if (not isinstance(instance, dict)
                or str(instance.get("repository", "")).strip().lower() != "iustin-dev2014/minecraft-hosting"
                or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")
                or instance.get("status") not in {"starting", "online"}):
            continue
        try:
            address = ipaddress.ip_address(str(instance.get("tailscale_ip", "")))
            last = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            if (isinstance(address, ipaddress.IPv4Address)
                    and address in ipaddress.ip_network("100.64.0.0/10")
                    and (now - last).total_seconds() <= 45):
                candidates.append((instance_id, str(address)))
        except Exception:
            continue
    # Shop is a platform service, not a feature hosted by whichever customer
    # runner happens to be online. Only the canonical first-party repository
    # may publish its DNS records and receive its dedicated TLS SANs.
    return candidates[0] if len(candidates) == 1 else None


def write_hosts(registry):
    lines = ["# Managed by server/umn_api.py. Do not edit by hand."]
    if ADMIN_IP:
        lines.append(f"{ADMIN_IP} admin.{DOMAIN} api.{DOMAIN} auth.api.{DOMAIN} identity.{DOMAIN} mail.{DOMAIN} cloud.{DOMAIN} signup.api.{DOMAIN} nexora.{DOMAIN} vgpu.{DOMAIN} pages.{DOMAIN} {DOMAIN}")
    instances = registry.get("instances", {})
    custom_domains = load_domains().get("domains", {})
    now = datetime.now(timezone.utc)

    # Keep custom Minecraft names resolvable while the game process is stopped.
    # A live worker keeps the A record for Bedrock and browser explanation;
    # when the worker is gone, Admin becomes the safe fallback endpoint.
    for instance_id, custom in custom_domains.items():
        if not isinstance(custom, dict) or custom.get("status") != "active":
            continue
        fqdn = str(custom.get("fqdn", "")).lower()
        if not (fqdn.endswith(f".mc.{DOMAIN.lower()}")
                and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.mc\." + re.escape(DOMAIN.lower()), fqdn)):
            continue
        target_ip = ADMIN_IP
        instance = instances.get(instance_id, {})
        try:
            candidate = str(instance.get("tailscale_ip", ""))
            address = ipaddress.ip_address(candidate)
            last = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            fresh = (now - last).total_seconds() <= 45
            if (fresh and isinstance(address, ipaddress.IPv4Address)
                    and address in ipaddress.ip_network("100.64.0.0/10")
                    and not instance.get("revoked") and not instance.get("resetted")):
                target_ip = candidate
        except Exception:
            pass
        if target_ip:
            lines.append(f"{target_ip} {fqdn}")
        if ADMIN_IP:
            slug = fqdn.split(".", 1)[0]
            lines.append(f"{ADMIN_IP} {slug}.mc-gateway.{DOMAIN.lower()}")

    # Each active Hosting runner receives one private Dashboard DNS name.
    for instance_id, instance in instances.items():
        if instance.get("revoked") or instance.get("resetted") or instance.get("unregistered"):
            continue
        fqdn = str(instance.get("dashboard_fqdn") or default_dashboard_fqdn(instance_id)).strip().lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.dashboard\." + re.escape(DOMAIN.lower()), fqdn):
            app.logger.warning("Ignoring invalid Dashboard DNS assignment for %s", instance_id)
            continue
        target_ip = ADMIN_IP
        try:
            candidate = str(instance.get("tailscale_ip", ""))
            address = ipaddress.ip_address(candidate)
            last = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            fresh = (now - last).total_seconds() <= 45
            if (fresh and isinstance(address, ipaddress.IPv4Address)
                    and address in ipaddress.ip_network("100.64.0.0/10")
                    and instance.get("status") in {"starting", "online"}):
                target_ip = candidate
        except Exception:
            pass
        if target_ip:
            lines.append(f"{target_ip} {fqdn}")

    finance_host = active_finance_host(registry)
    if finance_host:
        _, finance_ip = finance_host
        lines.append(f"{finance_ip} shop.{DOMAIN.lower()} checkout.api.{DOMAIN.lower()}")

    # User websites have their own tenant registry and never share the UMN service registry.
    website_registry = load_website_sites()
    website_licenses = load_website_licenses().get("licenses", {})
    active_website_license_ids = {
        str(license_item.get("license_id")) for license_item in website_licenses.values()
        if isinstance(license_item, dict) and license_item.get("status") == "active"
        and int(license_item.get("expires_at", 0)) > int(time.time())
    }
    for website in website_registry.get("sites", {}).values():
        if (not isinstance(website, dict) or website.get("status") != "published"
                or str(website.get("license_id", "")) not in active_website_license_ids):
            continue
        fqdn = str(website.get("hostname", "")).strip().lower()
        if not fqdn.endswith(".umn.internal") or fqdn.count(".") != 2:
            continue
        instance = instances.get(str(website.get("instance_id", "")), {})
        target_ip = ""
        try:
            candidate = str(instance.get("tailscale_ip", ""))
            address = ipaddress.ip_address(candidate)
            last = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            fresh = (now - last).total_seconds() <= 45
            if fresh and isinstance(address, ipaddress.IPv4Address) and address in ipaddress.ip_network("100.64.0.0/10") and not instance.get("revoked") and not instance.get("resetted"):
                target_ip = candidate
        except Exception:
            pass
        if target_ip:
            lines.append(f"{target_ip} {fqdn}")

    for instance_id, instance in instances.items():
        if instance.get("status") not in {"starting", "online"}:
            continue
        ip = instance.get("tailscale_ip", "")
        name = instance.get("dns_name", "")
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not (isinstance(address, ipaddress.IPv4Address)
                and address in ipaddress.ip_network("100.64.0.0/10")):
            continue
        aliases = []
        if name and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name):
            aliases.append(name)
        if aliases:
            lines.append(f"{ip} {' '.join(dict.fromkeys(aliases))}")
    HOSTS_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def commit_registry(message, include_hosts=True):
    paths = [DB_PATH]
    if include_hosts:
        paths.append(HOSTS_PATH)
    persist_paths(paths, message)


def github_installation_token(repository, required_permission="actions"):
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\n", "\n").replace("\\n", "\n")
    if not app_id.isdigit() or not private_key:
        raise RuntimeError("GitHub App credentials are not configured in the existing Admin environment.")
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": str(app_id)},
                         private_key, algorithm="RS256")
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {app_jwt}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    installation_response = requests.get(
        f"https://api.github.com/repos/{repository}/installation",
        headers=headers, timeout=15
    )
    if installation_response.status_code != 200:
        raise RuntimeError(
            f"GitHub App installation lookup failed for {repository} "
            f"(HTTP {installation_response.status_code})."
        )
    installation_id = int(installation_response.json().get("id", 0))
    if not installation_id:
        raise RuntimeError("GitHub App installation ID was not returned.")
    with GITHUB_TOKEN_LOCK:
        cache_key = (installation_id, repository.lower())
        cached = GITHUB_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > time.time() + 120:
            return cached[0]
    token_response = requests.post(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        headers=headers, json={"repositories": [repository.split("/", 1)[1]]},
        timeout=15
    )
    if token_response.status_code not in (200, 201):
        raise RuntimeError(
            f"GitHub App installation token creation failed "
            f"(HTTP {token_response.status_code})."
        )
    token_data = token_response.json()
    permissions = token_data.get("permissions", {})
    if permissions and permissions.get(required_permission) not in ("write", "admin"):
        raise RuntimeError(
            f"The installed GitHub App does not have {required_permission}: write permission for {repository}."
        )
    token = str(token_data.get("token", ""))
    if not token:
        raise RuntimeError("GitHub App did not return an installation access token.")
    try:
        expires_at = datetime.fromisoformat(str(token_data.get("expires_at", "")).replace("Z", "+00:00")).timestamp()
    except Exception:
        expires_at = time.time() + 3300
    with GITHUB_TOKEN_LOCK:
        GITHUB_TOKEN_CACHE[(installation_id, repository.lower())] = (token, expires_at)
    return token




VAULT_REPOSITORY = "Iustin-dev2014/Admin-Vault"
VAULT_BRANCH = "main"
VAULT_SNAPSHOT_PATH = "state/umn-state-snapshot.json"
VAULT_SNAPSHOT_LIMIT = 25 * 1024 * 1024


def _vault_snapshot_files():
    files = {}
    roots = [(ROOT / "database", "database")]
    epoch_marker = ROOT / "runtime" / "umn-registration-epoch.json"
    if epoch_marker.is_file():
        roots.append((epoch_marker, "runtime/umn-registration-epoch.json"))
    for source, prefix in roots:
        candidates = [source] if source.is_file() else sorted(source.rglob("*")) if source.is_dir() else []
        for path in candidates:
            if not path.is_file() or path.is_symlink() or path.name.endswith((".tmp", ".lock")):
                continue
            relative = prefix if source.is_file() else path.relative_to(ROOT).as_posix()
            # Signed Hosting release ZIPs are binary package assets stored in
            # Admin/main itself. Keep them out of the UTF-8 JSON Vault snapshot;
            # the small JSON release index remains snapshotted below.
            if relative.startswith("database/releases/") and path.suffix.lower() == ".zip":
                continue
            # hosts.umn.internal is derived from the live Tailscale IP and registry;
            # never restore a stale address from a previous Admin session.
            if relative == "database/hosts.umn.internal":
                continue
            raw = path.read_bytes()
            try:
                content = raw.decode("utf-8")
                encoding = "utf-8"
            except UnicodeDecodeError:
                # SQLite databases (including the UMN Shop/Bank database) are
                # binary. Preserve their exact bytes in the private Vault using
                # base64 instead of aborting the entire snapshot.
                content = base64.b64encode(raw).decode("ascii")
                encoding = "base64"
            files[relative] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "encoding": encoding,
                "content": content,
            }
    return files


def _vault_api_headers():
    token = github_installation_token(VAULT_REPOSITORY, required_permission="contents")
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _read_vault_snapshot(headers):
    url = f"https://api.github.com/repos/{VAULT_REPOSITORY}/contents/{VAULT_SNAPSHOT_PATH}"
    response = requests.get(url, headers=headers, params={"ref": VAULT_BRANCH}, timeout=30)
    if response.status_code == 404:
        return None, None
    if response.status_code != 200:
        raise RuntimeError(f"Admin Vault snapshot read failed (HTTP {response.status_code}).")
    try:
        document = response.json()
        encoded = str(document.get("content") or "").strip()
        if encoded:
            raw = base64.b64decode(encoded, validate=False)
        else:
            # GitHub's Contents API omits the content body for files larger than
            # 1 MiB. The Vault snapshot is expected to exceed that as state grows;
            # retrieve the exact Git blob by the SHA returned by Contents instead.
            blob_sha = str(document.get("sha") or "").strip().lower()
            if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", blob_sha):
                raise RuntimeError("GitHub Contents omitted the snapshot body and returned no valid Git blob SHA.")
            blob_url = f"https://api.github.com/repos/{VAULT_REPOSITORY}/git/blobs/{blob_sha}"
            blob_response = requests.get(blob_url, headers=headers, timeout=45)
            if blob_response.status_code != 200:
                raise RuntimeError(
                    f"Admin Vault Git blob read failed (HTTP {blob_response.status_code})."
                )
            blob_document = blob_response.json()
            if blob_document.get("sha") != blob_sha or blob_document.get("encoding") != "base64":
                raise RuntimeError("Admin Vault Git blob metadata does not match the requested snapshot.")
            raw = base64.b64decode(str(blob_document.get("content") or ""), validate=False)
            expected_size = document.get("size")
            if expected_size is not None and len(raw) != int(expected_size):
                raise RuntimeError("Admin Vault Git blob size does not match the Contents metadata.")
        if not raw or len(raw) > VAULT_SNAPSHOT_LIMIT:
            raise RuntimeError("Admin Vault snapshot is empty or exceeds the safe 25 MiB limit.")
        snapshot = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("Admin Vault snapshot is unreadable; refusing to overwrite it.") from exc
    if not isinstance(snapshot, dict) or snapshot.get("schema_version") != 1 or not isinstance(snapshot.get("files"), dict):
        raise RuntimeError("Admin Vault snapshot has an unsupported or invalid structure.")
    return snapshot, str(response.json().get("sha", ""))


def sync_admin_vault_snapshot():
    """Commit a complete, checksummed snapshot of persistent Admin database files to private Vault."""
    with VAULT_SYNC_LOCK:
        files = _vault_snapshot_files()
        snapshot = {
            "schema_version": 1,
            "generated_at": utc_now(),
            "source_repository": "Iustin-dev2014/Admin",
            "files": files,
        }
        encoded = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > VAULT_SNAPSHOT_LIMIT:
            raise RuntimeError("Admin Vault snapshot exceeds the safe 25 MiB limit; no partial snapshot was written.")
        headers = _vault_api_headers()
        url = f"https://api.github.com/repos/{VAULT_REPOSITORY}/contents/{VAULT_SNAPSHOT_PATH}"
        for attempt in range(5):
            current, current_sha = _read_vault_snapshot(headers)
            if current is not None and current.get("files") == files:
                return False
            payload = {
                "message": "UMN: synchronize complete persistent Admin state",
                "content": base64.b64encode(encoded).decode("ascii"),
                "branch": VAULT_BRANCH,
            }
            if current_sha:
                payload["sha"] = current_sha
            response = requests.put(url, headers=headers, json=payload, timeout=45)
            if response.status_code in (200, 201):
                app.logger.info("Admin Vault snapshot synchronized (%s persistent files).", len(files))
                return True
            if response.status_code not in (409, 422):
                raise RuntimeError(f"Admin Vault snapshot write failed (HTTP {response.status_code}).")
            time.sleep(min(attempt + 1, 4))
        raise RuntimeError("Admin Vault snapshot changed concurrently; safe retries were exhausted.")


def restore_admin_vault_snapshot():
    """Restore Vault files only when the local Admin checkout is not newer."""
    headers = _vault_api_headers()
    snapshot, _ = _read_vault_snapshot(headers)
    if snapshot is None:
        app.logger.info("Admin Vault has no state snapshot yet; the current Admin database will seed it.")
        return False
    try:
        snapshot_epoch = datetime.fromisoformat(str(snapshot.get("generated_at", "")).replace("Z", "+00:00")).timestamp()
    except Exception as exc:
        raise RuntimeError("Admin Vault snapshot timestamp is invalid; refusing restoration.") from exc
    restored = 0
    for relative, record in snapshot["files"].items():
        if relative == "database/hosts.umn.internal":
            continue
        if not (relative.startswith("database/") or relative == "runtime/umn-registration-epoch.json"):
            raise RuntimeError(f"Admin Vault snapshot contains a path outside the persistent allowlist: {relative}")
        if not isinstance(record, dict) or not isinstance(record.get("content"), str):
            raise RuntimeError(f"Admin Vault snapshot entry is malformed: {relative}")
        encoding = str(record.get("encoding") or "utf-8")
        if encoding == "utf-8":
            raw = record["content"].encode("utf-8")
        elif encoding == "base64":
            try:
                raw = base64.b64decode(record["content"], validate=True)
            except Exception as exc:
                raise RuntimeError(f"Admin Vault binary snapshot encoding is invalid for {relative}.") from exc
        else:
            raise RuntimeError(f"Admin Vault snapshot uses an unsupported encoding for {relative}: {encoding}")
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), str(record.get("sha256", ""))):
            raise RuntimeError(f"Admin Vault snapshot checksum failed for {relative}; refusing restoration.")
        destination = (ROOT / relative).resolve()
        if ROOT.resolve() not in destination.parents:
            raise RuntimeError(f"Admin Vault snapshot path traversal was rejected: {relative}")
        local_epoch = 0
        try:
            local = subprocess.run(
                ["git", "log", "-1", "--format=%ct", "FETCH_HEAD", "--", relative],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=8, check=False,
            )
            if local.returncode == 0 and local.stdout.strip().isdigit():
                local_epoch = int(local.stdout.strip())
        except Exception:
            local_epoch = 0
        # A newer Admin/main commit may represent a deliberate deletion.
        # Preserve that tombstone even when the working-tree file is absent.
        if local_epoch > snapshot_epoch:
            continue
        if destination.is_file() and hashlib.sha256(destination.read_bytes()).hexdigest() == record["sha256"]:
            continue
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_suffix(destination.suffix + ".vault-tmp")
        temporary.write_bytes(raw)
        temporary.replace(destination)
        restored += 1
    app.logger.info("Admin Vault startup reconciliation restored %s newer or missing persistent files.", restored)
    return bool(restored)


def admin_vault_sync_worker():
    while True:
        time.sleep(60)
        try:
            sync_admin_vault_snapshot()
        except Exception:
            app.logger.exception("One-minute Admin Vault synchronization failed; the next cycle will retry.")

def lookup_workflow_run(repository, run_id, headers):
    """Find a run through the Actions collection endpoint, avoiding per-run GETs."""
    url = f"https://api.github.com/repos/{repository}/actions/runs"
    for page in range(1, 51):
        response = requests.get(url, headers=headers, params={"per_page": 100, "page": page}, timeout=20)
        if response.status_code != 200:
            raise RuntimeError(f"GitHub could not list workflow runs for {repository} (HTTP {response.status_code}).")
        items = response.json().get("workflow_runs", [])
        for item in items:
            if str(item.get("id", "")) == str(run_id):
                return item
        if len(items) < 100:
            break
    return None


def cancel_hosting_workflow_run(repository, run_id, headers):
    run_url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}"
    current = lookup_workflow_run(repository, run_id, headers)
    if current is None or current.get("status") == "completed":
        return current or {"id": run_id, "status": "completed", "conclusion": "not_found"}
    cancelled = requests.post(run_url + "/cancel", headers=headers, timeout=20)
    if cancelled.status_code == 404:
        current = lookup_workflow_run(repository, run_id, headers)
        if current is None or current.get("status") == "completed":
            return current or {"id": run_id, "status": "completed", "conclusion": "not_found"}
    if cancelled.status_code not in (202, 409):
        raise RuntimeError(f"GitHub rejected cancellation of Hosting workflow {run_id} (HTTP {cancelled.status_code}).")
    deadline = time.time() + 90
    while time.time() < deadline:
        result = lookup_workflow_run(repository, run_id, headers)
        if result is None or result.get("status") == "completed":
            return result or {"id": run_id, "status": "completed", "conclusion": "not_found"}
        time.sleep(2)
    raise RuntimeError(f"Hosting workflow {run_id} did not finish after cancellation within 90 seconds.")


def cancel_active_hosting_workflows(instance):
    repository = str(instance.get("repository", ""))
    if not REPOSITORY_RE.fullmatch(repository):
        raise RuntimeError("Registered repository identity is invalid.")
    ref = str(instance.get("ref") or "refs/heads/main")
    if ref.startswith("refs/heads/"):
        ref = ref[len("refs/heads/"):]
    elif ref.startswith("refs/tags/"):
        ref = ref[len("refs/tags/"):]
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    response = requests.get(
        f"https://api.github.com/repos/{repository}/actions/workflows/hosting-dispatch.yml/runs",
        headers=headers, params={"per_page": 50, "branch": ref}, timeout=20
    )
    if response.status_code != 200:
        raise RuntimeError(f"Unable to inspect active Hosting workflows for STOP (HTTP {response.status_code}).")
    active = [
        item for item in response.json().get("workflow_runs", [])
        if str(item.get("status", "")).lower() in {"queued", "in_progress", "waiting", "requested", "pending"}
        and str(item.get("head_branch", "")) == ref
        and str(item.get("event", "")) in {"workflow_dispatch", "push"}
    ]
    completed = []
    for item in active:
        result = cancel_hosting_workflow_run(repository, str(item.get("id", "")), headers)
        completed.append({
            "run_id": result.get("id") or item.get("id"),
            "conclusion": result.get("conclusion") or "cancelled",
            "html_url": result.get("html_url") or item.get("html_url"),
        })
    return completed


def dispatch_instance_start(instance):
    repository = str(instance.get("repository", ""))
    if not REPOSITORY_RE.fullmatch(repository):
        raise RuntimeError("Registered repository identity is invalid.")
    ref = str(instance.get("ref") or "refs/heads/main")
    if ref.startswith("refs/heads/"):
        ref = ref[len("refs/heads/"):]
    elif ref.startswith("refs/tags/"):
        ref = ref[len("refs/tags/"):]
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,255}", ref) or ".." in ref:
        ref = "main"
    java_version = str(instance.get("java_version") or "21")
    if java_version not in {"8", "17", "21", "25"}:
        java_version = "21"
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }

    # First inspect the dispatcher. If it is active, reuse it and do not
    # cancel its reusable-workflow child. Otherwise inspect direct V-2.0 starts
    # on the approved Hosting workflow file as well.
    active_statuses = {"queued", "in_progress", "waiting", "requested", "pending"}
    response = requests.get(
        f"https://api.github.com/repos/{repository}/actions/workflows/hosting-dispatch.yml/runs",
        headers=headers, params={"per_page": 50, "branch": ref}, timeout=20
    )
    if response.status_code != 200:
        raise RuntimeError(f"Unable to inspect active Hosting dispatcher (HTTP {response.status_code}).")
    active_runs = [
        item for item in response.json().get("workflow_runs", [])
        if str(item.get("status", "")).lower() in active_statuses
        and str(item.get("head_branch", "")) == ref
        and str(item.get("event", "")).lower() in {"workflow_dispatch", "push"}
    ]
    if not active_runs:
        response = requests.get(
            f"https://api.github.com/repos/{repository}/actions/workflows/hosting-V1.19-umn.yml/runs",
            headers=headers, params={"per_page": 50, "branch": ref}, timeout=20
        )
        if response.status_code != 200:
            raise RuntimeError(f"Unable to inspect active V-2.0 Hosting workflow (HTTP {response.status_code}).")
        active_runs = [
            item for item in response.json().get("workflow_runs", [])
            if str(item.get("status", "")).lower() in active_statuses
            and str(item.get("head_branch", "")) == ref
            and str(item.get("event", "")).lower() in {"workflow_dispatch", "workflow_call", "push"}
        ]

    reset_state = bool(instance.get("resetted") or instance.get("unregistered"))
    if reset_state and active_runs:
        reset_at = None
        try:
            reset_at = datetime.fromisoformat(str(instance.get("reset_at", "")).replace("Z", "+00:00"))
        except Exception:
            pass
        pre_reset = []
        post_reset = []
        for item in active_runs:
            try:
                created = datetime.fromisoformat(str(item.get("created_at", "")).replace("Z", "+00:00"))
            except Exception:
                created = None
            if reset_at is not None and created is not None and created > reset_at:
                post_reset.append(item)
            else:
                pre_reset.append(item)
        for item in pre_reset:
            cancel_hosting_workflow_run(repository, str(item.get("id", "")), headers)
        active_runs = post_reset

    if active_runs:
        previous_id = str(instance.get("run_id", ""))
        chosen = next((item for item in active_runs if str(item.get("id", "")) == previous_id), None)
        if chosen is None:
            chosen = max(active_runs, key=lambda item: str(item.get("created_at", "")))
        for duplicate in active_runs:
            if str(duplicate.get("id", "")) != str(chosen.get("id", "")):
                cancel_hosting_workflow_run(repository, str(duplicate.get("id", "")), headers)
        return {
            "workflow_run_id": chosen.get("id"),
            "html_url": chosen.get("html_url") or f"https://github.com/{repository}/actions/runs/{chosen.get('id')}",
            "ref": ref,
            "already_active": True,
            "active_workflow_count": 1,
        }

    # Fall back to the last registered run ID in case GitHub's workflow-scoped
    # listing is briefly delayed immediately after dispatch.
    previous_run_id = str(instance.get("run_id", ""))
    if previous_run_id.isdigit():
        previous = requests.get(
            f"https://api.github.com/repos/{repository}/actions/runs/{previous_run_id}",
            headers=headers, timeout=15
        )
        if previous.status_code == 200 and str(previous.json().get("status", "")).lower() in active_statuses:
            previous_data = previous.json()
            if not reset_state:
                return {
                    "workflow_run_id": previous_data.get("id") or int(previous_run_id),
                    "html_url": previous_data.get("html_url") or f"https://github.com/{repository}/actions/runs/{previous_run_id}",
                    "ref": ref,
                    "already_active": True,
                }
            cancel_hosting_workflow_run(repository, previous_run_id, headers)
        elif previous.status_code not in (200, 404, 410):
            raise RuntimeError(f"Unable to verify the previous GitHub Actions run (HTTP {previous.status_code}).")

    dispatched = requests.post(
        f"https://api.github.com/repos/{repository}/actions/workflows/hosting-dispatch.yml/dispatches",
        headers=headers,
        json={"ref": ref, "inputs": {"session_minutes": "300", "java_version": java_version}},
        timeout=20
    )
    if dispatched.status_code not in (200, 201, 204):
        detail = dispatched.text[:500].replace("\n", " ")
        raise RuntimeError(f"GitHub workflow dispatch failed (HTTP {dispatched.status_code}): {detail}")
    try:
        result = dispatched.json() if dispatched.content else {}
    except ValueError:
        result = {}
    return {
        "workflow_run_id": result.get("workflow_run_id"),
        "html_url": result.get("html_url") or f"https://github.com/{repository}/actions",
        "ref": ref,
        "already_active": False,
    }

@app.get("/health")
def health():
    return jsonify({
        "ok": True,
        "service": "UMN Central Registry",
        "domain": DOMAIN,
        "time": utc_now(),
    })


# UMN Persistent Tailscale state API
# GitHub Actions authenticates with short-lived OIDC tokens; no Hosting secret is required.
TAILSCALE_STATE_DIR = ROOT / "database" / "tailscale-devices"
TAILSCALE_STATE_AUDIENCE = "urn:umn-tailscale-state-v1"
GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
GITHUB_OIDC_JWKS = "https://token.actions.githubusercontent.com/.well-known/jwks"
GITHUB_OIDC_CLIENT = jwt.PyJWKClient(GITHUB_OIDC_JWKS, cache_keys=True)


def _workflow_ref_path(value):
    expected_prefix = "Iustin-dev2014/Minecraft-Hosting/"
    value = str(value or "")
    if not value.startswith(expected_prefix) or "@" not in value:
        return None
    path, ref = value[len(expected_prefix):].rsplit("@", 1)
    if ref != "refs/heads/main":
        return None
    if path not in {
        ".github/workflows/hosting-dispatch.yml",
        ".github/workflows/hosting-V1.19-umn.yml",
    }:
        return None
    return path


def _lookup_workflow_blob_sha(path, commit_sha):
    repository = "Iustin-dev2014/Minecraft-Hosting"
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    response = requests.get(
        f"https://api.github.com/repos/{repository}/contents/{path}",
        headers=headers, params={"ref": commit_sha}, timeout=15,
    )
    if response.status_code == 404:
        return None, "not_found"
    if response.status_code != 200:
        return None, "unavailable"
    try:
        data = response.json()
        if data.get("path") != path:
            return None, "not_found"
        blob_sha = str(data.get("sha", ""))
        if not re.fullmatch(r"[0-9a-fA-F]{40}", blob_sha):
            return None, "not_found"
        return blob_sha.lower(), None
    except Exception:
        return None, "unavailable"


def _workflow_sha_is_approved(sha, workflow_ref, approved_commits, approved_blobs):
    sha = str(sha or "")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        return False, "invalid_workflow_sha"
    if sha.lower() in approved_commits:
        return True, "approved_archived_commit"
    path = _workflow_ref_path(workflow_ref)
    if not path:
        return False, "unapproved_workflow_ref"
    blob_sha, error = _lookup_workflow_blob_sha(path, sha)
    if error in {"unavailable", "not_found"}:
        # A GitHub Contents 404 for a valid OIDC workflow SHA may be a transient
        # visibility race. Fail closed with HTTP 503; do not persist a violation.
        return False, "workflow_sha_lookup_unavailable"
    if not blob_sha or blob_sha not in approved_blobs:
        return False, "unapproved_workflow_content"
    return True, "approved_archived_content"


def is_foreign_repository_identity(claims):
    """True only when GitHub OIDC proves this run belongs to a different repository/account."""
    expected_owner = "Iustin-dev2014"
    expected_repository = "Iustin-dev2014/Minecraft-Hosting"
    expected_owner_id = "344413631"
    expected_repository_id = "1473573546"
    owner = str(claims.get("repository_owner", "")).strip()
    repository = str(claims.get("repository", "")).strip()
    owner_id = str(claims.get("repository_owner_id", "")).strip()
    repository_id = str(claims.get("repository_id", "")).strip()
    # Missing identity is not proof of a fork. It must never cause a persistent lock.
    if not owner or not repository or not owner_id.isdigit() or not repository_id.isdigit():
        return False
    return (
        owner.lower() != expected_owner.lower()
        or repository.lower() != expected_repository.lower()
        or owner_id != expected_owner_id
        or repository_id != expected_repository_id
    )


def approved_runner_workflow(claims):
    """Trust runs from the canonical Hosting repository; reject foreign forks separately."""
    if is_foreign_repository_identity(claims):
        return False, "foreign_repository_identity"
    owner = str(claims.get("repository_owner", "")).lower()
    repository = str(claims.get("repository", "")).lower()
    owner_id = str(claims.get("repository_owner_id", ""))
    repository_id = str(claims.get("repository_id", ""))
    if (owner != "iustin-dev2014" or repository != "iustin-dev2014/minecraft-hosting"
            or owner_id != "344413631" or repository_id != "1473573546"):
        return False, "repository_identity_unavailable"
    event_name = str(claims.get("event_name", ""))
    if event_name not in {"workflow_dispatch", "workflow_call", "push"}:
        return False, "unsupported_event"
    if claims.get("ref") != "refs/heads/main":
        return False, "non_main_ref"
    workflow_ref = str(claims.get("workflow_ref", ""))
    job_workflow_ref = str(claims.get("job_workflow_ref", ""))
    workflow_path = _workflow_ref_path(workflow_ref)
    job_path = _workflow_ref_path(job_workflow_ref) if job_workflow_ref else None
    if workflow_path not in {
        ".github/workflows/hosting-dispatch.yml",
        ".github/workflows/hosting-V1.19-umn.yml",
    }:
        return False, "unapproved_workflow"
    # A push-triggered caller is accepted only when it is the approved
    # hosting-dispatch workflow AND it invokes the exact reusable Hosting
    # workflow verified below through job_workflow_ref.
    if event_name == "push" and workflow_path == ".github/workflows/hosting-dispatch.yml" and not job_workflow_ref:
        return False, "missing_reusable_workflow_identity"
    if job_workflow_ref and job_path != ".github/workflows/hosting-V1.19-umn.yml":
        return False, "unapproved_job_workflow"
    if workflow_path == ".github/workflows/hosting-dispatch.yml" and not job_workflow_ref:
        return False, "missing_reusable_workflow_identity"
    # Normal Owner actions must not be gated on workflow blob hashes.
    # Reset/restart/dispatch from the canonical repository are trusted by immutable identity.
    return True, "approved"


def should_lock_for_manual_workflow_change(claims, reason):
    # Persistent lock is reserved exclusively for a verified foreign fork/repository identity.
    return is_foreign_repository_identity(claims)



def verify_runner_oidc():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        app.logger.warning("Rejected state request: missing Bearer authorization.")
        abort(403)
    token = header[7:].strip()
    if not token or len(token) > 20000:
        app.logger.warning("Rejected state request: invalid OIDC token length.")
        abort(403)
    try:
        signing_key = GITHUB_OIDC_CLIENT.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token, signing_key.key, algorithms=["RS256"],
            audience=TAILSCALE_STATE_AUDIENCE, issuer=GITHUB_OIDC_ISSUER,
            options={"require": ["exp", "iat", "jti", "sub"]},
            leeway=30,
        )
    except Exception as exc:
        app.logger.warning("Rejected invalid GitHub OIDC state request: %s", type(exc).__name__)
        abort(403)
    approved, reason = approved_runner_workflow(claims)
    if not approved:
        app.logger.warning(
            "Rejected GitHub OIDC state request: reason=%s event=%s ref=%s workflow_ref=%s job_workflow_ref=%s repository_id=%s",
            reason,
            str(claims.get("event_name", ""))[:40],
            str(claims.get("ref", ""))[:120],
            str(claims.get("workflow_ref", ""))[:240],
            str(claims.get("job_workflow_ref", ""))[:240],
            str(claims.get("repository_id", ""))[:40],
        )
        if reason == "workflow_sha_lookup_unavailable" or reason.endswith("_workflow_sha_lookup_unavailable"):
            abort(503, description="Unable to verify archived workflow content with GitHub. Retry when GitHub API is available.")
        if should_lock_for_manual_workflow_change(claims, reason):
            record_security_violation(reason, claims)
        else:
            app.logger.info("Rejected workflow request without persistent security lock: reason=%s event=%s actor=%s",
                            reason, str(claims.get("event_name", ""))[:40],
                            str(claims.get("actor", claims.get("triggering_actor", "")))[:100])
        abort(403)
    if security_state().get("status") == "blocked":
        abort(423, description="UMN security lock is active. Owner approval is required in DASHBIRD.")
    return claims


def validate_state_identity(instance_id, payload, require_record):
    claims = verify_runner_oidc()
    repository_id = str(claims.get("repository_id", ""))
    repository = str(claims.get("repository", ""))
    owner_id = str(claims.get("repository_owner_id", ""))
    if not repository_id.isdigit() or instance_id != f"umn-{repository_id}":
        record_security_violation("instance_repository_identity_mismatch", claims)
        abort(403)
    if str(payload.get("repository_id", "")) != repository_id:
        record_security_violation("payload_repository_id_mismatch", claims)
        abort(403)
    registry = load_registry()
    record = registry.get("instances", {}).get(instance_id)
    if require_record:
        if not isinstance(record, dict):
            abort(403)
        if (str(record.get("repository_id", "")) != repository_id
                or str(record.get("repository", "")).lower() != repository.lower()
                or str(record.get("account_id", "")) != owner_id):
            record_security_violation("registered_immutable_identity_mismatch", claims)
            abort(403)
    return claims, record


def tailscale_state_encryption_key():
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\r\n", "\n").replace("\\n", "\n")
    if not private_key:
        raise RuntimeError("Admin state-encryption root is unavailable.")
    return hashlib.sha256(b"UMN-TAILSCALE-STATE-V1\0" + private_key.encode("utf-8")).digest()


def tailscale_state_path(instance_id):
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        abort(404)
    return TAILSCALE_STATE_DIR / f"{instance_id}.json"


def restore_tailscale_state_snapshot(instance_id, destination):
    """Hydrate a missing runner-local snapshot from the private Admin main branch."""
    repository = "Iustin-dev2014/Admin"
    relative_path = (Path("database") / "tailscale-devices" / f"{instance_id}.json").as_posix()
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    response = requests.get(
        f"https://api.github.com/repos/{repository}/contents/{relative_path}",
        headers=headers, params={"ref": BRANCH}, timeout=20,
    )
    if response.status_code == 404:
        return False
    if response.status_code != 200:
        raise RuntimeError(f"Private Admin snapshot lookup failed (HTTP {response.status_code}).")
    try:
        raw = __import__("base64").b64decode(response.json().get("content", ""), validate=False)
        if not raw or len(raw) > 1024 * 1024:
            raise ValueError("Encrypted snapshot is empty or oversized.")
        envelope = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise RuntimeError("Private Admin returned an invalid encrypted Tailscale snapshot.") from exc
    if envelope.get("schema_version") != 1 or envelope.get("instance_id") != instance_id:
        raise RuntimeError("Private Admin snapshot identity does not match the requested instance.")
    atomic_json(destination, envelope)
    app.logger.info("Hydrated encrypted Tailscale snapshot for %s from private Admin main.", instance_id)
    return True


@app.post("/get/tailscale-state/<instance_id>/restore")
def restore_tailscale_state(instance_id):
    payload = request.get_json(silent=True) or {}
    claims, record = validate_state_identity(instance_id, payload, require_record=False)
    if isinstance(record, dict) and (
            record.get("revoked")
            or str(record.get("repository_id", "")) != str(claims.get("repository_id", ""))
            or str(record.get("repository", "")).lower() != str(claims.get("repository", "")).lower()
            or str(record.get("account_id", "")) != str(claims.get("repository_owner_id", ""))):
        abort(403)
    path = tailscale_state_path(instance_id)
    if not path.is_file():
        try:
            restore_tailscale_state_snapshot(instance_id, path)
        except Exception as exc:
            app.logger.exception("Private encrypted Tailscale snapshot lookup failed for %s", instance_id)
            return jsonify(ok=False, error="state_storage_unavailable",
                           detail=type(exc).__name__), 503
    if not path.is_file():
        # Only a confirmed private-repository 404 permits the orphan-device
        # check and a possible state_not_found response. GitHub/API failures
        # are 503 and must never authorize a replacement device.
        previous_device_id = str(payload.get("previous_device_id", "")).strip()
        if previous_device_id:
            if not re.fullmatch(r"[A-Za-z0-9]{8,80}", previous_device_id):
                return jsonify(ok=False, error="invalid_previous_device_id"), 400
            api_key = os.environ.get("UMN_TS_USER_API_KEY", "").strip()
            if not api_key:
                app.logger.error("Tailscale device-read API credential is unavailable during orphan check")
                return jsonify(ok=False, error="orphan_check_unavailable", instance_id=instance_id), 503
            try:
                device_response = requests.get(
                    f"https://api.tailscale.com/api/v2/device/{previous_device_id}",
                    auth=(api_key, ""), timeout=8,
                )
                if device_response.status_code == 200:
                    device = device_response.json()
                    return jsonify(
                        ok=False, error="orphaned_tailscale_device",
                        instance_id=instance_id,
                        device_id=str(device.get("id", previous_device_id)),
                        tailscale_ips=[str(x) for x in (device.get("addresses") or [])],
                        message="The saved Tailscale Device ID still exists in the tailnet, but its encrypted daemon state is missing. No replacement may be created until that exact device is recovered or explicitly removed.",
                    ), 409
                if device_response.status_code != 404:
                    app.logger.error(
                        "Tailscale device lookup for %s returned HTTP %s",
                        previous_device_id, device_response.status_code,
                    )
                    return jsonify(ok=False, error="orphan_check_unavailable", instance_id=instance_id), 503
            except Exception:
                app.logger.exception("Tailscale API lookup failed for saved Hosting device %s", previous_device_id)
                return jsonify(ok=False, error="orphan_check_unavailable", instance_id=instance_id), 503
        try:
            status = subprocess.run(
                ["tailscale", "status", "--json"], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=8, check=True,
            )
            peers = json.loads(status.stdout).get("Peer", {})
            for peer in (peers.values() if isinstance(peers, dict) else []):
                peer_id = str(peer.get("ID", ""))
                peer_hostname = str(peer.get("HostName", "")).split(".")[0]
                if peer_hostname == instance_id:
                    return jsonify(
                        ok=False, error="orphaned_tailscale_device",
                        instance_id=instance_id,
                        device_id=peer_id,
                        tailscale_ips=[str(x) for x in (peer.get("TailscaleIPs") or [])],
                        message="A Tailscale device with this stable hostname is still present in the tailnet, but its encrypted daemon state is missing. No replacement may be created until that existing device is recovered or explicitly removed.",
                    ), 409
        except Exception:
            app.logger.exception("Could not check the tailnet for an orphaned Hosting device %s", instance_id)
            return jsonify(ok=False, error="orphan_check_unavailable", instance_id=instance_id), 503
        return jsonify(ok=False, error="state_not_found", instance_id=instance_id), 404
    if isinstance(record, dict) and (
            record.get("revoked")
            or str(record.get("repository_id", "")) != str(claims.get("repository_id", ""))
            or str(record.get("repository", "")).lower() != str(claims.get("repository", "")).lower()
            or str(record.get("account_id", "")) != str(claims.get("repository_owner_id", ""))):
        abort(403)
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives import hashes
        envelope = read_json(path, {})
        if envelope.get("schema_version") != 1 or envelope.get("instance_id") != instance_id:
            raise ValueError("Invalid encrypted state envelope")
        nonce = __import__("base64").b64decode(envelope["nonce"], validate=True)
        ciphertext = __import__("base64").b64decode(envelope["ciphertext"], validate=True)
        state = AESGCM(tailscale_state_encryption_key()).decrypt(nonce, ciphertext, instance_id.encode())
        public_pem = str(payload.get("public_key", "")).encode("utf-8")
        if len(public_pem) > 10000:
            abort(400)
        public_key = serialization.load_pem_public_key(public_pem)
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
            abort(400)
        session_key = secrets.token_bytes(32)
        state_nonce = secrets.token_bytes(12)
        state_ciphertext = AESGCM(session_key).encrypt(state_nonce, state, instance_id.encode())
        wrapped_key = public_key.encrypt(
            session_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=None),
        )
        return jsonify(
            ok=True, instance_id=instance_id,
            wrapped_key=__import__("base64").b64encode(wrapped_key).decode("ascii"),
            nonce=__import__("base64").b64encode(state_nonce).decode("ascii"),
            ciphertext=__import__("base64").b64encode(state_ciphertext).decode("ascii"),
        )
    except HTTPException:
        raise
    except Exception as exc:
        # Keep the sensitive state and encryption material out of responses/logs,
        # but identify the failure class so operators can distinguish key mismatch,
        # malformed envelope, and invalid runner public-key requests.
        app.logger.exception(
            "Unable to restore persistent Tailscale state for %s (exception=%s)",
            instance_id, type(exc).__name__,
        )
        if type(exc).__name__ == "InvalidTag":
            return jsonify(ok=False, error="state_decryption_failed", detail="The stored encrypted state could not be authenticated with the current Admin encryption root."), 409
        if isinstance(exc, (ValueError, KeyError, TypeError)):
            return jsonify(ok=False, error="state_envelope_invalid", detail=type(exc).__name__), 422
        return jsonify(ok=False, error="state_restore_failed", detail=type(exc).__name__), 500


@app.put("/get/tailscale-state/<instance_id>")
def save_tailscale_state(instance_id):
    payload = request.get_json(silent=True) or {}
    claims, record = validate_state_identity(instance_id, payload, require_record=False)
    if isinstance(record, dict) and (
            record.get("revoked")
            or str(record.get("repository_id", "")) != str(claims.get("repository_id", ""))
            or str(record.get("repository", "")).lower() != str(claims.get("repository", "")).lower()
            or str(record.get("account_id", "")) != str(claims.get("repository_owner_id", ""))):
        abort(403)
    encoded = str(payload.get("state", ""))
    if not encoded or len(encoded) > 12 * 1024 * 1024:
        return jsonify(ok=False, error="invalid_state_size"), 413
    try:
        raw_state = __import__("base64").b64decode(encoded, validate=True)
        if not raw_state or len(raw_state) > 8 * 1024 * 1024:
            raise ValueError("State file size is outside the permitted range")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(tailscale_state_encryption_key()).encrypt(
            nonce, raw_state, instance_id.encode()
        )
        path = tailscale_state_path(instance_id)
        envelope = {
            "schema_version": 1,
            "instance_id": instance_id,
            "nonce": __import__("base64").b64encode(nonce).decode("ascii"),
            "ciphertext": __import__("base64").b64encode(ciphertext).decode("ascii"),
            "saved_at": utc_now(),
        }
        with LOCK:
            # Persist this security-critical blob with the GitHub Contents API.
            # The runner and Admin API can write the same branch concurrently;
            # a local git push/rebase is unsafe for this single-file transaction.
            repository = "Iustin-dev2014/Admin"
            token = github_installation_token(repository)
            headers = {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            # Keep the repository path independent of the local state directory; tests may relocate that directory outside ROOT.
            repository_state_path = (Path("database") / path.relative_to(TAILSCALE_STATE_DIR.parent)).as_posix()
            content_url = f"https://api.github.com/repos/{repository}/contents/{repository_state_path}"
            encoded_content = __import__("base64").b64encode(
                (json.dumps(envelope, indent=2, sort_keys=True) + "\n").encode("utf-8")
            ).decode("ascii")
            saved = False
            for attempt in range(1, 7):
                current = requests.get(content_url, headers=headers, params={"ref": BRANCH}, timeout=20)
                if current.status_code == 200:
                    content_sha = str(current.json().get("sha", ""))
                    if not content_sha:
                        raise RuntimeError("GitHub did not return the existing encrypted-state file SHA.")
                elif current.status_code == 404:
                    content_sha = ""
                else:
                    raise RuntimeError(f"GitHub could not inspect the encrypted-state file (HTTP {current.status_code}).")
                body = {
                    "message": f"UMN: save encrypted Tailscale identity for {instance_id}",
                    "content": encoded_content,
                    "branch": BRANCH,
                }
                if content_sha:
                    body["sha"] = content_sha
                response = requests.put(content_url, headers=headers, json=body, timeout=30)
                if response.status_code in (200, 201):
                    saved = True
                    break
                if response.status_code not in (409, 422):
                    raise RuntimeError(f"GitHub rejected encrypted-state persistence (HTTP {response.status_code}).")
                time.sleep(min(attempt, 5))
            if not saved:
                raise RuntimeError("Encrypted-state file changed concurrently; GitHub Contents API retries were exhausted.")
            atomic_json(path, envelope)
        return jsonify(ok=True, saved=True, instance_id=instance_id, bytes=len(raw_state))
    except ValueError as exc:
        app.logger.warning("Rejected malformed Tailscale state for %s: %s", instance_id, exc)
        return jsonify(ok=False, error="invalid_state", detail=str(exc)[:240]), 400
    except RuntimeError as exc:
        app.logger.exception("Tailscale state persistence unavailable for %s", instance_id)
        return jsonify(ok=False, error="state_persistence_unavailable", detail=str(exc)[:300]), 503
    except Exception:
        app.logger.exception("Unable to persist Tailscale state for %s", instance_id)
        return jsonify(ok=False, error="state_persistence_failed"), 503


def ensure_owner_credentials(instance_id):
    """Provision a random private Owner hash; the plaintext is discarded."""
    path = CREDENTIALS_DIR / f"{instance_id}.json"
    if path.exists():
        users = read_json(path, {})
        owner = users.get("owner") if isinstance(users, dict) else None
        if (not isinstance(owner, dict) or owner.get("role") != "Owner"
                or not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(owner.get("password", "")))):
            raise RuntimeError("Private Owner credential record is invalid; refusing to overwrite it.")
        return users, False
    password = secrets.token_urlsafe(48)
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 260000).hex()
    users = {"owner": {
        "password": salt + "$" + digest,
        "password_ciphertext": encrypt_owner_password(password),
        "role": "Owner",
    }}
    atomic_json(path, users)
    return users, True


def tailscale_share_api_key():
    # Device-share invitations require a user-owned Tailscale API key.
    # OAuth client tokens used for DNS and OIDC federation are not accepted.
    return os.environ.get("UMN_TS_USER_API_KEY", "").strip()


def tailscale_device_for_instance(instance):
    api_key = tailscale_share_api_key()
    if not api_key:
        raise RuntimeError("Private Admin secret UMN_TS_USER_API_KEY is not configured.")
    ip = str(instance.get("tailscale_ip", ""))
    hostname = str(instance.get("instance_id", ""))
    if not ip or not INSTANCE_ID_RE.fullmatch(hostname):
        raise RuntimeError("Registered runner identity is incomplete.")
    response = requests.get("https://api.tailscale.com/api/v2/tailnet/-/devices",
                            auth=(api_key, ""), timeout=20)
    if response.status_code != 200:
        raise RuntimeError(f"Tailscale device inventory returned HTTP {response.status_code}.")
    payload = response.json()
    devices = payload.get("devices", []) if isinstance(payload, dict) else payload
    matches = []
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict):
            continue
        addresses = device.get("addresses") or device.get("tailscaleIPs") or []
        tags = device.get("tags") or []
        name = str(device.get("hostname") or device.get("name") or "").split(".")[0]
        if (name == hostname and ip in {str(value) for value in addresses}
                and "tag:umn-instance" in {str(value) for value in tags}
                and device.get("id")):
            matches.append(device)
    if len(matches) != 1:
        raise RuntimeError(f"Expected exactly one Tailscale device for {hostname} at {ip}; found {len(matches)}.")
    return str(matches[0]["id"])


def create_tailscale_share(instance_id, force=False):
    api_key = tailscale_share_api_key()
    if not api_key:
        raise RuntimeError("Private Admin secret UMN_TS_USER_API_KEY is not configured.")
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")):
            raise RuntimeError("Only a currently registered, non-revoked runner can be shared.")
        epoch = int(registry.get("registration_epoch", 1))
        previous = dict(instance.get("tailscale_share") or {})
        if (not force and previous.get("invite_id")
                and int(previous.get("registration_epoch", 0)) == epoch):
            return {"created": False, "invite_id": str(previous["invite_id"]),
                    "device_id": str(previous.get("device_id", ""))}
        device_ip = str(instance.get("tailscale_ip", ""))
        device_id = tailscale_device_for_instance(instance)
    base = "https://api.tailscale.com/api/v2"
    auth = (api_key, "")
    old_invite_id = str(previous.get("invite_id", ""))
    if old_invite_id:
        revoked = requests.delete(f"{base}/device-invites/{old_invite_id}",
                                  auth=auth, timeout=20)
        if revoked.status_code not in (200, 204, 404):
            raise RuntimeError(f"Tailscale could not revoke the previous share (HTTP {revoked.status_code}).")
    response = requests.post(
        f"{base}/device/{device_id}/device-invites", auth=auth,
        headers={"Content-Type": "application/json"},
        json=[{"multiUse": False, "allowExitNode": False}], timeout=20,
    )
    if response.status_code not in (200, 201):
        raise RuntimeError(f"Tailscale share creation returned HTTP {response.status_code}.")
    invites = response.json()
    invite = invites[0] if isinstance(invites, list) and invites else {}
    invite_url, invite_id = str(invite.get("inviteUrl", "")), str(invite.get("id", ""))
    if (not invite_id or not invite_url.startswith("https://login.tailscale.com/admin/invite/")):
        raise RuntimeError("Tailscale returned an invalid device-share invitation.")
    with LOCK:
        registry = load_registry()
        current = registry.get("instances", {}).get(instance_id)
        if (not current or current.get("revoked") or current.get("resetted")
                or current.get("unregistered")
                or int(registry.get("registration_epoch", 1)) != epoch
                or str(current.get("tailscale_ip", "")) != device_ip):
            try:
                requests.delete(f"{base}/device-invites/{invite_id}", auth=auth, timeout=20)
            finally:
                raise RuntimeError("Runner registration changed during share creation; invitation revoked.")
        current["tailscale_share"] = {
            "device_id": device_id, "invite_id": invite_id,
            "registration_epoch": epoch, "created_at": utc_now(), "accepted": False,
        }
        registry["updated_at"] = utc_now()
        atomic_json(DB_PATH, registry)
        commit_registry(f"UMN: create isolated Tailscale share for {instance_id}")
    return {"created": True, "invite_id": invite_id, "device_id": device_id,
            "invite_url": invite_url}


def get_tailscale_share_url(instance_id):
    api_key = tailscale_share_api_key()
    if not api_key:
        raise RuntimeError("Private Admin secret UMN_TS_USER_API_KEY is not configured.")
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")):
            raise RuntimeError("Runner is not currently eligible for sharing.")
        share = dict(instance.get("tailscale_share") or {})
        epoch = int(registry.get("registration_epoch", 1))
        if not share.get("invite_id") or int(share.get("registration_epoch", 0)) != epoch:
            raise RuntimeError("No current Tailscale share exists for this registration.")
        device_id, invite_id = str(share.get("device_id", "")), str(share.get("invite_id", ""))
    response = requests.get(f"https://api.tailscale.com/api/v2/device/{device_id}/device-invites",
                            auth=(api_key, ""), timeout=20)
    if response.status_code != 200:
        raise RuntimeError(f"Tailscale could not read device invitations (HTTP {response.status_code}).")
    invites = response.json()
    for invite in invites if isinstance(invites, list) else []:
        if str(invite.get("id", "")) == invite_id:
            url = str(invite.get("inviteUrl", ""))
            if url.startswith("https://login.tailscale.com/admin/invite/") and not invite.get("accepted"):
                return url
            if invite.get("accepted"):
                raise RuntimeError("This invitation was already accepted; regenerate only if access was lost.")
    raise RuntimeError("The current Tailscale invitation is no longer available. Generate a new share link.")


@app.post("/api/v1/register")
def register_instance():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    required = [
        "instance_id", "account_login", "account_id", "repository",
        "repository_id", "run_id", "run_attempt", "workflow",
    ]
    missing = [key for key in required if payload.get(key) in (None, "")]
    if missing:
        return jsonify({"ok": False, "error": "missing_fields", "fields": missing}), 400

    instance_id = str(payload["instance_id"])
    repository = str(payload["repository"])
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400
    if not REPOSITORY_RE.fullmatch(repository):
        return jsonify({"ok": False, "error": "invalid_repository"}), 400
    dashboard_url = str(payload.get("dashboard_url", ""))
    if dashboard_url and not DASHBOARD_URL_RE.fullmatch(dashboard_url):
        return jsonify({"ok": False, "error": "invalid_dashboard_url"}), 400

    supplied_ip = str(payload.get("tailscale_ip") or remote_ip)
    if supplied_ip != remote_ip:
        return jsonify({"ok": False, "error": "tailscale_ip_mismatch"}), 403

    now = utc_now()
    dns_name = f"{instance_id}.{DOMAIN}"
    with LOCK:
        registry = load_registry()
        instances = registry.setdefault("instances", {})
        old = instances.get(instance_id, {})
        if old.get("revoked"):
            return jsonify({"ok": False, "error": "revoked", "instance_id": instance_id}), 403
        if (old.get("resetted") or old.get("unregistered")) and str(payload.get("run_id", "")) == str(old.get("run_id", "")):
            return jsonify(ok=False, error="reset_requires_fresh_workflow_run",
                           message="This runner was reset by Admin. A new GitHub Actions workflow run is required before registration can be restored."), 409
        with RESET_JOBS_LOCK:
            active_reset = RESET_JOBS.get(RESET_ACTIVE_JOB) if RESET_ACTIVE_JOB else None
            if active_reset and active_reset.get("status") in {"queued", "running"}:
                return jsonify(ok=False, error="reset_in_progress",
                               message="Registration is paused until the active Reset All job finishes."), 423
        record = {
            "instance_id": instance_id,
            "locked": bool(old.get("locked", False)),
            "lock_reason": str(old.get("lock_reason", "")),
            "lock_updated_at": old.get("lock_updated_at"),
            "policy_version": int(old.get("policy_version", 1)),
            "account_login": str(payload["account_login"]),
            "account_id": str(payload["account_id"]),
            "actor": str(payload.get("actor", "")),
            "actor_id": str(payload.get("actor_id", "")),
            "repository": repository,
            "repository_id": str(payload["repository_id"]),
            "run_id": str(payload["run_id"]),
            "run_attempt": str(payload["run_attempt"]),
            "workflow": str(payload["workflow"]),
            "workflow_ref": str(payload.get("workflow_ref", "")),
            "ref": str(payload.get("ref", "")),
            "sha": str(payload.get("sha", "")),
            "event_name": str(payload.get("event_name", "")),
            "java_version": str(payload.get("java_version", "")),
            "tailscale_ip": remote_ip,
            "dns_name": dns_name,
            "minecraft_address": str(payload.get("minecraft_address", "")),
            "dashboard_url": dashboard_url,
            "server_software": str(payload.get("server_software", "")),
            "minecraft_version": str(payload.get("minecraft_version", "")),
            "status": "starting",
            "minecraft_status": str(payload.get("status", "starting")),
            "registered_at": old.get("registered_at", now),
            "last_seen": now,
            "revoked": False,
            "resetted": False,
            "unregistered": False,
            "reset_at": None,
            "reset_reason": "",
            "tailscale_share": old.get("tailscale_share", {}),
        }
        # A fresh registration clears RESETTED while retaining the private Owner hash.
        try:
            _, credential_created = ensure_owner_credentials(instance_id)
            instances[instance_id] = record
            registry["updated_at"] = now
            atomic_json(DB_PATH, registry)
            write_hosts(registry)
            persist_paths(
                [DB_PATH, HOSTS_PATH] + ([CREDENTIALS_DIR / f"{instance_id}.json"] if credential_created else []),
                f"UMN: register instance {instance_id}",
            )
        except Exception as exc:
            app.logger.exception("Central registration failed for %s", instance_id)
            return jsonify(ok=False, error="registration_persistence_failed",
                           detail=f"{type(exc).__name__}: {str(exc)[:700]}",
                           instance_id=instance_id), 503
    share_status = "pending"
    try:
        # First registration after boot or Reset All; ordinary workflow reruns reuse the invite.
        share_result = create_tailscale_share(instance_id, force=False)
        share_status = "created" if share_result.get("created") else "already_created"
    except Exception as exc:
        app.logger.warning("Automatic Tailscale share pending for %s: %s", instance_id, exc)
    return jsonify({"ok": True, "registered": True, "instance_id": instance_id, "dns_name": dns_name, "admin_time": now,
                    "locked": bool(record.get("locked")), "policy_version": int(record.get("policy_version", 1)),
                    "registration_epoch": int(registry.get("registration_epoch", 1)),
                    "tailscale_share": share_status})


@app.get("/api/v1/registration/status")
def registration_status():
    remote_ip = require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    repository_id = request.args.get("repository_id", "")
    run_id = request.args.get("run_id", "")
    run_attempt = request.args.get("run_attempt", "")
    account_id = request.args.get("account_id", "")
    if (not INSTANCE_ID_RE.fullmatch(instance_id) or not repository_id.isdigit()
            or (run_id and not run_id.isdigit())
            or (run_attempt and not run_attempt.isdigit())):
        return jsonify(ok=False, error="invalid_identity"), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify(ok=True, registered=False, authoritative=True), 404
        if str(record.get("repository_id", "")) != repository_id:
            return jsonify(ok=False, error="identity_conflict"), 409
        # A new GitHub-hosted runner has a new run_id and usually a new
        # Tailscale IP. Bind both only after the tagged peer proves the same
        # immutable GitHub repository AND account identity.
        if run_id and str(record.get("account_id", "")) != account_id:
            return jsonify(ok=False, error="account_identity_conflict"), 403
        if bool(record.get("resetted")) or bool(record.get("unregistered")):
            reset_response = jsonify(ok=True, registered=False, unregistered=True, resetted=True,
                                     authoritative=True, instance_id=instance_id,
                                     reason="fresh_registration_required",
                                     requires_new_run=bool(run_id and str(record.get("run_id", "")) == run_id))
            if run_id and str(record.get("run_id", "")) == run_id:
                return reset_response, 409
            return reset_response, 404
        changed = False
        if record.get("tailscale_ip") != remote_ip:
            record["tailscale_ip"] = remote_ip
            changed = True
        if run_id and str(record.get("run_id", "")) != run_id:
            record["run_id"] = run_id
            record["run_attempt"] = run_attempt or "1"
            record["status"] = "starting"
            changed = True
        elif run_id and run_attempt and str(record.get("run_attempt", "")) != run_attempt:
            record["run_attempt"] = run_attempt
            changed = True
        if changed:
            record["last_seen"] = utc_now()
            registry["updated_at"] = record["last_seen"]
            atomic_json(DB_PATH, registry)
            write_hosts(registry)
            commit_registry(f"UMN: refresh runner identity for {instance_id}")
        return jsonify(ok=True, registered=True, authoritative=True, instance_id=instance_id,
                       run_id=record.get("run_id", ""), dns_name=record.get("dns_name", ""),
                       locked=bool(record.get("locked")), lock_reason=record.get("lock_reason", ""),
                       resetted=bool(record.get("resetted", False)),
                       registered_at=record.get("registered_at"),
                       policy_version=int(record.get("policy_version", 1)),
                       registration_epoch=int(registry.get("registration_epoch", 1)))



def encrypt_owner_password(password):
    wrapping_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(wrapping_key).encrypt(
        nonce, password.encode("utf-8"), b"UMN-OWNER-PASSWORD-v2"
    )
    wrapped_key = stalwart_signing_key().public_key().encrypt(
        wrapping_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-OWNER-WRAP-v2"),
    )
    return json.dumps({
        "algorithm": "AES-256-GCM + RSA-OAEP-SHA256",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted).decode("ascii"),
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
    }, separators=(",", ":"), sort_keys=True)


def decrypt_owner_password(ciphertext):
    # Backward compatibility: older records used direct RSA-OAEP encryption,
    # whose maximum plaintext size depends on the GitHub App RSA key length.
    try:
        envelope = json.loads(ciphertext)
    except (TypeError, ValueError):
        envelope = None
    if isinstance(envelope, dict):
        if envelope.get("algorithm") != "AES-256-GCM + RSA-OAEP-SHA256":
            raise RuntimeError("Stored Owner password encryption format is unsupported.")
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        encrypted = base64.b64decode(envelope["ciphertext"], validate=True)
        wrapped_key = base64.b64decode(envelope["wrapped_key"], validate=True)
        if len(nonce) != 12 or len(wrapped_key) > 2048 or len(encrypted) > 1024:
            raise RuntimeError("Stored Owner password encryption envelope is malformed.")
        wrapping_key = stalwart_signing_key().decrypt(
            wrapped_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=b"UMN-OWNER-WRAP-v2"),
        )
        return AESGCM(wrapping_key).decrypt(
            nonce, encrypted, b"UMN-OWNER-PASSWORD-v2"
        ).decode("utf-8")
    encrypted = base64.b64decode(ciphertext, validate=True)
    return stalwart_signing_key().decrypt(
        encrypted,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-OWNER-PASSWORD-v1"),
    ).decode("utf-8")


def verify_owner_password(password, stored):
    try:
        salt, expected = str(stored).split("$", 1)
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), 260000
        ).hex()
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def encrypt_root_ca_private_key(private_key_pem):
    wrapping_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(wrapping_key).encrypt(
        nonce, private_key_pem, b"UMN-ROOT-CA-KEY-v1"
    )
    wrapped_key = stalwart_signing_key().public_key().encrypt(
        wrapping_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-ROOT-CA-WRAP-v1"),
    )
    return {
        "algorithm": "AES-256-GCM + RSA-OAEP-SHA256",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
    }


def decrypt_root_ca_private_key(envelope):
    if not isinstance(envelope, dict) or envelope.get("algorithm") != "AES-256-GCM + RSA-OAEP-SHA256":
        raise RuntimeError("The stored UMN Root CA private-key envelope is unsupported.")
    try:
        wrapped_key = base64.b64decode(envelope["wrapped_key"], validate=True)
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        if len(nonce) != 12 or len(wrapped_key) > 2048 or len(ciphertext) > 16384:
            raise ValueError("Invalid encrypted key envelope size.")
        wrapping_key = stalwart_signing_key().decrypt(
            wrapped_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(), label=b"UMN-ROOT-CA-WRAP-v1"),
        )
        return AESGCM(wrapping_key).decrypt(
            nonce, ciphertext, b"UMN-ROOT-CA-KEY-v1"
        )
    except Exception as exc:
        raise RuntimeError("The UMN Root CA private key could not be authenticated and decrypted.") from exc


def normalize_root_ca_config(raw):
    raw = raw if isinstance(raw, dict) else {}
    def field(name, limit=128):
        value = str(raw.get(name, "")).strip()
        if len(value) > limit:
            raise ValueError(f"{name} must not exceed {limit} characters.")
        return value

    common_name = field("common_name", 64)
    if not common_name:
        raise ValueError("Common Name (CN) is required.")
    organization = field("organization", 64)
    organizational_unit = field("organizational_unit", 64)
    country = field("country", 2).upper()
    state = field("state", 64)
    locality = field("locality", 64)
    email = field("email", 254)
    if country and not re.fullmatch(r"[A-Z]{2}", country):
        raise ValueError("Country must be a two-letter ISO 3166-1 alpha-2 code.")
    if email and (len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)):
        raise ValueError("Certificate contact email is not valid.")
    validity = raw.get("validity_days", 3650)
    if isinstance(validity, bool):
        raise ValueError("Certificate validity must be a number of days.")
    try:
        validity = int(validity)
    except (TypeError, ValueError):
        raise ValueError("Certificate validity must be a number of days.")
    if validity < 90 or validity > 7300:
        raise ValueError("Root CA validity must be between 90 and 7300 days.")
    rsa_bits = raw.get("rsa_bits", 4096)
    if isinstance(rsa_bits, bool):
        raise ValueError("RSA key size is invalid.")
    try:
        rsa_bits = int(rsa_bits)
    except (TypeError, ValueError):
        raise ValueError("RSA key size is invalid.")
    if rsa_bits not in (3072, 4096):
        raise ValueError("Only RSA 3072 or RSA 4096 is supported.")
    signature_hash = str(raw.get("signature_hash", "sha256")).lower()
    if signature_hash not in {"sha256", "sha384", "sha512"}:
        raise ValueError("Signature hash must be SHA-256, SHA-384 or SHA-512.")
    path_length = raw.get("path_length", 0)
    if isinstance(path_length, bool):
        raise ValueError("CA path length is invalid.")
    try:
        path_length = int(path_length)
    except (TypeError, ValueError):
        raise ValueError("CA path length is invalid.")
    if path_length not in (0, 1):
        raise ValueError("CA path length must be 0 (leaf certificates only) or 1 (one subordinate CA).")
    raw_names = raw.get("permitted_dns_names", ["umn.internal"])
    if isinstance(raw_names, str):
        raw_names = re.split(r"[,\n;]+", raw_names)
    if not isinstance(raw_names, list) or not raw_names:
        raise ValueError("At least one permitted DNS suffix is required.")
    permitted = []
    for value in raw_names:
        name = str(value).strip().lower().lstrip(".").rstrip(".")
        labels = name.split(".") if name else []
        if (not name or len(name) > 253
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in labels)
                or not (name == "umn.internal" or name.endswith(".umn.internal"))):
            raise ValueError("Permitted DNS names must be valid names within umn.internal.")
        if name not in permitted:
            permitted.append(name)
    return {
        "common_name": common_name,
        "organization": organization,
        "organizational_unit": organizational_unit,
        "country": country,
        "state": state,
        "locality": locality,
        "email": email,
        "validity_days": validity,
        "rsa_bits": rsa_bits,
        "signature_hash": signature_hash,
        "path_length": path_length,
        "permitted_dns_names": permitted,
    }


def root_ca_status_document():
    if not ROOT_CA_PATH.is_file():
        return {
            "ok": True, "created": False, "state": "not_created",
            "config": {
                "common_name": "UMN Internal Root CA",
                "organization": "UMN",
                "organizational_unit": "Private Infrastructure",
                "country": "RO",
                "validity_days": 3650,
                "rsa_bits": 4096,
                "signature_hash": "sha256",
                "path_length": 0,
                "permitted_dns_names": ["umn.internal"],
            },
        }
    record = read_json(ROOT_CA_PATH, {})
    if record.get("schema_version") != 1 or record.get("state") not in {"draft", "created"}:
        raise RuntimeError("The stored UMN Root CA record is invalid; refusing to replace it.")
    created = record.get("state") == "created"
    return {
        "ok": True,
        "created": created,
        "state": record.get("state"),
        "config": record.get("config", {}),
        "created_at": record.get("created_at"),
        "updated_at": record.get("updated_at"),
        "not_before": record.get("not_before"),
        "not_after": record.get("not_after"),
        "serial_number": record.get("serial_number"),
        "fingerprint_sha256": record.get("fingerprint_sha256"),
        "subject": record.get("subject"),
        "issuer": record.get("issuer"),
        "certificate_version": record.get("certificate_version"),
    }


def build_root_ca_record(config):
    config = normalize_root_ca_config(config)
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=config["rsa_bits"]
    )
    subject = []
    if config["country"]:
        subject.append(x509.NameAttribute(NameOID.COUNTRY_NAME, config["country"]))
    if config["state"]:
        subject.append(x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, config["state"]))
    if config["locality"]:
        subject.append(x509.NameAttribute(NameOID.LOCALITY_NAME, config["locality"]))
    if config["organization"]:
        subject.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, config["organization"]))
    if config["organizational_unit"]:
        subject.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, config["organizational_unit"]))
    if config["email"]:
        subject.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, config["email"]))
    subject.append(x509.NameAttribute(NameOID.COMMON_NAME, config["common_name"]))
    distinguished_name = x509.Name(subject)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    builder = (
        x509.CertificateBuilder()
        .subject_name(distinguished_name)
        .issuer_name(distinguished_name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=config["validity_days"]))
        .add_extension(x509.BasicConstraints(ca=True, path_length=config["path_length"]), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=None, decipher_only=None,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()), critical=False)
    )
    permitted = []
    for name in config["permitted_dns_names"]:
        permitted.extend([x509.DNSName(name), x509.DNSName("." + name)])
    builder = builder.add_extension(
        x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None),
        critical=True,
    )
    hash_algorithm = {
        "sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512
    }[config["signature_hash"]]()
    certificate = builder.sign(private_key=private_key, algorithm=hash_algorithm)
    certificate_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    created_at = utc_now()
    return {
        "schema_version": 1,
        "state": "created",
        "config": config,
        "certificate_pem": certificate_pem,
        "encrypted_private_key": encrypt_root_ca_private_key(private_pem),
        "created_at": created_at,
        "updated_at": created_at,
        "not_before": (certificate.not_valid_before_utc.isoformat()
                       if hasattr(certificate, "not_valid_before_utc")
                       else certificate.not_valid_before.replace(tzinfo=timezone.utc).isoformat()),
        "not_after": (certificate.not_valid_after_utc.isoformat()
                      if hasattr(certificate, "not_valid_after_utc")
                      else certificate.not_valid_after.replace(tzinfo=timezone.utc).isoformat()),
        "serial_number": format(certificate.serial_number, "X"),
        "fingerprint_sha256": fingerprint,
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "certificate_version": "X.509 v3",
    }


def root_ca_runner_context(instance_id, remote_ip):
    registry = load_registry()
    instance = registry.get("instances", {}).get(instance_id)
    if not instance or instance.get("revoked") or instance.get("tailscale_ip") != remote_ip:
        abort(403)
    return instance


def queue_root_ca_refresh_commands():
    registry = load_registry()
    commands = load_commands()
    queued = set(
        item.get("instance_id") for item in commands.get("commands", [])
        if isinstance(item, dict) and item.get("command") == "refresh_ca"
        and item.get("status") == "queued"
    )
    created = []
    for instance_id, record in registry.get("instances", {}).items():
        if not INSTANCE_ID_RE.fullmatch(str(instance_id)) or not isinstance(record, dict) or record.get("revoked"):
            continue
        if instance_id in queued:
            continue
        item = {
            "command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}",
            "instance_id": instance_id,
            "command": "refresh_ca",
            "created_at": utc_now(),
            "status": "queued",
        }
        commands.setdefault("commands", []).append(item)
        created.append(item)
    if created:
        commands["updated_at"] = utc_now()
        atomic_json(COMMANDS_PATH, commands)
        persist_paths([COMMANDS_PATH], "UMN: queue Root CA refresh for all registered runners")
    return len(created)


def load_mailboxes():
    data = read_json(MAILBOXES_PATH, {"schema_version": 1, "updated_at": None, "mailboxes": {}})
    if not isinstance(data.get("mailboxes"), dict):
        raise RuntimeError("Invalid UMN mailbox registry.")
    return data


def stalwart_signing_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not raw:
        raise RuntimeError("UMN mail credential encryption key is unavailable.")
    key = serialization.load_pem_private_key(raw.encode("utf-8"), password=None)
    if not hasattr(key, "key_size") or key.key_size < 2048:
        raise RuntimeError("UMN mail credential encryption key is not a supported RSA key.")
    return key


def encrypt_mail_password(password):
    encrypted = stalwart_signing_key().public_key().encrypt(
        password.encode("utf-8"),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-MAILBOX-PASSWORD-v1"),
    )
    return base64.b64encode(encrypted).decode("ascii")


def decrypt_mail_password(ciphertext):
    encrypted = base64.b64decode(ciphertext, validate=True)
    return stalwart_signing_key().decrypt(
        encrypted,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-MAILBOX-PASSWORD-v1"),
    ).decode("utf-8")


def stalwart_jmap(method, arguments):
    password = os.environ.get("STALWART_ADMIN_PASSWORD", "").strip()
    if len(password) < 24:
        raise RuntimeError("UMN Mail administrator credential is not configured.")
    if not MAIL_CA_CERT_PATH.is_file():
        raise RuntimeError("The UMN Mail trust certificate is missing; refusing an unverified JMAP connection.")
    response = requests.post(
        "https://mail.umn.internal:9443/jmap/",
        auth=("admin", password),
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        json={"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
              "methodCalls": [[method, arguments, "umn-mail"]]},
        timeout=30,
        verify=str(MAIL_CA_CERT_PATH),
    )
    try:
        payload = response.json()
    except Exception as exc:
        raise RuntimeError(f"Stalwart returned non-JSON HTTP {response.status_code}.") from exc
    if response.status_code >= 400:
        raise RuntimeError(f"Stalwart management API returned HTTP {response.status_code}: {str(payload)[:500]}")
    for item in payload.get("methodResponses", []):
        if isinstance(item, list) and item and item[0] == "error":
            raise RuntimeError("Stalwart management error: " + json.dumps(item[1], sort_keys=True)[:500])
    for item in payload.get("methodResponses", []):
        if isinstance(item, list) and len(item) >= 2 and item[0] == method:
            return item[1]
    raise RuntimeError(f"Stalwart did not return the expected {method} response.")



def verify_stalwart_mail_login(email_address, password):
    """Prove that the exact persisted mailbox username/password can open a JMAP session."""
    if not MAIL_CA_CERT_PATH.is_file():
        raise RuntimeError("The UMN Mail trust certificate is missing; refusing an unverified mailbox login check.")
    response = requests.get(
        "https://mail.umn.internal:9443/jmap/session",
        auth=(email_address, password),
        headers={"Accept": "application/json"},
        timeout=20,
        verify=str(MAIL_CA_CERT_PATH),
    )
    if response.status_code in (401, 403):
        raise RuntimeError("Stalwart rejected the mailbox credentials; refusing to publish them as valid.")
    if response.status_code >= 400:
        raise RuntimeError(f"Stalwart mailbox login verification returned HTTP {response.status_code}.")
    try:
        session_data = response.json()
    except Exception as exc:
        raise RuntimeError("Stalwart mailbox login did not return a valid JMAP session.") from exc
    if not isinstance(session_data, dict) or not isinstance(session_data.get("accounts"), dict):
        raise RuntimeError("Stalwart mailbox login returned an incomplete JMAP session.")
    return True


def find_stalwart_domain():
    query = stalwart_jmap("x:Domain/query", {"filter": {"name": "mail.umn.internal"}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if len(ids) != 1:
        raise RuntimeError(f"Expected one Stalwart mail.umn.internal domain, found {len(ids)}.")
    result = stalwart_jmap("x:Domain/get", {"ids": ids})
    items = result.get("list", []) if isinstance(result, dict) else []
    if len(items) != 1 or str(items[0].get("name", "")).lower() != "mail.umn.internal":
        raise RuntimeError("Stalwart default mail domain could not be verified.")
    return str(items[0]["id"])


def find_stalwart_account(localpart, domain_id):
    query = stalwart_jmap("x:Account/query", {"filter": {"name": localpart, "domainId": domain_id}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if not ids:
        return None
    result = stalwart_jmap("x:Account/get", {"ids": ids})
    items = result.get("list", []) if isinstance(result, dict) else []
    matches = [item for item in items if item.get("name") == localpart
               and str(item.get("domainId", "")) == domain_id]
    if len(matches) != 1:
        raise RuntimeError("Stalwart mailbox lookup returned an ambiguous account.")
    return matches[0]


def owner_mailbox_context(instance_id, remote_ip):
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        abort(400, description="Invalid UMN instance identity.")
    registry = load_registry()
    instance = registry.get("instances", {}).get(instance_id)
    if (not instance or instance.get("revoked") or instance.get("resetted")
            or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
        abort(403)
    account_id = str(instance.get("account_id", "")).strip()
    if not account_id:
        abort(409, description="This UMN instance has no verified Owner identity.")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
        abort(409, description="The registered Owner identity cannot be used for mailbox provisioning.")
    return account_id


@app.get("/api/v1/mail/<instance_id>/ca")
def get_instance_mail_ca(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    owner_mailbox_context(instance_id, remote_ip)
    if not MAIL_CA_CERT_PATH.is_file():
        return jsonify(ok=False, error="mail_ca_unavailable"), 503
    response = app.response_class(MAIL_CA_CERT_PATH.read_text(encoding="utf-8"), mimetype="application/x-pem-file")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = 'attachment; filename="umn-mail-ca.crt"'
    return response


@app.get("/api/v1/mail/<instance_id>")
def get_instance_mailbox(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    with LOCK:
        data = load_mailboxes()
        entry = data.get("mailboxes", {}).get(account_id)
        if not isinstance(entry, dict):
            default_localpart = "owner-" + instance_id.lower()
            return jsonify(ok=True, active=False, instance_id=instance_id, account_id=account_id,
                           default_localpart=default_localpart,
                           default_email=default_localpart + "@mail.umn.internal")
        return jsonify(ok=True, active=entry.get("status") == "active",
                       email=entry.get("selected_email") or entry.get("email"), primary_email=entry.get("email"),
                       selected_alias=bool(entry.get("selected_email") and entry.get("selected_email") != entry.get("email")),
                       status=entry.get("status"),
                       created_at=entry.get("created_at"), instance_id=instance_id,
                       account_id=account_id, server="mail.umn.internal",
                       default_localpart="owner-" + instance_id.lower(),
                       default_email="owner-" + instance_id.lower() + "@mail.umn.internal",
                       imap_port=993, smtp_port=465,
                       newsletter_subscribed=entry.get("newsletter_subscribed") is True,
                       newsletter_updated_at=entry.get("newsletter_updated_at"))



# Minecraft Hosting Owner TOTP: deliberately separate from the Dashbird Admin login.
OWNER_2FA_TTL = 600
OWNER_2FA_PUBLIC_BASE = os.environ.get("UMN_OWNER_2FA_PUBLIC_BASE", "https://auth.api.umn.internal:8443").rstrip("/")
OWNER_2FA_AUTH_ORIGIN = OWNER_2FA_PUBLIC_BASE
OWNER_2FA_RP_ID = "auth.api.umn.internal"
OWNER_2FA_LOCK = threading.RLock()

def owner_2fa_serialized(function):
    def wrapped(*args, **kwargs):
        with OWNER_2FA_LOCK:
            return function(*args, **kwargs)
    wrapped.__name__ = function.__name__
    return wrapped


def load_owner_2fa():
    data = read_json(OWNER_2FA_PATH, {"schema_version": 1, "accounts": {}, "challenges": {}})
    if data.get("schema_version") != 1 or not isinstance(data.get("accounts"), dict) or not isinstance(data.get("challenges"), dict):
        raise RuntimeError("The Minecraft Hosting 2FA database has an invalid structure.")
    # One-time RP migration: old dashboard-bound Passkeys cannot be used by UMN Auth.
    # Remove only Passkey credentials; retain TOTP, email factor, recovery codes and identities.
    if data.get("passkey_rp_migration") != OWNER_2FA_RP_ID:
        removed = 0
        for account in data["accounts"].values():
            if isinstance(account, dict):
                if isinstance(account.get("passkeys"), list):
                    removed += len(account["passkeys"])
                account.pop("passkeys", None)
                for key in ("passkey_registration_challenge", "passkey_registration_origin", "passkey_registration_created_at"):
                    account.pop(key, None)
        data["passkey_rp_migration"] = OWNER_2FA_RP_ID
        data["passkey_rp_migration_at"] = utc_now()
        save_owner_2fa(data, "one-time WebAuthn migration to central UMN Auth")
        app.logger.warning("UMN Auth RP migration removed %s legacy dashboard-bound Passkeys.", removed)
    return data


OWNER_2FA_PERSIST_LOCK = threading.RLock()
OWNER_2FA_PERSIST_STATE = {"running": False, "pending": []}


def _owner_2fa_persist_worker():
    while True:
        with OWNER_2FA_PERSIST_LOCK:
            if not OWNER_2FA_PERSIST_STATE["pending"]:
                OWNER_2FA_PERSIST_STATE["running"] = False
                return
            messages = OWNER_2FA_PERSIST_STATE["pending"][:]
            OWNER_2FA_PERSIST_STATE["pending"].clear()
        try:
            # The atomic local snapshot is already available to the live Admin.
            # Serialize/coalesce GitHub + Vault commits off the request thread.
            persist_paths(
                [OWNER_2FA_PATH],
                "UMN Hosting 2FA: " + "; ".join(messages[-3:]),
            )
        except Exception:
            app.logger.exception(
                "UMN Owner 2FA persistence is delayed; the durable snapshot worker will retry."
            )
            with OWNER_2FA_PERSIST_LOCK:
                OWNER_2FA_PERSIST_STATE["pending"] = messages + OWNER_2FA_PERSIST_STATE["pending"]
            time.sleep(3)


def save_owner_2fa(data, message):
    data["updated_at"] = utc_now()
    atomic_json(OWNER_2FA_PATH, data)
    with OWNER_2FA_PERSIST_LOCK:
        OWNER_2FA_PERSIST_STATE["pending"].append(str(message))
        if not OWNER_2FA_PERSIST_STATE["running"]:
            OWNER_2FA_PERSIST_STATE["running"] = True
            threading.Thread(
                target=_owner_2fa_persist_worker,
                name="umn-owner-2fa-persist",
                daemon=True,
            ).start()


def owner_2fa_email_factor_hash(account_id, code):
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not private_key:
        raise RuntimeError("Admin signing key is unavailable for email-factor verification.")
    key = hashlib.sha256(b"UMN-OWNER-EMAIL-FACTOR-v1:" + private_key.encode("utf-8")).digest()
    return hmac.new(key, (str(account_id) + ":" + str(code)).encode("utf-8"), hashlib.sha256).hexdigest()


def owner_2fa_encrypt_secret(secret):
    wrapping_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(wrapping_key).encrypt(nonce, secret.encode("ascii"), b"UMN-HOSTING-TOTP-v1")
    wrapped_key = stalwart_signing_key().public_key().encrypt(
        wrapping_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-HOSTING-TOTP-WRAP-v1"),
    )
    return {
        "algorithm": "AES-256-GCM + RSA-OAEP-SHA256",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
    }


def owner_2fa_decrypt_secret(envelope):
    if not isinstance(envelope, dict) or envelope.get("algorithm") != "AES-256-GCM + RSA-OAEP-SHA256":
        raise RuntimeError("Stored Hosting TOTP secret envelope is unsupported.")
    nonce = base64.b64decode(envelope["nonce"], validate=True)
    ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    wrapped_key = base64.b64decode(envelope["wrapped_key"], validate=True)
    if len(nonce) != 12 or len(wrapped_key) > 2048 or len(ciphertext) > 256:
        raise RuntimeError("Stored Hosting TOTP secret envelope is malformed.")
    wrapping_key = stalwart_signing_key().decrypt(
        wrapped_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=b"UMN-HOSTING-TOTP-WRAP-v1"),
    )
    return AESGCM(wrapping_key).decrypt(
        nonce, ciphertext, b"UMN-HOSTING-TOTP-v1"
    ).decode("ascii")


def owner_totp_code(secret, counter):
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8), casefold=True)
    digest = hmac.new(key, int(counter).to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{binary % 1000000:06d}"


def owner_totp_verify(secret, supplied, last_counter=-1):
    supplied = str(supplied or "").strip()
    if not re.fullmatch(r"[0-9]{6}", supplied):
        return None
    current = int(time.time() // 30)
    for counter in (current, current - 1, current + 1):
        if counter <= int(last_counter):
            continue
        if hmac.compare_digest(owner_totp_code(secret, counter), supplied):
            return counter
    return None


def owner_2fa_parent_origin_allowed(value):
    return bool(re.fullmatch(
        r"https://(?:checkout[.]api[.]umn[.]internal|api[.]umn[.]internal|shop[.]umn[.]internal|dashboard[.]umn[.]internal|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.]dashboard[.]umn[.]internal)(?::(?:443|8443))?",
        str(value or "").strip().rstrip("/").lower(),
    ))


def owner_2fa_login_parent_origin(payload, default_origin):
    """Use the exact trusted opener origin for finance 2FA popups, or the registered dashboard."""
    if not isinstance(payload, dict):
        return default_origin
    requested = str(payload.get("parent_origin") or "").strip().rstrip("/").lower()
    if not requested:
        return default_origin
    return requested if owner_2fa_parent_origin_allowed(requested) else ""


def owner_2fa_account_context(instance_id, remote_ip):
    account_id = owner_mailbox_context(instance_id, remote_ip)
    registry = load_registry()
    instance = registry.get("instances", {}).get(instance_id) or {}
    dashboard_url = str(instance.get("dashboard_url") or "").strip()
    origin_match = re.fullmatch(r"(https://([A-Za-z0-9.-]+)(?::[0-9]{1,5})?)", dashboard_url)
    if (not origin_match
            or not origin_match.group(2).lower().endswith(".dashboard.umn.internal")):
        raise RuntimeError("The registered private Hosting Dashboard URL is unavailable; refusing cross-window authentication.")
    mailboxes = load_mailboxes().get("mailboxes", {})
    mailbox = mailboxes.get(account_id)
    email_address = ""
    if isinstance(mailbox, dict) and mailbox.get("status") == "active":
        candidate = str(mailbox.get("email") or "").strip().lower()
        if re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@mail\.umn\.internal", candidate):
            email_address = candidate
    # A missing mailbox must not make the Owner's account or password login unusable.
    # The status/login paths below safely deactivate stale 2FA state and require mailbox recreation before re-enrollment.
    return account_id, email_address, origin_match.group(1), instance


def owner_2fa_new_challenge(data, account_id, instance_id, email_address, origin, kind, extra=None):
    token = secrets.token_urlsafe(36)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    item = {
        "kind": kind, "account_id": account_id, "instance_id": instance_id,
        "email": email_address, "origin": origin, "created_at": int(time.time()),
        "expires_at": int(time.time()) + OWNER_2FA_TTL, "attempts": 0,
    }
    if isinstance(extra, dict):
        item.update(extra)
    data["challenges"][digest] = item
    save_owner_2fa(data, "UMN Hosting 2FA: create short-lived " + kind + " challenge")
    return token


def owner_2fa_challenge(token, expected_kind):
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,80}", str(token or "")):
        abort(404)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    data = load_owner_2fa()
    item = data["challenges"].get(digest)
    if not isinstance(item, dict) or item.get("kind") != expected_kind or int(item.get("expires_at", 0)) < int(time.time()):
        data["challenges"].pop(digest, None)
        save_owner_2fa(data, "UMN Hosting 2FA: expire invalid challenge")
        abort(410, description="This security link has expired or has already been used. Start again from Minecraft Hosting Settings.")
    return data, digest, item


def _owner_2fa_deliver_email_code(email_address, code, purpose="login"):
    """Send an OTP whose wording explicitly matches the action it authorizes."""
    purposes = {
        "setup_email_verification": {
            "subject": "Confirmă adresa UMN Mail pentru configurarea 2FA",
            "title": "Confirmarea adresei UMN Mail în timpul configurării 2FA",
            "purpose": "Ai început configurarea autentificării în doi pași pentru contul Owner Minecraft Hosting. Acest cod confirmă că ai acces la căsuța UMN Mail asociată contului.",
            "effect": "După validare, pasul de verificare a adresei de e-mail din configurarea 2FA va fi marcat ca finalizat. Codul NU te conectează în cont și NU activează singur 2FA; activarea se finalizează separat, după verificarea codului Authenticator.",
        },
        "email_factor_enrollment": {
            "subject": "Confirmă activarea verificării prin e-mail — Minecraft Hosting",
            "title": "Activarea metodei UMN Mail ca factor 2FA",
            "purpose": "Ai solicitat activarea verificării prin e-mail ca metodă suplimentară de autentificare pentru contul Owner Minecraft Hosting. Authenticator 2FA este deja activ.",
            "effect": "După validarea codului, UMN Mail va fi activată ca metodă suplimentară de confirmare a autentificărilor viitoare. Acest cod NU confirmă o conectare curentă și NU dezactivează sau resetează Authenticator.",
        },
        "login": {
            "subject": "Cod de confirmare pentru conectarea la Minecraft Hosting",
            "title": "Confirmarea unei conectări la Minecraft Hosting",
            "purpose": "Ai introdus parola contului Owner Minecraft Hosting și ai solicitat verificarea suplimentară prin UMN Mail pentru această încercare de conectare.",
            "effect": "După validare, această încercare de conectare va fi autorizată și vei putea intra în Dashboard. Codul NU activează, dezactivează sau modifică setările 2FA și NU poate fi reutilizat pentru o altă conectare.",
        },
    }
    details = purposes.get(purpose, purposes["login"])
    try:
        sender_email, sender_password = ensure_umn_welcome_sender()
        message = EmailMessage()
        message["Subject"] = details["subject"]
        message["From"] = "UMN Security <" + sender_email + ">"
        message["To"] = email_address
        message["Reply-To"] = sender_email
        message["Auto-Submitted"] = "auto-generated"
        text_body = (
            "UMN SECURITY · MINECRAFT HOSTING\n"
            + details["title"] + "\n\n"
            + details["purpose"] + "\n\n"
            + "CE AUTORIZEAZĂ ACEST COD\n" + details["effect"] + "\n\n"
            + "CODUL TĂU: " + code + "\n\n"
            + "VALABILITATE: 5 minute de la emitere. Codul este de unică folosință și este asociat exclusiv acestei solicitări.\n\n"
            + "IMPORTANT: Introdu codul numai în pagina oficială Minecraft Hosting pe care ai deschis-o tu. Echipa UMN nu îți va cere niciodată să îi trimiți codul prin e-mail, chat sau telefon.\n"
            + "Dacă nu ai inițiat acțiunea descrisă mai sus, nu introduce și nu comunica acest cod. Ignoră mesajul și verifică securitatea contului din adresa oficială a Dashboard-ului.\n\n"
            + "Acest mesaj este o notificare automată de securitate UMN."
        )
        html_body = (
            '<div style="font-family:Arial,sans-serif;max-width:620px;margin:auto;color:#172033">'
            '<div style="background:#10243b;color:#fff;padding:22px;border-radius:14px 14px 0 0">'
            '<div style="font-size:12px;letter-spacing:2px;color:#75e4ef;font-weight:bold">UMN SECURITY</div>'
            '<h2 style="margin:10px 0 0">' + html.escape(details["title"]) + '</h2></div>'
            '<div style="padding:24px;border:1px solid #dbe3ec;border-top:0;border-radius:0 0 14px 14px">'
            '<p>' + html.escape(details["purpose"]) + '</p>'
            '<h3>Ce autorizează acest cod?</h3><p>' + html.escape(details["effect"]) + '</p>'
            '<div style="background:#eef5fb;padding:18px;border-radius:10px;text-align:center">'
            '<div style="font-size:12px;color:#536579">CODUL TĂU DE UNICĂ FOLOSINȚĂ</div>'
            '<div style="font-size:32px;letter-spacing:7px;font-weight:bold;margin:8px 0">' + html.escape(code) + '</div>'
            '<div style="font-size:13px;color:#536579">Expiră în 5 minute</div></div>'
            '<p><strong>Protejează codul:</strong> introdu-l numai în pagina oficială Minecraft Hosting. UMN nu îți va cere niciodată să îl comunici unei persoane.</p>'
            '<p style="color:#9b2638"><strong>Nu ai solicitat această acțiune?</strong> Nu folosi codul. Ignoră mesajul și verifică securitatea contului din Dashboard-ul oficial.</p>'
            '<hr><p style="font-size:12px;color:#64748b">Notificare automată UMN Security · Cod unic, asociat exclusiv solicitării curente.</p></div></div>'
        )
        message.set_content(text_body)
        message.add_alternative(html_body, subtype="html")
        with smtplib.SMTP_SSL("127.0.0.1", 465, context=ssl._create_unverified_context(), timeout=25) as smtp:
            smtp.ehlo()
            smtp.login(sender_email, sender_password)
            refused = smtp.sendmail(sender_email, [email_address], message.as_bytes())
            if refused:
                raise RuntimeError("Stalwart refused the UMN 2FA confirmation email.")
        app.logger.info("UMN Owner 2FA purpose-specific email code delivered (%s).", purpose)
    except Exception:
        app.logger.exception("UMN Owner 2FA confirmation email delivery failed (%s).", purpose)

def owner_2fa_send_email_code(item, challenge_digest, data, purpose="setup_email_verification"):
    code = f"{secrets.randbelow(1000000):06d}"
    item["email_code_hash"] = hashlib.sha256((challenge_digest + ":" + code).encode()).hexdigest()
    item["email_code_binding"] = challenge_digest
    item["email_code_expires_at"] = int(time.time()) + 300
    item["email_verified"] = False
    item["email_sent_at"] = int(time.time())
    save_owner_2fa(data, "queue verified-email confirmation code")
    # Stalwart sender discovery and SMTP delivery must not hold the 2FA page request.
    threading.Thread(
        target=_owner_2fa_deliver_email_code,
        args=(str(item["email"]), code, purpose),
        name="umn-owner-2fa-email",
        daemon=True,
    ).start()


def owner_2fa_consume_factor(data, account, challenge, payload):
    now = int(time.time())
    if int(account.get("locked_until", 0)) > now:
        raise ValueError("Too many failed attempts. The account's 2FA verification is temporarily locked; try again later.")
    if int(challenge.get("attempts", 0)) >= 8:
        raise ValueError("Too many verification attempts. Start a new security link.")
    if payload.get("email_code") is not None:
        code = str(payload.get("email_code") or "").strip()
        expected = str(challenge.get("email_code_hash") or "")
        actual = hashlib.sha256((str(challenge.get("email_code_binding") or "") + ":" + code).encode()).hexdigest()
        # Email codes are bound to this one-time challenge, not the mailbox alone.
        if (not expected or int(challenge.get("email_code_expires_at", 0)) < now
                or not re.fullmatch(r"[0-9]{6}", code) or not hmac.compare_digest(actual, expected)):
            challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
            raise ValueError("Codul trimis în UMN Mail este incorect sau a expirat.")
        challenge.pop("email_code_hash", None)
        challenge.pop("email_code_binding", None)
        challenge.pop("email_code_expires_at", None)
        return "email"
    supplied = str(payload.get("code") or "").strip()
    secret = owner_2fa_decrypt_secret(account.get("secret"))
    counter = owner_totp_verify(secret, supplied, account.get("last_counter", -1))
    if counter is not None:
        account["last_counter"] = counter
        account["failed_attempts"] = 0
        account["locked_until"] = 0
        return "totp"
    recovery_hash = hashlib.sha256(supplied.upper().encode()).hexdigest()
    hashes = account.get("recovery_hashes", [])
    if supplied and recovery_hash in hashes:
        hashes.remove(recovery_hash)
        account["recovery_hashes"] = hashes
        account["failed_attempts"] = 0
        account["locked_until"] = 0
        return "recovery"
    challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
    account["failed_attempts"] = int(account.get("failed_attempts", 0)) + 1
    if account["failed_attempts"] >= 8:
        account["locked_until"] = now + 900
    raise ValueError("The authenticator code or recovery code is incorrect.")


def owner_2fa_html_page(title, body, origin):
    safe_origin = json.dumps(origin)
    page = f"""<!doctype html><html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>{html.escape(title)} · UMN Security</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;background:radial-gradient(circle at 15% 10%,#153b59,#07111f 55%,#050914);color:#edf6ff;font:15px system-ui,Segoe UI,sans-serif;display:grid;place-items:center;padding:22px}}main{{width:min(720px,100%);background:rgba(13,27,46,.96);border:1px solid #31516c;border-radius:22px;padding:clamp(22px,5vw,42px);box-shadow:0 24px 80px #0008}}.brand{{color:#6ee7f5;font-weight:800;letter-spacing:2px;font-size:12px}}h1{{font-size:clamp(26px,5vw,38px);margin:12px 0}}p{{color:#bfd0e1;line-height:1.6}}label{{display:block;margin:14px 0 7px;font-weight:700}}input{{width:100%;padding:14px;border:1px solid #45617d;border-radius:10px;background:#081525;color:white;font-size:18px}}button{{padding:13px 18px;border:0;border-radius:10px;background:linear-gradient(120deg,#14b8a6,#2563eb);color:white;font-weight:800;margin:12px 8px 0 0;cursor:pointer}}button.secondary{{background:#253d58}}.panel{{padding:16px;border:1px solid #34516e;border-radius:14px;margin:18px 0;background:#091727}}.muted{{font-size:13px;color:#91a9c2}}.error{{color:#ff9eae}}.success{{color:#86efac}}#qr{{background:white;display:inline-block;padding:12px;border-radius:12px;min-height:24px}}code{{overflow-wrap:anywhere;user-select:all;color:#a5f3fc}}.hidden{{display:none}}.step{{border-left:3px solid #28c5d5;padding-left:14px;margin:20px 0}}
</style></head><body><main><div class="brand">UMN · MINECRAFT HOSTING SECURITY</div><h1>{html.escape(title)}</h1>{body}<p class="muted">Această pagină este destinată exclusiv configurării contului Owner Minecraft Hosting. Autentificarea Dashbird Admin nu este modificată.</p><div id="status" role="status" aria-live="polite"></div></main>
<script>const configuredParentOrigin={safe_origin};const requestedParentOrigin=new URLSearchParams(location.search).get('parent_origin')||'';const allowedParentOriginPattern=/^https:\\/\\/(?:checkout[.]api[.]umn[.]internal|api[.]umn[.]internal|shop[.]umn[.]internal|dashboard[.]umn[.]internal|[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?[.]dashboard[.]umn[.]internal)(?::(?:443|8443))?$/;const parentOrigin=allowedParentOriginPattern.test(requestedParentOrigin)?requestedParentOrigin:configuredParentOrigin;async function post(data){{const r=await fetch(location.pathname,{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(data),cache:'no-store'}});const d=await r.json().catch(()=>({{}}));if(!r.ok)throw new Error(d.error||'Cererea nu a putut fi confirmată.');return d;}}function report(t,bad=false){{const e=document.getElementById('status');e.textContent=t;e.className=bad?'error':'success';}}function notifyParent(message){{try{{if(window.opener&&!window.opener.closed)window.opener.postMessage(message,parentOrigin);}}catch(e){{}}}}</script></body></html>"""
    response = app.response_class(page, mimetype="text/html")
    response.headers.update({
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache", "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    })
    return response


@app.get("/api/v1/owner-2fa/<instance_id>")
@owner_2fa_serialized
def get_owner_2fa_status(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id, email_address, _, _ = owner_2fa_account_context(instance_id, remote_ip)
    data = load_owner_2fa()
    account = data["accounts"].get(account_id, {})
    mailbox_active = bool(email_address)
    if not mailbox_active and isinstance(account, dict) and account.get("enabled"):
        now = utc_now()
        # Self-heal legacy/stale records too: never leave a password login blocked by a deleted mailbox.
        account = {
            "enabled": False, "last_counter": -1, "recovery_hashes": [],
            "passkeys": [], "email_factor_enabled": False,
            "updated_at": now, "disabled_at": now,
            "disabled_reason": "mailbox_deleted",
            "requires_mailbox_recreation": True,
        }
        data["accounts"][account_id] = account
        data["challenges"] = {
            key: value for key, value in data["challenges"].items()
            if not isinstance(value, dict) or value.get("account_id") != account_id
        }
        save_owner_2fa(data, "UMN Auth: automatically disable Owner 2FA because the UMN mailbox is missing")
    return jsonify(
        ok=True, enabled=bool(account.get("enabled")) if mailbox_active else False,
        email=email_address, mailbox_active=mailbox_active,
        mailbox_required=not mailbox_active,
        email_factor_enabled=bool(account.get("email_factor_enabled")) if mailbox_active else False,
        passkeys=[{"id": item.get("id"), "name": item.get("name", "Passkey"),
                   "created_at": item.get("created_at")} for item in account.get("passkeys", [])
                  if isinstance(item, dict)] if mailbox_active else [],
        updated_at=account.get("updated_at"),
    )


@app.post("/api/v1/owner-2fa/<instance_id>/<action>")
@owner_2fa_serialized
def create_owner_2fa_challenge(instance_id, action):
    if action not in {"setup", "login", "disable", "email-send", "email-verify", "email-disable",
                       "passkey-options", "passkey-verify", "passkey-delete", "finance-password"}:
        abort(404)
    remote_ip = require_tag("tag:umn-instance")
    account_id, email_address, origin, instance = owner_2fa_account_context(instance_id, remote_ip)
    data = load_owner_2fa()
    account = data["accounts"].setdefault(account_id, {"enabled": False, "last_counter": -1, "recovery_hashes": []})
    if not email_address:
        if account.get("enabled"):
            now = utc_now()
            account = {
                "enabled": False, "last_counter": -1, "recovery_hashes": [],
                "passkeys": [], "email_factor_enabled": False,
                "updated_at": now, "disabled_at": now,
                "disabled_reason": "mailbox_deleted",
                "requires_mailbox_recreation": True,
            }
            data["accounts"][account_id] = account
            data["challenges"] = {
                key: value for key, value in data["challenges"].items()
                if not isinstance(value, dict) or value.get("account_id") != account_id
            }
            save_owner_2fa(data, "UMN Auth: disable stale Owner 2FA after mailbox deletion")
        if action == "login":
            return jsonify(ok=False, error="2fa_not_enabled", mailbox_required=True,
                           message="Căsuța UMN Mail a fost ștearsă. 2FA a fost dezactivată; autentifică-te cu parola și recreează căsuța înainte de a activa din nou 2FA."), 409
        if action != "finance-password":
            return jsonify(ok=False, error="mailbox_required",
                           message="Recreează și verifică o căsuță UMN Mail înainte de a configura sau modifica 2FA."), 409

    if action == "finance-password":
        payload = request.get_json(silent=True) or {}
        parent_origin = str(payload.get("parent_origin") or "").strip().rstrip("/")
        allowed_parent_origin = owner_2fa_parent_origin_allowed(parent_origin)
        # Admin is the authority for the registered Owner identity. Do not
        # trust a duplicated username supplied by the Hosting runner: a stale
        # or missing UMN_ACCOUNT_LOGIN must not invalidate an otherwise
        # authenticated finance challenge.
        authorized_owner = str(instance.get("account_login") or "").strip()
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", authorized_owner)
                or not allowed_parent_origin):
            return jsonify(ok=False, error="invalid_finance_password_challenge",
                           identity_configured=bool(authorized_owner),
                           parent_origin_allowed=bool(allowed_parent_origin)), 403
        if account.get("enabled") is True:
            return jsonify(ok=False, error="owner_2fa_is_enabled"), 409
        token = owner_2fa_new_challenge(
            data, account_id, instance_id, email_address, origin,
            "finance-password", {"username": authorized_owner, "parent_origin": parent_origin}
        )
        return jsonify(ok=True, url=f"{OWNER_2FA_PUBLIC_BASE}/account/password/login/{token}")

    if action == "email-send":
        if not account.get("enabled"):
            return jsonify(ok=False, error="Activează mai întâi Authenticator 2FA."), 409
        if int(account.get("email_factor_code_sent_at", 0)) > int(time.time()) - 45:
            return jsonify(ok=False, error="Așteaptă 45 de secunde înainte de a solicita un alt cod."), 429
        code = f"{secrets.randbelow(1000000):06d}"
        account["email_factor_code_hash"] = owner_2fa_email_factor_hash(account_id, code)
        account["email_factor_code_expires_at"] = int(time.time()) + 300
        account["email_factor_code_sent_at"] = int(time.time())
        account["email_factor_attempts"] = 0
        save_owner_2fa(data, "queue Owner email-factor enrollment code")
        threading.Thread(target=_owner_2fa_deliver_email_code, args=(email_address, code, "email_factor_enrollment"),
                         name="umn-owner-email-factor", daemon=True).start()
        return jsonify(ok=True, delivery="queued", email=email_address)
    if action == "email-verify":
        code = str((request.get_json(silent=True) or {}).get("code") or "").strip()
        expected = str(account.get("email_factor_code_hash") or "")
        actual = owner_2fa_email_factor_hash(account_id, code)
        if int(account.get("email_factor_attempts", 0)) >= 8:
            return jsonify(ok=False, error="Prea multe încercări. Solicită un cod nou mai târziu."), 429
        if (not expected or int(account.get("email_factor_code_expires_at", 0)) < int(time.time())
                or not re.fullmatch(r"[0-9]{6}", code) or not hmac.compare_digest(actual, expected)):
            account["email_factor_attempts"] = int(account.get("email_factor_attempts", 0)) + 1
            save_owner_2fa(data, "reject invalid UMN Mail factor enrollment code")
            return jsonify(ok=False, error="Codul UMN Mail este incorect sau a expirat."), 400
        account["email_factor_enabled"] = True
        account.pop("email_factor_code_hash", None)
        account.pop("email_factor_code_expires_at", None)
        account.pop("email_factor_attempts", None)
        save_owner_2fa(data, "enable verified UMN Mail second factor")
        return jsonify(ok=True, email_factor_enabled=True)
    if action == "email-disable":
        account["email_factor_enabled"] = False
        account.pop("email_factor_code_hash", None)
        account.pop("email_factor_code_expires_at", None)
        account.pop("email_factor_attempts", None)
        save_owner_2fa(data, "disable UMN Mail second factor")
        return jsonify(ok=True, email_factor_enabled=False)
    if action == "passkey-options":
        if not account.get("enabled"):
            return jsonify(ok=False, error="Activează mai întâi Authenticator 2FA."), 409
        if len([item for item in account.get("passkeys", []) if isinstance(item, dict)]) >= 10:
            return jsonify(ok=False, error="Poți înregistra maximum 10 Passkeys pentru acest cont."), 409
        token = owner_2fa_new_challenge(data, account_id, instance_id, email_address, origin, "passkey-enroll")
        return jsonify(ok=True, url=f"{OWNER_2FA_PUBLIC_BASE}/account/2fa/activate/passkey/{token}")
    if action == "passkey-verify":
        payload = request.get_json(silent=True) or {}
        credential = payload.get("credential")
        challenge = str(account.get("passkey_registration_challenge") or "")
        created = int(account.get("passkey_registration_created_at", 0))
        expected_origin = str(account.get("passkey_registration_origin") or "")
        if not isinstance(credential, dict) or not challenge or created < int(time.time()) - 300 or expected_origin != origin:
            return jsonify(ok=False, error="Cererea Passkey a expirat. Începe din nou."), 400
        try:
            from webauthn import verify_registration_response, base64url_to_bytes
            verification = verify_registration_response(
                credential=credential, expected_challenge=base64url_to_bytes(challenge),
                expected_rp_id=OWNER_2FA_RP_ID, expected_origin=OWNER_2FA_AUTH_ORIGIN,
                require_user_verification=True,
            )
            credential_id = __import__("base64").urlsafe_b64encode(verification.credential_id).rstrip(b"=").decode("ascii")
            passkeys = account.setdefault("passkeys", [])
            if any(item.get("id") == credential_id for item in passkeys if isinstance(item, dict)):
                return jsonify(ok=False, error="Această Passkey este deja înregistrată."), 409
            passkeys.append({
                "id": credential_id,
                "public_key": __import__("base64").urlsafe_b64encode(verification.credential_public_key).rstrip(b"=").decode("ascii"),
                "sign_count": int(verification.sign_count),
                "device_type": str(verification.credential_device_type),
                "backed_up": bool(verification.credential_backed_up),
                "transports": credential.get("response", {}).get("transports", []),
                "name": str(payload.get("name") or "Passkey")[:48],
                "created_at": utc_now(),
            })
            account.pop("passkey_registration_challenge", None)
            account.pop("passkey_registration_origin", None)
            account.pop("passkey_registration_created_at", None)
            save_owner_2fa(data, "register verified WebAuthn passkey")
            return jsonify(ok=True, passkey_id=credential_id)
        except Exception:
            app.logger.exception("UMN Owner passkey registration verification failed")
            return jsonify(ok=False, error="Passkey-ul nu a putut fi verificat. Verifică domeniul, HTTPS și încearcă din nou."), 400
    if action == "passkey-delete":
        credential_id = str((request.get_json(silent=True) or {}).get("credential_id") or "")
        before = account.get("passkeys", [])
        account["passkeys"] = [item for item in before if not isinstance(item, dict) or item.get("id") != credential_id]
        if len(account["passkeys"]) == len(before):
            return jsonify(ok=False, error="Passkey-ul nu a fost găsit."), 404
        save_owner_2fa(data, "remove Owner WebAuthn passkey")
        return jsonify(ok=True)
    if action == "setup" and account.get("enabled"):
        return jsonify(ok=False, error="2fa_already_enabled"), 409
    if action in {"login", "disable"} and not account.get("enabled"):
        return jsonify(ok=False, error="2fa_not_enabled"), 409
    if action in {"login", "disable"} and int(account.get("locked_until", 0)) > int(time.time()):
        return jsonify(ok=False, error="2fa_temporarily_locked"), 429
    payload = request.get_json(silent=True) or {}
    extra = {}
    challenge_origin = origin
    if action == "login":
        nonce = str(payload.get("nonce") or "")
        username = str(payload.get("username") or "")
        challenge_origin = owner_2fa_login_parent_origin(payload, origin)
        if (not re.fullmatch(r"[A-Za-z0-9_-]{32,100}", nonce)
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username)
                or not challenge_origin):
            return jsonify(ok=False, error="invalid_login_challenge"), 400
        extra.update({"nonce": nonce, "username": username, "parent_origin": challenge_origin})
    if action == "disable":
        if payload.get("password_reauthenticated") is not True:
            return jsonify(ok=False, error="owner_password_reauthentication_required"), 403
    token = owner_2fa_new_challenge(data, account_id, instance_id, email_address, challenge_origin, action, extra)
    page_kind = "configure" if action == "setup" else action
    return jsonify(ok=True, url=f"{OWNER_2FA_PUBLIC_BASE}/account/2fa/{'activate' if action == 'setup' else page_kind}/{token}")


@app.route("/account/2fa/activate/<token>", methods=["GET"])
@app.route("/account/2fa/configure/<token>", methods=["GET"])
def owner_2fa_configure_entry(token):
    # The activation wizard always starts on its own first page.
    return redirect(f"/account/2fa/activate/{token}/authenticator", code=302)


@app.route("/account/2fa/activate/<token>/<step>", methods=["GET", "POST"])
@app.route("/account/2fa/configure/<token>/<step>", methods=["GET", "POST"])
@owner_2fa_serialized
def owner_2fa_configure_page(token, step):
    allowed_steps = {"authenticator", "email", "authenticator-confirm", "recovery"}
    if step not in allowed_steps:
        abort(404)
    data, digest, challenge = owner_2fa_challenge(token, "setup")
    account = data["accounts"].setdefault(
        challenge["account_id"],
        {"enabled": False, "last_counter": -1, "recovery_hashes": []},
    )

    if request.method == "GET":
        if step == "authenticator":
            if not challenge.get("secret"):
                secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
                challenge["secret"] = owner_2fa_encrypt_secret(secret)
                challenge["secret_created_at"] = int(time.time())
                save_owner_2fa(data, "UMN Hosting 2FA: create encrypted TOTP enrollment secret")
            secret = owner_2fa_decrypt_secret(challenge["secret"])
            label = "UMN:" + challenge["email"]
            quote = __import__("urllib.parse", fromlist=["quote"]).quote
            uri = "otpauth://totp/" + quote(label) + "?secret=" + secret + "&issuer=UMN&algorithm=SHA1&digits=6&period=30"
            try:
                import qrcode
                from qrcode.image.svg import SvgPathImage
                qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=5, border=4)
                qr.add_data(uri)
                qr.make(fit=True)
                qr_buffer = io.BytesIO()
                qr.make_image(image_factory=SvgPathImage).save(qr_buffer)
                qr_svg = qr_buffer.getvalue().decode("utf-8")
            except Exception:
                app.logger.exception("Local UMN Hosting TOTP QR generation is unavailable; manual secret remains available.")
                qr_svg = "<p class='muted'>QR indisponibil momentan. Folosește cheia manuală de mai jos.</p>"
            body = f"""<div class="step"><span class="muted">PASUL 1 DIN 4</span><h2>Configurează aplicația Authenticator</h2><p>Scanează codul QR cu Google Authenticator, Microsoft Authenticator, Aegis sau o aplicație compatibilă TOTP. Poți introduce și cheia manuală.</p><div class="panel"><div id="qr">{qr_svg}</div><p><strong>Cheie manuală</strong><br><code id="secret">{secret}</code></p><button class="secondary" onclick="navigator.clipboard.writeText(document.getElementById('secret').textContent).then(()=>report('Cheia a fost copiată.'))">Copiază cheia</button></div><p class="muted">Nu distribui secretul și nu închide procesul până la finalizarea configurării.</p></div><a class="button-link" href="/account/2fa/activate/{token}/email">Next → Confirmă e-mailul</a>"""
            return owner_2fa_html_page("Activează 2FA · Pasul 1", body, challenge["origin"])

        if step == "email":
            body = f"""<div class="step"><span class="muted">PASUL 2 DIN 4</span><h2>Confirmă adresa UMN Mail</h2><p>Vom trimite un cod de verificare la <strong>{html.escape(challenge["email"])}</strong>.</p><button onclick="sendEmail()">Trimite codul</button><label for="emailCode">Codul primit în căsuța poștală</label><input id="emailCode" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000"><button onclick="verifyEmail()">Verifică și continuă</button><a class="button-link secondary-link" href="/account/2fa/activate/{token}/authenticator">← Înapoi</a></div>
<script>
async function sendEmail(){{try{{await post({{action:'send_email'}});report('Codul a fost solicitat. Verifică inboxul UMN.');}}catch(e){{report(e.message,true);}}}}
async function verifyEmail(){{try{{await post({{action:'verify_email',code:document.getElementById('emailCode').value}});location.href='/account/2fa/activate/{token}/authenticator-confirm';}}catch(e){{report(e.message,true);}}}}
</script>"""
            return owner_2fa_html_page("Activează 2FA · Pasul 2", body, challenge["origin"])

        if step == "authenticator-confirm":
            if challenge.get("email_verified") is not True:
                return redirect(f"/account/2fa/activate/{token}/email", code=302)
            body = f"""<div class="step"><span class="muted">PASUL 3 DIN 4</span><h2>Verifică aplicația Authenticator</h2><p>Introdu codul curent de 6 cifre afișat în aplicația ta. Codurile se schimbă la fiecare 30 de secunde.</p><label for="totp">Cod Authenticator</label><input id="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000"><button onclick="activate()">Activează 2FA și continuă</button><a class="button-link secondary-link" href="/account/2fa/activate/{token}/email">← Înapoi</a></div>
<script>
async function activate(){{try{{await post({{action:'activate',code:document.getElementById('totp').value}});location.href='/account/2fa/activate/{token}/recovery';}}catch(e){{report(e.message,true);}}}}
</script>"""
            return owner_2fa_html_page("Activează 2FA · Pasul 3", body, challenge["origin"])

        encrypted_codes = challenge.get("recovery_codes_once")
        if not isinstance(encrypted_codes, dict):
            abort(410, description="Codurile de recuperare au fost deja afișate sau nu mai sunt disponibile.")
        recovery_codes = owner_2fa_decrypt_secret(encrypted_codes).splitlines()
        challenge.pop("recovery_codes_once", None)
        data["challenges"].pop(digest, None)
        save_owner_2fa(data, "UMN Hosting 2FA: consume one-time recovery-code display")
        codes_html = "".join(f"<li><code>{html.escape(code)}</code></li>" for code in recovery_codes)
        body = f"""<div class="step"><span class="muted">PASUL 4 DIN 4</span><h2>Salvează codurile de recuperare</h2><p class="success">Autentificarea în doi pași a fost activată cu succes!</p><p>Fiecare cod poate fi folosit o singură dată. Salvează-le într-un loc sigur; nu vor mai putea fi afișate.</p><div class="panel"><ol id="recoveryCodes">{codes_html}</ol><button onclick="navigator.clipboard.writeText(Array.from(document.querySelectorAll('#recoveryCodes code')).map(x=>x.textContent).join('\\n')).then(()=>report('Codurile au fost copiate.'))">Copiază codurile</button></div><button onclick="notifyParent({{type:'umn-hosting-2fa-enabled'}});window.close()">Am salvat codurile · Înapoi la dashboard</button></div>"""
        return owner_2fa_html_page("UMN 2FA activată · Pasul 4", body, challenge["origin"])

    payload = request.get_json(silent=True) or {}
    action = str(payload.get("action") or "")
    try:
        if step != "email" and action == "send_email":
            raise ValueError("Deschide mai întâi pasul de confirmare a e-mailului.")
        if action == "send_email":
            if int(challenge.get("email_sent_at", 0)) > int(time.time()) - 45:
                raise ValueError("Așteaptă 45 de secunde înainte de a solicita un alt cod.")
            owner_2fa_send_email_code(challenge, digest, data, purpose="setup_email_verification")
            return jsonify(ok=True, delivery="queued")
        if action == "verify_email":
            if int(challenge.get("attempts", 0)) >= 8:
                raise ValueError("Prea multe încercări. Repornește configurarea 2FA.")
            code = str(payload.get("code") or "").strip()
            expected = str(challenge.get("email_code_hash") or "")
            actual = hashlib.sha256((digest + ":" + code).encode()).hexdigest()
            if (not expected or int(challenge.get("email_code_expires_at", 0)) < int(time.time())
                    or not re.fullmatch(r"[0-9]{6}", code) or not hmac.compare_digest(actual, expected)):
                challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
                save_owner_2fa(data, "UMN Hosting 2FA: failed email verification attempt")
                raise ValueError("Codul de e-mail este incorect sau a expirat.")
            challenge["email_verified"] = True
            challenge.pop("email_code_hash", None)
            save_owner_2fa(data, "UMN Hosting 2FA: verify Owner email")
            return jsonify(ok=True)
        if action == "activate":
            if step != "authenticator-confirm":
                raise ValueError("Continuă la pasul de verificare Authenticator.")
            if int(challenge.get("attempts", 0)) >= 8:
                raise ValueError("Prea multe coduri greșite. Repornește configurarea 2FA.")
            if challenge.get("email_verified") is not True:
                raise ValueError("Confirmă mai întâi adresa de e-mail UMN.")
            if not challenge.get("secret"):
                raise ValueError("Secretul TOTP nu este disponibil. Repornește configurarea.")
            counter = owner_totp_verify(owner_2fa_decrypt_secret(challenge["secret"]), payload.get("code"), -1)
            if counter is None:
                challenge["attempts"] = int(challenge.get("attempts", 0)) + 1
                save_owner_2fa(data, "UMN Hosting 2FA: rejected enrollment TOTP code")
                raise ValueError("Codul Authenticator nu este valid. Verifică ora telefonului și încearcă din nou.")
            recovery_codes = [secrets.token_urlsafe(12).replace("-", "X").replace("_", "Y").upper() for _ in range(10)]
            account.update({
                "enabled": True, "secret": challenge["secret"], "last_counter": counter,
                "recovery_hashes": [hashlib.sha256(code.encode()).hexdigest() for code in recovery_codes],
                "failed_attempts": 0, "locked_until": 0,
                "updated_at": utc_now(), "email": challenge["email"],
            })
            data["accounts"][challenge["account_id"]] = account
            challenge["recovery_codes_once"] = owner_2fa_encrypt_secret("\n".join(recovery_codes))
            save_owner_2fa(data, "UMN Hosting 2FA: activate verified TOTP authenticator and prepare one-time recovery display")
            return jsonify(ok=True)
        raise ValueError("Acțiune necunoscută.")
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400


@app.route("/account/2fa/login/<token>", methods=["GET", "POST"])
@owner_2fa_serialized
def owner_2fa_login_page(token):
    data, digest, challenge = owner_2fa_challenge(token, "login")
    # The central Auth origin serves this page; challenge origin is only the parent Dashboard target.
    account = data["accounts"].get(challenge["account_id"], {})
    if request.method == "GET":
        body = f"""<p>Parola a fost acceptată. Alege metoda de verificare. Authenticator rămâne metoda implicită.</p>
<div class="panel"><div id="totpPanel"><label for="code">Cod Authenticator (6 cifre)</label><input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000"><button onclick="verifyTotp()">Verifică și continuă</button></div>
<button type="button" class="secondary" style="background:none;border:0;padding:8px;color:#8cecf4;text-decoration:underline" onclick="toggleMore()">Mai multe opțiuni</button>
<div id="morePanel" class="hidden"><button type="button" class="secondary" onclick="showRecovery()">Cod de rezervă</button>{'<button type="button" class="secondary" onclick="sendEmail()">E-mail UMN</button>' if account.get('email_factor_enabled') else ''}{'<button type="button" class="secondary" onclick="verifyPasskey()">Passkey</button>' if account.get('passkeys') else ''}<div id="recoveryPanel" class="hidden"><label for="recoveryCode">Cod de rezervă</label><input id="recoveryCode" autocomplete="off"><button onclick="verifyRecovery()">Verifică și continuă</button><button type="button" class="secondary" onclick="backToTotp()">← Înapoi la Authenticator</button></div><div id="emailPanel" class="hidden"><p>Vom trimite un cod la {html.escape(challenge['email'])}.</p><button onclick="sendEmail()">Trimite cod prin UMN Mail</button><label for="emailCode">Cod primit în căsuța poștală</label><input id="emailCode" inputmode="numeric" maxlength="6" autocomplete="one-time-code"><button onclick="verifyEmail()">Verifică e-mailul</button><button type="button" class="secondary" onclick="backToTotp()">← Înapoi la Authenticator</button></div></div></div>
<script>
function toggleMore(){{document.getElementById('morePanel').classList.toggle('hidden');}}
function showRecovery(){{history.replaceState({{}},'', '/account/2fa/confirm/recovery-code/'+location.pathname.split('/').pop());document.getElementById('totpPanel').classList.add('hidden');document.getElementById('recoveryPanel').classList.remove('hidden');document.getElementById('emailPanel').classList.add('hidden');}}
function backToTotp(){{document.getElementById('totpPanel').classList.remove('hidden');document.getElementById('recoveryPanel').classList.add('hidden');document.getElementById('emailPanel').classList.add('hidden');}}
async function finish(data){{notifyParent({{type:'umn-hosting-2fa-login',assertion:data.assertion}});report('Verificare reușită. Fereastra se va închide…');setTimeout(()=>window.close(),1200);}}
async function verifyTotp(){{history.replaceState({{}},'', '/account/2fa/confirm/authenticator/'+location.pathname.split('/').pop());try{{await finish(await post({{code:document.getElementById('code').value}}));}}catch(e){{report(e.message,true);}}}}
async function verifyRecovery(){{history.replaceState({{}},'', '/account/2fa/confirm/recovery-code/'+location.pathname.split('/').pop());try{{await finish(await post({{recovery_code:document.getElementById('recoveryCode').value}}));}}catch(e){{report(e.message,true);}}}}
async function sendEmail(){{history.replaceState({{}},'', '/account/2fa/confirm/email-verification/'+location.pathname.split('/').pop());try{{await post({{action:'send_login_email'}});document.getElementById('totpPanel').classList.add('hidden');document.getElementById('emailPanel').classList.remove('hidden');document.getElementById('recoveryPanel').classList.add('hidden');report('Codul a fost solicitat. Verifică UMN Mail.');}}catch(e){{report(e.message,true);}}}}
async function verifyEmail(){{try{{await finish(await post({{action:'verify_login_email',email_code:document.getElementById('emailCode').value}}));}}catch(e){{report(e.message,true);}}}}
async function verifyPasskey(){{
 const token=location.pathname.split('/').filter(Boolean).pop();
 history.replaceState({{}},'', '/account/2fa/confirm/passkey/'+token);
 document.body.style.cssText='margin:0;padding:0;background:#fff;display:block;color:#172033';
 document.body.innerHTML='<div style="min-height:100vh;background:#fff;color:#172033;display:grid;place-items:center;padding:24px;font-family:Arial,sans-serif"><main style="width:min(520px,100%);text-align:center"><div style="font-size:12px;letter-spacing:2px;font-weight:800;color:#526579">UMN · SECURE PASSKEY CONFIRMATION</div><div style="width:46px;height:46px;border:4px solid #e5e7eb;border-top-color:#2563eb;border-radius:50%;margin:34px auto 22px;animation:umnSpin .8s linear infinite"></div><h1 style="font-size:25px">Așteptăm confirmarea browserului</h1><p style="color:#526579;line-height:1.6">Confirmă solicitarea Passkey în fereastra browserului sau pe dispozitivul tău. Nu închide această pagină. Autentificarea va continua automat după verificarea criptografică.</p><p id="status" role="status" aria-live="polite" style="margin-top:22px;color:#526579"></p><button id="retryPasskey" onclick="verifyPasskey()" style="display:none;padding:12px 20px;border:0;border-radius:9px;background:#1d4ed8;color:#fff;font-weight:bold">Try again</button></main></div><style>.error{{color:#b91c1c!important}}@keyframes umnSpin{{to{{transform:rotate(360deg)}}}}</style>';
 try{{
   const opt=await post({{action:'passkey_options'}});
   const publicKey=opt.options;publicKey.challenge=decode(publicKey.challenge);
   if(publicKey.allowCredentials)publicKey.allowCredentials=publicKey.allowCredentials.map(x=>({{...x,id:decode(x.id)}}));
   report('Așteptăm confirmarea Passkey în browser…');
   const cred=await navigator.credentials.get({{publicKey}});
   if(!cred)throw new Error('Browserul nu a returnat o confirmare Passkey.');
   const d=await post({{action:'passkey_verify',credential:serialize(cred)}});
   report('Passkey confirmată. Autentificarea este finalizată în siguranță.');
   notifyParent({{type:'umn-hosting-2fa-login',assertion:d.assertion}});
   setTimeout(()=>window.close(),1100);
 }}catch(e){{
   report(e.message||'Passkey verification failed.',true);
   const retry=document.getElementById('retryPasskey');if(retry)retry.style.display='inline-block';
 }}
}}
function decode(s){{const b=atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4));return Uint8Array.from(b,c=>c.charCodeAt(0));}}
function encode(b){{return btoa(String.fromCharCode(...new Uint8Array(b))).split('+').join('-').split('/').join('_').replace(/=+$/,'');}}
function serialize(c){{return {{id:c.id,rawId:encode(c.rawId),type:c.type,response:{{clientDataJSON:encode(c.response.clientDataJSON),authenticatorData:encode(c.response.authenticatorData),signature:encode(c.response.signature),userHandle:c.response.userHandle?encode(c.response.userHandle):null}} ,clientExtensionResults:c.getClientExtensionResults()}};}}
</script>"""
        return owner_2fa_html_page("Confirmă autentificarea Owner", body, challenge.get("parent_origin") or challenge["origin"])
    payload = request.get_json(silent=True) or {}
    try:
        if payload.get("action") == "send_login_email":
            if not account.get("email_factor_enabled"):
                raise ValueError("Verificarea prin e-mail nu este activată.")
            if int(challenge.get("email_sent_at", 0)) > int(time.time()) - 45:
                raise ValueError("Așteaptă 45 de secunde înainte de a solicita alt cod.")
            owner_2fa_send_email_code(challenge, digest, data, purpose="login")
            return jsonify(ok=True, delivery="queued")
        if payload.get("action") == "verify_login_email":
            factor_payload = {"email_code": payload.get("email_code")}
            used = owner_2fa_consume_factor(data, account, challenge, factor_payload)
        elif payload.get("action") == "passkey_options":
            from webauthn import generate_authentication_options, options_to_json
            from webauthn.helpers.structs import PublicKeyCredentialDescriptor, UserVerificationRequirement
            passkeys = [item for item in account.get("passkeys", []) if isinstance(item, dict) and item.get("id")]
            if not passkeys:
                raise ValueError("Nu există Passkey înregistrată.")
            options = generate_authentication_options(
                rp_id=OWNER_2FA_RP_ID,
                allow_credentials=[PublicKeyCredentialDescriptor(id=__import__("webauthn", fromlist=["base64url_to_bytes"]).base64url_to_bytes(item["id"])) for item in passkeys],
                user_verification=UserVerificationRequirement.REQUIRED, timeout=60000,
            )
            challenge["passkey_auth_challenge"] = json.loads(options_to_json(options))["challenge"]
            challenge["passkey_auth_created_at"] = int(time.time())
            save_owner_2fa(data, "create Owner passkey login challenge")
            return jsonify(ok=True, options=json.loads(options_to_json(options)))
        elif payload.get("action") == "passkey_verify":
            from webauthn import verify_authentication_response, base64url_to_bytes
            credential = payload.get("credential")
            credential_id = str((credential or {}).get("id") or "")
            stored = next((item for item in account.get("passkeys", []) if isinstance(item, dict) and item.get("id") == credential_id), None)
            challenge_value = str(challenge.get("passkey_auth_challenge") or "")
            if not stored or not challenge_value or int(challenge.get("passkey_auth_created_at", 0)) < int(time.time()) - 120:
                raise ValueError("Cererea Passkey a expirat sau nu aparține acestui cont.")
            verification = verify_authentication_response(
                credential=credential, expected_challenge=base64url_to_bytes(challenge_value),
                expected_rp_id=OWNER_2FA_RP_ID, expected_origin=OWNER_2FA_AUTH_ORIGIN,
                credential_public_key=base64url_to_bytes(stored["public_key"]),
                credential_current_sign_count=int(stored.get("sign_count", 0)),
                require_user_verification=True,
            )
            stored["sign_count"] = int(verification.new_sign_count)
            stored["device_type"] = str(verification.credential_device_type)
            stored["backed_up"] = bool(verification.credential_backed_up)
            challenge.pop("passkey_auth_challenge", None)
            challenge.pop("passkey_auth_created_at", None)
            used = "passkey"
        else:
            factor_payload = {"code": payload.get("code") or payload.get("recovery_code")}
            used = owner_2fa_consume_factor(data, account, challenge, factor_payload)
        now = int(time.time())
        private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip().replace("\r\n", "\n").replace("\\r\\n", "\n").replace("\\n", "\n")
        if not private_key:
            raise RuntimeError("Admin signing key is unavailable.")
        assertion = jwt.encode({
            "iss": "umn-admin-hosting-2fa", "aud": "umn-hosting-login",
            "iat": now, "exp": now + 180, "jti": secrets.token_urlsafe(24),
            "instance_id": challenge["instance_id"], "account_id": challenge["account_id"],
            "username": challenge["username"], "nonce": challenge["nonce"],
            "factor": used,
        }, private_key, algorithm="RS256")
        data["challenges"].pop(digest, None)
        save_owner_2fa(data, "UMN Hosting 2FA: consume one-time login factor")
        return jsonify(ok=True, assertion=assertion)
    except ValueError as exc:
        save_owner_2fa(data, "UMN Hosting 2FA: reject invalid login factor")
        return jsonify(ok=False, error=str(exc)), 400
    except Exception:
        app.logger.exception("UMN Hosting 2FA login verification failed.")
        return jsonify(ok=False, error="Admin could not complete the security verification."), 503



@app.get("/account/password/login/<token>")
@app.get("/account/finance/password/<token>")
@owner_2fa_serialized
def owner_finance_password_page(token):
    data, digest, challenge = owner_2fa_challenge(token, "finance-password")
    parent_origin = str(challenge.get("parent_origin") or "")
    username = str(challenge.get("username") or "")
    if not owner_2fa_parent_origin_allowed(parent_origin):
        abort(404)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
        abort(404)
    # Consume before rendering: this Auth page is a one-time, purpose-bound
    # handoff to the already-open Shop/Checkout tab.
    data["challenges"].pop(digest, None)
    save_owner_2fa(data, "UMN Auth: consume one-time finance password page challenge")
    page = """<!doctype html><html lang="ro"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>UMN Auth · Confirmare Owner</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:#07111f;color:#edf5ff;font:15px system-ui}main{width:min(440px,100%);padding:30px;background:#102239;border:1px solid #31516c;border-radius:18px;box-shadow:0 20px 70px #0005}small{color:#67e8f9;font-weight:800;letter-spacing:1.5px}h1{font-size:25px;margin:12px 0}p{color:#bfd0e1;line-height:1.6}label{display:block;margin:20px 0 8px}input{width:100%;padding:13px;border:1px solid #47627e;border-radius:9px;background:#081727;color:white;font:inherit}button{width:100%;padding:13px;border:0;border-radius:9px;background:#2563eb;color:white;font-weight:800;font-size:15px;margin-top:12px}button:disabled{opacity:.55}#status{min-height:24px;color:#a7f3d0}.error{color:#fca5a5!important}</style>
<main><small>UMN · AUTH SECURE REAUTHENTICATION</small><h1>Confirmă identitatea Owner</h1>
<p>2FA nu este activ pentru acest cont. Introdu parola Owner pentru a autoriza o singură operație financiară. Parola este verificată de serviciul UMN Hosting; nu este inclusă în URL sau în datele plății.</p>
<form id="reauth"><label for="password">Parola Owner</label><input id="password" type="password" autocomplete="current-password" required maxlength="256"><button id="submit" type="submit">Confirmă în siguranță</button></form>
<p id="status" role="status" aria-live="polite"></p></main>
<script>
const parentOrigin=__PARENT_ORIGIN__;
const form=document.getElementById('reauth'),password=document.getElementById('password'),submit=document.getElementById('submit'),status=document.getElementById('status');
function report(message,bad=false){status.textContent=message;status.className=bad?'error':'';}
let verificationTimer=null;
window.addEventListener('message',event=>{if(event.origin!==parentOrigin||event.source!==window.opener||!event.data||event.data.type!=='umn-finance-password-result')return;if(verificationTimer)clearTimeout(verificationTimer);submit.disabled=false;password.value='';if(event.data.ok){report('Identitatea a fost confirmată. Poți reveni la UMN.');setTimeout(()=>window.close(),500)}else{report('Parolă incorectă. Verifică parola Owner și încearcă din nou.',true);password.focus()}});
form.addEventListener('submit',event=>{event.preventDefault();if(!window.opener||window.opener.closed){report('Fereastra Shop/Checkout nu mai este disponibilă. Reia operația din UMN.',true);return}submit.disabled=true;report('Se verifică parola Owner…');verificationTimer=setTimeout(()=>{submit.disabled=false;report('Verificarea nu a răspuns la timp. Încearcă din nou.',true);password.focus()},25000);window.opener.postMessage({type:'umn-finance-password-submit',password:password.value},parentOrigin)});
password.focus();
</script></html>""".replace("__PARENT_ORIGIN__", json.dumps(parent_origin))
    response = app.response_class(page, status=200, content_type="text/html; charset=utf-8")
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    return response


@app.route("/account/2fa/confirm/<method>/<token>", methods=["GET", "POST"])
def owner_2fa_login_confirm_route(method, token):
    if method not in {"passkey", "email-verification", "authenticator", "recovery-code"}:
        abort(404)
    return owner_2fa_login_page(token)


@app.route("/account/2fa/activate/passkey/<token>", methods=["GET", "POST"])
@owner_2fa_serialized
def owner_2fa_passkey_enroll_page(token):
    data, digest, challenge = owner_2fa_challenge(token, "passkey-enroll")
    account = data["accounts"].get(challenge["account_id"], {})
    if not account.get("enabled"):
        abort(409, description="Activează mai întâi Authenticator 2FA.")
    if request.method == "GET":
        try:
            from webauthn import generate_registration_options, options_to_json
            from webauthn.helpers.structs import PublicKeyCredentialDescriptor, AuthenticatorSelectionCriteria, ResidentKeyRequirement
            options = generate_registration_options(
                rp_id=OWNER_2FA_RP_ID, rp_name="UMN Security",
                user_id=hashlib.sha256(challenge["account_id"].encode()).digest()[:32],
                user_name=challenge["email"], user_display_name=challenge["email"],
                exclude_credentials=[PublicKeyCredentialDescriptor(id=__import__("webauthn", fromlist=["base64url_to_bytes"]).base64url_to_bytes(item["id"])) for item in account.get("passkeys", []) if isinstance(item, dict) and item.get("id")],
                authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED),
                timeout=60000,
            )
            challenge["passkey_enroll_challenge"] = json.loads(options_to_json(options))["challenge"]
            challenge["passkey_enroll_created_at"] = int(time.time())
            save_owner_2fa(data, "create central UMN Auth passkey enrollment challenge")
            body = """<p>Înregistrează o Passkey pe domeniul central UMN Auth. Aceasta va funcționa chiar dacă adresa Dashboard-ului se schimbă.</p><button onclick="enroll()">Creează Passkey</button><script>
function dec(s){const b=atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4));return Uint8Array.from(b,c=>c.charCodeAt(0));}
function enc(b){return btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
async function enroll(){try{const p=JSON.parse(document.getElementById('webauthn-options').textContent);p.challenge=dec(p.challenge);p.user.id=dec(p.user.id);if(p.excludeCredentials)p.excludeCredentials=p.excludeCredentials.map(x=>({...x,id:dec(x.id)}));const c=await navigator.credentials.create({publicKey:p});if(!c)throw new Error('Browserul nu a returnat o Passkey.');const r=c.response;const credential={id:c.id,rawId:enc(c.rawId),type:c.type,response:{clientDataJSON:enc(r.clientDataJSON),attestationObject:enc(r.attestationObject),transports:r.getTransports?r.getTransports():[]},clientExtensionResults:c.getClientExtensionResults()};const out=await post({action:'verify',credential});report('Passkey înregistrată cu succes!');notifyParent({type:'umn-hosting-passkey-enrolled'});setTimeout(()=>window.close(),1200);}catch(e){report(e.message||'Înregistrarea Passkey a eșuat.',true);}}</script>"""
            options_json = json.dumps(json.loads(options_to_json(options))).replace("</", "<\\/")
            body = body.replace("</script>", "</script>")
            body = body.replace("<button onclick=", "<script type='application/json' id='webauthn-options'>" + options_json + "</script><button onclick=", 1)
            return owner_2fa_html_page("Înregistrează o Passkey UMN", body, challenge.get("parent_origin", challenge["origin"]))
        except Exception:
            app.logger.exception("Central UMN passkey enrollment options failed")
            return jsonify(ok=False, error="Passkey enrollment is temporarily unavailable."), 503
    payload = request.get_json(silent=True) or {}
    credential = payload.get("credential")
    challenge_value = str(challenge.get("passkey_enroll_challenge") or "")
    if payload.get("action") != "verify" or not isinstance(credential, dict) or not challenge_value or int(challenge.get("passkey_enroll_created_at", 0)) < int(time.time()) - 300:
        return jsonify(ok=False, error="Cererea Passkey a expirat sau este invalidă."), 400
    try:
        from webauthn import verify_registration_response, base64url_to_bytes
        verification = verify_registration_response(credential=credential, expected_challenge=base64url_to_bytes(challenge_value), expected_rp_id=OWNER_2FA_RP_ID, expected_origin=OWNER_2FA_AUTH_ORIGIN, require_user_verification=True)
        credential_id = __import__("base64").urlsafe_b64encode(verification.credential_id).rstrip(b"=").decode("ascii")
        passkeys = account.setdefault("passkeys", [])
        if any(item.get("id") == credential_id for item in passkeys if isinstance(item, dict)):
            return jsonify(ok=False, error="Această Passkey este deja înregistrată."), 409
        passkeys.append({"id": credential_id, "public_key": __import__("base64").urlsafe_b64encode(verification.credential_public_key).rstrip(b"=").decode("ascii"), "sign_count": int(verification.sign_count), "device_type": str(verification.credential_device_type), "backed_up": bool(verification.credential_backed_up), "transports": credential.get("response", {}).get("transports", []), "name": "Passkey UMN", "created_at": utc_now()})
        data["challenges"].pop(digest, None)
        save_owner_2fa(data, "register Passkey on central UMN Auth RP")
        return jsonify(ok=True)
    except Exception:
        app.logger.exception("Central UMN passkey registration verification failed")
        return jsonify(ok=False, error="Passkey-ul nu a putut fi verificat criptografic."), 400

@app.route("/account/2fa/disable/<token>", methods=["GET", "POST"])
@owner_2fa_serialized
def owner_2fa_disable_page(token):
    data, digest, challenge = owner_2fa_challenge(token, "disable")
    account = data["accounts"].get(challenge["account_id"], {})
    if request.method == "GET":
        body = """<p>Dezactivarea elimină cheia Authenticator și codurile de recuperare pentru contul Owner Minecraft Hosting. Confirmă cu un cod TOTP sau cu un cod de recuperare.</p><label for="code">Cod Authenticator / cod de recuperare</label><input id="code" autocomplete="one-time-code" placeholder="Cod"><button class="secondary" onclick="if(confirm('Dezactivezi 2FA pentru Minecraft Hosting?'))disable()">Confirmă dezactivarea</button><script>async function disable(){try{await post({code:document.getElementById('code').value});report('2FA a fost dezactivată. Revenire la dashboard…');notifyParent({type:'umn-hosting-2fa-disabled'});setTimeout(()=>window.close(),1200);}catch(e){report(e.message,true);}}</script>"""
        return owner_2fa_html_page("Dezactivează autentificarea în doi pași", body, challenge["origin"])
    payload = request.get_json(silent=True) or {}
    try:
        owner_2fa_consume_factor(data, account, challenge, {"code": payload.get("code")})
        data["accounts"][challenge["account_id"]] = {
            "enabled": False, "last_counter": -1, "recovery_hashes": [],
            "updated_at": utc_now(), "disabled_at": utc_now(),
        }
        data["challenges"].pop(digest, None)
        save_owner_2fa(data, "UMN Hosting 2FA: disable after reauthentication and valid factor")
        return jsonify(ok=True)
    except ValueError as exc:
        save_owner_2fa(data, "UMN Hosting 2FA: reject invalid disable factor")
        return jsonify(ok=False, error=str(exc)), 400



def ensure_umn_system_sender_inbound_guard():
    """Remove the old RCPT rejection while restoring any script it previously wrapped."""
    script_name = "umn-system-sender-inbound-guard"
    stage_result = stalwart_jmap("x:MtaStageRcpt/get", {"ids": ["singleton"]})
    stages = stage_result.get("list", []) if isinstance(stage_result, dict) else []
    if len(stages) != 1:
        raise RuntimeError("Stalwart did not return its singleton RCPT TO stage.")
    current_expression = stages[0].get("script")
    selected_name = ""
    if isinstance(current_expression, dict) and set(current_expression) == {"else"}:
        match = re.fullmatch(r"""['"]([A-Za-z0-9._-]{1,128})['"]""",
                             str(current_expression.get("else", "")).strip())
        if match:
            selected_name = match.group(1)
    if selected_name.lower() != script_name.lower():
        # The old guard is no longer selected. Do not disturb any newer RCPT policy.
        return True

    query = stalwart_jmap("x:SieveSystemScript/query", {"filter": {"name": script_name}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if len(ids) != 1:
        raise RuntimeError("The selected UMN inbound guard script could not be uniquely verified.")
    result = stalwart_jmap("x:SieveSystemScript/get", {"ids": ids})
    scripts = result.get("list", []) if isinstance(result, dict) else []
    if len(scripts) != 1 or str(scripts[0].get("id", "")) != str(ids[0]):
        raise RuntimeError("Stalwart did not return the expected UMN inbound guard script.")

    contents = str(scripts[0].get("contents", ""))
    includes = re.findall(
        r'^\s*include\s+["\']([A-Za-z0-9._-]{1,128})["\']\s*;\s*$',
        contents, flags=re.MULTILINE
    )
    if len(includes) > 1:
        raise RuntimeError("The old UMN guard contains multiple includes; refusing to alter RCPT policy.")
    if includes:
        restored_name = includes[0]
        restored_query = stalwart_jmap(
            "x:SieveSystemScript/query", {"filter": {"name": restored_name}}
        )
        restored_ids = restored_query.get("ids", []) if isinstance(restored_query, dict) else []
        if len(restored_ids) != 1:
            raise RuntimeError("The original RCPT TO script wrapped by the UMN guard could not be verified.")
        desired_expression = {"else": "'" + restored_name + "'"}
    else:
        desired_expression = {"else": "false"}

    updated_stage = stalwart_jmap("x:MtaStageRcpt/set", {
        "update": {"singleton": {"script": desired_expression}}
    })
    if (updated_stage.get("notUpdated") or {}).get("singleton"):
        raise RuntimeError("Stalwart refused to remove the obsolete UMN RCPT rejection guard.")

    script_id = str(scripts[0]["id"])
    deactivated = stalwart_jmap("x:SieveSystemScript/set", {
        "update": {script_id: {"isActive": False}}
    })
    if (deactivated.get("notUpdated") or {}).get(script_id):
        raise RuntimeError("Stalwart refused to deactivate the obsolete UMN inbound guard script.")

    reloaded = stalwart_jmap("x:Action/set", {
        "create": {"umn_reload": {"@type": "ReloadSettings"}}
    })
    if (reloaded.get("notCreated") or {}).get("umn_reload"):
        raise RuntimeError("Stalwart refused to reload the restored RCPT TO policy.")
    return True


def ensure_umn_system_sender_auto_reply(sender_id):
    """Create or reconcile the system mailbox's immediate automatic reply."""
    rule_name = "UMN system account automatic reply"
    reply_subject = "Cont intern UMN — răspuns automat"
    reply_body = (
        "Bună!\n\n"
        "Ai contactat noreply-system@admin.umn.internal, un cont tehnic intern UMN. "
        "Acest cont este folosit exclusiv pentru notificări automate și nu este "
        "monitorizat pentru conversații. Mesajul tău a fost primit, însă nu va "
        "fi preluat de o persoană și nu putem continua corespondența aici.\n\n"
        "Pentru contact oficial, te rugăm să scrii la "
        "admin@admin.umn.internal.\n\n"
        "Mulțumim!\nEchipa UMN Mail"
    )
    account_id = str(sender_id or "").strip()
    if not account_id:
        raise RuntimeError("The UMN system sender has no verified Stalwart account ID.")

    query = stalwart_jmap("x:MailRule/query", {"accountId": account_id})
    rule_ids = query.get("ids", []) if isinstance(query, dict) else []
    rules = []
    if rule_ids:
        result = stalwart_jmap("x:MailRule/get", {
            "accountId": account_id,
            "ids": rule_ids,
        })
        rules = result.get("list", []) if isinstance(result, dict) else []
    matches = [item for item in rules if item.get("name") == rule_name]
    if len(matches) > 1:
        raise RuntimeError("Multiple UMN system auto-reply rules exist; refusing to choose one.")

    rule = {
        "name": rule_name,
        "isEnabled": True,
        "position": 0,
        "conditions": {"matchAll": {}, "matchAny": {}, "matchNone": {}},
        "actions": {
            "reply": {
                "subject": reply_subject,
                "textBody": reply_body,
                "days": 0,
            }
        },
    }
    if matches:
        rule_id = str(matches[0].get("id", ""))
        if not rule_id:
            raise RuntimeError("The existing UMN auto-reply rule has no verified ID.")
        saved = stalwart_jmap("x:MailRule/set", {
            "accountId": account_id,
            "update": {rule_id: rule},
        })
        if (saved.get("notUpdated") or {}).get(rule_id):
            raise RuntimeError("Stalwart refused to update the UMN system auto-reply rule.")
    else:
        saved = stalwart_jmap("x:MailRule/set", {
            "accountId": account_id,
            "create": {"umn_system_auto_reply": rule},
        })
        created = (saved.get("created") or {}).get("umn_system_auto_reply")
        if not isinstance(created, dict) or not created.get("id"):
            detail = (saved.get("notCreated") or {}).get("umn_system_auto_reply")
            raise RuntimeError(
                "Stalwart did not confirm creation of the UMN system auto-reply rule: "
                + json.dumps(detail, sort_keys=True)[:350]
            )

    # Read back the saved rule: do not report the feature as configured unless
    # Stalwart confirms it is enabled and replies to every eligible message.
    check_query = stalwart_jmap("x:MailRule/query", {"accountId": account_id})
    check_ids = check_query.get("ids", []) if isinstance(check_query, dict) else []
    check_result = stalwart_jmap("x:MailRule/get", {
        "accountId": account_id,
        "ids": check_ids,
    }) if check_ids else {"list": []}
    confirmed = [
        item for item in (check_result.get("list", []) if isinstance(check_result, dict) else [])
        if item.get("name") == rule_name
    ]
    if len(confirmed) != 1:
        raise RuntimeError("Stalwart did not return exactly one saved UMN system auto-reply rule.")
    actual = confirmed[0]
    actual_reply = (actual.get("actions") or {}).get("reply") or {}
    conditions = actual.get("conditions") or {}
    if (actual.get("isEnabled") is not True
            or int(actual_reply.get("days", -1)) != 0
            or actual_reply.get("subject") != reply_subject
            or actual_reply.get("textBody") != reply_body
            or any(bool(conditions.get(key)) for key in ("matchAll", "matchAny", "matchNone"))):
        raise RuntimeError("The saved UMN system auto-reply rule does not match the required configuration.")
    return True


def ensure_umn_welcome_sender():
    """Ensure the UMN system account can send and receive, with an automatic reply."""
    domain_name = "admin.umn.internal"
    query = stalwart_jmap("x:Domain/query", {"filter": {"name": domain_name}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if len(ids) > 1:
        raise RuntimeError("The UMN system sender domain lookup is ambiguous.")
    if ids:
        domain_id = str(ids[0])
    else:
        created_domain = stalwart_jmap("x:Domain/set", {
            "create": {
                "welcome_domain": {
                    "aliases": {},
                    "certificateManagement": {"@type": "Manual"},
                    "dnsManagement": {"@type": "Manual"},
                    "name": domain_name,
                    "subAddressing": {"@type": "Enabled"},
                }
            }
        })
        domain = (created_domain.get("created") or {}).get("welcome_domain")
        if not isinstance(domain, dict) or not domain.get("id"):
            raise RuntimeError("Stalwart did not confirm the UMN system sender domain.")
        domain_id = str(domain["id"])

    sender_email = "noreply-system@" + domain_name
    sender = find_stalwart_account("noreply-system", domain_id)
    legacy_sender = find_stalwart_account("system", domain_id)
    if sender is not None and legacy_sender is not None:
        if str(sender.get("id", "")) != str(legacy_sender.get("id", "")):
            raise RuntimeError(
                "Both the new and legacy UMN system sender accounts exist; refusing to merge or delete either mailbox."
            )
    if sender is None:
        sender = legacy_sender
    registry = load_mailboxes()
    sender_state = registry.get("system_sender", {})
    password = ""
    password_loaded = False
    if isinstance(sender_state, dict) and sender_state.get("password_ciphertext"):
        try:
            password = decrypt_mail_password(str(sender_state["password_ciphertext"]))
            password_loaded = bool(password)
        except Exception:
            password = ""
    if not password:
        password = secrets.token_urlsafe(36)

    system_permissions = {
        "@type": "Merge",
        "enabledPermissions": {"emailSend": True, "emailReceive": True},
        "disabledPermissions": {},
    }
    if sender is None:
        created = stalwart_jmap("x:Account/set", {
            "create": {
                "system_sender": {
                    "@type": "User",
                    "name": "noreply-system",
                    "domainId": domain_id,
                    "description": "UMN Mail System — internal notifications with automatic reply",
                    "credentials": {"0": {"@type": "Password", "secret": password}},
                    "aliases": {"0": {"name": "system", "domainId": domain_id}},
                    "roles": {"@type": "User"},
                    "permissions": system_permissions,
                    "quotas": {"maxDiskQuota": 268435456},
                    "encryptionAtRest": {"@type": "Disabled"},
                }
            }
        })
        sender = (created.get("created") or {}).get("system_sender")
        if not isinstance(sender, dict) or not sender.get("id"):
            detail = (created.get("notCreated") or {}).get("system_sender")
            raise RuntimeError(
                "Stalwart did not confirm the UMN system sender account: "
                + json.dumps(detail, sort_keys=True)[:500]
            )
    else:
        sender_id = str(sender.get("id", ""))
        if not sender_id:
            raise RuntimeError("The UMN system sender account has no verified Stalwart ID.")
        old_permissions = sender.get("permissions") or {"@type": "Inherit"}
        mode = str(old_permissions.get("@type", "Inherit"))
        if mode not in ("Inherit", "Merge", "Replace"):
            raise RuntimeError("The UMN system sender has an unsupported permission mode.")
        updated_permissions = {
            "@type": "Merge" if mode == "Inherit" else mode,
            "enabledPermissions": dict(old_permissions.get("enabledPermissions") or {}),
            "disabledPermissions": dict(old_permissions.get("disabledPermissions") or {}),
        }
        updated_permissions["enabledPermissions"]["emailSend"] = True
        updated_permissions["enabledPermissions"]["emailReceive"] = True
        updated_permissions["disabledPermissions"].pop("emailSend", None)
        updated_permissions["disabledPermissions"].pop("emailReceive", None)
        update_payload = {
            "permissions": updated_permissions,
            "description": "UMN Mail System — internal notifications with automatic reply",
        }
        if sender.get("name") != "noreply-system":
            update_payload["name"] = "noreply-system"
        aliases = sender.get("aliases") or {}
        if isinstance(aliases, list):
            aliases = {str(index): value for index, value in enumerate(aliases)}
        if not isinstance(aliases, dict):
            raise RuntimeError("The legacy UMN system sender aliases have an unsupported format.")
        has_legacy_alias = any(
            isinstance(alias, dict)
            and alias.get("name") == "system"
            and str(alias.get("domainId", "")) == domain_id
            for alias in aliases.values()
        )
        if not has_legacy_alias:
            numeric_keys = [
                int(key) for key in aliases
                if isinstance(key, str) and key.isdigit()
            ]
            next_alias_index = str(max(numeric_keys, default=-1) + 1)
            update_payload["aliases/" + next_alias_index] = {
                "name": "system",
                "domainId": domain_id,
            }
        if (updated_permissions != old_permissions
                or sender.get("description") != update_payload["description"]
                or sender.get("name") != "noreply-system"
                or any(key.startswith("aliases/") for key in update_payload)):
            update = stalwart_jmap("x:Account/set", {
                "update": {sender_id: update_payload}
            })
            if (update.get("notUpdated") or {}).get(sender_id):
                raise RuntimeError("Stalwart refused to migrate the UMN system sender address and permissions.")
            sender["name"] = "noreply-system"
            if any(key.startswith("aliases/") for key in update_payload):
                aliases[next_alias_index] = update_payload["aliases/" + next_alias_index]
            sender["aliases"] = aliases
        if not password_loaded:
            update = stalwart_jmap("x:Account/set", {
                "update": {sender_id: {"credentials/0/secret": password}}
            })
            if (update.get("notUpdated") or {}).get(sender_id):
                raise RuntimeError("Stalwart refused to restore the internal welcome sender credential.")

    sender_id = str(sender.get("id", ""))
    if not sender_id:
        raise RuntimeError("Stalwart did not return the UMN system sender account ID.")

    # Remove the old SMTP RCPT rejection, preserving any RCPT policy it wrapped.
    ensure_umn_system_sender_inbound_guard()
    ensure_umn_system_sender_auto_reply(sender_id)
    verify_stalwart_mail_login(sender_email, password)

    registry = load_mailboxes()
    registry["system_sender"] = {
        "email": sender_email,
        "account_id": sender_id,
        "password_ciphertext": encrypt_mail_password(password),
        "updated_at": utc_now(),
        "purpose": "internal-notifications-with-auto-reply",
        "email_send_enabled": True,
        "email_receive_enabled": True,
        "auto_reply_enabled": True,
    }
    registry["updated_at"] = utc_now()
    atomic_json(MAILBOXES_PATH, registry)
    persist_paths([MAILBOXES_PATH], "UMN Mail: persist internal sender with automatic reply")
    return sender_email, password


def check_umn_welcome_message_in_inbox(recipient, instance_id):
    """Verify the welcome message by authenticating to the real recipient IMAP inbox."""
    recipient = str(recipient or "").strip()
    instance_id = str(instance_id or "").strip()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@mail\.umn\.internal", recipient):
        raise RuntimeError("Cannot verify a welcome message for an invalid UMN mailbox address.")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        raise RuntimeError("Cannot verify a welcome message with an invalid UMN instance ID.")

    registry = load_mailboxes()
    matches = [
        entry for entry in registry.get("mailboxes", {}).values()
        if isinstance(entry, dict)
        and entry.get("status") == "active"
        and str(entry.get("email", "")).strip().lower() == recipient.lower()
    ]
    if len(matches) != 1:
        raise RuntimeError("The recipient's active UMN mailbox credential record could not be uniquely verified.")
    ciphertext = str(matches[0].get("password_ciphertext", ""))
    if not ciphertext:
        raise RuntimeError("The recipient's encrypted UMN mailbox credential is unavailable.")
    password = decrypt_mail_password(ciphertext)

    client = None
    try:
        client = imaplib.IMAP4_SSL(
            "127.0.0.1", 993,
            ssl_context=ssl._create_unverified_context(),
            timeout=12,
        )
        status, _ = client.login(recipient, password)
        if status != "OK":
            raise RuntimeError("Stalwart IMAP did not authenticate the intended welcome-mail recipient.")
        status, _ = client.select("INBOX", readonly=True)
        if status != "OK":
            raise RuntimeError("Stalwart IMAP could not open the recipient's INBOX for verification.")
        # Pass the raw header value to imaplib. Adding literal quote characters
        # here makes imaplib quote them again, so the server searches for a value
        # that includes quote marks and never finds the real message.
        status, result = client.search(
            None, "HEADER", "X-UMN-Instance", instance_id
        )
        if status != "OK":
            raise RuntimeError("Stalwart IMAP could not search the recipient's welcome-message header.")
        message_ids = (result[0] or b"").split() if result else []

        # Compatibility fallback: some IMAP implementations may not index
        # custom X- headers. Search the sender and inspect recent message headers.
        if not message_ids:
            status, result = client.search(None, "FROM", "noreply-system@admin.umn.internal")
            if status != "OK":
                raise RuntimeError("Stalwart IMAP could not search messages from the UMN system sender.")
            message_ids = (result[0] or b"").split() if result else []

        for message_id in reversed(message_ids[-100:]):
            status, fetched = client.fetch(
                message_id,
                "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT X-UMN-INSTANCE)])",
            )
            if status != "OK":
                continue
            raw_headers = b"".join(
                part[1] for part in fetched
                if isinstance(part, tuple) and len(part) > 1 and isinstance(part[1], bytes)
            )
            if not raw_headers:
                continue
            headers = BytesParser(policy=policy.default).parsebytes(raw_headers)
            from_header = str(headers.get("From", "")).lower()
            subject = str(headers.get("Subject", ""))
            header_instance = str(headers.get("X-UMN-Instance", "")).strip()
            if ("noreply-system@admin.umn.internal" in from_header
                    and header_instance == instance_id
                    and "Bun venit la UMN Mail" in subject):
                return True
        return False
    finally:
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass


# A mailbox-creation request and the background retry worker can observe the
# same pending welcome notice. Serialize by recipient + instance so the second
# caller re-checks IMAP after the first caller has completed delivery.
_UMN_WELCOME_LOCKS = {}
_UMN_WELCOME_LOCKS_GUARD = threading.Lock()


def send_umn_welcome_email(recipient, instance_id):
    key = (str(recipient or "").strip().lower(), str(instance_id or "").strip())
    with _UMN_WELCOME_LOCKS_GUARD:
        send_lock = _UMN_WELCOME_LOCKS.setdefault(key, threading.Lock())
    with send_lock:
        return _send_umn_welcome_email_locked(recipient, instance_id)


def _send_umn_welcome_email_locked(recipient, instance_id):
    """Submit the onboarding guide and verify it is visible in the recipient inbox."""
    recipient = str(recipient or "").strip()
    if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@mail\.umn\.internal", recipient)
            or recipient.lower() == "noreply-system@admin.umn.internal"):
        raise RuntimeError("Refusing to submit a UMN welcome message to an invalid or reserved recipient.")
    sender_email, sender_password = ensure_umn_welcome_sender()
    # Avoid duplicate welcome messages after an SMTP acceptance followed by a
    # delayed/failed API response: check the real recipient inbox first.
    if check_umn_welcome_message_in_inbox(recipient, instance_id):
        app.logger.info("UMN welcome message already exists in recipient inbox: recipient=%s", recipient)
        return
    safe_recipient = html.escape(recipient)
    safe_instance = html.escape(str(instance_id))
    message = EmailMessage()
    message["Subject"] = "Bun venit la UMN Mail — ghidul tău de început 🎉"
    message["From"] = "UMN Mail · Mesaj automat <" + sender_email + ">"
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Auto-Submitted"] = "auto-generated"
    message["X-UMN-Instance"] = instance_id

    plain = f"""BINE AI VENIT ÎN UMN MAIL! 🎉
GHIDUL TĂU COMPLET DE PORNIRE, CONFIGURARE ȘI SIGURANȚĂ

Salut!
Căsuța ta UMN Mail este activă. Acest ghid este manualul tău de referință: păstrează-l pentru a reveni la setările corecte, sfaturi, depanare și recomandări.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DATELE CĂSUȚEI TALE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Adresă: {recipient}
Instanță UMN: {instance_id}
Webmail: https://mail.umn.internal
Parola: parola aleasă de tine la creare; nu este inclusă în acest mesaj.

UMN Mail este un serviciu privat al infrastructurii UMN. Pentru acces, conectează dispozitivul la rețeaua Tailscale autorizată și folosește DNS-ul privat UMN. Nu distribui datele de conectare.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1. PORNIRE RAPIDĂ — PRIMUL MINUT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1) Conectează dispozitivul la Tailscale și verifică faptul că este conectat la tailnetul UMN.
2) Deschide https://mail.umn.internal.
3) Introdu adresa completă {recipient}.
4) Introdu parola pe care ai ales-o când ai creat căsuța.
5) Trimite un mesaj de test către o adresă internă pe care o controlezi.
6) Verifică Inbox, Sent și Spam/Junk.
7) Configurează un al doilea dispozitiv numai după ce primul login funcționează.

Dacă pagina nu se deschide, verifică mai întâi Tailscale și DNS-ul privat. Nu încerca să ocolești autentificarea și nu instala certificate primite din surse necunoscute.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
2. ACCES DIN BROWSER — BULWARK FULL
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Adresă web: https://mail.umn.internal
Utilizator: {recipient}
Parolă: parola ta UMN Mail.

Din interfața web poți citi, compune, răspunde, redirecționa, căuta și organiza mesaje. Înainte de a trimite, verifică destinatarul, subiectul și atașamentele. Folosește butonul de deconectare pe dispozitivele partajate.

Sfaturi:
• Adaugă pagina la favorite numai pe dispozitivele tale.
• Nu salva parola într-un browser public sau pe un calculator comun.
• Închide sesiunea când termini pe un dispozitiv care nu îți aparține.
• Dacă pagina pare blocată, reîncarcă o singură dată după verificarea conexiunii.
• Nu deschide linkuri din mesaje suspecte doar pentru a testa dacă funcționează.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
3. CONFIGURARE IMAP — RECOMANDAREA NOASTRĂ
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Server IMAP: mail.umn.internal
Port: 993
Criptare: SSL/TLS
Autentificare: parolă normală
Nume utilizator: adresa completă {recipient}
Parolă: parola căsuței tale.

IMAP sincronizează mesajele și folderele cu serverul. Este alegerea potrivită dacă folosești telefonul, tableta și calculatorul în paralel. O acțiune făcută pe un dispozitiv se sincronizează cu celelalte, în funcție de client și de intervalul lui de sincronizare.

Sfaturi IMAP:
• Alege IMAP când configurezi un cont nou.
• Nu configura același cont ca POP3 pe un dispozitiv și IMAP pe altul fără să înțelegi diferențele.
• Păstrează folderele importante pe server, nu doar local.
• Dacă un mesaj apare pe webmail, dar nu în aplicație, verifică folderele abonate și sincronizarea.
• Dacă aplicația cere un tip de securitate, alege SSL/TLS, nu conexiune necriptată.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
4. CONFIGURARE SMTP — TRIMITEREA MESAJELOR
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Server SMTP: mail.umn.internal
Port: 465
Criptare: SSL/TLS
Autentificare SMTP: activată
Nume utilizator: adresa completă {recipient}
Parolă: parola căsuței tale.

SMTP este folosit pentru expedierea mesajelor. În aplicația de e-mail activează autentificarea pentru serverul de ieșire și folosește aceleași date de conectare ca la IMAP.

Sfaturi SMTP:
• Nu lăsa câmpul de autentificare gol.
• Nu selecta „None” sau „No encryption”.
• Dacă trimiterea eșuează, verifică portul 465 și parola înainte să ștergi contul.
• Verifică dacă adresa expeditorului este chiar {recipient}.
• Nu trimite repetat același mesaj dacă aplicația raportează timeout; verifică mai întâi folderul Sent.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
5. CONFIGURARE POP3S — ALTERNATIVĂ
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Server POP3: mail.umn.internal
Port: 995
Criptare: SSL/TLS
Autentificare: parolă normală
Nume utilizator: adresa completă {recipient}
Parolă: parola căsuței tale.

POP3 este potrivit numai dacă preferi un flux de descărcare locală. În funcție de setările clientului, mesajele pot fi descărcate pe un singur dispozitiv și pot să nu rămână sincronizate la fel ca în IMAP.

Recomandare: folosește IMAP pentru utilizarea zilnică pe mai multe dispozitive. Alege POP3 numai dacă ai un motiv clar și știi cum gestionează clientul păstrarea copiilor pe server.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
6. TELEFON, TABLETĂ ȘI CALCULATOR
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Pe Android, iPhone, iPad, Windows, macOS sau Linux, caută opțiunea de adăugare a unui cont de e-mail manual/IMAP. Introdu adresa completă și parola ta, apoi completează separat serverul de intrare și cel de ieșire cu setările din acest ghid.

Dacă aplicația detectează automat setări greșite:
• alege configurarea manuală;
• verifică domeniul mail.umn.internal;
• folosește porturile 993, 465 sau 995 exact cum sunt prezentate;
• activează SSL/TLS;
• folosește adresa completă ca nume de utilizator;
• nu înlocui domeniul cu o adresă IP.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
7. ORGANIZAREA INBOX-ULUI
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Un Inbox organizat te ajută să găsești repede informațiile importante.

Idei practice:
• Creează foldere pentru proiecte, notificări, documente și conversații în lucru.
• Folosește stele/flag-uri pentru mesajele la care trebuie să revii.
• Arhivează mesajele pe care vrei să le păstrezi, dar nu mai trebuie să stea în Inbox.
• Șterge mesajele inutile numai după ce verifici că nu conțin informații importante.
• Folosește căutarea după expeditor, subiect sau expresii din mesaj.
• Verifică Spam/Junk când lipsește un mesaj așteptat.
• Nu muta automat toate mesajele într-un folder dacă nu înțelegi regula.
• Păstrează un folder separat pentru confirmări și notificări automate.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
8. CUM SĂ SCRII UN E-MAIL CLAR
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Un mesaj bun are un subiect descriptiv, un salut potrivit, ideea principală la început și o încheiere clară.

Model de structură:
SUBIECT: acțiunea sau subiectul, nu doar „Salut”.
SALUT: adresare scurtă și potrivită.
CONTEXT: de ce scrii.
CERERE/INFORMAȚIE: ce trebuie să știe sau să facă destinatarul.
TERMEN: dacă există un termen real, menționează-l explicit.
ÎNCHEIERE: mulțumire și semnătură.

Înainte de trimitere:
• verifică numele și adresa destinatarului;
• verifică dacă ai răspuns tuturor persoanelor potrivite;
• elimină atașamentele greșite;
• recitește mesajul pentru ton și claritate;
• nu include parole, tokenuri sau date secrete.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
9. ATAȘAMENTE ȘI FIȘIERE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Trimite numai fișierele necesare. Verifică numele, formatul și conținutul înainte de atașare. Pentru documente sensibile, confirmă destinatarul și canalul înainte de expediere.

Sfaturi:
• Nu deschide atașamente neașteptate.
• Nu activa macro-uri sau conținut executabil doar pentru că un mesaj spune că este urgent.
• Nu trimite arhive protejate cu parole prin același mesaj în care publici parola.
• Nu atașa copii multiple ale aceluiași fișier.
• Dacă un fișier este prea mare, folosește un canal de partajare aprobat, nu încerca să forțezi trimiterea.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
10. SECURITATE — REGULI CARE NU SE NEGOCIAZĂ
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
• Folosește o parolă unică, lungă și greu de ghicit.
• Nu comunica parola prin e-mail, chat, capturi de ecran sau formulare trimise de necunoscuți.
• Nu reutiliza parola UMN pe alte site-uri.
• Nu instala certificate primite prin mesaje sau linkuri neconfirmate.
• Verifică atent adresa reală a expeditorului, nu doar numele afișat.
• Fii atent la presiune, amenințări, premii neașteptate și urgențe artificiale.
• Nu deschide linkuri scurtate sau atașamente pe care nu le aștepți.
• Actualizează sistemul de operare și aplicațiile de e-mail.
• Deconectează dispozitivele pe care nu le mai folosești.
• Raportează imediat mesajele suspecte.

AVERTISMENT MAJOR ANTI-PHISHING:
Administratorul UMN nu îți va cere NICIODATĂ parola, coduri de verificare, chei private, tokenuri, coduri de recuperare, acces la Inbox sau redirecționarea mesajelor tale. Nu trimite nimănui conținutul căsuței, date de autentificare sau capturi de ecran cu secrete.

SINGURA ADRESĂ OFICIALĂ DE CONTACT A ADMINISTRATORULUI UMN:
admin@admin.umn.internal

Orice altă adresă care pretinde că este administratorul, suportul sau echipa de securitate și îți cere informații secrete trebuie tratată ca suspectă. Nu răspunde, nu deschide atașamente și nu apăsa pe linkuri. Raportează mesajul la admin@admin.umn.internal.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
11. EXPEDITORUL NOREPLY-SYSTEM
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
noreply-system@admin.umn.internal este contul tehnic folosit pentru mesaje automate și newslettere UMN. Acesta nu este un canal de conversație cu suportul. Dacă răspunzi, poți primi un mesaj automat care te îndrumă către admin@admin.umn.internal.

Newsletterul UMN este opțional. Îl primești numai dacă ai bifat explicit abonarea în pasul 3 la crearea căsuței. Îți poți schimba preferința oricând în Minecraft Hosting → Mail. Dacă nu ai bifat opțiunea, nu ești abonat.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
12. DEPANARE — CE SĂ VERIFICI
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PAGINA NU SE DESCHIDE:
1) verifică Tailscale;
2) verifică dacă dispozitivul este conectat la rețeaua UMN;
3) verifică DNS-ul privat;
4) redeschide https://mail.umn.internal;
5) dacă problema persistă, contactează administratorul.

AUTENTIFICAREA ESTE RESPINSĂ:
1) verifică adresa completă, inclusiv @mail.umn.internal;
2) verifică parola și majusculele;
3) verifică să nu existe spații copiate înainte sau după parolă;
4) nu șterge căsuța pentru a rezolva o eroare de autentificare;
5) folosește fluxul oficial de resetare a parolei dacă este disponibil.

NU POȚI TRIMITE:
1) verifică SMTP mail.umn.internal;
2) verifică portul 465;
3) confirmă SSL/TLS și autentificarea;
4) confirmă numele de utilizator complet;
5) verifică dacă destinatarul este corect.

NU PRIMEȘTI UN MESAJ:
1) verifică Inbox și Spam/Junk;
2) verifică adresa destinatarului oferită expeditorului;
3) verifică folderele și filtrele;
4) reîncarcă webmailul după câteva momente;
5) nu cere expeditorului să trimită zeci de copii ale aceluiași mesaj.

CERTIFICATUL SAU CONEXIUNEA TLS:
Folosește numai certificatul Root CA publicat de Admin în dashboardul UMN. Nu accepta certificate necunoscute și nu dezactiva verificarea TLS ca soluție permanentă.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
13. CONFIDENȚIALITATE ȘI BUNE PRACTICI
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
E-mailul este potrivit pentru comunicare, dar nu trebuie tratat ca un seif pentru secrete. Nu trimite parole, chei private, tokenuri, coduri de recuperare sau date de acces. Limitează destinatarii la persoanele care au nevoie de informație. Verifică destinatarii înainte de a folosi CC sau BCC.

Nu redirecționa automat mesaje private către conturi pe care nu le controlezi. Nu partaja accesul la căsuță. Dacă ai trimis un mesaj persoanei greșite, anunță imediat administratorul și urmează instrucțiunile lui.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
14. CHECKLIST PENTRU CONFIGURAREA CORECTĂ
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
[ ] Tailscale este conectat.
[ ] mail.umn.internal se deschide în browser.
[ ] M-am autentificat cu adresa completă.
[ ] Am păstrat parola într-un manager de parole sigur.
[ ] Am configurat IMAP pe portul 993 cu SSL/TLS.
[ ] Am configurat SMTP pe portul 465 cu SSL/TLS.
[ ] Am verificat că pot trimite și primi un mesaj de test.
[ ] Știu unde găsesc Spam/Junk și Sent.
[ ] Nu am trimis parola sau alte secrete prin e-mail.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
15. ÎNTREBĂRI FRECVENTE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Pot folosi aceeași căsuță pe mai multe dispozitive?
Da. Recomandarea este IMAP, pentru sincronizare.

Trebuie să folosesc adresa completă la autentificare?
Da. Folosește întotdeauna {recipient}.

Este parola inclusă în mesaj?
Nu. Parola nu este trimisă în mesajul de bun venit.

Pot folosi POP3?
Da, prin POP3S pe portul 995, dar IMAP este recomandat pentru sincronizare.

Pot răspunde la noreply-system?
Poți trimite un mesaj, dar contul este tehnic și nu este monitorizat pentru suport.

Cum contactez administratorul?
Scrie la admin@admin.umn.internal.

Cum schimb preferința pentru newsletter?
Minecraft Hosting → Mail → Abonat la newsletterul UMN.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
16. UN ULTIM SFAT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Păstrează acest mesaj ca ghid de referință. Dacă ceva nu funcționează, verifică mai întâi setările exacte și conexiunea privată. Nu șterge căsuța și nu modifica setări avansate la întâmplare.

Îți dorim comunicare plăcută, mesaje bine organizate și o experiență sigură în UMN Mail!

Cu drag,
Echipa UMN Mail
Expeditor tehnic: noreply-system@admin.umn.internal

Acesta este un mesaj automat de bun venit. Nu conține parola contului tău și nu înlocuiește regulile de securitate UMN.
"""
    message.set_content(plain)

    html_body = f"""<!doctype html>
<html lang="ro">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">
<title>Bine ai venit în UMN Mail</title>
</head>
<body style="margin:0;padding:0;background:#eef3f8;color:#18263b;font-family:Arial,Helvetica,sans-serif">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background:#eef3f8;padding:26px 10px">
<tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:760px;background:#ffffff;border:1px solid #dce5ef;border-radius:22px;overflow:hidden">
<tr><td style="padding:36px 34px;background:#101d35;background-image:linear-gradient(125deg,#10243e,#173c58 55%,#443c79);color:#ffffff">
<div style="font-size:11px;letter-spacing:3px;font-weight:bold;color:#7ce7e2">UMN · PRIVATE MAIL SERVICE</div>
<h1 style="font-size:34px;line-height:1.15;margin:18px 0 10px;color:#ffffff">Bine ai venit! 🎉</h1>
<p style="font-size:16px;line-height:1.7;color:#dbe8f6;margin:0">Căsuța ta este activă. Acesta este ghidul complet pentru primul login, configurarea dispozitivelor, organizarea mesajelor și siguranța contului.</p>
<div style="margin-top:24px;padding:13px 16px;border:1px solid #53718d;border-radius:12px;background:#ffffff12">
<div style="font-size:10px;letter-spacing:2px;color:#a8e9e5;font-weight:bold">CONTUL TĂU UMN MAIL</div>
<div style="font-size:21px;line-height:1.4;font-weight:bold;color:#ffffff;overflow-wrap:anywhere;margin-top:5px">{safe_recipient}</div>
<div style="font-size:12px;color:#c5d5e8;margin-top:5px">Instanță: {safe_instance} · Parola este cea aleasă la creare și nu este inclusă aici.</div>
</div>
</td></tr>
<tr><td style="padding:28px 34px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0"><tr><td align="center">
<a href="https://mail.umn.internal" style="display:inline-block;background:#087f91;color:#ffffff;text-decoration:none;font-size:15px;font-weight:bold;padding:15px 25px;border-radius:12px">Deschide UMN Mail ↗</a>
</td></tr></table>
<p style="font-size:13px;line-height:1.8;color:#63748b;text-align:center;margin:15px 0 0">Acces privat · Conectează-te mai întâi la Tailscale și folosește DNS-ul UMN.</p>
</td></tr>
<tr><td style="padding:20px 34px 8px">
<div style="padding:18px 20px;background:#f1f8fb;border:1px solid #d4e9ef;border-radius:15px">
<div style="font-size:11px;letter-spacing:2px;color:#087f91;font-weight:bold">START ÎN 60 DE SECUNDE</div>
<ol style="padding-left:20px;margin:10px 0 0;color:#263951;font-size:14px;line-height:1.9">
<li>Conectează dispozitivul la Tailscale.</li>
<li>Deschide <b>mail.umn.internal</b>.</li>
<li>Autentifică-te cu adresa completă și parola ta.</li>
<li>Trimite un mesaj de test și verifică Inbox și Sent.</li>
<li>Configurează celelalte dispozitive folosind setările de mai jos.</li>
</ol>
</div>
</td></tr>
<tr><td style="padding:24px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">1. Setările oficiale de conectare</h2>
<p style="font-size:14px;line-height:1.8;color:#53657c;margin:0 0 14px">Folosește valorile exacte. Numele de utilizator este întotdeauna adresa completă <b>{safe_recipient}</b>.</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:separate;border-spacing:0 9px">
<tr><td style="padding:16px;background:#edf8f7;border:1px solid #cce8e4;border-radius:13px">
<div style="font-size:15px;font-weight:bold;color:#086b68">IMAP · recomandat pentru primire și sincronizare</div>
<div style="font-size:13px;line-height:1.9;color:#28455a;margin-top:8px">Server: <b>mail.umn.internal</b><br>Port: <b>993</b><br>Securitate: <b>SSL/TLS</b><br>Autentificare: <b>parolă normală</b><br>Utilizator: <b>{safe_recipient}</b></div>
</td></tr>
<tr><td style="padding:16px;background:#eef3ff;border:1px solid #d5def6;border-radius:13px">
<div style="font-size:15px;font-weight:bold;color:#4058a2">SMTP · trimiterea mesajelor</div>
<div style="font-size:13px;line-height:1.9;color:#28455a;margin-top:8px">Server: <b>mail.umn.internal</b><br>Port: <b>465</b><br>Securitate: <b>SSL/TLS</b><br>Autentificare: <b>activată</b><br>Utilizator: <b>{safe_recipient}</b><br>Parolă: <b>parola căsuței tale</b></div>
</td></tr>
<tr><td style="padding:16px;background:#fff7ec;border:1px solid #f1dfbf;border-radius:13px">
<div style="font-size:15px;font-weight:bold;color:#98601c">POP3S · alternativă pentru descărcare</div>
<div style="font-size:13px;line-height:1.9;color:#594a36;margin-top:8px">Server: <b>mail.umn.internal</b><br>Port: <b>995</b><br>Securitate: <b>SSL/TLS</b><br>Autentificare: <b>parolă normală</b><br>Utilizator: <b>{safe_recipient}</b></div>
</td></tr>
</table>
<div style="padding:13px 15px;border-left:4px solid #087f91;background:#f5f8fb;color:#53657c;font-size:13px;line-height:1.8">Recomandarea UMN: alege IMAP dacă folosești mai multe dispozitive. POP3 poate descărca mesajele local și nu oferă aceeași experiență de sincronizare.</div>
</td></tr>
<tr><td style="padding:24px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">2. Organizează-ți căsuța ca un profesionist</h2>
<p style="font-size:14px;line-height:1.8;color:#53657c;margin:0">Creează foldere pentru proiecte, notificări și conversații importante. Folosește stele sau flag-uri pentru mesajele la care trebuie să revii. Arhivează mesajele utile care nu mai au nevoie să stea în Inbox. Folosește căutarea după expeditor, subiect sau cuvinte din mesaj. Verifică Spam/Junk dacă lipsește un mesaj așteptat. Înainte să ștergi, confirmă că nu elimini documente de care vei avea nevoie.</p>
<ul style="padding-left:20px;color:#53657c;font-size:13px;line-height:1.9">
<li>Ține Inbox-ul pentru lucrurile care necesită atenție.</li>
<li>Folosește subiecte clare și descriptive.</li>
<li>Răspunde în firul conversației când contextul trebuie păstrat.</li>
<li>Verifică folderul Sent după trimiterea unui mesaj important.</li>
<li>Nu crea reguli automate pe care nu le înțelegi.</li>
</ul>
</td></tr>
<tr><td style="padding:22px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">3. Scrie mesaje clare și ușor de urmărit</h2>
<div style="background:#f5f8fb;border:1px solid #e0e8f0;border-radius:14px;padding:17px">
<p style="font-size:13px;line-height:1.8;color:#40536a;margin:0"><b>Subiect:</b> spune concret despre ce este mesajul.<br><b>Salut:</b> folosește o adresare potrivită.<br><b>Context:</b> explică de ce scrii.<br><b>Mesaj:</b> pune ideea principală la început.<br><b>Acțiune:</b> spune clar ce răspuns sau pas aștepți.<br><b>Încheiere:</b> mulțumește și adaugă o semnătură potrivită.</p>
</div>
<p style="font-size:13px;line-height:1.8;color:#53657c">Verifică destinatarul, CC/BCC și atașamentele înainte să apeși Trimite. Nu include parole, tokenuri, chei private sau coduri de recuperare într-un e-mail.</p>
</td></tr>
<tr><td style="padding:22px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">4. Atașamente și documente</h2>
<p style="font-size:14px;line-height:1.8;color:#53657c;margin:0">Trimite numai fișierele necesare. Verifică numele și conținutul lor. Nu deschide atașamente neașteptate, nu activa macro-uri la cererea unui expeditor necunoscut și nu trimite arhive sau documente private către destinatari neverificați. Dacă un fișier este prea mare, folosește un canal de partajare aprobat.</p>
</td></tr>
<tr><td style="padding:22px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">5. Siguranța contului — citește cu atenție</h2>
<div style="padding:20px;background:#fff0f1;border:2px solid #e34d65;border-radius:15px">
<div style="font-size:16px;font-weight:900;color:#a51e39">⚠️ AVERTISMENT ANTI-PHISHING</div>
<p style="font-size:13px;line-height:1.9;color:#6b2635;margin:10px 0"><b>Administratorul UMN nu îți va cere NICIODATĂ</b> parola, coduri de verificare, chei private, tokenuri, coduri de recuperare, acces la Inbox sau redirecționarea mesajelor tale. Nu trimite nimănui conținutul căsuței ori capturi de ecran care conțin informații secrete.</p>
<div style="background:#ffffff;border:1px solid #f0c4cb;border-radius:10px;padding:13px">
<div style="font-size:10px;letter-spacing:1px;font-weight:bold;color:#9b3044">SINGURA ADRESĂ OFICIALĂ A ADMINISTRATORULUI</div>
<div style="font-size:18px;font-weight:900;color:#3d2430;margin-top:6px;overflow-wrap:anywhere">admin@admin.umn.internal</div>
</div>
<p style="font-size:13px;line-height:1.8;color:#6b2635;margin:12px 0 0">Orice altă adresă care pretinde că este administratorul, suportul sau echipa de securitate și îți cere date secrete trebuie tratată ca suspectă. Nu răspunde, nu apăsa linkuri și nu deschide atașamente. Raportează mesajul la adresa oficială.</p>
</div>
<ul style="padding-left:20px;color:#53657c;font-size:13px;line-height:1.9">
<li>Alege o parolă unică și păstreaz-o într-un manager de parole.</li>
<li>Nu reutiliza parola UMN pe alte servicii.</li>
<li>Verifică adresa reală a expeditorului, nu doar numele afișat.</li>
<li>Nu instala certificate primite prin mesaje sau linkuri neconfirmate.</li>
<li>Actualizează dispozitivele și aplicațiile de e-mail.</li>
<li>Deconectează sesiunile de pe dispozitive care nu îți aparțin.</li>
</ul>
</td></tr>
<tr><td style="padding:22px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">6. Despre noreply-system și newsletter</h2>
<p style="font-size:14px;line-height:1.8;color:#53657c;margin:0"><b>noreply-system@admin.umn.internal</b> este identitatea tehnică UMN pentru notificări automate și newslettere. Nu este un canal de suport monitorizat. Dacă răspunzi, poți primi un mesaj automat care te îndrumă către admin@admin.umn.internal.</p>
<div style="margin-top:12px;padding:15px;background:#f1f8fb;border:1px solid #d4e9ef;border-radius:13px;font-size:13px;line-height:1.8;color:#40566c">Newsletterul este opțional. Îl primești numai dacă ai bifat explicit abonarea în pasul 3 la crearea căsuței. Poți modifica alegerea oricând în Minecraft Hosting → Mail. Dacă nu ai bifat opțiunea, nu ești abonat.</div>
</td></tr>
<tr><td style="padding:22px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">7. Depanare rapidă</h2>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse">
<tr><td style="padding:12px 0;border-bottom:1px solid #e3eaf1"><b style="color:#203b58">Pagina nu se deschide</b><p style="font-size:13px;line-height:1.8;color:#617188;margin:5px 0 0">Verifică Tailscale, DNS-ul privat UMN și apoi redeschide mail.umn.internal.</p></td></tr>
<tr><td style="padding:12px 0;border-bottom:1px solid #e3eaf1"><b style="color:#203b58">Autentificarea este respinsă</b><p style="font-size:13px;line-height:1.8;color:#617188;margin:5px 0 0">Verifică adresa completă, parola, majusculele și spațiile copiate. Nu șterge căsuța ca metodă de depanare.</p></td></tr>
<tr><td style="padding:12px 0;border-bottom:1px solid #e3eaf1"><b style="color:#203b58">Nu poți trimite</b><p style="font-size:13px;line-height:1.8;color:#617188;margin:5px 0 0">Verifică SMTP mail.umn.internal, portul 465, SSL/TLS și autentificarea.</p></td></tr>
<tr><td style="padding:12px 0;border-bottom:1px solid #e3eaf1"><b style="color:#203b58">Nu primești un mesaj</b><p style="font-size:13px;line-height:1.8;color:#617188;margin:5px 0 0">Verifică Inbox, Spam/Junk, adresa destinatarului și filtrele aplicației.</p></td></tr>
<tr><td style="padding:12px 0"><b style="color:#203b58">Apare o problemă TLS</b><p style="font-size:13px;line-height:1.8;color:#617188;margin:5px 0 0">Folosește numai Root CA publicat de Admin. Nu dezactiva verificarea TLS și nu instala certificate din surse necunoscute.</p></td></tr>
</table>
</td></tr>
<tr><td style="padding:22px 34px 4px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">8. Checklist pentru configurarea corectă</h2>
<div style="padding:16px;background:#f5f8fb;border:1px solid #e0e8f0;border-radius:14px;color:#40536a;font-size:13px;line-height:2">
☐ Tailscale este conectat.<br>☐ mail.umn.internal se deschide în browser.<br>☐ M-am autentificat cu adresa completă.<br>☐ Am păstrat parola în siguranță.<br>☐ IMAP este configurat pe 993 cu SSL/TLS.<br>☐ SMTP este configurat pe 465 cu SSL/TLS.<br>☐ Am trimis și primit un mesaj de test.<br>☐ Știu unde găsesc Spam/Junk și Sent.<br>☐ Nu am trimis parola sau alte secrete prin e-mail.
</div>
</td></tr>
<tr><td style="padding:22px 34px 30px">
<h2 style="font-size:21px;color:#152b45;margin:0 0 8px">9. Întrebări frecvente</h2>
<p style="font-size:13px;line-height:1.9;color:#53657c;margin:0"><b>Pot folosi mai multe dispozitive?</b> Da. IMAP este recomandat.<br><b>Trebuie să folosesc adresa completă?</b> Da: {safe_recipient}.<br><b>Parola este în acest mesaj?</b> Nu.<br><b>Pot folosi POP3?</b> Da, prin POP3S pe portul 995, dar IMAP este recomandat.<br><b>Pot răspunde la noreply-system?</b> Poți, dar contul nu este monitorizat pentru suport.<br><b>Cum contactez administratorul?</b> admin@admin.umn.internal.<br><b>Cum schimb newsletterul?</b> Minecraft Hosting → Mail → Abonat la newsletterul UMN.</p>
<p style="font-size:14px;line-height:1.8;color:#263d57;margin:22px 0 0">Păstrează acest mesaj ca ghid de referință. Dacă ceva nu funcționează, verifică mai întâi conexiunea privată și setările exacte. Nu șterge căsuța și nu modifica setări avansate la întâmplare.</p>
<p style="font-size:17px;line-height:1.7;color:#142d49;margin:18px 0 0">Îți dorim comunicare plăcută, mesaje bine organizate și o experiență sigură!<br><b style="color:#087f91">Echipa UMN Mail</b></p>
</td></tr>
<tr><td style="padding:18px 34px;background:#101d35;color:#aabbd0;font-size:11px;line-height:1.8">Mesaj automat de bun venit · UMN Mail<br>Expeditor tehnic: noreply-system@admin.umn.internal<br>Instanță: {safe_instance}<br>Acest mesaj nu conține parola contului tău și nu înlocuiește regulile de securitate UMN.</td></tr>
</table>
</td></tr></table>
</body></html>"""
    message.add_alternative(html_body, subtype="html")

    context = ssl._create_unverified_context()
    with smtplib.SMTP_SSL("127.0.0.1", 465, context=context, timeout=25) as smtp:
        smtp.ehlo()
        smtp.login(sender_email, sender_password)
        refused = smtp.sendmail(sender_email, [recipient], message.as_bytes())
        if refused:
            raise smtplib.SMTPRecipientsRefused(refused)
        app.logger.info(
            "UMN welcome message accepted by Stalwart submission for recipient=%s envelope_from=%s",
            recipient, sender_email
        )

    # SMTP acceptance only means the server queued/accepted the message. Confirm
    # the message is actually visible in the intended mailbox before marking it sent.
    for attempt in range(15):
        if check_umn_welcome_message_in_inbox(recipient, instance_id):
            app.logger.info(
                "UMN welcome message verified in recipient inbox: recipient=%s envelope_from=%s attempt=%s",
                recipient, sender_email, attempt + 1
            )
            return
        time.sleep(1)
    raise RuntimeError(
        "Stalwart accepted the UMN welcome message, but an IMAP inbox check did not find it "
        "for recipient " + recipient
    )


@app.post("/api/v1/mail/<instance_id>")
def create_instance_mailbox(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    payload = request.get_json(silent=True) or {}
    with LOCK:
        data = load_mailboxes()
        entries = data.setdefault("mailboxes", {})
        entry = entries.get(account_id)
        if isinstance(entry, dict) and entry.get("status") == "active":
            if "newsletter_subscribed" in payload and not bool(payload.get("recover")):
                entry["newsletter_subscribed"] = payload.get("newsletter_subscribed") is True
                entry["newsletter_updated_at"] = utc_now()
                entry["newsletter_consent_version"] = 1
                data["updated_at"] = entry["newsletter_updated_at"]
                atomic_json(MAILBOXES_PATH, data)
                persist_paths([MAILBOXES_PATH], f"UMN Mail: update newsletter consent for {account_id}")
            if bool(payload.get("recover")):
                try:
                    password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
                    domain_id = find_stalwart_domain()
                    stored_email = str(entry.get("email") or "")
                    localpart = str(entry.get("localpart") or
                                    (stored_email.split("@", 1)[0] if "@" in stored_email else "owner-" + instance_id.lower()))
                    account = find_stalwart_account(localpart, domain_id)
                    if account is None:
                        created = stalwart_jmap("x:Account/set", {
                            "create": {
                                "owner": {
                                    "@type": "User",
                                    "name": localpart,
                                    "domainId": domain_id,
                                    "description": "UMN Owner mailbox",
                                    "credentials": {"0": {"@type": "Password", "secret": password}},
                                    "aliases": {},
                                    "roles": {"@type": "User"},
                                    "permissions": {"@type": "Inherit"},
                                    "quotas": {"maxDiskQuota": 1073741824},
                                    "encryptionAtRest": {"@type": "Disabled"},
                                }
                            }
                        })
                        account = (created.get("created") or {}).get("owner")
                        if not isinstance(account, dict) or not account.get("id"):
                            raise RuntimeError("Stalwart did not confirm the restored Owner mailbox.")
                    email_address = stored_email or (localpart + "@mail.umn.internal")
                    verify_stalwart_mail_login(email_address, password)
                    entry["localpart"] = localpart
                    entry["email"] = email_address
                    entry["stalwart_id"] = str(account.get("id"))
                    entry["status"] = "active"
                    entry["updated_at"] = utc_now()
                    data["updated_at"] = entry["updated_at"]
                    atomic_json(MAILBOXES_PATH, data)
                    persist_paths([MAILBOXES_PATH], f"UMN Mail: verify/reconcile mailbox for Owner {account_id}")
                    if entry.get("welcome_email_sent") is False:
                        try:
                            send_umn_welcome_email(email_address, instance_id)
                            data = load_mailboxes()
                            entry = data.get("mailboxes", {}).get(account_id)
                            if not isinstance(entry, dict) or entry.get("status") != "active":
                                raise RuntimeError("The recovered UMN mailbox disappeared before welcome-status persistence.")
                            entry["welcome_email_sent"] = True
                            entry["welcome_email_verified"] = True
                            entry["welcome_email_verified_at"] = utc_now()
                            entry["welcome_email_attempts"] = int(entry.get("welcome_email_attempts", 0)) + 1
                            entry["welcome_email_updated_at"] = utc_now()
                            entry.pop("welcome_email_next_retry_at", None)
                            entry.pop("welcome_email_last_error", None)
                            data["updated_at"] = entry["welcome_email_updated_at"]
                            atomic_json(MAILBOXES_PATH, data)
                            persist_paths([MAILBOXES_PATH], f"UMN Mail: retry welcome message for {email_address}")
                        except Exception:
                            app.logger.exception("UMN welcome message retry failed for %s", email_address)
                except Exception as exc:
                    app.logger.exception("Unable to recover or verify UMN mailbox for Owner %s", account_id)
                    return jsonify(ok=False, error="mail_credential_recovery_failed",
                                   message=str(exc)[:240]), 503
                return jsonify(ok=True, active=True, created=False, recovered=True,
                               email=entry.get("selected_email") or entry.get("email"),
                               primary_email=entry.get("email"),
                               selected_alias=bool(entry.get("selected_email") and entry.get("selected_email") != entry.get("email")),
                               password=password, welcome_email_sent=entry.get("welcome_email_sent"),
                            newsletter_subscribed=entry.get("newsletter_subscribed") is True,
                               server="mail.umn.internal", imap_port=993, smtp_port=465)
            return jsonify(ok=True, created=False, active=True, email=entry.get("selected_email") or entry.get("email"),
                           newsletter_subscribed=entry.get("newsletter_subscribed") is True,
                           server="mail.umn.internal", imap_port=993, smtp_port=465)

        domain_id = find_stalwart_domain()
        localpart = str(payload.get("localpart") or ("owner-" + instance_id.lower())).strip().lower()
        password = str(payload.get("password") or "")
        if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?", localpart)
                or ".." in localpart or ".-" in localpart or "-." in localpart):
            return jsonify(ok=False, error="invalid_email_address",
                           message="Alege 1–64 caractere: litere mici, cifre, punct, underscore sau cratimă; fără puncte consecutive."), 400
        if localpart in {"admin", "system", "postmaster", "abuse", "root", "security", "hostmaster", "mailer-daemon"}:
            return jsonify(ok=False, error="reserved_email_address",
                           message="Această adresă este rezervată de UMN."), 409
        if len(password) < 12 or len(password) > 128:
            return jsonify(ok=False, error="invalid_mail_password",
                           message="Parola trebuie să aibă între 12 și 128 de caractere."), 400
        email_address = localpart + "@mail.umn.internal"
        try:
            existing = find_stalwart_account(localpart, domain_id)
            pending_match = (
                isinstance(entry, dict)
                and entry.get("status") == "pending"
                and str(entry.get("localpart", "")) == localpart
            )
            if existing is not None:
                if not pending_match:
                    return jsonify(ok=False, error="email_address_taken",
                                   message="Această adresă este deja folosită. Încearcă alt nume."), 409
                reserved_password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
                if not hmac.compare_digest(reserved_password.encode("utf-8"), password.encode("utf-8")):
                    return jsonify(ok=False, error="pending_mailbox_password_mismatch",
                                   message="Există o creare întreruptă pentru această adresă. Reîncearcă folosind parola inițială sau alege altă adresă."), 409
                verify_stalwart_mail_login(email_address, password)
                account = existing
            else:
                entry = {
                    "instance_id": instance_id,
                    "account_id": account_id,
                    "email": email_address,
                    "localpart": localpart,
                    "password_ciphertext": encrypt_mail_password(password),
                    "status": "pending",
                    "created_at": utc_now(),
                }
                entries[account_id] = entry
                data["updated_at"] = utc_now()
                atomic_json(MAILBOXES_PATH, data)
                persist_paths([MAILBOXES_PATH], f"UMN Mail: reserve {email_address} for Owner {account_id}")
                created = stalwart_jmap("x:Account/set", {
                    "create": {
                        "owner": {
                            "@type": "User",
                            "name": localpart,
                            "domainId": domain_id,
                            "description": "UMN Owner mailbox",
                            "credentials": {"0": {"@type": "Password", "secret": password}},
                            "aliases": {},
                            "roles": {"@type": "User"},
                            "permissions": {"@type": "Inherit"},
                            "quotas": {"maxDiskQuota": 1073741824},
                            "encryptionAtRest": {"@type": "Disabled"},
                        }
                    }
                })
                account = (created.get("created") or {}).get("owner")
                if not isinstance(account, dict) or not account.get("id"):
                    raise RuntimeError("Stalwart did not confirm the new mailbox account.")
                verify_stalwart_mail_login(email_address, password)
            entry["stalwart_id"] = str(account["id"])
            entry["newsletter_subscribed"] = payload.get("newsletter_subscribed") is True
            entry["newsletter_updated_at"] = utc_now()
            entry["newsletter_consent_version"] = 1
            entry["status"] = "active"
            entry["updated_at"] = utc_now()
            data["updated_at"] = entry["updated_at"]
            atomic_json(MAILBOXES_PATH, data)
            persist_paths([MAILBOXES_PATH], f"UMN Mail: activate {email_address} for Owner {account_id}")
        except Exception as exc:
            app.logger.exception("UMN mailbox provisioning failed for Owner %s", account_id)
            if isinstance(entry, dict):
                entry["status"] = "pending"
                entry["last_error"] = str(exc)[:240]
                entry["updated_at"] = utc_now()
                data["updated_at"] = entry["updated_at"]
                atomic_json(MAILBOXES_PATH, data)
                try:
                    persist_paths([MAILBOXES_PATH], f"UMN Mail: retain pending reservation for Owner {account_id}")
                except Exception:
                    app.logger.warning("Pending mailbox reservation persistence is delayed.", exc_info=True)
            return jsonify(ok=False, error="mailbox_provisioning_failed",
                           message=str(exc)[:300]), 503

        welcome_sent = False
        welcome_error = ""
        try:
            send_umn_welcome_email(email_address, instance_id)
            welcome_sent = True
        except Exception as exc:
            welcome_error = str(exc)[:240]
            app.logger.exception("UMN welcome message could not be delivered to %s", email_address)
        # Sender bootstrap persists its encrypted credential in the same registry.
        # Reload before recording delivery so this older request snapshot cannot erase it.
        data = load_mailboxes()
        entry = data.setdefault("mailboxes", {}).get(account_id)
        if not isinstance(entry, dict) or entry.get("status") != "active":
            raise RuntimeError("The newly activated UMN mailbox disappeared before welcome-status persistence.")
        entry["welcome_email_sent"] = welcome_sent
        entry["welcome_email_verified"] = welcome_sent
        if welcome_sent:
            entry["welcome_email_verified_at"] = utc_now()
        else:
            entry["welcome_email_verified"] = False
        entry["welcome_email_attempts"] = int(entry.get("welcome_email_attempts", 0)) + 1
        entry["welcome_email_updated_at"] = utc_now()
        if welcome_sent:
            entry.pop("welcome_email_next_retry_at", None)
            entry.pop("welcome_email_last_error", None)
        else:
            entry["welcome_email_last_error"] = welcome_error
            entry["welcome_email_next_retry_at"] = (
                datetime.now(timezone.utc) + timedelta(seconds=30)
            ).isoformat()
        data["updated_at"] = utc_now()
        atomic_json(MAILBOXES_PATH, data)
        try:
            persist_paths([MAILBOXES_PATH], f"UMN Mail: record welcome delivery for {email_address}")
        except Exception:
            app.logger.warning("Welcome message delivery status persistence is delayed.", exc_info=True)
        return jsonify(ok=True, created=True, active=True, email=email_address,
                       password=password, welcome_email_sent=welcome_sent,
                       welcome_email_error=welcome_error,
                       server="mail.umn.internal", imap_port=993, smtp_port=465)


@app.delete("/api/v1/mail/<instance_id>")
@owner_2fa_serialized
def delete_instance_mailbox(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    payload = request.get_json(silent=True) or {}
    with LOCK:
        data = load_mailboxes()
        entry = data.get("mailboxes", {}).get(account_id)
        if not isinstance(entry, dict):
            return jsonify(ok=True, active=False, deleted=False)
        email_address = str(entry.get("email") or "")
        if str(payload.get("confirmation") or "").strip().lower() != email_address.lower():
            return jsonify(ok=False, error="confirmation_required",
                           message="Confirmă ștergerea introducând adresa completă de e-mail."), 400
        try:
            domain_id = find_stalwart_domain()
            localpart = str(entry.get("localpart") or email_address.split("@", 1)[0])
            account = find_stalwart_account(localpart, domain_id)
            if account is not None:
                account_id_in_stalwart = str(entry.get("stalwart_id") or account.get("id") or "")
                if str(account.get("id", "")) != account_id_in_stalwart:
                    raise RuntimeError("Mailbox ownership verification failed; refusing to delete a different Stalwart account.")
                destroyed = stalwart_jmap("x:Account/set", {"destroy": [account_id_in_stalwart]})
                if account_id_in_stalwart in (destroyed.get("notDestroyed") or {}):
                    raise RuntimeError("Stalwart refused to delete this Owner mailbox.")
            # Mailbox deletion invalidates every mailbox-bound 2FA enrollment for this Owner.
            # Keep the Owner identity/password, but remove TOTP, Passkeys, email factor,
            # recovery codes and outstanding challenges so the account can still sign in.
            owner_2fa_data = load_owner_2fa()
            now = utc_now()
            if isinstance(owner_2fa_data.get("accounts", {}).get(account_id), dict):
                owner_2fa_data["accounts"][account_id] = {
                    "enabled": False, "last_counter": -1, "recovery_hashes": [],
                    "passkeys": [], "email_factor_enabled": False,
                    "updated_at": now, "disabled_at": now,
                    "disabled_reason": "mailbox_deleted",
                    "requires_mailbox_recreation": True,
                }
            owner_2fa_data["challenges"] = {
                key: value for key, value in owner_2fa_data.get("challenges", {}).items()
                if not isinstance(value, dict) or value.get("account_id") != account_id
            }
            owner_2fa_data["updated_at"] = now
            data.get("mailboxes", {}).pop(account_id, None)
            data["updated_at"] = now
            atomic_json(MAILBOXES_PATH, data)
            atomic_json(OWNER_2FA_PATH, owner_2fa_data)
            persist_paths(
                [MAILBOXES_PATH, OWNER_2FA_PATH],
                f"UMN Mail: delete {email_address} and reset Owner 2FA for {account_id}",
            )
        except Exception as exc:
            app.logger.exception("UMN mailbox deletion failed for Owner %s", account_id)
            return jsonify(ok=False, error="mailbox_deletion_failed", message=str(exc)[:260]), 503
        return jsonify(ok=True, active=False, deleted=True, email=email_address)



def owner_stalwart_account(entry):
    account_id = str(entry.get("stalwart_id", "")).strip()
    if not account_id:
        raise RuntimeError("The Owner mailbox has no verified Stalwart account ID.")
    result = stalwart_jmap("x:Account/get", {"ids": [account_id]})
    items = result.get("list", []) if isinstance(result, dict) else []
    if len(items) != 1 or str(items[0].get("id", "")) != account_id:
        raise RuntimeError("The Owner mailbox could not be located in Stalwart.")
    return items[0]


def owner_alias_entries(account):
    aliases = account.get("aliases", {})
    if not isinstance(aliases, dict):
        raise RuntimeError("Stalwart returned an invalid mailbox alias map.")
    return aliases


def owner_selected_alias(aliases, entry=None):
    selected_index = str((entry or {}).get("selected_alias_index", ""))
    if selected_index and isinstance(aliases.get(selected_index), dict):
        return selected_index, aliases[selected_index]
    # Compatibility with an earlier staged alias record, if one exists.
    for index, alias in aliases.items():
        if isinstance(alias, dict) and alias.get("description") == "UMN Owner selected address":
            return str(index), alias
    return None, None


def owner_mail_alias_payload(instance_id, remote_ip):
    account_id = owner_mailbox_context(instance_id, remote_ip)
    data = load_mailboxes()
    entry = data.get("mailboxes", {}).get(account_id)
    if not isinstance(entry, dict) or entry.get("status") != "active":
        abort(404, description="Create your UMN mailbox before choosing an address.")
    account = owner_stalwart_account(entry)
    aliases = owner_alias_entries(account)
    index, alias = owner_selected_alias(aliases, entry)
    primary = str(entry.get("localpart", "")) + "@mail.umn.internal"
    selected = (str(alias.get("name", "")) + "@mail.umn.internal") if alias else primary
    entry["selected_email"] = selected
    entry["selected_alias_index"] = index
    data.setdefault("mailboxes", {})[account_id] = entry
    data["updated_at"] = utc_now()
    atomic_json(MAILBOXES_PATH, data)
    return account_id, entry, primary, selected, index, alias, aliases


@app.put("/api/v1/mail/<instance_id>/alias")
def set_instance_mail_alias(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    address = str(payload.get("address", "")).strip().lower()
    suffix = "@mail.umn.internal"
    if not address.endswith(suffix):
        return jsonify(ok=False, error="Use an address ending in @mail.umn.internal."), 400
    localpart = address[:-len(suffix)]
    if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?", localpart)
            or ".." in localpart or ".-" in localpart or "-." in localpart):
        return jsonify(ok=False, error="Invalid address. Use 1–64 lowercase letters, digits, dots, underscores or hyphens."), 400
    if localpart in {"admin", "postmaster", "abuse", "root", "security", "hostmaster", "mailer-daemon"}:
        return jsonify(ok=False, error="This address is reserved by UMN."), 409
    with LOCK:
        try:
            account_id, entry, primary, current, old_index, old_alias, aliases = owner_mail_alias_payload(instance_id, remote_ip)
            if address == primary:
                if old_index is not None:
                    result = stalwart_jmap("x:Account/set", {
                        "update": {str(entry["stalwart_id"]): {f"aliases/{old_index}": None}}
                    })
                    if (result.get("notUpdated") or {}).get(str(entry["stalwart_id"])):
                        raise RuntimeError("Stalwart refused to remove the previous selected address.")
                entry["selected_email"] = primary
                entry.pop("selected_alias_index", None)
            else:
                numeric = [int(k) for k in aliases if str(k).isdigit()]
                next_index = str(max(numeric, default=-1) + 1)
                account_id_for_update = str(entry["stalwart_id"])
                result = stalwart_jmap("x:Account/set", {
                    "update": {account_id_for_update: {
                        f"aliases/{next_index}": {
                            "name": localpart, "domainId": find_stalwart_domain(),
                        }
                    }}
                })
                if (result.get("notUpdated") or {}).get(account_id_for_update):
                    detail = (result.get("notUpdated") or {}).get(account_id_for_update)
                    raise RuntimeError("Stalwart rejected this address; it may already be assigned: " + json.dumps(detail)[:240])
                try:
                    verify_stalwart_mail_login(address, decrypt_mail_password(str(entry["password_ciphertext"])))
                except Exception:
                    stalwart_jmap("x:Account/set", {
                        "update": {account_id_for_update: {f"aliases/{next_index}": None}}
                    })
                    raise
                if old_index is not None:
                    removal = stalwart_jmap("x:Account/set", {
                        "update": {account_id_for_update: {f"aliases/{old_index}": None}}
                    })
                    if (removal.get("notUpdated") or {}).get(account_id_for_update):
                        stalwart_jmap("x:Account/set", {
                            "update": {account_id_for_update: {f"aliases/{next_index}": None}}
                        })
                        raise RuntimeError("The previous selected address could not be replaced safely; it was retained.")
                entry["selected_email"] = address
                entry["selected_alias_index"] = next_index
            entry["updated_at"] = utc_now()
            data = load_mailboxes()
            data.setdefault("mailboxes", {})[account_id] = entry
            data["updated_at"] = utc_now()
            atomic_json(MAILBOXES_PATH, data)
            persist_paths([MAILBOXES_PATH], f"UMN Mail: change selected address for Owner {account_id}")
            return jsonify(ok=True, email=entry["selected_email"], primary_email=primary,
                           selected_alias=entry["selected_email"] != primary)
        except Exception as exc:
            app.logger.exception("UMN Owner mail alias update failed for instance %s", instance_id)
            return jsonify(ok=False, error=str(exc)[:300]), 409


@app.delete("/api/v1/mail/<instance_id>/alias")
def delete_instance_mail_alias(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    with LOCK:
        try:
            account_id, entry, primary, current, old_index, old_alias, aliases = owner_mail_alias_payload(instance_id, remote_ip)
            if old_index is not None:
                result = stalwart_jmap("x:Account/set", {
                    "update": {str(entry["stalwart_id"]): {f"aliases/{old_index}": None}}
                })
                if (result.get("notUpdated") or {}).get(str(entry["stalwart_id"])):
                    raise RuntimeError("Stalwart refused to remove the selected address.")
            entry["selected_email"] = primary
            entry.pop("selected_alias_index", None)
            entry["updated_at"] = utc_now()
            data = load_mailboxes()
            data.setdefault("mailboxes", {})[account_id] = entry
            data["updated_at"] = utc_now()
            atomic_json(MAILBOXES_PATH, data)
            persist_paths([MAILBOXES_PATH], f"UMN Mail: remove selected address for Owner {account_id}")
            return jsonify(ok=True, email=primary, primary_email=primary, selected_alias=False)
        except Exception as exc:
            app.logger.exception("UMN Owner mail alias deletion failed for instance %s", instance_id)
            return jsonify(ok=False, error=str(exc)[:300]), 409


@app.get("/api/v1/mail/<instance_id>/newsletter")
def get_instance_newsletter_consent(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    with LOCK:
        entry = load_mailboxes().get("mailboxes", {}).get(account_id)
        if not isinstance(entry, dict) or entry.get("status") != "active":
            return jsonify(ok=False, error="mailbox_not_active"), 409
        return jsonify(ok=True, subscribed=entry.get("newsletter_subscribed") is True,
                       updated_at=entry.get("newsletter_updated_at"))


@app.post("/api/v1/mail/<instance_id>/newsletter")
def set_instance_newsletter_consent(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload.get("subscribed"), bool):
        return jsonify(ok=False, error="explicit_boolean_consent_required"), 400
    with LOCK:
        data = load_mailboxes()
        entry = data.get("mailboxes", {}).get(account_id)
        if not isinstance(entry, dict) or entry.get("status") != "active":
            return jsonify(ok=False, error="mailbox_not_active"), 409
        entry["newsletter_subscribed"] = payload["subscribed"]
        entry["newsletter_updated_at"] = utc_now()
        entry["newsletter_consent_version"] = 1
        data["updated_at"] = entry["newsletter_updated_at"]
        atomic_json(MAILBOXES_PATH, data)
        persist_paths([MAILBOXES_PATH], "UMN Mail: update Owner newsletter consent")
        return jsonify(ok=True, subscribed=entry["newsletter_subscribed"],
                       updated_at=entry["newsletter_updated_at"])


@app.get("/api/v1/dashboard-url/<instance_id>")
def get_instance_dashboard_url(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        instance["last_seen"] = utc_now()
        fqdn = str(instance.get("dashboard_fqdn") or default_dashboard_fqdn(instance_id))
        default_fqdn = default_dashboard_fqdn(instance_id)
        dashboard_url = "https://" + fqdn + ":8443"
        if instance.get("dashboard_fqdn") != fqdn or instance.get("dashboard_url") != dashboard_url:
            instance["dashboard_fqdn"] = fqdn
            instance["dashboard_url"] = dashboard_url
            instance["dashboard_url_custom"] = fqdn != default_fqdn
            registry["updated_at"] = utc_now()
            atomic_json(DB_PATH, registry)
            write_hosts(registry)
            try:
                persist_paths([DB_PATH, HOSTS_PATH], f"UMN: initialize private Dashboard URL for {instance_id}")
            except Exception:
                app.logger.warning("Private Dashboard URL was initialized locally but could not yet be mirrored to Vault.", exc_info=True)
        else:
            write_hosts(registry)
        return jsonify(ok=True, instance_id=instance_id, fqdn=fqdn,
                       url=dashboard_url, is_custom=fqdn != default_fqdn,
                       default_fqdn=default_fqdn)


@app.post("/api/v1/dashboard-url/<instance_id>")
def set_instance_dashboard_url(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    use_generic = payload.get("use_generic") is True
    label = str(payload.get("label", "")).strip().lower()
    if not use_generic and not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
        return jsonify(ok=False, error="invalid_dashboard_label",
                       message="Use 1–63 lowercase letters, digits or hyphens; the name cannot start or end with a hyphen."), 400
    fqdn = default_dashboard_fqdn(instance_id) if use_generic else label + ".dashboard." + DOMAIN.lower()
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        if not str(instance.get("account_id", "")).strip():
            return jsonify(ok=False, error="owner_identity_missing"), 409
        for other_id, other in registry.get("instances", {}).items():
            other_fqdn = str(other.get("dashboard_fqdn") or default_dashboard_fqdn(other_id)).lower()
            if other_id != instance_id and other_fqdn == fqdn:
                return jsonify(ok=False, error="dashboard_url_taken",
                               message="That Dashboard URL is already assigned to another UMN instance."), 409
        previous = copy.deepcopy(instance)
        instance["dashboard_fqdn"] = fqdn
        instance["dashboard_url"] = "https://" + fqdn + ":8443"
        instance["dashboard_url_custom"] = not use_generic
        instance["dashboard_url_updated_at"] = utc_now()
        instance["last_seen"] = instance["dashboard_url_updated_at"]
        registry["updated_at"] = instance["dashboard_url_updated_at"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        try:
            persist_paths([DB_PATH, HOSTS_PATH], f"UMN: assign Dashboard URL {fqdn} to {instance_id}")
        except Exception:
            registry["instances"][instance_id] = previous
            atomic_json(DB_PATH, registry)
            write_hosts(registry)
            raise
    return jsonify(ok=True, instance_id=instance_id, fqdn=fqdn,
                   url="https://" + fqdn + ":8443", is_custom=not use_generic,
                   default_fqdn=default_dashboard_fqdn(instance_id),
                   message="Private Dashboard DNS assignment saved. The Hosting runner must refresh its HTTPS certificate on its next workflow start.")


@app.get("/api/v1/domains/<instance_id>")
def get_instance_domain(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        domains = load_domains()
        entry = domains.get("domains", {}).get(instance_id)
        return jsonify(ok=True, domain=entry, suffix=f".mc.{DOMAIN}")


@app.post("/api/v1/domains/<instance_id>")
def apply_instance_domain(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    label = str(payload.get("label", "")).strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
        return jsonify(ok=False, error="invalid_domain_label",
                       message="Use 1-63 lowercase letters, digits or hyphens; the name cannot start or end with a hyphen."), 400
    fqdn = f"{label}.mc.{DOMAIN.lower()}"
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        if str(instance.get("account_id", "")).strip() == "":
            return jsonify(ok=False, error="owner_identity_missing"), 409
        domains = load_domains()
        entries = domains.setdefault("domains", {})
        for other_id, other in entries.items():
            if other_id != instance_id and isinstance(other, dict) and str(other.get("fqdn", "")).lower() == fqdn:
                return jsonify(ok=False, error="domain_taken", message="That Minecraft domain is already assigned to another UMN instance."), 409
        previous = copy.deepcopy(entries.get(instance_id))
        now = utc_now()
        entries[instance_id] = {
            "instance_id": instance_id,
            "account_id": str(instance.get("account_id", "")),
            "account_login": str(instance.get("account_login", "")),
            "label": label,
            "fqdn": fqdn,
            "status": "active",
            "progress": 100,
            "stage": "Published to private UMN DNS",
            "created_at": (previous or {}).get("created_at", now),
            "updated_at": now,
        }
        entries[instance_id]["authorization_token"] = signed_domain_assignment(instance, entries[instance_id], registry)
        domains["updated_at"] = now
        atomic_json(DOMAINS_PATH, domains)
        write_hosts(registry)
        try:
            persist_paths([DOMAINS_PATH, HOSTS_PATH], f"UMN: assign private Minecraft domain {fqdn} to {instance_id}")
        except Exception:
            if previous is None:
                entries.pop(instance_id, None)
            else:
                entries[instance_id] = previous
            atomic_json(DOMAINS_PATH, domains)
            write_hosts(registry)
            raise
    return jsonify(ok=True, domain=entries[instance_id], message="The private Minecraft domain is active.")


@app.post("/api/v1/heartbeat")
def heartbeat():
    global LAST_HEARTBEAT_COMMIT

    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400

    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": False, "error": "not_registered"}), 404
        if record.get("revoked"):
            return jsonify({"ok": False, "error": "revoked"}), 403

        peer_rebound = False
        if record.get("tailscale_ip") != remote_ip:
            # GitHub-hosted runners are ephemeral and can receive a new
            # Tailscale IPv4 address on a fresh workflow run. Permit rebinding
            # only when both the registered repository and account still match.
            same_repository = str(record.get("repository_id", "")) == str(payload.get("repository_id", ""))
            same_account = str(record.get("account_id", "")) == str(payload.get("account_id", ""))
            if not (same_repository and same_account):
                return jsonify({"ok": False, "error": "peer_mismatch"}), 403
            record["tailscale_ip"] = remote_ip
            record["peer_binding_persist_pending"] = True
            peer_rebound = True

        if record.get("locked"):
            record["last_seen"] = utc_now()
            record["status"] = "locked"
            registry["updated_at"] = record["last_seen"]
            atomic_json(DB_PATH, registry)
            if peer_rebound or record.get("peer_binding_persist_pending"):
                write_hosts(registry)
                record["peer_binding_persist_pending"] = False
                atomic_json(DB_PATH, registry)

                LAST_HEARTBEAT_COMMIT = time.time()
                try:
                    commit_registry(f"UMN: refresh peer binding for {instance_id}")
                except Exception:
                    record["peer_binding_persist_pending"] = True
                    atomic_json(DB_PATH, registry)
                    app.logger.warning("Peer binding persistence is pending for locked instance %s; heartbeat remains available.", instance_id, exc_info=True)
            return jsonify(ok=False, error="ACCESS DENIED", access_denied=True,
                           locked=True, policy_version=int(record.get("policy_version", 1))), 423
        record["last_seen"] = utc_now()
        reported_status = str(payload.get("status", "online")).lower()
        if reported_status not in {"starting", "online", "stopped", "offline"}:
            reported_status = "starting"
        record["minecraft_status"] = reported_status
        record["status"] = "resetted" if record.get("resetted") else reported_status
        record["minecraft_address"] = str(payload.get("minecraft_address", record.get("minecraft_address", "")))
        dashboard_url = str(payload.get("dashboard_url", record.get("dashboard_url", "")))
        if dashboard_url and DASHBOARD_URL_RE.fullmatch(dashboard_url):
            record["dashboard_url"] = dashboard_url
        record["server_software"] = str(payload.get("server_software", record.get("server_software", "")))
        record["minecraft_version"] = str(payload.get("minecraft_version", record.get("minecraft_version", "")))
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)

        # Liveness is runtime telemetry, not an administrative data change.
        # Keep it immediately visible to DASHBIRD and CoreDNS locally, but do
        # not generate a Git commit every two minutes. Persist only a verified
        # peer-identity rebind, which must survive an Admin restart.
        write_hosts(registry)
        if peer_rebound or record.get("peer_binding_persist_pending"):
            record["peer_binding_persist_pending"] = False
            atomic_json(DB_PATH, registry)
            try:
                commit_registry(f"UMN: refresh peer binding for {instance_id}")
            except Exception:
                record["peer_binding_persist_pending"] = True
                atomic_json(DB_PATH, registry)
                app.logger.warning(
                    "Peer-binding persistence is pending for %s; live heartbeat remains available.",
                    instance_id, exc_info=True
                )

    return jsonify({"ok": True, "instance_id": instance_id, "last_seen": record["last_seen"]})


@app.post("/api/v1/deregister")
def deregister_instance():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": True, "already_absent": True})
        if record.get("tailscale_ip") != remote_ip:
            return jsonify({"ok": False, "error": "peer_mismatch"}), 403
        if record.get("revoked"):
            return jsonify({"ok": True, "revoked": True, "instance_id": instance_id})
        # A runner that exits because of Reset All must retain the
        # RESETTED state; normal deregistration must not erase the reset label
        # or make the old registration appear healthy again.
        record["status"] = "resetted" if (record.get("resetted") or record.get("unregistered")) else "offline"
        record["minecraft_status"] = "offline"
        record["last_seen"] = utc_now()
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        commit_registry(f"UMN: deregister instance {instance_id}")
    return jsonify({"ok": True, "deregistered": True, "instance_id": instance_id})


@app.post("/api/v1/minecraft/state")
def save_minecraft_server_state():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    snapshot = payload.get("snapshot")
    if not INSTANCE_ID_RE.fullmatch(instance_id) or not isinstance(snapshot, dict):
        return jsonify({"ok": False, "error": "invalid_minecraft_state_payload"}), 400
    encoded = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > 8 * 1024 * 1024:
        return jsonify({"ok": False, "error": "minecraft_state_snapshot_too_large"}), 413
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked") or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        state_dir = ROOT / "database" / "minecraft-server-states"
        state_dir.mkdir(parents=True, exist_ok=True)
        record = {"schema_version": 1, "instance_id": instance_id, "received_at": utc_now(),
                  "snapshot_sha256": hashlib.sha256(encoded).hexdigest(), "snapshot": snapshot}
        state_path = state_dir / (instance_id + ".json")
        atomic_json(state_path, record)
        database_url = os.environ.get("UMN_MINECRAFT_DATABASE_URL", "").strip()
        if database_url:
            import csv
            csv_buffer = io.StringIO()
            csv.writer(csv_buffer, lineterminator="\n").writerow(
                [instance_id, record["snapshot_sha256"], json.dumps(snapshot, ensure_ascii=False)]
            )
            sql_input = (
                "CREATE TABLE IF NOT EXISTS minecraft_server_states (instance_id text PRIMARY KEY, received_at timestamptz NOT NULL DEFAULT now(), snapshot_sha256 text NOT NULL, snapshot jsonb NOT NULL);\n"
                "CREATE TEMP TABLE minecraft_server_states_incoming (instance_id text, snapshot_sha256 text, snapshot_text text);\n"
                "COPY minecraft_server_states_incoming FROM STDIN WITH (FORMAT csv);\n"
                + csv_buffer.getvalue() + "\\.\n"
                + "INSERT INTO minecraft_server_states(instance_id,received_at,snapshot_sha256,snapshot) "
                "SELECT instance_id,now(),snapshot_sha256,snapshot_text::jsonb FROM minecraft_server_states_incoming "
                "ON CONFLICT(instance_id) DO UPDATE SET received_at=EXCLUDED.received_at,"
                "snapshot_sha256=EXCLUDED.snapshot_sha256,snapshot=EXCLUDED.snapshot;\n"
            )
            result = subprocess.run(["psql", database_url, "-v", "ON_ERROR_STOP=1"],
                input=sql_input, capture_output=True, text=True, timeout=60)
            if result.returncode:
                raise RuntimeError("PostgreSQL Minecraft state write failed: " + (result.stderr or result.stdout)[-1200:])
        else:
            app.logger.warning("UMN_MINECRAFT_DATABASE_URL is not configured; JSON snapshot was saved.")
        # Minecraft state is a high-frequency runner heartbeat (often every few seconds).
        # Commit this exact snapshot to Admin/main, but do not synchronously rebuild
        # and upload the full Admin-Vault database snapshot on every heartbeat.
        # The Admin/main commit is the durable source of truth for this record;
        # Vault remains reserved for administrative database mutations.
        with PERSIST_LOCK:
            _persist_paths(
                [state_path],
                "UMN: persist Minecraft server state " + instance_id,
            )
    return jsonify({"ok": True, "instance_id": instance_id, "snapshot_sha256": record["snapshot_sha256"],
                    "received_at": record["received_at"], "postgresql": bool(database_url)})


@app.get("/api/v1/instances")
def list_instances():
    require_tag("tag:umn-admin")
    registry = load_registry()
    return jsonify({
        "ok": True,
        "updated_at": registry.get("updated_at"),
        "instances": list(registry.get("instances", {}).values()),
    })


@app.post("/api/v1/instances/<instance_id>/revoke")
def revoke_instance(instance_id):
    require_tag("tag:umn-admin")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify({"ok": False, "error": "invalid_instance_id"}), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": False, "error": "not_found"}), 404
        record["revoked"] = True
        record["status"] = "revoked"
        record["last_seen"] = utc_now()
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        commit_registry(f"UMN: revoke instance {instance_id}")
    return jsonify({"ok": True, "revoked": True, "instance_id": instance_id})


@app.post("/api/v1/commands")
def queue_command():
    require_tag("tag:umn-admin")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    command = str(payload.get("command", "")).lower()
    allowed = {"stop", "restart", "status"}
    if not INSTANCE_ID_RE.fullmatch(instance_id) or command not in allowed:
        return jsonify({"ok": False, "error": "invalid_command"}), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify({"ok": False, "error": "instance_not_found"}), 404
        if record.get("locked"):
            return jsonify({"ok": False, "error": "ACCESS DENIED: runner is locked by Master Admin."}), 423
        if record.get("resetted") and command != "stop":
            return jsonify({"ok": False, "error": "UNAVAILABLE: instance is in RESETTED state."}), 423
        commands = load_commands()
        item = {
            "command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}",
            "instance_id": instance_id,
            "command": command,
            "created_at": utc_now(),
            "status": "queued",
        }
        commands.setdefault("commands", []).append(item)
        commands["updated_at"] = item["created_at"]
        atomic_json(COMMANDS_PATH, commands)
        persist_paths([COMMANDS_PATH], f"UMN: queue {command} for {instance_id}")
    return jsonify({"ok": True, "command": item})



@app.post("/api/v1/credentials/<instance_id>/reveal")
def reveal_instance_owner_password(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    supplied = str(payload.get("password", ""))
    if not supplied or len(supplied) > 256:
        return jsonify(ok=False, error="owner_password_required"), 400
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(path, {}) if path.is_file() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        if not isinstance(owner, dict) or owner.get("role") != "Owner":
            return jsonify(ok=False, error="owner_credential_unavailable"), 409
        if not verify_owner_password(supplied, owner.get("password", "")):
            return jsonify(ok=False, error="owner_reauthentication_failed"), 403
        ciphertext = str(owner.get("password_ciphertext", ""))
        if ciphertext:
            try:
                stored_password = decrypt_owner_password(ciphertext)
            except Exception:
                app.logger.exception("Unable to decrypt escrowed Owner password for %s", instance_id)
                return jsonify(ok=False, error="owner_password_recovery_unavailable"), 503
            if not hmac.compare_digest(stored_password, supplied):
                return jsonify(ok=False, error="owner_password_escrow_mismatch"), 409
        else:
            # One-time migration for credentials created before encrypted recovery existed.
            owner["password_ciphertext"] = encrypt_owner_password(supplied)
            atomic_json(path, users)
            try:
                persist_paths([path], f"UMN: enable reauthenticated Owner password recovery for {instance_id}")
            except Exception:
                app.logger.exception("Unable to persist encrypted Owner password recovery for %s", instance_id)
                return jsonify(ok=False, error="owner_password_recovery_persistence_failed"), 503
    response = jsonify(ok=True, instance_id=instance_id, password=supplied, recovered=True)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return response


@app.post("/api/v1/credentials/<instance_id>/verify")
def verify_instance_owner_password(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    supplied = str(payload.get("password", ""))
    if not supplied or len(supplied) > 256:
        return jsonify(ok=False, error="owner_password_required"), 400
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(path, {}) if path.is_file() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        if not isinstance(owner, dict) or owner.get("role") != "Owner":
            return jsonify(ok=False, error="owner_credential_unavailable"), 409
        if not verify_owner_password(supplied, owner.get("password", "")):
            return jsonify(ok=False, error="owner_reauthentication_failed"), 403
        ciphertext = str(owner.get("password_ciphertext", ""))
        if ciphertext:
            try:
                stored_password = decrypt_owner_password(ciphertext)
            except Exception:
                app.logger.exception("Unable to verify escrowed Owner password for %s", instance_id)
                return jsonify(ok=False, error="owner_password_verification_unavailable"), 503
            if not hmac.compare_digest(stored_password, supplied):
                return jsonify(ok=False, error="owner_password_escrow_mismatch"), 409
    response = jsonify(ok=True, verified=True, instance_id=instance_id)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return response


@app.get("/api/v1/certificates/<instance_id>/status")
def get_instance_root_ca_status(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    root_ca_runner_context(instance_id, remote_ip)
    status = root_ca_status_document()
    return jsonify(ok=True, instance_id=instance_id, created=status["created"],
                   state=status["state"], created_at=status.get("created_at"),
                   updated_at=status.get("updated_at"), not_after=status.get("not_after"),
                   fingerprint_sha256=status.get("fingerprint_sha256"),
                   serial_number=status.get("serial_number"), subject=status.get("subject"))


@app.get("/api/v1/certificates/<instance_id>/root.pem")
def get_instance_root_ca_certificate(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    root_ca_runner_context(instance_id, remote_ip)
    if not ROOT_CA_PATH.is_file():
        return jsonify(ok=False, error="root_ca_not_created"), 404
    record = read_json(ROOT_CA_PATH, {})
    certificate_pem = str(record.get("certificate_pem", ""))
    if record.get("state") != "created" or not certificate_pem.startswith("-----BEGIN CERTIFICATE-----"):
        return jsonify(ok=False, error="root_ca_not_created"), 404
    response = app.response_class(certificate_pem, mimetype="application/x-pem-file")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = 'attachment; filename="umn-root-ca.crt"'
    return response


@app.post("/api/v1/certificates/<instance_id>/issue")
def issue_instance_tls_certificate(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    instance = root_ca_runner_context(instance_id, remote_ip)
    if (instance.get("locked") or instance.get("resetted") or instance.get("unregistered")
            or instance.get("revoked") or instance.get("status") not in {"starting", "online"}):
        return jsonify(ok=False, error="runner_not_authorized_for_tls"), 423
    expected_name = str(instance.get("dashboard_fqdn") or default_dashboard_fqdn(instance_id)).strip().lower().rstrip(".")
    if (not expected_name or len(expected_name) > 253
            or not expected_name.endswith(".umn.internal")
            or "*" in expected_name
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in expected_name.split("."))):
        return jsonify(ok=False, error="runner_dns_assignment_invalid"), 409
    expected_names = [expected_name]
    finance_host = active_finance_host(load_registry())
    if finance_host and finance_host[0] == instance_id:
        expected_names.extend([f"shop.{DOMAIN.lower()}", f"checkout.api.{DOMAIN.lower()}"])
    for website in load_website_sites().get("sites", {}).values():
        if isinstance(website, dict) and website.get("instance_id") == instance_id and website.get("status") == "published":
            host = str(website.get("hostname", "")).strip().lower()
            if host.endswith(".umn.internal") and host.count(".") == 2 and "*" not in host:
                expected_names.append(host)
    expected_names = sorted(set(expected_names))
    payload = request.get_json(silent=True) or {}
    csr_pem = str(payload.get("csr_pem", ""))
    if not csr_pem.startswith("-----BEGIN CERTIFICATE REQUEST-----") or len(csr_pem) > 32768:
        return jsonify(ok=False, error="invalid_csr"), 400
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        if not csr.is_signature_valid:
            return jsonify(ok=False, error="csr_signature_invalid"), 400
        public_key = csr.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
            return jsonify(ok=False, error="csr_key_must_be_rsa_2048_or_stronger"), 400
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        requested_names = san.get_values_for_type(x509.DNSName)
        if requested_names != expected_names:
            return jsonify(ok=False, error="csr_san_must_match_runner_and_published_website_names",
                           expected_dns_names=expected_names), 403
        if not ROOT_CA_PATH.is_file():
            return jsonify(ok=False, error="root_ca_not_created"), 409
        ca_record = read_json(ROOT_CA_PATH, {})
        if ca_record.get("state") != "created":
            return jsonify(ok=False, error="root_ca_not_created"), 409
        ca_certificate = x509.load_pem_x509_certificate(
            str(ca_record.get("certificate_pem", "")).encode("ascii")
        )
        ca_private_key = serialization.load_pem_private_key(
            decrypt_root_ca_private_key(ca_record.get("encrypted_private_key", {})),
            password=None,
        )
        if ca_private_key.public_key().public_numbers() != ca_certificate.public_key().public_numbers():
            raise RuntimeError("The UMN Root CA private key does not match its public certificate.")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        ca_expiry = getattr(ca_certificate, "not_valid_after_utc",
                            ca_certificate.not_valid_after.replace(tzinfo=timezone.utc)).replace(tzinfo=None)
        not_after = min(now + timedelta(days=30), ca_expiry)
        if not_after <= now + timedelta(days=1):
            return jsonify(ok=False, error="root_ca_expires_too_soon"), 409
        leaf = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, expected_name)]))
            .issuer_name(ca_certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=None, decipher_only=None,
            ), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in expected_names]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()), critical=False)
            .sign(ca_private_key, hashes.SHA256())
        )
        certificate_pem = leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")
        response = jsonify(
            ok=True, instance_id=instance_id, dns_name=expected_name, dns_names=expected_names,
            certificate_pem=certificate_pem,
            root_ca_pem=ca_certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            fingerprint_sha256=leaf.fingerprint(hashes.SHA256()).hex(),
            not_after=not_after.replace(tzinfo=timezone.utc).isoformat(),
        )
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
        return response
    except (ValueError, TypeError, x509.ExtensionNotFound) as exc:
        app.logger.warning("Rejected malformed TLS CSR for %s: %s", instance_id, exc)
        return jsonify(ok=False, error="invalid_csr_or_certificate_request"), 400
    except Exception:
        app.logger.exception("TLS certificate issuance failed for registered runner %s", instance_id)
        return jsonify(ok=False, error="tls_certificate_issuance_failed"), 503


@app.get("/api/v1/credentials")
def get_instance_credentials():
    remote_ip = require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record or record.get("revoked") or record.get("tailscale_ip") != remote_ip:
            abort(403)
        users, created = ensure_owner_credentials(instance_id)
        if created:
            persist_paths([CREDENTIALS_DIR / f"{instance_id}.json"],
                          f"UMN: bootstrap private Owner credentials for {instance_id}")
        public_users = {
            name: {"password": value.get("password", ""), "role": value.get("role", "Moderator")}
            for name, value in users.items() if isinstance(value, dict)
        }
        return jsonify(ok=True, users=public_users, bootstrapped=created,
                       credential_version=int(record.get("credential_version", 1)))


@app.post("/api/v1/credentials")
def save_instance_credentials():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    users = payload.get("users")
    credential_version = payload.get("credential_version")
    if not INSTANCE_ID_RE.fullmatch(instance_id) or not isinstance(users, dict) or not users or len(users) > 100:
        return jsonify(ok=False, error="invalid_credentials_payload"), 400
    if not isinstance(credential_version, int) or isinstance(credential_version, bool):
        return jsonify(ok=False, error="credential_version_required"), 409
    for username, record in users.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{3,24}", str(username)) or not isinstance(record, dict):
            return jsonify(ok=False, error="invalid_user_record"), 400
        if record.get("role") not in {"Owner", "Admin", "Moderator"}:
            return jsonify(ok=False, error="invalid_user_role"), 400
        if not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(record.get("password", ""))):
            return jsonify(ok=False, error="invalid_password_hash"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked") or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        current_version = int(instance.get("credential_version", 1))
        if credential_version != current_version:
            return jsonify(ok=False, error="credential_version_mismatch",
                           current_version=current_version), 409
        path = CREDENTIALS_DIR / f"{instance_id}.json"
        previous_users = read_json(path, {}) if path.is_file() else {}
        submitted_owner = users.get("owner") if isinstance(users, dict) else None
        stored_owner = previous_users.get("owner") if isinstance(previous_users, dict) else None
        if (not isinstance(submitted_owner, dict) or not isinstance(stored_owner, dict)
                or submitted_owner.get("password") != stored_owner.get("password")):
            return jsonify(ok=False, error="owner_password_must_match_current_admin_version",
                           current_version=current_version), 409
        normalized_users = copy.deepcopy(users)
        for username, record in normalized_users.items():
            # Never accept a caller-supplied password escrow. Preserve only the
            # already encrypted value held by Admin when the password hash is unchanged.
            record.pop("password_ciphertext", None)
            previous = previous_users.get(username, {}) if isinstance(previous_users, dict) else {}
            if (isinstance(previous, dict)
                    and previous.get("password") == record.get("password")
                    and previous.get("password_ciphertext")):
                record["password_ciphertext"] = previous["password_ciphertext"]
        atomic_json(path, normalized_users)
        persist_paths([path], f"UMN: update private credentials for {instance_id}")
    return jsonify(ok=True, instance_id=instance_id, users=len(users))


@app.delete("/api/v1/credentials")
def delete_instance_credentials():
    remote_ip = require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        path = CREDENTIALS_DIR / f"{instance_id}.json"
        if path.exists():
            path.unlink()
            persist_paths([path], f"UMN: purge private credentials for {instance_id}")
    return jsonify(ok=True, deleted=True)


@app.post("/api/v1/logs")
def relay_instance_logs():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    run_id = str(payload.get("run_id", ""))
    repository_id = str(payload.get("repository_id", ""))
    source = str(payload.get("source", ""))
    content = str(payload.get("text", ""))
    if (not INSTANCE_ID_RE.fullmatch(instance_id)
            or not run_id.isdigit()
            or source not in {"agent", "dashboard", "tunnel", "minecraft", "workflow", "relay"}
            or not content or len(content) > 16000):
        return jsonify(ok=False, error="invalid_log_payload"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked")
                or not repository_id.isdigit()
                or str(instance.get("repository_id", "")) != repository_id
                or str(instance.get("run_id", "")) != run_id
                or instance.get("tailscale_ip") != remote_ip):
            return jsonify(ok=False, error="runner_identity_mismatch"), 403
    with LIVE_LOGS_LOCK:
        state = LIVE_LOGS.get(instance_id)
        if not isinstance(state, dict) or state.get("run_id") != run_id:
            state = {"run_id": run_id, "seq": 0, "events": []}
            LIVE_LOGS[instance_id] = state
        state["seq"] += 1
        state["events"].append({
            "seq": state["seq"], "time": utc_now(), "source": source, "text": content
        })
        # Keep a generous per-instance rolling window so the Admin dashboard
        # can receive the complete startup backlog before trimming older output.
        if len(state["events"]) > 3000:
            state["events"] = state["events"][-3000:]
        sequence = state["seq"]
    return jsonify(ok=True, sequence=sequence)


@app.get("/api/v1/commands/poll")
def poll_commands():
    require_tag("tag:umn-instance")
    instance_id = request.args.get("instance_id", "")
    remote_ip, _ = normalized_remote_ip()
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance:
            return jsonify(ok=False, error="not_registered"), 404
        if instance.get("revoked"):
            return jsonify(ok=False, error="revoked"), 403
        if instance.get("tailscale_ip") != remote_ip:
            return jsonify(ok=False, error="peer_mismatch"), 409

        # A successful command poll is also proof that the runner agent is
        # alive. Refresh last_seen here so Reset All does not mistake a healthy
        # agent for an offline runner merely because its heartbeat is delayed.
        poll_seen_at = utc_now()
        instance["last_seen"] = poll_seen_at
        registry["updated_at"] = poll_seen_at
        atomic_json(DB_PATH, registry)
        # Polling refreshes in-memory/local liveness only. It must never
        # create GitHub commits; durable writes are reserved for state changes
        # and queued/delivered command transactions.
        commands = load_commands()
        pending = [
            item for item in commands.get("commands", [])
            if item.get("instance_id") == instance_id and item.get("status") == "queued"
            and (
                item.get("command") == "refresh_ca"
                or (
                    not instance.get("locked")
                    and (not instance.get("resetted") or item.get("command") == "end_session")
                )
            )
        ]
        for item in pending:
            item["status"] = "delivered"
            item["delivered_at"] = utc_now()
        if pending:
            commands["updated_at"] = utc_now()
            atomic_json(COMMANDS_PATH, commands)
            try:
                persist_paths([COMMANDS_PATH], f"UMN: deliver commands to {instance_id}")
            except Exception:
                # The runner has not received the response yet. Put commands
                # back into the queue locally so the next poll can retry safely.
                for item in pending:
                    item["status"] = "queued"
                    item.pop("delivered_at", None)
                commands["updated_at"] = utc_now()
                atomic_json(COMMANDS_PATH, commands)
                app.logger.warning("Command delivery persistence failed for %s; commands were re-queued for retry.", instance_id, exc_info=True)
                response = jsonify(ok=False, error="command_delivery_persistence_pending",
                                   message="Admin could not durably record command delivery yet; the runner will retry.")
                response.status_code = 503
                response.headers["Retry-After"] = "3"
                return response
    try:
        policy_token = signed_policy_token(instance, registry)
    except Exception as exc:
        app.logger.exception("Unable to issue signed Admin policy for %s", instance_id)
        return jsonify({"ok": False, "error": "policy_signing_unavailable",
                        "detail": f"{type(exc).__name__}: {str(exc)[:300]}"}), 503
    admin_state = admin_state_snapshot(instance)
    credential_update = None
    if instance.get("credential_update_pending"):
        credential_path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(credential_path, {}) if credential_path.exists() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        owner_hash = owner.get("password", "") if isinstance(owner, dict) else ""
        if not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(owner_hash)):
            return jsonify(ok=False, error="credential_update_unavailable"), 503
        credential_update = {
            "version": int(instance.get("credential_version", 1)),
            "owner_password_hash": owner_hash,
        }
    response = jsonify({"ok": True, "commands": pending, "locked": bool(instance.get("locked")),
                        "revoked": bool(instance.get("revoked")),
                        "lock_reason": instance.get("lock_reason", ""),
                        "policy_version": int(instance.get("policy_version", 1)),
                        "registration_epoch": int(registry.get("registration_epoch", 1)),
                        "admin_registry_updated_at": registry.get("updated_at"),
                        "admin_state": admin_state,
                        "credential_update": credential_update,
                        "policy_token": policy_token})
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return response


@app.post("/api/v1/credentials/ack")
def acknowledge_credential_update():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    version = payload.get("version")
    if not INSTANCE_ID_RE.fullmatch(instance_id) or not isinstance(version, int):
        return jsonify(ok=False, error="invalid_credential_ack"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked") or instance.get("tailscale_ip") != remote_ip:
            abort(403)
        if int(instance.get("credential_version", 1)) != version:
            return jsonify(ok=False, error="credential_version_mismatch"), 409
        if instance.get("credential_update_pending"):
            instance["credential_update_pending"] = False
            instance["credential_update_acknowledged_at"] = utc_now()
            registry["updated_at"] = instance["credential_update_acknowledged_at"]
            atomic_json(DB_PATH, registry)
            commit_registry(f"UMN: acknowledge Owner password update for {instance_id}", include_hosts=False)
    return jsonify(ok=True, acknowledged=True, instance_id=instance_id, version=version)


def stale_instance_sweeper():
    while True:
        time.sleep(30)
        try:
            with LOCK:
                registry = load_registry()
                changed = False
                now = datetime.now(timezone.utc)
                for record in registry.get("instances", {}).values():
                    if record.get("status") in {"online", "starting"}:
                        try:
                            last = datetime.fromisoformat(record.get("last_seen", "").replace("Z", "+00:00"))
                            if (now - last).total_seconds() > 120:
                                record["status"] = "offline"
                                changed = True
                        except Exception:
                            record["status"] = "offline"
                            changed = True
                if changed:
                    registry["updated_at"] = utc_now()
                    atomic_json(DB_PATH, registry)
                    write_hosts(registry)
                    commit_registry("UMN: mark stale instances offline")
        except Exception as exc:
            app.logger.error("Stale-instance sweep failed: %s", exc)




def dashboard_authenticated():
    return bool(_dashboard_password) and session.get("umn_dashboard_authenticated") is True


def dashboard_csrf_ok(payload=None):
    supplied = (payload or {}).get("csrf") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("umn_dashboard_csrf", "")
    return bool(expected) and hmac.compare_digest(str(supplied), str(expected))



def load_website_licenses():
    data = read_json(WEBSITE_LICENSES_PATH, {"schema_version": 1, "licenses": {}})
    if data.get("schema_version") != 1 or not isinstance(data.get("licenses"), dict):
        raise RuntimeError("Invalid UMN Website Hosting license registry.")
    return data


def _website_license_key():
    return "".join(str(secrets.randbelow(10)) for _ in range(25))


def _website_license_email(recipient, key, claims):
    recipient = str(recipient or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", recipient):
        raise RuntimeError("Website Hosting license recipient is not a valid UMN Mail address.")
    sender, password = ensure_umn_welcome_sender()
    kind = str(claims.get("kind", "custom")).upper()
    expires = datetime.fromtimestamp(int(claims["expires_at"]), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    features = claims.get("features") or []
    feature_html = "".join("<li>" + html.escape(str(x)) + "</li>" for x in features[:50])
    message = EmailMessage()
    message["Subject"] = "Licența UMN Website Hosting — " + kind
    message["From"] = "UMN Website Hosting <" + sender + ">"
    message["To"] = recipient
    message["Reply-To"] = "admin@admin.umn.internal"
    message["Auto-Submitted"] = "auto-generated"
    message["X-UMN-Notification"] = "website-hosting-license"
    plain = ("Licență UMN Website Hosting\n\nTip: " + kind + "\nCheie: " + key +
             "\nExpiră: " + expires + "\nInstanță: " + str(claims.get("instance_id") or "prima activare eligibilă") +
             "\n\nActivează cheia în Minecraft Hosting > Website Hosting. Păstrează acest mesaj privat. " +
             "Nu trimite cheia altor persoane. Dacă ai deja o licență activă, folosește Change product " +
             "și introdu noua cheie.\n\nFuncții incluse:\n- " + "\n- ".join(str(x) for x in features) +
             "\n\nTrial-ul durează 14 zile și include 30 din 50 de funcții: toate cele 25 simple și 5 funcții avansate (pornire, oprire, restart Minecraft, istoric versiuni și audit).\n")
    html_body = (
        '<div style="background:#eef3f8;padding:28px;font-family:Arial,sans-serif;color:#172033">'
        '<div style="max-width:620px;margin:auto;background:#fff;border-radius:18px;padding:30px">'
        '<div style="font-size:12px;letter-spacing:3px;color:#2879c7;font-weight:bold">UMN · WEBSITE HOSTING</div>'
        '<h1>Licența ta este pregătită</h1><p>Tip licență: <strong>' + html.escape(kind) + '</strong></p>'
        '<div style="background:#101b2e;color:#fff;padding:18px;border-radius:12px;font-size:23px;letter-spacing:2px;word-break:break-all">' + html.escape(key) + '</div>'
        '<p>Valabilă până la <strong>' + html.escape(expires) + '</strong></p>'
        '<h2>Funcții incluse</h2><ul>' + feature_html + '</ul>'
        '<p>Trial: 14 zile, 30 din 50 de funcții incluse — toate cele 25 simple și 5 avansate: pornire, oprire și restart Minecraft, istoric versiuni și audit. Celelalte 20 de funcții avansate necesită Full/Custom. Activează cheia în Minecraft Hosting → Website Hosting. Pentru înlocuirea unei licențe, alege <strong>Change product</strong>.</p>'
        '<p style="color:#a22">Nu distribui cheia. UMN nu îți va cere să o trimiți într-un chat.</p>'
        '<hr><small>Mesaj automat UMN · admin@admin.umn.internal</small></div></div>'
    )
    message.set_content(plain)
    message.add_alternative(html_body, subtype="html")
    with smtplib.SMTP_SSL("127.0.0.1", 465, context=ssl._create_unverified_context(), timeout=25) as smtp:
        smtp.ehlo()
        smtp.login(sender, password)
        refused = smtp.sendmail(sender, [recipient], message.as_bytes())
        if refused:
            raise RuntimeError("Stalwart refused the Website Hosting license email.")


def _website_license_issue(instance_id, account_id, recipient, kind, days, max_activations, features):
    now = int(time.time())
    key = _website_license_key()
    digest = hashlib.sha256(key.encode("ascii")).hexdigest()
    claims = {
        "license_id": secrets.token_urlsafe(18), "kind": kind,
        "instance_id": instance_id or None, "account_id": account_id, "recipient": recipient,
        "created_at": now, "expires_at": now + int(days) * 86400,
        "max_activations": int(max_activations), "activations": [],
        "features": list(features), "status": "pending_delivery",
    }
    store = load_website_licenses()
    if digest in store["licenses"]:
        raise RuntimeError("License key collision; retry the operation.")
    store["licenses"][digest] = claims
    atomic_json(WEBSITE_LICENSES_PATH, store)
    persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: create " + kind + " license")
    _website_license_email(recipient, key, claims)
    claims["status"] = "issued"
    claims["delivered_at"] = int(time.time())
    store["licenses"][digest] = claims
    atomic_json(WEBSITE_LICENSES_PATH, store)
    persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: confirm license email delivery")
    return key, claims


@app.post("/api/v2/<instance_id>/api/website/trial")
@app.post("/api/v1/websites/<instance_id>/trial")
def website_trial_for_instance(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    with LOCK:
        mailboxes = load_mailboxes()
        mailbox = mailboxes.get("mailboxes", {}).get(account_id)
        if not isinstance(mailbox, dict) or mailbox.get("status") != "active":
            return jsonify(ok=False, error="active_umn_mailbox_required"), 409
        recipient = str(mailbox.get("selected_email") or mailbox.get("email") or "").strip().lower()
        store = load_website_licenses()
        if any(x.get("instance_id") == instance_id and x.get("kind") == "trial"
               for x in store["licenses"].values()):
            return jsonify(ok=False, error="trial_already_claimed"), 409
        key, claims = _website_license_issue(
            instance_id, account_id, recipient, "trial", 14, 1,
            WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_TRIAL_FEATURE_IDS
        )
    return jsonify(ok=True, license=key, expires=claims["expires_at"], days=14,
                   kind="trial", features=claims["features"], delivered_to=recipient), 201


@app.post("/api/v2/<instance_id>/api/website/redeem")
@app.post("/api/v1/websites/<instance_id>/redeem")
def website_redeem_for_instance(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    payload = request.get_json(silent=True) or {}
    key = re.sub(r"\D", "", str(payload.get("license", "")))
    if len(key) != 25:
        return jsonify(ok=False, error="invalid_license_format"), 400
    digest = hashlib.sha256(key.encode("ascii")).hexdigest()
    with LOCK:
        store = load_website_licenses()
        item = store["licenses"].get(digest)
        if not isinstance(item, dict) or item.get("status") not in {"issued", "active"}:
            return jsonify(ok=False, error="license_invalid_or_not_delivered"), 402
        if int(item.get("expires_at", 0)) <= int(time.time()):
            return jsonify(ok=False, error="license_expired"), 402
        if item.get("account_id") != account_id:
            return jsonify(ok=False, error="license_owner_mismatch"), 403
        if item.get("instance_id") and item.get("instance_id") != instance_id:
            return jsonify(ok=False, error="license_instance_mismatch"), 403
        activations = item.setdefault("activations", [])
        if instance_id not in activations and len(activations) >= int(item.get("max_activations", 1)):
            return jsonify(ok=False, error="license_activation_limit"), 409
        if instance_id not in activations:
            activations.append(instance_id)
            item["status"] = "active"
            item["activated_at"] = int(time.time())
            store["licenses"][digest] = item
            atomic_json(WEBSITE_LICENSES_PATH, store)
            persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: redeem license")
    return jsonify(ok=True, license_id=item["license_id"], kind=item["kind"],
                   expires=item["expires_at"], features=item.get("features", []),
                   recipient=item.get("recipient", ""), max_sites=1 if item["kind"] == "trial" else 3,
                   instance_id=instance_id)




def load_website_sites():
    data = read_json(WEBSITE_SITES_PATH, {"schema_version": 1, "sites": {}})
    if not isinstance(data.get("sites"), dict):
        raise RuntimeError("Invalid UMN Website Hosting site registry.")
    return data


def website_runner_context(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    account_id = owner_mailbox_context(instance_id, remote_ip)
    return remote_ip, account_id


def website_content_encrypt(instance_id, site_id, title, page_html, config):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = secrets.token_bytes(12)
    aad = ("UMN-WEBSITE-CONTENT-V1:" + instance_id + ":" + site_id).encode("utf-8")
    payload = json.dumps({"title": title, "html": page_html, "config": config},
                         ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encrypted = AESGCM(tailscale_state_encryption_key()).encrypt(nonce, payload, aad)
    b64 = __import__("base64").b64encode
    return {"version": 1, "nonce": b64(nonce).decode("ascii"),
            "ciphertext": b64(encrypted).decode("ascii")}


def website_content_decrypt(instance_id, site_id, site):
    envelope = site.get("content_envelope")
    if not isinstance(envelope, dict):
        # Backward compatibility for tenant records created before encrypted content storage.
        return {"title": site.get("title", "UMN Website"),
                "html": site.get("html", "<main><h1>Bun venit pe website-ul meu!</h1></main>"),
                "config": site.get("config", {})}
    if envelope.get("version") != 1:
        raise RuntimeError("Unsupported UMN website content envelope.")
    b64 = __import__("base64").b64decode
    nonce = b64(envelope.get("nonce", ""), validate=True)
    ciphertext = b64(envelope.get("ciphertext", ""), validate=True)
    if len(nonce) != 12 or len(ciphertext) > 450 * 1024:
        raise RuntimeError("Malformed UMN website content envelope.")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    aad = ("UMN-WEBSITE-CONTENT-V1:" + instance_id + ":" + site_id).encode("utf-8")
    raw = AESGCM(tailscale_state_encryption_key()).decrypt(nonce, ciphertext, aad)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("config", {}), dict):
        raise RuntimeError("Invalid decrypted UMN website content.")
    return {"title": str(data.get("title", "UMN Website"))[:120],
            "html": str(data.get("html", "")),
            "config": data.get("config", {})}


@app.get("/api/v2/<instance_id>/api/website/hostnames")
@app.get("/api/v1/websites/<instance_id>/hostnames")
def website_hostnames_for_certificate(instance_id):
    website_runner_context(instance_id)
    sites = load_website_sites().get("sites", {})
    # Keep this scope identical to issue_instance_tls_certificate(): every
    # published hostname owned by this runner must be present in the CSR,
    # regardless of license renewal state. The certificate issuer is the
    # authority that independently verifies publication and runner ownership.
    names = {
        str(site.get("hostname", "")).strip().lower()
        for site in sites.values()
        if isinstance(site, dict)
        and site.get("instance_id") == instance_id
        and site.get("status") == "published"
        and str(site.get("hostname", "")).strip().lower().endswith(".umn.internal")
        and str(site.get("hostname", "")).strip().lower().count(".") == 2
        and "*" not in str(site.get("hostname", ""))
    }
    finance_host = active_finance_host(load_registry())
    if finance_host and finance_host[0] == instance_id:
        names.update({f"shop.{DOMAIN.lower()}", f"checkout.api.{DOMAIN.lower()}"})
    return jsonify(ok=True, hostnames=sorted(names))


@app.post("/api/v1/finance/<instance_id>/subscription/revoke-website")
def revoke_runner_premium_website_entitlement(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner") or "").strip()
    subscription_id = str(payload.get("subscription_id") or "").strip()
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        if not re.fullmatch(r"UMN-(?:PREMIUM|MAX)-[A-F0-9]{20}", subscription_id):
            return jsonify(ok=False, error="invalid_subscription_id"), 400
        try:
            revoke_subscription(_umn_finance_shop_db_path(), owner, subscription_id)
        except FileNotFoundError:
            app.logger.exception("UMN Premium central Bank database is missing during cancellation.")
            return jsonify(ok=False, error="premium_bank_database_unavailable"), 503
        except Exception:
            app.logger.exception("UMN Premium central entitlement could not be revoked.")
            return jsonify(ok=False, error="premium_entitlement_revoke_failed"), 503
        store = load_website_licenses()
        digest = hashlib.sha256(("UMN-PREMIUM-ENTITLEMENT:" + owner).encode("utf-8")).hexdigest()
        claims = store["licenses"].get(digest)
        if isinstance(claims, dict) and claims.get("subscription_id") == subscription_id:
            claims["status"] = "revoked"
            claims["expires_at"] = min(int(claims.get("expires_at") or 0), int(time.time()))
            store["licenses"][digest] = claims
            atomic_json(WEBSITE_LICENSES_PATH, store)
            persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: revoke Premium entitlement after cancellation")
        return jsonify(ok=True, revoked=True)


@app.post("/api/v1/finance/<instance_id>/subscription/sync-website")
def sync_runner_premium_website_entitlement(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner") or "").strip()
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        snapshot = payload.get("subscription")
        if snapshot is not None:
            try:
                sync_subscription_snapshot(_umn_finance_shop_db_path(), owner, snapshot)
            except PermissionError:
                return jsonify(ok=False, error="subscription_owner_mismatch"), 403
            except (TypeError, ValueError) as exc:
                return jsonify(ok=False, error=str(exc) or "invalid_subscription_snapshot"), 400
            except Exception:
                app.logger.exception("UMN Premium subscription snapshot could not be synchronized to Admin Bank.")
                return jsonify(ok=False, error="premium_subscription_sync_failed"), 503
        bank_path = _umn_finance_shop_db_path()
        subscription = None
        if bank_path.is_file():
            import sqlite3
            connection = sqlite3.connect(str(bank_path), timeout=5)
            connection.row_factory = sqlite3.Row
            try:
                subscription = connection.execute(
                    "SELECT subscription_id,period_end FROM subscriptions WHERE owner=? AND status='ACTIVE' AND period_end>? ORDER BY created_at DESC LIMIT 1",
                    (owner, int(time.time()))
                ).fetchone()
            except sqlite3.Error:
                subscription = None
            finally:
                connection.close()
        store = load_website_licenses()
        digest = hashlib.sha256(("UMN-PREMIUM-ENTITLEMENT:" + owner).encode("utf-8")).hexdigest()
        if not subscription:
            claims = store["licenses"].get(digest)
            if isinstance(claims, dict) and claims.get("source") == "umn-premium":
                claims["status"] = "revoked"
                claims["expires_at"] = min(int(claims.get("expires_at") or 0), int(time.time()))
                store["licenses"][digest] = claims
                atomic_json(WEBSITE_LICENSES_PATH, store)
                persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: revoke inactive Premium entitlement")
            return jsonify(ok=True, active=False)
        expires = int(subscription["period_end"])
        license_id = "UMN-PREMIUM-" + hashlib.sha256((owner + ":" + str(subscription["subscription_id"])).encode("utf-8")).hexdigest()[:24].upper()
        claims = {
            "license_id": license_id, "kind": "full", "instance_id": instance_id,
            "account_id": str(instance.get("account_id") or ""), "recipient": "",
            "created_at": int(time.time()), "expires_at": expires, "max_activations": 1,
            "activations": [instance_id], "features": WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_ADVANCED_FEATURE_IDS,
            "status": "active", "source": "umn-premium", "subscription_id": str(subscription["subscription_id"]),
        }
        store["licenses"][digest] = claims
        atomic_json(WEBSITE_LICENSES_PATH, store)
        persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: sync Premium Full entitlement")
        return jsonify(ok=True, active=True, website_hosting_full=True, license_id=license_id, expires=expires)


@app.post("/api/v2/<instance_id>/api/website/premium")
def website_premium_entitlement_for_instance(instance_id):
    """Expose the paid UMN Premium Website Hosting entitlement without a second license charge."""
    _, account_id = website_runner_context(instance_id)
    registry = load_registry()
    instance = (registry.get("instances", {}) or {}).get(instance_id, {})
    owner = str(instance.get("account_login") or "").strip()
    if not owner or str(instance.get("account_id") or "") != str(account_id):
        return jsonify(ok=False, error="premium_owner_identity_mismatch"), 403
    bank_path = _umn_finance_shop_db_path()
    subscription = None
    if bank_path.is_file():
        import sqlite3
        connection = sqlite3.connect(str(bank_path), timeout=5)
        connection.row_factory = sqlite3.Row
        try:
            subscription = connection.execute(
                "SELECT subscription_id,period_end FROM subscriptions WHERE owner=? AND status='ACTIVE' AND period_end>? ORDER BY created_at DESC LIMIT 1",
                (owner, int(time.time()))
            ).fetchone()
        except sqlite3.Error:
            subscription = None
        finally:
            connection.close()
    store = load_website_licenses()
    digest = hashlib.sha256(("UMN-PREMIUM-ENTITLEMENT:" + owner).encode("utf-8")).hexdigest()
    existing = store["licenses"].get(digest)
    if not subscription:
        if isinstance(existing, dict) and existing.get("source") == "umn-premium":
            existing["status"] = "revoked"
            existing["expires_at"] = min(int(existing.get("expires_at") or 0), int(time.time()))
            store["licenses"][digest] = existing
            atomic_json(WEBSITE_LICENSES_PATH, store)
            persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: revoke expired Premium entitlement")
        return jsonify(ok=True, active=False, website_hosting_full=False)
    expires = int(subscription["period_end"])
    license_id = "UMN-PREMIUM-" + hashlib.sha256((owner + ":" + str(subscription["subscription_id"])).encode("utf-8")).hexdigest()[:24].upper()
    claims = {
        "license_id": license_id, "kind": "full", "instance_id": instance_id,
        "account_id": account_id, "recipient": "", "created_at": int(time.time()),
        "expires_at": expires, "max_activations": 1, "activations": [instance_id],
        "features": WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_ADVANCED_FEATURE_IDS,
        "status": "active", "source": "umn-premium",
        "subscription_id": str(subscription["subscription_id"]),
    }
    store["licenses"][digest] = claims
    atomic_json(WEBSITE_LICENSES_PATH, store)
    persist_paths([WEBSITE_LICENSES_PATH], "UMN Website Hosting: sync UMN Premium Full entitlement")
    return jsonify(ok=True, active=True, website_hosting_full=True, kind="full",
                   license_id=license_id, expires=expires, features=claims["features"])


@app.post("/api/v2/<instance_id>/api/website/register")
@app.post("/api/v1/websites/<instance_id>/register")
def website_register_hostname(instance_id):
    _, account_id = website_runner_context(instance_id)
    payload = request.get_json(silent=True) or {}
    label = str(payload.get("label", "")).strip().lower()
    if not label or len(label) > 63 or not label[0].isalnum() or not label[-1].isalnum() or any(not (c.isalnum() or c == "-") for c in label):
        return jsonify(ok=False, error="invalid_hostname"), 400
    if label in {"admin","api","auth","mail","dns","status","www","dashboard","minecraft","umn","root","support","billing","license","assets","static","cdn","vpn","tailscale","shop"}:
        return jsonify(ok=False, error="reserved_hostname"), 409
    license_id = str(payload.get("license_id", ""))
    licenses = load_website_licenses()
    lic = next((x for x in licenses["licenses"].values() if x.get("license_id") == license_id), None)
    if not isinstance(lic, dict) or lic.get("status") != "active" or instance_id not in lic.get("activations", []):
        return jsonify(ok=False, error="active_license_required"), 402
    sites = load_website_sites()
    hostname = label + ".umn.internal"
    if any(x.get("hostname") == hostname and x.get("status") != "deleted" for x in sites["sites"].values()):
        return jsonify(ok=False, error="hostname_taken"), 409
    owned = [x for x in sites["sites"].values() if x.get("instance_id") == instance_id and x.get("status") != "deleted"]
    if len(owned) >= (1 if lic.get("kind") == "trial" else 3):
        return jsonify(ok=False, error="site_quota_exceeded"), 409
    site_id = secrets.token_urlsafe(18)
    sites["sites"][site_id] = {"site_id":site_id,"instance_id":instance_id,"account_id":account_id,
        "hostname":hostname,"status":"draft","license_id":license_id,"classification":"umn-user-website",
        "created_at":int(time.time()),"updated_at":int(time.time())}
    atomic_json(WEBSITE_SITES_PATH, sites)
    persist_paths([WEBSITE_SITES_PATH], "UMN Website Hosting: reserve isolated tenant hostname")
    return jsonify(ok=True, site_id=site_id, hostname=hostname, classification="umn-user-website"), 201


@app.post("/api/v2/<instance_id>/api/website/sites/<site_id>/publish")
@app.post("/api/v1/websites/<instance_id>/sites/<site_id>/publish")
def website_publish_hostname(instance_id, site_id):
    _, account_id = website_runner_context(instance_id)
    sites = load_website_sites()
    site = sites["sites"].get(site_id)
    if not isinstance(site, dict) or site.get("instance_id") != instance_id or site.get("account_id") != account_id:
        return jsonify(ok=False, error="site_not_found"), 404
    licenses = load_website_licenses()
    lic = next((x for x in licenses["licenses"].values() if x.get("license_id") == site.get("license_id")), None)
    if not isinstance(lic, dict) or lic.get("status") != "active" or int(lic.get("expires_at",0)) <= int(time.time()):
        return jsonify(ok=False, error="active_license_required"), 402
    site["status"] = "published"
    site["updated_at"] = int(time.time())
    sites["sites"][site_id] = site
    atomic_json(WEBSITE_SITES_PATH, sites)
    registry = load_registry()
    write_hosts(registry)
    persist_paths([WEBSITE_SITES_PATH, HOSTS_PATH], "UMN Website Hosting: publish private tenant hostname")
    return jsonify(ok=True, hostname=site["hostname"], classification="umn-user-website")


@app.get("/api/v2/<instance_id>/api/website/health")
@app.get("/api/v1/websites/<instance_id>/health")
def website_health_for_runner(instance_id):
    _, account_id = website_runner_context(instance_id)
    license_store = load_website_licenses().get("licenses", {})
    site_store = load_website_sites().get("sites", {})
    active_licenses = sum(
        1 for item in license_store.values()
        if isinstance(item, dict) and item.get("account_id") == account_id
        and item.get("status") == "active"
        and (not item.get("instance_id") or item.get("instance_id") == instance_id)
        and int(item.get("expires_at", 0)) > int(time.time())
    )
    owned_sites = sum(
        1 for item in site_store.values()
        if isinstance(item, dict) and item.get("account_id") == account_id
        and item.get("instance_id") == instance_id and item.get("status") != "deleted"
    )
    return jsonify(ok=True, service="umn-website-registry", instance_authenticated=True,
                   active_licenses=active_licenses, sites=owned_sites,
                   timestamp=int(time.time()))


@app.get("/api/v2/<instance_id>/api/website/state")
@app.get("/api/v1/websites/<instance_id>/state")
def website_state_for_runner(instance_id):
    _, account_id = website_runner_context(instance_id)
    license_store = load_website_licenses().get("licenses", {})
    licenses = [{
        "license_id": x.get("license_id"), "kind": x.get("kind"),
        "expires_at": x.get("expires_at"), "created_at": x.get("created_at"),
        "features": x.get("features", []), "recipient": x.get("recipient", ""),
        "status": x.get("status"), "instance_id": x.get("instance_id")
    } for x in license_store.values()
      if isinstance(x, dict) and x.get("account_id") == account_id
      and x.get("status") == "active"
      and (not x.get("instance_id") or x.get("instance_id") == instance_id)]
    site_store = load_website_sites().get("sites", {})
    sites = []
    for item in site_store.values():
        if (not isinstance(item, dict) or item.get("instance_id") != instance_id
                or item.get("account_id") != account_id or item.get("status") == "deleted"):
            continue
        content = website_content_decrypt(instance_id, str(item.get("site_id", "")), item)
        sites.append({
            "site_id": item.get("site_id"), "hostname": item.get("hostname"),
            "status": item.get("status"), "license_id": item.get("license_id"),
            "title": content["title"], "html": content["html"], "config": content["config"],
            "created_at": item.get("created_at", int(time.time())),
            "updated_at": item.get("updated_at", int(time.time()))
        })
    return jsonify(ok=True, licenses=licenses, sites=sites)


@app.get("/api/v2/<instance_id>/api/website/resolve/<label>")
@app.get("/api/v1/websites/<instance_id>/resolve/<label>")
def website_resolve_published_site(instance_id, label):
    _, account_id = website_runner_context(instance_id)
    label = str(label).strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label):
        return jsonify(ok=False, error="invalid_hostname"), 400
    sites = load_website_sites().get("sites", {})
    site = next((x for x in sites.values()
                 if isinstance(x, dict) and x.get("instance_id") == instance_id
                 and x.get("account_id") == account_id
                 and x.get("hostname") == label + ".umn.internal"
                 and x.get("status") == "published"), None)
    if not site:
        return jsonify(ok=False, error="published_site_not_found"), 404
    licenses = load_website_licenses()
    lic = next((x for x in licenses.get("licenses", {}).values()
                if x.get("license_id") == site.get("license_id")), None)
    if not isinstance(lic, dict) or lic.get("status") != "active" or int(lic.get("expires_at", 0)) <= int(time.time()):
        return jsonify(ok=False, error="active_license_required"), 402
    content = website_content_decrypt(instance_id, str(site.get("site_id", "")), site)
    return jsonify(ok=True, site_id=site.get("site_id"), hostname=site.get("hostname"),
                   title=content["title"], html=content["html"], config=content["config"],
                   recipient=lic.get("recipient", ""), classification="umn-user-website")


@app.get("/api/v2/<instance_id>/api/website/sites/<site_id>/content")
@app.get("/api/v1/websites/<instance_id>/sites/<site_id>/content")
def website_get_site_content(instance_id, site_id):
    _, account_id = website_runner_context(instance_id)
    sites = load_website_sites()
    site = sites.get("sites", {}).get(site_id)
    if (not isinstance(site, dict) or site.get("instance_id") != instance_id
            or site.get("account_id") != account_id or site.get("status") != "published"):
        return jsonify(ok=False, error="published_site_not_found"), 404
    content = website_content_decrypt(instance_id, site_id, site)
    return jsonify(ok=True, site_id=site_id, hostname=site.get("hostname"),
                   title=content["title"], html=content["html"],
                   config=content["config"], classification="umn-user-website")


@app.put("/api/v2/<instance_id>/api/website/sites/<site_id>/content")
@app.put("/api/v1/websites/<instance_id>/sites/<site_id>/content")
def website_put_site_content(instance_id, site_id):
    _, account_id = website_runner_context(instance_id)
    payload = request.get_json(silent=True) or {}
    title = str(payload.get("title", "UMN Website"))[:120]
    page_html = payload.get("html", "")
    config = payload.get("config", {})
    if not isinstance(page_html, str) or len(page_html.encode("utf-8")) > 400 * 1024:
        return jsonify(ok=False, error="invalid_or_oversized_site_html"), 400
    if not isinstance(config, dict) or len(config) > 50:
        return jsonify(ok=False, error="invalid_site_configuration"), 400
    sites = load_website_sites()
    site = sites.get("sites", {}).get(site_id)
    if (not isinstance(site, dict) or site.get("instance_id") != instance_id
            or site.get("account_id") != account_id or site.get("status") == "deleted"):
        return jsonify(ok=False, error="site_not_found"), 404
    licenses = load_website_licenses()
    lic = next((x for x in licenses.get("licenses", {}).values()
                if x.get("license_id") == site.get("license_id")), None)
    if (not isinstance(lic, dict) or lic.get("status") != "active"
            or int(lic.get("expires_at", 0)) <= int(time.time())):
        return jsonify(ok=False, error="active_license_required"), 402
    allowed = set(lic.get("features", []))
    if any(key not in allowed for key in config):
        return jsonify(ok=False, error="feature_not_in_license"), 403
    site["content_envelope"] = website_content_encrypt(
        instance_id, site_id, title or "UMN Website", page_html, config
    )
    site.pop("title", None)
    site.pop("html", None)
    site.pop("config", None)
    site.update({"updated_at": int(time.time()), "classification": "umn-user-website"})
    sites["sites"][site_id] = site
    atomic_json(WEBSITE_SITES_PATH, sites)
    persist_paths([WEBSITE_SITES_PATH], "UMN Website Hosting: persist tenant website content")
    return jsonify(ok=True, site_id=site_id, updated_at=site["updated_at"])


@app.post("/api/v2/<instance_id>/api/website/sites/<site_id>/change-license")
@app.post("/api/v1/websites/<instance_id>/sites/<site_id>/change-license")
def website_change_site_license(instance_id, site_id):
    _, account_id = website_runner_context(instance_id)
    payload = request.get_json(silent=True) or {}
    license_id = str(payload.get("license_id", ""))
    sites = load_website_sites()
    site = sites["sites"].get(site_id)
    if not isinstance(site, dict) or site.get("instance_id") != instance_id or site.get("account_id") != account_id:
        return jsonify(ok=False, error="site_not_found"), 404
    licenses = load_website_licenses()
    lic = next((x for x in licenses["licenses"].values() if x.get("license_id") == license_id), None)
    if not isinstance(lic, dict) or lic.get("status") != "active":
        return jsonify(ok=False, error="new_license_must_be_redeemed_first"), 402
    if lic.get("account_id") != account_id or (lic.get("instance_id") and lic.get("instance_id") != instance_id):
        return jsonify(ok=False, error="license_owner_or_instance_mismatch"), 403
    if int(lic.get("expires_at", 0)) <= int(time.time()):
        return jsonify(ok=False, error="license_expired"), 402
    owned = [x for x in sites["sites"].values() if x.get("instance_id") == instance_id and x.get("status") != "deleted"]
    if lic.get("kind") == "trial" and len(owned) > 1:
        return jsonify(ok=False, error="trial_site_quota_exceeded"), 409
    site["license_id"] = license_id
    site["updated_at"] = int(time.time())
    sites["sites"][site_id] = site
    atomic_json(WEBSITE_SITES_PATH, sites)
    persist_paths([WEBSITE_SITES_PATH], "UMN Website Hosting: change product license for tenant site")
    return jsonify(ok=True, license_id=license_id, kind=lic["kind"], expires=lic["expires_at"])


@app.delete("/api/v2/<instance_id>/api/website/sites/<site_id>")
@app.delete("/api/v1/websites/<instance_id>/sites/<site_id>")
def website_delete_hostname(instance_id, site_id):
    _, account_id = website_runner_context(instance_id)
    sites = load_website_sites()
    site = sites["sites"].get(site_id)
    if not isinstance(site, dict) or site.get("instance_id") != instance_id or site.get("account_id") != account_id:
        return jsonify(ok=False, error="site_not_found"), 404
    site["status"] = "deleted"
    site["updated_at"] = int(time.time())
    sites["sites"][site_id] = site
    atomic_json(WEBSITE_SITES_PATH, sites)
    registry = load_registry()
    write_hosts(registry)
    persist_paths([WEBSITE_SITES_PATH, HOSTS_PATH], "UMN Website Hosting: release private tenant hostname")
    return jsonify(ok=True, deleted=True)


@app.get("/dashboard/websites/licenses")
def dashboard_website_licenses():
    if not dashboard_authenticated():
        abort(401)
    store = load_website_licenses()
    items = [{
        "license_id": x.get("license_id"), "kind": x.get("kind"), "recipient": x.get("recipient"),
        "instance_id": x.get("instance_id"), "created_at": x.get("created_at"),
        "expires_at": x.get("expires_at"), "status": x.get("status"),
        "activations": x.get("activations", []), "max_activations": x.get("max_activations"),
        "features": x.get("features", []),
    } for x in store["licenses"].values()]
    items.sort(key=lambda x: int(x.get("created_at") or 0), reverse=True)
    return jsonify(ok=True, licenses=items)


@app.post("/dashboard/websites/licenses")
def dashboard_create_website_license():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    kind = str(payload.get("kind", "trial")).lower()
    if kind not in {"trial", "full", "custom"}:
        return jsonify(ok=False, error="invalid_license_type"), 400
    try:
        days = int(payload.get("days", 14 if kind == "trial" else 365))
        max_activations = int(payload.get("max_activations", 1))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="invalid_expiry_or_activation_limit"), 400
    if not 1 <= days <= 3650 or not 1 <= max_activations <= 100:
        return jsonify(ok=False, error="expiry_or_activation_limit_out_of_range"), 400
    instance_id = str(payload.get("instance_id", "")).strip()
    if instance_id and not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    recipient = str(payload.get("recipient", "")).strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", recipient):
        return jsonify(ok=False, error="recipient_must_be_umn_mail"), 400
    mailbox_data = load_mailboxes()
    mailbox = next(((str(k), v) for k, v in mailbox_data.get("mailboxes", {}).items()
                    if isinstance(v, dict) and v.get("status") == "active"
                    and recipient in {str(v.get("email", "")).lower(), str(v.get("selected_email", "")).lower()}), None)
    if not mailbox:
        return jsonify(ok=False, error="active_umn_mailbox_not_found"), 404
    account_id, _ = mailbox
    if instance_id:
        bound_instance = load_registry().get("instances", {}).get(instance_id)
        if (not isinstance(bound_instance, dict) or bound_instance.get("revoked")
                or bound_instance.get("resetted") or bound_instance.get("unregistered")
                or str(bound_instance.get("account_id", "")) != account_id):
            return jsonify(ok=False, error="instance_binding_does_not_match_mailbox_owner"), 403
    features = payload.get("features", [])
    if (not isinstance(features, list) or len(features) > 50
            or any(not isinstance(x, str) or x not in set(WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_ADVANCED_FEATURE_IDS) for x in features)):
        return jsonify(ok=False, error="invalid_feature_selection"), 400
    if kind == "custom" and not features:
        return jsonify(ok=False, error="custom_license_requires_at_least_one_feature"), 400
    if kind == "trial":
        days, max_activations = min(days, 14), 1
        features = WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_TRIAL_FEATURE_IDS
    elif kind == "full" and not features:
        features = WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_ADVANCED_FEATURE_IDS
    try:
        key, claims = _website_license_issue(instance_id or None, account_id, recipient,
                                             kind, days, max_activations, features)
    except Exception as exc:
        app.logger.exception("Unable to issue UMN Website Hosting license.")
        return jsonify(ok=False, error="license_delivery_failed", detail=str(exc)[:240]), 503
    return jsonify(ok=True, license_id=claims["license_id"], recipient=recipient,
                   expires=claims["expires_at"], kind=kind), 201



def close_ssh_session(session_id):
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.pop(session_id, None)
    if not state:
        return
    process = state.get("process")
    master_fd = state.get("master_fd")
    if process is not None and process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=2)
        except Exception:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except Exception:
                pass
    if master_fd is not None:
        try:
            os.close(master_fd)
        except OSError:
            pass


def cleanup_ssh_sessions():
    now = time.time()
    with SSH_SESSIONS_LOCK:
        expired = [sid for sid, state in SSH_SESSIONS.items()
                   if now - float(state.get("last_activity", now)) > SSH_SESSION_TTL_SECONDS]
    for sid in expired:
        close_ssh_session(sid)


def ssh_session_sweeper():
    while True:
        try:
            cleanup_ssh_sessions()
        except Exception:
            app.logger.exception("SSH session cleanup failed.")
        time.sleep(30)


def tailscale_peer_is_online(instance):
    expected_ip = str(instance.get("tailscale_ip", "")).strip()
    expected_host = str(instance.get("instance_id", "")).strip()
    if not expected_ip or not expected_host:
        return False
    try:
        result = subprocess.run(["tailscale", "status", "--json"], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=8, check=True)
        data = json.loads(result.stdout)
        peers = data.get("Peer", {})
        if not isinstance(peers, dict):
            return False
        matches = []
        for peer in peers.values():
            if not isinstance(peer, dict):
                continue
            ips = peer.get("TailscaleIPs", [])
            hostname = str(peer.get("HostName", "")).split(".")[0]
            tags = peer.get("Tags", [])
            if (expected_ip in {str(value) for value in ips}
                    and hostname == expected_host
                    and "tag:umn-instance" in tags
                    and peer.get("Online") is True):
                matches.append(peer)
        return len(matches) == 1
    except Exception as exc:
        app.logger.warning("Unable to verify live Tailscale SSH peer for %s: %s", expected_host, exc)
        return False


DASHBOARD_LOGIN = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#10172b">
<title>DASHBIRD · Secure sign in</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(ellipse at 70% 0,#263d75,transparent 45%),#0b1020;color:#edf3ff;font:15px system-ui}.login{width:min(440px,92vw);padding:34px;border:1px solid #344968;border-radius:24px;background:linear-gradient(145deg,#182641,#111a2d);box-shadow:0 24px 80px #02061799}.mark{width:52px;height:52px;border-radius:17px;background:linear-gradient(135deg,#4de1d2,#6c8cff,#a78bfa);display:grid;place-items:center;color:#071426;font-size:25px;font-weight:950;margin-bottom:22px}h1{margin:0 0 8px;font-size:28px;letter-spacing:-.04em}p{color:#91a2c2;margin:0 0 22px}input,button{width:100%;padding:13px;border-radius:11px;font:inherit}input{background:#0b1427;color:white;border:1px solid #344968;margin:0 0 12px}button{background:linear-gradient(135deg,#577dff,#7665df);color:white;border:0;font-weight:800;cursor:pointer}.error{color:#ff9bad}.forgot{margin:13px 0 0;text-align:center;font-size:12px}.forgot a{color:#91a2c2;text-decoration:none}.forgot a:hover{color:#4de1d2;text-decoration:underline}.recovery{margin-top:16px;padding-top:16px;border-top:1px solid #344968}.recovery[hidden]{display:none}.recovery p{font-size:12px;margin-bottom:12px}.secondary{background:#263653;border:1px solid #3a5075}</style></head><body><main class="login"><div class="mark">D</div><h1>DASHBIRD</h1><p>Master Admin · Private control plane</p><form method="post" action="/dashboard/login"><input type="password" name="password" placeholder="Admin session password" required autofocus autocomplete="current-password"><button type="submit">Securely Login →</button></form>{error}<p class="forgot"><a href="#" id="forgotToggle">Forgot password?</a></p><section class="recovery" id="recoveryPanel" hidden><p>Enter your private recovery password to retrieve this session's temporary Admin password.</p><form method="post" action="/dashboard/recovery"><input type="password" name="recovery_password" placeholder="Recovery password" required autocomplete="off"><button type="submit" class="secondary">Continue →</button></form></section></main><script>document.getElementById("forgotToggle").addEventListener("click",function(event){event.preventDefault();const panel=document.getElementById("recoveryPanel");panel.hidden=!panel.hidden;if(!panel.hidden)panel.querySelector("input").focus();});</script></body></html>"""


DASHBOARD_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#10172b"><title>DASHBIRD · UMN Control</title>
<style>
@keyframes caSpin{to{transform:rotate(360deg)}}
:root{color-scheme:dark;--bg:#0b1020;--panel:#131d33;--panel2:#182641;--line:#293b5c;--text:#edf3ff;--muted:#91a2c2;--cyan:#4de1d2;--blue:#6c8cff;--violet:#a78bfa;--green:#39d9a5;--amber:#ffc66d;--red:#ff6b83;--shadow:0 18px 55px #02061770}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 75% -15%,#273c75 0,transparent 42%),var(--bg);color:var(--text);font:14px Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
button,input,select{font:inherit}button{border:0;border-radius:11px;padding:10px 14px;background:linear-gradient(135deg,#577dff,#7665df);color:white;font-weight:750;cursor:pointer;transition:.18s transform,.18s filter}button:hover{filter:brightness(1.13);transform:translateY(-1px)}button:disabled{opacity:.42;cursor:not-allowed;transform:none}
button.ghost{background:#263653;color:#dce7ff;border:1px solid #3a5075}button.danger{background:linear-gradient(135deg,#f05c79,#b93659)}button.success{background:linear-gradient(135deg,#19b98d,#138b82)}button.warn{background:linear-gradient(135deg,#d99a37,#b86a32)}
input,select{background:#0b1427;color:var(--text);border:1px solid #344968;border-radius:10px;padding:11px;min-width:0}input:focus,select:focus{outline:2px solid #6c8cff66;border-color:#7896ff}
a{color:var(--cyan);text-decoration:none}a:hover{text-decoration:underline}
.shell{display:grid;grid-template-columns:245px minmax(0,1fr);min-height:100vh}.side{position:sticky;top:0;height:100vh;padding:25px 17px;background:#0d1629eF;border-right:1px solid #263957;display:flex;flex-direction:column;gap:22px}
.brand{display:flex;align-items:center;gap:12px;padding:4px 8px}.brandmark{width:42px;height:42px;border-radius:14px;background:linear-gradient(135deg,var(--cyan),var(--blue),var(--violet));display:grid;place-items:center;color:#071426;font-size:21px;font-weight:950;box-shadow:0 8px 24px #4de1d233}.brand strong{font-size:17px;letter-spacing:.11em}.brand small{display:block;color:var(--muted);font-size:10px;letter-spacing:.16em;margin-top:3px}
.navlabel{color:#667c9f;font-size:10px;font-weight:850;letter-spacing:.16em;padding:0 12px;margin:6px 0}.nav{display:grid;gap:7px}.nav button{display:flex;align-items:center;gap:12px;text-align:left;background:transparent;color:#9eafce;border:1px solid transparent;padding:12px 13px}.nav button.active{background:linear-gradient(90deg,#28456c,#1c2b49);border-color:#3a577e;color:white;box-shadow:inset 3px 0 var(--cyan)}.nav .ico{width:22px;text-align:center;font-size:17px}.sidefoot{margin-top:auto;border:1px solid #2b3d5b;background:#131f35;border-radius:15px;padding:13px}.live-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 12px var(--green);margin-right:7px}
.main{min-width:0}.topbar{height:78px;border-bottom:1px solid #263957;background:#101a2dce;backdrop-filter:blur(16px);display:flex;align-items:center;justify-content:space-between;padding:0 clamp(18px,4vw,48px);position:sticky;top:0;z-index:5}.crumb{color:var(--muted);font-size:12px}.topright{display:flex;align-items:center;gap:12px}.avatar{width:34px;height:34px;border-radius:12px;background:linear-gradient(135deg,#4de1d2,#6c8cff);display:grid;place-items:center;color:#071426;font-weight:900}
.content{padding:30px clamp(18px,4vw,48px);max-width:1600px;margin:auto}.pagehead{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:24px}.eyebrow{font-size:10px;letter-spacing:.2em;color:var(--cyan);font-weight:900}.pagehead h1{font-size:clamp(26px,3vw,36px);margin:7px 0 5px;letter-spacing:-.04em}.sub{color:var(--muted);margin:0}.actions{display:flex;gap:9px;flex-wrap:wrap}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}.stat{position:relative;overflow:hidden;border:1px solid var(--line);border-radius:17px;background:linear-gradient(145deg,#172641,#111a2d);padding:19px;box-shadow:var(--shadow)}.stat:after{content:"";position:absolute;width:100px;height:100px;border-radius:50%;right:-30px;top:-35px;background:var(--glow,#4de1d2);filter:blur(50px);opacity:.2}.statlabel{color:#9eafce;font-size:12px}.statvalue{font-size:34px;font-weight:900;letter-spacing:-.04em;margin:8px 0 2px}.statfoot{font-size:11px;color:#7185a8}.stat:nth-child(2){--glow:#39d9a5}.stat:nth-child(3){--glow:#ff6b83}.stat:nth-child(4){--glow:#a78bfa}
.panel{background:linear-gradient(145deg,#15223a,#111a2d);border:1px solid var(--line);border-radius:18px;padding:19px;box-shadow:var(--shadow);min-width:0}.panelhead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:15px}.panelhead h2{margin:0;font-size:16px}.muted{color:var(--muted)}.layout2{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(280px,.85fr);gap:15px;margin-top:16px}
.runnerlist{display:grid;gap:12px}.runner{background:#0e192c;border:1px solid #2a3d5d;border-radius:15px;padding:16px}.runner.locked{border-color:#a63f5c;box-shadow:inset 3px 0 #ff6b83}.runnerhead{display:flex;justify-content:space-between;gap:12px;align-items:flex-start}.runnername{font-size:16px;font-weight:850;overflow-wrap:anywhere}.badges{display:flex;flex-wrap:wrap;gap:6px;margin-top:9px}.badge{display:inline-flex;align-items:center;gap:6px;padding:5px 9px;border-radius:20px;font-size:10px;font-weight:850;letter-spacing:.04em;background:#263653;color:#c6d5f1}.badge.online{background:#123d3a;color:#7af0c8}.badge.offline{background:#492638;color:#ff9daf}.badge.locked{background:#592238;color:#ff9daf}.badge.revoked{background:#4b2430;color:#ff8da2}.runnerinfo{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:14px 0;color:#8fa3c5;font-size:11px}.runnerinfo span{overflow-wrap:anywhere}.runneractions{display:flex;flex-wrap:wrap;gap:7px;border-top:1px solid #263957;padding-top:13px}.runneractions button{font-size:11px;padding:9px 11px}.consolebar{display:flex;gap:7px;margin-top:10px}.consolebar input{flex:1}.liveconsole{margin-top:12px;border:1px solid #263957;border-radius:12px;background:#07101f;overflow:hidden}.liveconsolehead{padding:9px 12px;color:#7fe8d8;font-size:10px;font-weight:900;letter-spacing:.12em;border-bottom:1px solid #263957}.liveconsole pre{margin:0;padding:12px;max-height:210px;min-height:90px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;color:#b9c9e5;font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
.toolbar{display:flex;gap:9px;flex-wrap:wrap;margin-bottom:14px}.toolbar input{flex:1;min-width:190px}.toolbar select{min-width:140px}
.activity{display:grid;gap:0}.event{padding:12px 2px;border-bottom:1px solid #263957;display:flex;justify-content:space-between;gap:12px;font-size:12px}.event:last-child{border:0}.eventmain{min-width:0;overflow-wrap:anywhere}.eventtime{color:#7185a8;white-space:nowrap;font-size:10px}
.empty{border:1px dashed #3b5275;border-radius:14px;padding:28px;text-align:center;color:#8fa3c5}.notice{border:1px solid #684b35;background:#2c241d;color:#ffd69c;padding:13px 15px;border-radius:13px;font-size:12px;margin-bottom:16px}

 .ssh-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}.ssh-node{border:1px solid #2a3d5d;background:#0e192c;border-radius:14px;padding:15px}.ssh-node-head{display:flex;justify-content:space-between;align-items:center;gap:8px}.ssh-node-name{font-weight:850;overflow-wrap:anywhere}.ssh-node small{display:block;color:var(--muted);margin:7px 0 12px}.ssh-terminal{margin-top:18px;border:1px solid #2c5272;border-radius:15px;overflow:hidden;background:#050b15}.ssh-terminal-head{display:flex;justify-content:space-between;align-items:center;padding:11px 14px;background:#10223a;border-bottom:1px solid #294565;color:#7fe8d8;font-weight:850}.ssh-terminal pre{margin:0;padding:16px;min-height:300px;max-height:55vh;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;color:#b9f4d8;font:12px/1.55 ui-monospace,SFMono-Regular,Consolas,monospace}.ssh-terminal-input{display:flex;gap:8px;padding:10px;border-top:1px solid #294565}.ssh-terminal-input input{flex:1;font-family:ui-monospace,monospace}.ssh-terminal-input button{min-width:82px}
.dangerzone{border:1px solid #843c54;background:linear-gradient(120deg,#341d31,#241b2a);border-radius:16px;padding:18px;margin-top:18px}.dangerzone h3{margin:0 0 6px;color:#ff9bad}.dangerzone p{color:#c39baa;font-size:12px}
.reset-progress{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:30;width:min(520px,calc(100vw - 28px));padding:16px 18px;border:1px solid #3c6683;border-radius:16px;background:linear-gradient(145deg,#172b43,#101a2d);box-shadow:0 18px 55px #020617aa}.reset-progress-title{display:flex;justify-content:space-between;gap:12px;align-items:center;font-weight:850}.reset-progress-message{color:#a9bddb;font-size:12px;margin:8px 0 11px}.reset-progress-track{height:9px;border-radius:20px;background:#263957;overflow:hidden}.reset-progress-fill{height:100%;width:0%;border-radius:20px;background:linear-gradient(90deg,#4de1d2,#6c8cff);transition:width .25s ease}.reset-progress-percent{color:#7fe8d8;font-variant-numeric:tabular-nums;font-size:12px}
.hidden{display:none!important}.toast{position:fixed;right:22px;bottom:22px;z-index:20;background:#1a2a45;border:1px solid #4b6995;color:white;padding:13px 17px;border-radius:12px;box-shadow:var(--shadow);max-width:min(420px,90vw)}.toast.error{border-color:#ff6b83}.toast.good{border-color:#39d9a5}
footer{padding:22px;color:#607493;text-align:center;font-size:10px}
@media(max-width:1050px){.shell{grid-template-columns:78px minmax(0,1fr)}.side{padding:20px 10px}.brand{justify-content:center;padding:0}.brandtext,.navlabel,.navtxt,.sidefoot{display:none}.nav button{justify-content:center;padding:13px 8px}.nav .ico{font-size:19px}.layout2{grid-template-columns:1fr}}
@media(max-width:700px){.shell{display:block}.side{position:sticky;z-index:8;height:auto;width:100%;padding:9px 12px;display:flex;flex-direction:row;align-items:center;border-right:0;border-bottom:1px solid #263957}.brand{padding:0 5px}.brandmark{width:36px;height:36px}.navlabel,.brandtext,.sidefoot{display:none}.nav{display:flex;gap:3px;margin-left:auto}.nav button{padding:9px;font-size:0}.nav .ico{font-size:17px}.topbar{height:58px}.content{padding:20px 14px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.stat{padding:14px}.statvalue{font-size:28px}.pagehead{align-items:flex-start;flex-direction:column}.runnerinfo{grid-template-columns:1fr}.runnerhead{flex-direction:column}.event{flex-direction:column;gap:3px}}
</style></head><body>
<div class="shell">
<aside class="side"><div class="brand"><div class="brandmark">D</div><div class="brandtext"><strong>DASHBIRD</strong><small>UMN CONTROL PLANE</small></div></div>
<div><div class="navlabel">WORKSPACE</div><nav class="nav">
<button class="active" data-page="overview" onclick="showPage('overview')"><span class="ico">◈</span><span class="navtxt">Overview</span></button>
<button data-page="management" onclick="showPage('management')"><span class="ico">⌘</span><span class="navtxt">Management</span></button>
<button data-page="ssh" onclick="showPage('ssh')"><span class="ico">⌁</span><span class="navtxt">SSH Management</span></button>
<button data-page="activity" onclick="showPage('activity')"><span class="ico">◷</span><span class="navtxt">Activity log</span></button>
<button data-page="certificates" onclick="showPage('certificates')"><span class="ico">🔐</span><span class="navtxt">Certificates</span><span class="badge online">NEW</span></button>
<button data-page="update-center" onclick="showPage('update-center')"><span class="ico">⟳</span><span class="navtxt">Update DASHBIRD</span><span class="badge online">NEW</span></button>
<button data-page="updates" onclick="showPage('updates')"><span class="ico">⬆</span><span class="navtxt">Updates</span><span class="badge online">V2</span></button>
<button data-page="admin-mail" onclick="window.open('https://mail.umn.internal','_blank','noopener');showPage('admin-mail')"><span class="ico">✉</span><span class="navtxt">Admin Mail</span><span class="badge online">MAIL</span></button>
<button data-page="cloud" onclick="showPage('cloud')"><span class="ico">☁</span><span class="navtxt">Cloud Manager</span><span class="badge online">BETA</span></button>
<button data-page="websites" onclick="showPage('websites')"><span class="ico">🌐</span><span class="navtxt">Website Licenses</span><span class="badge online">NEW</span></button>
<button data-page="finance" onclick="window.location.href='/dashboard/finance'"><span class="ico">🏦</span><span class="navtxt">UMN Finance</span><span class="badge online">NEW</span></button>
<button data-page="ai-usage" onclick="window.location.href='/dashboard/ai-usage'"><span class="ico">📊</span><span class="navtxt">AI Usage</span><span class="badge online">AI</span></button>
<button data-page="gpus" onclick="showPage('gpus')"><span class="ico">▦</span><span class="navtxt">GPU Manager</span><span class="badge online">GPU</span></button>
<button data-page="security" onclick="showPage('security')"><span class="ico">🛡</span><span class="navtxt">Security</span><span class="badge offline">OWNER</span></button>
<button data-page="settings" onclick="showPage('settings')"><span class="ico">⚙</span><span class="navtxt">System</span></button>
<button data-page="critical-control" onclick="openCriticalControlGate()"><span class="ico">⛨</span><span class="navtxt">Emergency Control</span><span class="badge offline">MAX</span></button>
</nav></div>
<div class="sidefoot"><div><span class="live-dot"></span><b>Admin Node</b></div><small class="muted">Private control plane</small><div class="muted" id="sideUpdated" style="font-size:10px;margin-top:8px">Waiting for registry…</div></div></aside>
<div class="main">
<header class="topbar"><div><div class="crumb">DASHBIRD / <b id="crumbPage">OVERVIEW</b></div><small class="muted">Central runner orchestration</small></div><div class="topright"><span class="badge online" id="connectionBadge">● CONNECTING</span><div class="avatar">M</div><form method="post" action="/dashboard/logout"><input type="hidden" name="csrf" value="{{csrf}}"><button class="ghost">Sign out</button></form></div></header>
<main class="content">
<section id="page-overview">
<div class="pagehead"><div><div class="eyebrow">SYSTEM OVERVIEW</div><h1>Control center</h1><p class="sub">A live view of your Minecraft Hosting runner fleet.</p></div><div class="actions"><button class="ghost" onclick="load(true)">↻ Refresh data</button><button onclick="showPage('management')">Open Management →</button></div></div>
<div class="stats">
<div class="stat"><div class="statlabel">REGISTERED RUNNERS</div><div class="statvalue" id="total">—</div><div class="statfoot">Identities in central registry</div></div>
<div class="stat"><div class="statlabel">RUNNERS CONNECTED</div><div class="statvalue" id="online">—</div><div class="statfoot">Admin heartbeat received recently</div></div>
<div class="stat"><div class="statlabel">RUNNERS DISCONNECTED</div><div class="statvalue" id="offline">—</div><div class="statfoot">Runner agent is not connected</div></div>
<div class="stat"><div class="statlabel">LOCKED</div><div class="statvalue" id="locked">—</div><div class="statfoot">Master policy · ACCESS DENIED</div></div>
</div>
<div class="layout2"><section class="panel"><div class="panelhead"><h2>Runner fleet</h2><button class="ghost" onclick="showPage('management')">Manage all</button></div><div id="overviewRunners" class="runnerlist"><div class="empty">Loading runner inventory…</div></div></section>
<section class="panel"><div class="panelhead"><h2>Recent activity</h2><button class="ghost" onclick="showPage('activity')">View all</button></div><div id="overviewActivity" class="activity"><div class="empty">Waiting for activity…</div></div></section></div>
</section>
<section id="page-management" class="hidden">
<div class="pagehead"><div><div class="eyebrow">FLEET OPERATIONS</div><h1>Management</h1><p class="sub">RESETTED instances stay in the registry as UNREGISTERED. STOP can end any leftover workflow; START becomes available after the old runner disconnects and a fresh registration can be accepted.</p></div><div class="actions"><button class="ghost" onclick="load(true)">↻ Refresh</button></div></div>
<div class="notice">🔒 Lock is a persistent Master policy. It stops Minecraft and denies future starts. The runner agent stays available to receive Unlock. If Admin is unreachable, the last local lock remains enforced.</div>
<div class="toolbar"><input id="runnerSearch" placeholder="Search runner, repository, address…" oninput="renderManagement()"><select id="runnerFilter" onchange="renderManagement()"><option value="all">All runners</option><option value="online">Online</option><option value="offline">Offline</option><option value="locked">Locked</option><option value="revoked">Revoked</option><option value="resetted">Resetted</option></select><select id="sortMode" onchange="renderManagement()"><option value="recent">Recently active</option><option value="name">Name A–Z</option><option value="locked">Locked first</option></select></div>
<div id="managementRunners" class="runnerlist"><div class="empty">Loading runner inventory…</div></div>
<div class="dangerzone"><h3>⚠ Master reset</h3><p>Preserve every registered instance, mark it RESETTED, clear stale commands and lock policies, and safely end active workflows. START remains available. Private Owner credentials, the active UMN Root CA record and its encrypted signing key, and Git history are preserved. Nuclear Purge is the separate operation that clears the Root CA.</p><button class="danger" onclick="resetAllRunners()">Reset all runner registrations + state</button><button class="danger" onclick="nuclearPurge()">NUCLEAR PURGE · ERASE ADMIN + VAULT HISTORY</button></div>
</section>
<section id="page-ssh" class="hidden">
<div class="pagehead"><div><div class="eyebrow">SECURE REMOTE ACCESS</div><h1>SSH Management</h1><p class="sub">Tailscale-only ROOT terminals for Admin Node, Minecraft Hosting and ephemeral Personal Runners.</p></div><div class="actions"><button class="success" onclick="startPersonalRunner()">＋ Start Personal Runner</button><button class="ghost" onclick="load(true);renderSshManagement()">↻ Refresh nodes</button></div></div>
<div class="notice">⚠ ROOT ACCESS · Commands run with full administrator privileges on the selected runner. Sessions are private to this Admin login, expire after 15 minutes of inactivity, and are never exposed through a public SSH port.</div>
<div id="sshNodes" class="ssh-grid"><div class="empty">Loading Tailscale nodes…</div></div>
<div id="sshSessionTabs" class="actions" style="margin-top:16px"></div><div id="sshTerminal" class="ssh-terminal hidden"><div class="ssh-terminal-head"><span id="sshTerminalTitle">Connecting…</span><button class="danger" onclick="closeSshTerminal()">Close this session</button></div><pre id="sshTerminalOutput"></pre><div class="ssh-terminal-input"><input id="sshTerminalCommand" autocomplete="off" spellcheck="false" placeholder="root shell command (Enter to send)"><button onclick="sendSshCommand()">Send</button></div></div>
</section>
<section id="page-activity" class="hidden">
<div class="pagehead"><div><div class="eyebrow">AUDIT TRAIL</div><h1>Activity log</h1><p class="sub">Recent command delivery and execution results.</p></div><button class="ghost" onclick="load(true)">↻ Refresh</button></div>
<div class="panel"><div class="panelhead"><h2>Command queue</h2><span class="badge" id="queueCount">0 events</span></div><div class="toolbar"><input id="activitySearch" placeholder="Filter by runner or command…" oninput="renderActivity()"><select id="activityFilter" onchange="renderActivity()"><option value="all">All statuses</option><option value="queued">Queued</option><option value="delivered">Delivered</option><option value="completed">Completed</option><option value="failed">Failed</option></select></div><div id="activityList" class="activity"><div class="empty">No commands yet.</div></div></div>
</section>
<section id="page-certificates" class="hidden">
<div class="pagehead"><div><div class="eyebrow">PRIVATE PUBLIC-KEY INFRASTRUCTURE</div><h1>UMN Root Certificate Authority</h1><p class="sub">Create and manage the root CA used to issue trusted certificates for UMN private services.</p></div><span class="badge online">NEW · ROOT CA</span></div>
<div class="notice">🔐 SECURITY SCOPE · The Root CA certificate is public and safe to distribute to authorized clients. Its private signing key is never downloaded and is stored encrypted in Admin's persistent database. A trusted CA can validate only services that actually present certificates issued by it. It does not expose mail contents, replace Tailscale encryption, or add TLS to the native Minecraft Java protocol.</div>
<div class="layout2">
<section class="panel">
<div class="panelhead"><h2>Certificate status</h2><span class="badge offline" id="caStateBadge">NOT CREATED</span></div>
<div id="caWaiting" class="empty"><div style="font-size:30px;animation:caSpin 1.4s linear infinite">◌</div><strong>WAITING FOR CERTIFICATE TO BE CREATED...</strong><p class="muted">No active UMN Root CA certificate is stored. After Nuclear Purge this is the expected state. Complete the required fields, save the configuration, then create the certificate.</p></div>
<div id="caDetails" class="hidden">
<div class="runnerinfo"><span>Created at</span><b id="caCreatedAt">—</b><span>Last updated</span><b id="caUpdatedAt">—</b><span>Valid until</span><b id="caNotAfter">—</b><span>Serial number</span><b id="caSerial">—</b><span>Certificate format</span><b id="caVersion">X.509 v3</b><span>SHA-256 fingerprint</span><b id="caFingerprint" style="overflow-wrap:anywhere">—</b></div>
<p class="muted" id="caSubject"></p>
<p class="success">✓ Root CA certificate created. Only the public PEM certificate is distributed to Minecraft Hosting. The private key remains encrypted at rest.</p>
<p><a href="/dashboard/certificates/download" style="display:inline-block;padding:10px 14px;border:1px solid var(--accent);border-radius:9px;color:var(--accent);font-weight:700;text-decoration:none">Download current UMN Root CA (.crt)</a></p>
</div>
<div id="caDraftNote" class="muted hidden">Configuration draft saved. The CA is not active until you press Create certificate.</div>
</section>
<section class="panel">
<div class="panelhead"><h2>What this certificate does</h2></div>
<p>It establishes a private trust anchor for TLS certificates signed by this CA. The current mail integration can renew the <strong>mail.umn.internal</strong> server certificate with this CA. Other HTTPS/API services must also be configured to use certificates issued by it before clients will benefit.</p>
<p>Installing the public Root CA adds trust for the names in its permitted DNS scope. Only install it on devices you control and only while connected to the private UMN network.</p>
<p class="muted">The private key is encrypted with AES-256-GCM. Its random encryption key is wrapped with the Admin GitHub App RSA key. The certificate download endpoint never returns this private key.</p>
</section>
</div>
<section class="panel" style="margin-top:16px">
<div class="panelhead"><h2>Root CA configuration</h2><span class="muted">Required fields are marked *</span></div>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px">
<label>Common Name (CN) *<input id="caCommonName" maxlength="64" required value="UMN Internal Root CA"></label>
<label>Organization (O)<input id="caOrganization" maxlength="64" value="UMN"></label>
<label>Organizational Unit (OU)<input id="caOrganizationalUnit" maxlength="64" value="Private Infrastructure"></label>
<label>Country (C) · ISO 3166-1 alpha-2<input id="caCountry" maxlength="2" value="RO"></label>
<label>State / Province (ST)<input id="caState" maxlength="64"></label>
<label>Locality / City (L)<input id="caLocality" maxlength="64"></label>
<label>Contact e-mail<input id="caEmail" type="email" maxlength="254"></label>
<label>Certificate validity (days) *<input id="caValidity" type="number" min="90" max="7300" value="3650" required></label>
<label>RSA key size *<select id="caRsaBits"><option value="4096" selected>RSA 4096-bit · recommended</option><option value="3072">RSA 3072-bit</option></select></label>
<label>Signature hash *<select id="caSignatureHash"><option value="sha256" selected>SHA-256</option><option value="sha384">SHA-384</option><option value="sha512">SHA-512</option></select></label>
<label>Maximum subordinate CA depth *<select id="caPathLength"><option value="0" selected>0 · issue service/server certificates only</option><option value="1">1 · allow one subordinate CA level</option></select></label>
<label style="grid-column:1/-1">Permitted DNS suffixes *<textarea id="caDnsNames" rows="2" style="width:100%;background:#0b1427;color:var(--text);border:1px solid #344968;border-radius:10px;padding:11px">umn.internal</textarea><small class="muted">One DNS suffix per line. Only names inside umn.internal are accepted. The default allows umn.internal and its subdomains.</small></label>
</div>
<div class="actions" style="margin-top:16px"><button class="ghost" onclick="saveRootCaConfig()">Save configuration</button><button class="success" onclick="createRootCa()">Create certificate</button><button class="danger" onclick="deleteRootCa()">Delete completely</button><button class="ghost" onclick="loadCertificates()">↻ Refresh status</button></div>
<div id="caProgress" class="hidden" style="margin-top:16px;padding:12px;border:1px solid var(--line);border-radius:10px">
<div style="display:flex;justify-content:space-between;gap:12px"><strong id="caProgressLabel">Preparing secure certificate operation…</strong><strong id="caProgressPercent">0%</strong></div>
<div style="height:9px;background:var(--panel2);border-radius:99px;overflow:hidden;margin-top:8px"><div id="caProgressFill" style="height:100%;width:0%;background:var(--green);transition:width .25s ease"></div></div>
<p id="caProgressDetail" class="muted" style="margin-bottom:0">No changes have been made yet.</p>
</div>
<p class="muted" style="margin-top:12px">Creating a CA is a one-time cryptographic operation. To replace an existing CA, delete it first and then create a new one. Deleting it removes the active database record and queues removal of runner certificate caches. Previously installed CA certificates must also be removed manually from client devices. Older encrypted database snapshots may remain in Git history until Nuclear Purge rewrites repository history; normal deletion does not erase historical commits.</p>
</section>
</section>

<section id="page-update-center" class="hidden">
<div class="pagehead"><div><div class="eyebrow">DASHBIRD SOFTWARE LIFECYCLE</div><h1>Update DASHBIRD</h1><p class="sub">Install verified ZIP releases, inspect every changed file, and restore previous versions.</p></div><span class="badge online" id="dashbirdUpdateVersionBadge">CURRENT · loading</span></div>
<section class="panel">
 <div class="panelhead"><h2>Installed version</h2><button class="ghost" onclick="loadDashbirdUpdateCenter()">↻ Refresh</button></div>
 <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px">
  <div class="runner"><div class="muted">CURRENT DASHBIRD VERSION</div><div id="dashbirdUpdateCurrent" style="font-size:25px;font-weight:900;margin-top:8px">Loading…</div></div>
  <div class="runner"><div class="muted">INSTALLED RELEASES</div><div id="dashbirdUpdateCount" style="font-size:25px;font-weight:900;margin-top:8px">—</div></div>
  <div class="runner"><div class="muted">ROLLBACK BACKUPS</div><div id="dashbirdUpdateBackups" style="font-size:25px;font-weight:900;margin-top:8px">—</div></div>
 </div>
</section>
<section class="panel" style="margin-top:16px">
 <div class="panelhead"><h2>Install a DASHBIRD update</h2><span class="muted">ZIP · SHA-256 · Python syntax validation</span></div>
 <form id="dashbirdUpdateForm" onsubmit="uploadDashbirdPackage(event)" enctype="multipart/form-data">
  <label>Update ZIP package<input id="dashbirdUpdateZip" type="file" accept=".zip,application/zip" required></label>
  <div class="actions" style="margin-top:14px"><button type="submit" id="dashbirdUpdateUploadButton">Validate update ZIP</button></div>
 </form>
 <div class="notice" style="margin-top:14px">Only repository-relative files in approved DASHBIRD directories are accepted. The package cannot execute arbitrary commands. The server creates a rollback archive before replacing any file.</div>
 <div id="dashbirdUpdatePreview" class="hidden" style="margin-top:16px"></div>
</section>
<section class="panel" style="margin-top:16px">
 <div class="panelhead"><h2>Update history & downgrade</h2><span class="muted">Each release keeps its exact pre-update files</span></div>
 <div id="dashbirdUpdateHistory" class="empty">Loading update history…</div>
</section>
</section>

<section id="page-updates" class="hidden">
<div class="pagehead"><div><div class="eyebrow">SIGNED SOFTWARE RELEASES</div><h1>UMN Updates</h1><p class="sub">Publish authenticated V-2.2+ releases for Minecraft Hosting.</p></div><span class="badge online">CURRENT · beta_v2.2</span></div>
<section class="panel"><div class="panelhead"><h2>Publish a release</h2><span class="muted">RSA signed · SHA-256 verified</span></div>
<form id="umnReleaseForm" onsubmit="uploadUmnRelease(event)" enctype="multipart/form-data">
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px">
<label>Version<input name="version" placeholder="beta_v2.3" pattern="(alpha_|beta_)?v[0-9]+[.][0-9]+([.][0-9]+)?" required></label>
<label>Title<input name="title" maxlength="100" required></label>
<label style="grid-column:1/-1">Description<input name="description" maxlength="2000" required></label>
<label style="grid-column:1/-1">ZIP package<input name="package" type="file" accept=".zip,application/zip" required></label></div>
<input type="hidden" name="csrf" value="{{csrf}}"><div class="actions" style="margin-top:14px"><button type="submit">Validate, sign & publish</button></div></form>
<p class="muted">ZIP must contain .umn-update-package with UMN-V2-UPDATE and payload/ files. Admin signs the manifest after validation. Use v2.3 for stable, beta_v2.3 for beta, or alpha_v2.3 for alpha. Beta releases show an instability warning; Alpha releases show a critical instability warning. Versions older than the current release are rejected.</p></section>
<section class="panel" style="margin-top:16px"><div class="panelhead"><h2>Release history</h2><button class="ghost" onclick="loadUmnReleases()">Refresh</button></div><div id="umnReleaseList" class="empty">Loading releases…</div></section></section>

<section id="page-admin-mail" class="hidden">
<div class="pagehead"><div><div class="eyebrow">PRIVATE UMN CORRESPONDENCE</div><h1>Admin Mail</h1><p class="sub">Reserved administrator mailbox on the internal UMN mail domain.</p></div><span class="badge online">ADMIN ONLY</span></div>
<section class="panel"><div class="panelhead"><h2>Reserved mailbox</h2><span class="muted">Persistent Stalwart account · Bulwark Full primary</span></div>
<p><strong>Address:</strong> admin@admin.umn.internal</p>
<p><strong>Primary Webmail:</strong> https://mail.umn.internal</p>
<p><strong>Bulwark Admin Console:</strong> https://mail.umn.internal/admin</p>
<p class="muted">Bulwark Full is the primary webmail. Bulwark Lite remains installed but parked as a dormant fallback, with no active primary route. The Admin mailbox remains in Stalwart and is not reset.</p>
<div class="actions"><button onclick="loadAdminMailbox()">Provision / recover Admin mailbox credentials</button><button class="success" onclick="window.open('https://mail.umn.internal','_blank','noopener')">Open Bulwark Full ↗</button></div>
<div id="adminMailStatus" class="muted" style="margin-top:14px">Mailbox provisioning has not been requested in this session.</div>
<div id="adminMailCredentials" class="hidden" style="margin-top:14px"><label>Admin mailbox username<input id="adminMailAddress" readonly value="admin@admin.umn.internal"></label><label>Admin mailbox password<input id="adminMailPassword" type="password" readonly></label><div class="actions"><button class="ghost" onclick="toggleAdminMailPassword()">Show / hide password</button><button class="ghost" onclick="copyAdminMailPassword()">Copy password</button></div><label style="margin-top:12px">Bulwark Admin Console username<input readonly value="admin"></label><label>Bulwark Admin Console password<input id="bulwarkAdminPassword" type="password" readonly></label><div class="actions"><button class="ghost" onclick="toggleBulwarkAdminPassword()">Show / hide Bulwark password</button><button class="ghost" onclick="copyBulwarkAdminPassword()">Copy Bulwark password</button><a href="https://mail.umn.internal/admin" target="_blank" rel="noopener">Open Admin Console ↗</a></div></div>
</section>
<section class="panel" id="admin-mail-bulwark-updates" style="margin-top:16px">
 <div class="panelhead"><h2>Bulwark Full updates</h2><span class="muted">Automatic checks · manual update control</span></div>
 <p class="muted">Verificarea automată rulează la pornirea Admin Node și apoi la fiecare 12 ore cât timp este pornit. Actualizările sunt instalate numai când versiunea este compatibilă cu Stalwart; fiecare actualizare face backup și are rollback automat.</p>
 <div class="stats" style="grid-template-columns:repeat(auto-fit,minmax(140px,1fr))">
  <div class="stat"><div class="statlabel">Installed</div><div class="statvalue" id="bulwarkInstalledVersion">—</div></div>
  <div class="stat"><div class="statlabel">Latest upstream</div><div class="statvalue" id="bulwarkLatestVersion">—</div></div>
  <div class="stat"><div class="statlabel">Latest compatible</div><div class="statvalue" id="bulwarkCompatibleVersion">—</div></div>
  <div class="stat"><div class="statlabel">Stalwart</div><div class="statvalue" id="bulwarkStalwartVersion">—</div></div>
 </div>
 <p id="bulwarkUpdateStatus" class="muted" role="status" aria-live="polite">Apasă Check for updates pentru a verifica versiunea oficială.</p>
 <div class="actions"><button class="ghost" onclick="loadBulwarkUpdates()">Check for updates</button><button id="bulwarkUpdateNow" class="success" onclick="runBulwarkUpdate()" disabled>Update now</button></div>
</section>
<section id="admin-mail-newsletter">
<div class="pagehead"><div><div class="eyebrow">CONSENT-BASED MAILING</div><h2>Newsletter</h2><p class="sub">Trimite mesaje numai conturilor active care au ales explicit să se aboneze.</p></div><span class="badge online">OPT-IN ONLY</span></div>
<section class="panel">
 <div class="panelhead"><h2>Abonați activi</h2><button class="ghost" onclick="loadNewsletter()">Refresh</button></div>
 <div class="stats"><div class="stat"><div class="statlabel">Abonați confirmați</div><div class="statvalue" id="newsletterCount">—</div><div class="statfoot">Consimțământ explicit, păstrat în registrul UMN Mail</div></div></div>
 <div id="newsletterSubscribers" class="runnerlist" style="margin-top:14px"><div class="empty">Se încarcă abonații…</div></div>
</section>
<section class="panel" style="margin-top:16px">
 <div class="panelhead"><h2>Compune newsletter</h2><span class="muted">Expeditor: noreply-system@admin.umn.internal</span></div>
 <label for="newsletterSubject">Subiect</label><input id="newsletterSubject" maxlength="200" placeholder="Noutăți UMN — luna aceasta">
 <label for="newsletterText">Versiune text simplu (fallback)</label><textarea id="newsletterText" style="width:100%;min-height:120px;background:#0b1427;color:var(--text);border:1px solid #344968;border-radius:10px;padding:11px" placeholder="Scrie conținutul newsletterului…"></textarea>
 <label for="newsletterHtml">Conținut HTML complet</label><textarea id="newsletterHtml" style="width:100%;min-height:260px;background:#0b1427;color:var(--text);border:1px solid #344968;border-radius:10px;padding:11px;font-family:ui-monospace,monospace" placeholder="<!doctype html><html><body><h1>Bună!</h1><p>Noutăți UMN…</p></body></html>"></textarea>
 <div class="actions"><button class="ghost" onclick="previewNewsletter()">Previzualizează HTML</button><button onclick="sendNewsletter(this)">Trimite către abonați</button></div>
 <iframe id="newsletterPreview" title="Newsletter HTML preview" sandbox="" style="display:block;width:100%;height:330px;margin-top:14px;background:white;border:1px solid #344968;border-radius:12px"></iframe>
 <p id="newsletterStatus" class="muted" role="status" aria-live="polite"></p>
</section>
<section class="panel" style="margin-top:16px"><div class="panelhead"><h2>Istoric campanii</h2></div><div id="newsletterCampaigns" class="runnerlist"><div class="empty">Nicio campanie înregistrată.</div></div></section>
</section>
</section>

<section id="page-websites" class="hidden">
<div class="pagehead"><div><div class="eyebrow">UMN WEBSITE HOSTING</div><h1>Website license center</h1><p class="sub">Create and manage trial, full and custom licenses. Keys are delivered through UMN Mail.</p></div><button class="ghost" onclick="loadWebsiteLicenses()">↻ Refresh</button></div>
<div class="layout2">
<section class="panel"><div class="panelhead"><h2>Generate license</h2><span class="badge online">ADMIN ONLY</span></div>
<label>License type<select id="websiteLicenseKind"><option value="trial">Trial · 14 days · 30/50 features</option><option value="full">Full · all features</option><option value="custom">Custom · selected features</option></select></label>
<label>Recipient UMN Mail<input id="websiteLicenseRecipient" placeholder="user@mail.umn.internal"></label>
<label>Bind to instance (optional)<input id="websiteLicenseInstance" placeholder="umn-..."></label>
<label>Validity in days<input id="websiteLicenseDays" type="number" min="1" max="3650" value="365"></label>
<label>Maximum activations<input id="websiteLicenseActivations" type="number" min="1" max="100" value="1"></label>
<label>Custom features (one per line)<textarea id="websiteLicenseFeatures" rows="6" style="width:100%;background:#0b1427;color:var(--text);border:1px solid #344968;border-radius:10px;padding:11px" placeholder="custom_title&#10;theme&#10;minecraft_status&#10;visitor_start&#10;rate_limit"></textarea></label>
<button onclick="createWebsiteLicense()">Generate and email license</button><p id="websiteLicenseStatus" class="muted" role="status"></p></section>
<section class="panel"><div class="panelhead"><h2>Issued licenses</h2></div><div id="websiteLicenseList" class="runnerlist"><div class="empty">Loading…</div></div></section>
</div></section>
<section id="page-gpus" class="hidden">
<div class="pagehead"><div><div class="eyebrow">GPU INFERENCE WORKERS</div><h1>GPU Manager</h1><p class="sub">Associate Google Colab or Kaggle GPU runtimes, detect all visible NVIDIA devices (including Kaggle T4 x2), verify llama.cpp CUDA inference, and monitor model availability and worker health.</p></div><div class="actions"><button class="ghost" onclick="loadGpuManager()">↻ Refresh</button><button onclick="startGpuPairing()">＋ Connect New GPU</button><button class="ghost" onclick="stopGpuPairing()">Stop GPU sessions</button></div></div>
<div class="notice">🔒 Colab and Kaggle make outbound authenticated job-pull requests only. llama-server stays bound to 127.0.0.1 inside the notebook; no public inference server or remote shell is exposed. Only the verified Owner account can use this GPU.</div>
<div class="panel"><div class="panelhead"><h2>New GPU session</h2><span class="badge online">Colab · Kaggle</span></div>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px">
<label>Provider<select id="gpuProvider"><option value="colab">Google Colab</option><option value="kaggle">Kaggle · NVIDIA T4 x2</option></select></label>
<label>Environment<select id="gpuEnvironment"><option value="python3">Python 3</option><option value="r">R</option><option value="julia">Julia</option></select></label>
</div><p class="muted" style="font-size:12px">Choose provider and notebook language (Python, R or Julia), enable Internet and select a T4 GPU. Run the generated cell in that language. The cell starts the same private Python CUDA worker in the background. Pairing expires after 10 minutes.</p>
<div id="gpuPairingStatus" class="muted" role="status">No active pairing request.</div>
<style>@keyframes gpu-pair-spin{to{transform:rotate(360deg)}}</style>
<div id="gpuPairingWait" class="hidden" style="display:flex;align-items:center;gap:9px;margin-top:10px;color:#7fe4ff"><span aria-hidden="true" style="width:15px;height:15px;border:2px solid #35516e;border-top-color:#7fe4ff;border-radius:50%;animation:gpu-pair-spin .8s linear infinite"></span><strong>Waiting for pairing…</strong></div>
<div id="gpuCodeWrap" class="hidden" style="margin-top:14px"><div class="panelhead"><h3 style="margin:0">Provider-specific runtime cell</h3><div class="actions"><button class="ghost" onclick="copyGpuCode()">Copy code</button><a id="gpuProviderLink" href="https://colab.research.google.com" target="_blank" rel="noopener">Open notebook provider ↗</a></div></div>
<pre id="gpuPairCode" style="white-space:pre;overflow:auto;max-height:420px;padding:14px;background:#07101f;border:1px solid #263957;border-radius:12px;color:#b9f4d8;font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace"></pre>
<div class="actions" style="margin-top:10px"><button onclick="gpuCopiedAndWait()">I copied the code · Wait for pairing</button><button class="ghost" onclick="stopGpuPairing()">Cancel pairing</button></div></div></div>
<div class="panel" style="margin-top:16px"><div class="panelhead"><h2>Associated GPUs</h2><span id="gpuCount" class="badge">0 devices</span></div><div id="gpuDeviceList" class="runnerlist"><div class="empty">Loading GPU inventory…</div></div></div>
</section>
<section id="page-security" class="hidden">
<div class="pagehead"><div><div class="eyebrow">OWNER-APPROVED RECOVERY</div><h1>Security Center</h1><p class="sub">Identity violations block runner API access until the authenticated owner explicitly approves recovery.</p></div><span class="badge offline" id="securityBadge">CHECKING</span></div>
<section class="panel"><div class="panelhead"><h2>Security lock status</h2><button class="ghost" onclick="loadSecurityState()">Refresh</button></div><p id="securityStateText">Loading security state…</p><pre id="securityDetails" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:260px"></pre>
<label>Type APPROVE SECURITY RECOVERY to unlock<input id="securityConfirmation" maxlength="64" autocomplete="off"></label>
<button class="danger" onclick="approveSec<section id="page-critical-control" class="hidden">
<div class="pagehead"><div><div class="eyebrow">DASHBIRD · ROOT CONTROL PLANE</div><h1>Emergency Control</h1><p class="sub">Live inventory and lifecycle controls for UMN services, containers, Minecraft Hosting and Personal Runners.</p></div><div class="actions"><span id="criticalStatus" class="badge online">AUTHENTICATED · REFRESHING</span><button class="ghost" onclick="loadCriticalControl()">↻ Refresh</button></div></div>
<div class="notice">The Admin DASHBIRD process, Nginx HTTPS gateway, Tailscale access and private DNS are protected and remain online. All other discovered UMN application services can be controlled below. Offline public service hosts return a plain 503 SERVICE UNAVAILABLE response.</div>
<div class="stats">
<div class="stat"><div class="statlabel">SYSTEM SERVICES</div><div class="statvalue" id="criticalServiceCount">—</div><div class="statfoot">systemd application units</div></div>
<div class="stat"><div class="statlabel">CONTAINERS</div><div class="statvalue" id="criticalContainerCount">—</div><div class="statfoot">UMN-managed Docker containers</div></div>
<div class="stat"><div class="statlabel">MINECRAFT HOSTING</div><div class="statvalue" id="criticalMinecraftCount">—</div><div class="statfoot">Registered eligible instances</div></div>
<div class="stat"><div class="statlabel">PERSONAL RUNNERS</div><div class="statvalue" id="criticalRunnerCount">—</div><div class="statfoot">Verified Tailscale runner devices</div></div>
</div>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Admin Node · host telemetry</h2><span class="muted">Live hardware and OS state</span></div><div id="criticalHost" class="stats"><div class="empty">Loading host telemetry…</div></div></section>
<section class="panel" style="margin-top:18px"><div class="panelhead"><div><h2>Global lifecycle</h2><p class="muted">Full Stop saves a recovery snapshot. Full Start restores only what was running before that stop.</p></div><span id="criticalJobBadge" class="badge">IDLE</span></div>
<div class="actions"><button id="criticalStopServices" class="danger" onclick="runCriticalStopServices()">STOP SERVICES</button><button id="criticalStartServices" onclick="runCriticalStartServices()">START SERVICES</button><button id="criticalFullStop" class="danger" onclick="runCriticalFullStop()">⏻ FULL STOP · ALL APPLICATIONS</button><button id="criticalFullStart" onclick="runCriticalFullStart()">▶ FULL START · RESTORE SNAPSHOT</button></div>
<div style="margin-top:20px"><div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap"><strong id="criticalJobMessage">No emergency operation is running.</strong><span id="criticalJobPercent" class="muted">0%</span></div><div style="height:12px;border-radius:99px;background:#263957;overflow:hidden;margin-top:10px"><div id="criticalJobFill" style="height:100%;width:0%;background:linear-gradient(90deg,#4de1d2,#6c8cff);transition:width .25s ease"></div></div><div id="criticalJobSteps" class="activity" style="margin-top:14px;max-height:280px;overflow:auto"><div class="empty">Progress events will appear here in real time.</div></div></div>
</section>
<div class="layout2" style="margin-top:18px"><section class="panel"><div class="panelhead"><h2>systemd services</h2><span class="muted">Per-service controls</span></div><div id="criticalServices" class="runnerlist"><div class="empty">Loading service inventory…</div></div></section>
<section class="panel"><div class="panelhead"><h2>Docker containers</h2><span class="muted">Per-container controls</span></div><div id="criticalContainers" class="runnerlist"><div class="empty">Loading container inventory…</div></div></section></div>
<div class="layout2" style="margin-top:18px"><section class="panel"><div class="panelhead"><h2>Minecraft Hosting fleet</h2><span class="muted">GitHub Actions lifecycle</span></div><div id="criticalMinecraft" class="runnerlist"><div class="empty">Loading Minecraft inventory…</div></div></section>
<section class="panel"><div class="panelhead"><h2>Personal Runners</h2><div class="actions"><span class="muted">Tailscale + workflow lifecycle</span><button onclick="runCriticalStartPersonalRunner()">START PERSONAL RUNNER</button></div></div><div id="criticalRunners" class="runnerlist"><div class="empty">Loading Personal Runner inventory…</div></div></section></div>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Protected control-plane components</h2><span class="badge online">PRESERVED</span></div><div id="criticalProtected" class="runnerinfo"></div></section>
</section>
urityRecovery()">Approve security recovery</button>
<p class="muted">Only use this after verifying the repository, workflow ref, commit and owner identity shown above.</p></section></section>
<section id="page-critical-unavailable" class="hidden" style="min-height:60vh;display:grid;place-items:center"><div class="panel" style="width:min(620px,100%);text-align:left"><div class="eyebrow">DASHBIRD · FULL STOP MODE</div><h1 style="font:700 28px ui-monospace,monospace;color:#ff6b83">503 SERVICE UNAVAILABLE</h1><p class="muted">All standard DASHBIRD tabs are temporarily unavailable while the UMN application fleet is stopped. Emergency Control remains active.</p><button onclick="openCriticalControlGate()">RETURN TO EMERGENCY CONTROL →</button></div></section>
<section id="page-settings" class="hidden">
<div class=<div id="criticalAuthModal" class="hidden" role="dialog" aria-modal="true" aria-labelledby="criticalAuthTitle" style="position:fixed;inset:0;z-index:12000;background:rgba(2,7,18,.88);backdrop-filter:blur(12px);display:flex;align-items:center;justify-content:center;padding:20px">
 <div style="width:min(440px,100%);padding:30px;border:1px solid #49617f;border-radius:22px;background:linear-gradient(145deg,#182641,#0b1425);box-shadow:0 28px 100px #000b">
  <div style="font-size:11px;letter-spacing:.18em;color:#7fe8d8;font-weight:900">DASHBIRD · PRIVILEGED ACCESS</div><h2 id="criticalAuthTitle" style="margin:12px 0 8px">Confirmă-ți identitatea</h2><p class="muted">Introdu parola Admin DASHBIRD generată pentru sesiunea curentă. Parola de recovery nu este acceptată.</p>
  <form onsubmit="confirmCriticalControl();return false"><label for="criticalAdminPassword">Admin DASHBIRD password</label><input id="criticalAdminPassword" type="password" autocomplete="current-password" required maxlength="256" style="width:100%;margin:8px 0 12px"><p id="criticalAuthError" class="error" role="alert" style="min-height:20px"></p><div class="actions"><button type="submit">VERIFY IDENTITY →</button><button type="button" class="ghost" onclick="closeCriticalControlGate()">Cancel</button></div></form>
 </div>
</div>
"pagehead"><div><div class="eyebrow">CONTROL PLANE</div><h1>System status</h1><p class="sub">Central registry and Admin node information.</p></div><button class="ghost" onclick="load(true)">↻ Refresh</button></div>
<div class="layout2"><section class="panel"><div class="panelhead"><h2>Registry health</h2><span class="badge online" id="healthBadge">CONNECTED</span></div><div class="runnerinfo"><span>Last registry update</span><b id="systemUpdated">—</b><span>Registered runners</span><b id="systemTotal">—</b><span>Registration epoch</span><b id="systemEpoch">—</b><span>Refresh interval</span><b>1 second</b></div></section>
<section class="panel"><div class="panelhead"><h2>Master controls</h2></div><p class="muted">Reset is intentionally separated from routine runner actions and requires an exact confirmation phrase.</p><button class="danger" onclick="resetAllRunners()">Reset all runner state</button><button class="danger" onclick="nuclearPurge()">NUCLEAR PURGE · ERASE ADMIN + VAULT HISTORY</button></section></div>
</section>
<section id="page-cloud" class="hidden">
<div class="pagehead"><div><div class="eyebrow">UMN CLOUD OPERATIONS</div><h1>Cloud Manager</h1><p class="sub">Accounts, private file spaces, quotas, sharing and storage activity.</p></div><div class="actions"><button class="ghost" onclick="loadCloudManager()">↻ Refresh</button><a class="btn" href="https://cloud.umn.internal" target="_blank" rel="noopener">Open UMN Cloud →</a></div></div>
<div class="stats">
<div class="stat"><div class="statlabel">CLOUD ACCOUNTS</div><div class="statvalue" id="cloudUsers">—</div><div class="statfoot">Registered UMN Cloud users</div></div>
<div class="stat"><div class="statlabel">TOTAL STORAGE USED</div><div class="statvalue" id="cloudUsed">—</div><div class="statfoot">Across all private spaces</div></div>
<div class="stat"><div class="statlabel">ALLOCATED QUOTA</div><div class="statvalue" id="cloudQuota">—</div><div class="statfoot">Combined user quota</div></div>
<div class="stat"><div class="statlabel">ACTIVE SHARE LINKS</div><div class="statvalue" id="cloudShares">—</div><div class="statfoot">Revocable user-generated links</div></div>
</div>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Accounts and private spaces</h2><span class="muted" id="cloudStatus">Loading…</span></div>
<div class="toolbar"><input id="cloudSearch" placeholder="Search username or UMN email…" oninput="renderCloudUsers()"><select id="cloudFilter" onchange="renderCloudUsers()"><option value="all">All accounts</option><option value="active">Active</option><option value="suspended">Suspended</option></select></div>
<div id="cloudUserList" class="runnerlist"><div class="empty">Loading Cloud accounts…</div></div></section>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Global file inventory</h2><span class="muted">Metadata only · file contents remain encrypted</span></div><div id="cloudFiles" class="runnerlist"><div class="empty">No files loaded.</div></div></section>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Share links</h2><span class="muted">Revoke links or disable sharing per account</span></div><div id="cloudShareList" class="runnerlist"><div class="empty">No share links loaded.</div></div></section>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>File version history</h2><span class="muted">Inspect or restore a previous encrypted version</span></div><div id="cloudFileHistory" class="runnerlist"><div class="empty">Choose History on a file to inspect its versions.</div></div></section>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Global recycle bin</h2><span class="muted">Restore files removed by users or Admin</span></div><div id="cloudTrash" class="runnerlist"><div class="empty">Recycle bin is empty.</div></div></section>
<section class="panel" style="margin-top:18px"><div class="panelhead"><h2>Recent Cloud activity</h2></div><div id="cloudAudit" class="activity"><div class="empty">No activity loaded.</div></div></section>
</section>
</main><footer>DASHBIRD · UMN PRIVATE ADMIN · LIVE REGISTRY POLLING</footer></div></div><div id="toast" class="toast hidden"></div>

<div id="dashbirdUpdateOverlay" class="hidden" role="status" aria-live="polite" style="position:fixed;inset:0;z-index:10000;background:rgba(3,8,20,.97);display:flex;align-items:center;justify-content:center;padding:24px">
 <div style="width:min(560px,100%);text-align:center;border:1px solid #3b5275;border-radius:24px;padding:34px;background:linear-gradient(145deg,#172641,#0c1425);box-shadow:0 30px 100px #000b">
  <div style="width:112px;height:112px;margin:0 auto 22px;border-radius:50%;border:8px solid #263957;border-top-color:#4de1d2;animation:dashbirdSpin 1s linear infinite"></div>
  <div id="dashbirdUpdateOverlayTitle" style="font-size:20px;font-weight:950;letter-spacing:.14em;color:#7fe8d8">UPDATING…</div>
  <div id="dashbirdUpdateOverlayMessage" style="margin:12px 0 20px;color:#a9bddb">Preparing verified update…</div>
  <div style="height:12px;border-radius:99px;background:#263957;overflow:hidden"><div id="dashbirdUpdateOverlayFill" style="height:100%;width:0%;background:linear-gradient(90deg,#4de1d2,#6c8cff);transition:width .35s ease"></div></div>
  <div style="display:flex;justify-content:space-between;margin-top:9px;font-size:12px;color:#a9bddb"><span id="dashbirdUpdateOverlayStage">Starting</span><strong id="dashbirdUpdateOverlayPercent">0%</strong></div>
  <div id="dashbirdUpdateOverlayDone" class="hidden" style="margin-top:20px"><button class="success" onclick="dismissDashbirdUpdateOverlay()">Continue to DASHBIRD</button></div>
 </div>
</div>
<div id="dashbirdUpdateWarning" class="hidden" role="dialog" aria-modal="true" aria-labelledby="dashbirdUpdateWarningTitle" style="position:fixed;inset:0;z-index:10001;background:#020617dd;display:grid;place-items:center;padding:20px">
 <div style="width:min(560px,100%);border:2px solid #ff526d;border-radius:20px;padding:24px;background:linear-gradient(145deg,#3b1725,#1c1425);box-shadow:0 25px 90px #000c">
  <div style="font-size:11px;font-weight:950;letter-spacing:.2em;color:#ff879a">DASHBIRD SYSTEM WARNING</div>
  <h2 id="dashbirdUpdateWarningTitle" style="color:#fff;margin:9px 0">CONFIRM UPDATE</h2>
  <p id="dashbirdUpdateWarningText" style="color:#ffd2da;line-height:1.6">This operation will modify DASHBIRD.</p>
  <div class="actions" style="margin-top:20px"><button class="danger" id="dashbirdUpdateWarningAccept" onclick="acceptDashbirdUpdateWarning()">I UNDERSTAND · CONTINUE</button><button class="ghost" onclick="closeDashbirdUpdateWarning()">Cancel</button></div>
 </div>
</div>
<style>@keyframes dashbirdSpin{to{transform:rotate(360deg)}}#dashbirdUpdateOverlay:not(.hidden){display:flex!important}#dashbirdUpdateWarning:not(.hidden){display:grid!important}</style>

<div id="resetProgress" class="reset-progress hidden" role="status" aria-live="polite">
 <div class="reset-progress-title"><span>MASTER RESET · CENTRAL REGISTRY</span><span id="resetProgressPercent" class="reset-progress-percent">0%</span></div>
 <div id="resetProgressMessage" class="reset-progress-message">Preparing reset…</div>
 <div class="reset-progress-track"><div id="resetProgressFill" class="reset-progress-fill"></div></div>
</div>
<script>
const csrf={{csrf_json}};
window.addEventListener('load',restoreDashbirdUpdateState);
window.addEventListener('load',async()=>{try{const r=await fetch('/dashboard/critical-control/lockdown-status',{cache:'no-store'});if(r.ok){const d=await r.json();criticalFullStopMode=!!d.full_stop_active;if(criticalFullStopMode)showPage('critical-unavailable');}}catch(e){}});
let snapshot={instances:[],commands:[],updated_at:null,total:0,online:0,registration_epoch:1};let currentPage='overview';let refreshHandle=null;let refreshInFlight=false;let liveLogCache={};let sshSessions={};let sshSessionId=null;let sshPollHandle=null;let sshPollBusy=false;

let dashbirdUpdatePoll=null;
let dashbirdUpdatePending=null;
let dashbirdUpdateActiveJob=null;
function closeDashbirdUpdateWarning(){document.getElementById('dashbirdUpdateWarning').classList.add('hidden');dashbirdUpdatePending=null;}
function showDashbirdUpdateWarning(action,jobId,version,title){
 dashbirdUpdatePending={action,jobId,version};
 const downgrade=action==='downgrade';
 document.getElementById('dashbirdUpdateWarningTitle').textContent=downgrade?'CRITICAL · DOWNGRADE DASHBIRD':'WARNING · UPDATE DASHBIRD';
 document.getElementById('dashbirdUpdateWarningText').textContent=downgrade
  ?'You are about to restore DASHBIRD to the exact files saved before '+version+'. Current versions of the affected files will be replaced, and affected services will restart. Do not close the workflow while this operation is running.'
  :'You are about to install '+version+' · '+title+'. The update will replace the listed files, create a permanent rollback backup in Admin/main, and restart only the affected services. The DASHBIRD page will be covered by a progress screen for the entire operation.';
 document.getElementById('dashbirdUpdateWarning').classList.remove('hidden');
}
async function acceptDashbirdUpdateWarning(){
 const pending=dashbirdUpdatePending;if(!pending)return;
 closeDashbirdUpdateWarning();
 showDashbirdUpdateOverlay(pending.action,1,'Owner approval received. Starting transaction…');
 try{
  const path=pending.action==='downgrade'?'/dashboard/update-center/downgrade':'/dashboard/update-center/'+encodeURIComponent(pending.jobId)+'/apply';
  const data=await api(path,pending.action==='downgrade'?{version:pending.version}:{});
  dashbirdUpdateActiveJob=data.job;updateDashbirdOverlay(data.job);
  startDashbirdUpdatePolling();
 }catch(e){hideDashbirdUpdateOverlay();toast(e.message,true);loadDashbirdUpdateCenter();}
}
function showDashbirdUpdateOverlay(action,progress,message){
 const overlay=document.getElementById('dashbirdUpdateOverlay');
 document.getElementById('dashbirdUpdateOverlayTitle').textContent=action==='downgrade'?'DOWNGRADING…':'UPDATING…';
 document.getElementById('dashbirdUpdateOverlayMessage').textContent=message||'Preparing verified update…';
 document.getElementById('dashbirdUpdateOverlayFill').style.width=Math.max(0,Math.min(100,Number(progress)||0))+'%';
 document.getElementById('dashbirdUpdateOverlayPercent').textContent=Math.max(0,Math.min(100,Number(progress)||0))+'%';
 document.getElementById('dashbirdUpdateOverlayDone').classList.add('hidden');
 overlay.classList.remove('hidden');
}
function updateDashbirdOverlay(job){
 if(!job)return;
 dashbirdUpdateActiveJob=job;
 const action=job.action||'apply';
 showDashbirdUpdateOverlay(action,job.progress||0,job.message||'Working…');
 document.getElementById('dashbirdUpdateOverlayStage').textContent=job.state||'working';
 if(job.state==='completed'){
  document.getElementById('dashbirdUpdateOverlayTitle').textContent=action==='downgrade'?'DOWNGRADE COMPLETE':'UPDATE COMPLETE';
  document.getElementById('dashbirdUpdateOverlayMessage').textContent=job.message||'DASHBIRD is ready.';
  document.getElementById('dashbirdUpdateOverlayDone').classList.remove('hidden');
  if(dashbirdUpdatePoll){clearInterval(dashbirdUpdatePoll);dashbirdUpdatePoll=null;}
  loadDashbirdUpdateCenter();
 }else if(job.state==='failed'){
  document.getElementById('dashbirdUpdateOverlayTitle').textContent='OPERATION FAILED';
  document.getElementById('dashbirdUpdateOverlayMessage').textContent=job.message||'The operation failed.';
  document.getElementById('dashbirdUpdateOverlayDone').classList.remove('hidden');
  document.getElementById('dashbirdUpdateOverlayDone').querySelector('button').textContent='Close';
  if(dashbirdUpdatePoll){clearInterval(dashbirdUpdatePoll);dashbirdUpdatePoll=null;}
 }
}
function hideDashbirdUpdateOverlay(){document.getElementById('dashbirdUpdateOverlay').classList.add('hidden');}
function dismissDashbirdUpdateOverlay(){hideDashbirdUpdateOverlay();loadDashbirdUpdateCenter();}
function startDashbirdUpdatePolling(){
 if(dashbirdUpdatePoll)clearInterval(dashbirdUpdatePoll);
 dashbirdUpdatePoll=setInterval(async()=>{
  try{const data=await readApi(await fetch('/dashboard/update-center/status',{cache:'no-store'}));updateDashbirdOverlay(data.job);if(currentPage==='update-center')renderDashbirdUpdateHistory(data);}
  catch(e){document.getElementById('dashbirdUpdateOverlayMessage').textContent='Reconnecting to DASHBIRD after service restart…';}
 },1000);
}
async function restoreDashbirdUpdateState(){
 try{
  const data=await readApi(await fetch('/dashboard/update-center/status',{cache:'no-store'}));
  const job=data.job||{};
  if(['queued','applying','downgrading','restarting'].includes(job.state)){
   showDashbirdUpdateOverlay(job.action||'apply',job.progress||0,job.message||'Resuming update…');
   updateDashbirdOverlay(job);startDashbirdUpdatePolling();
  }
 }catch(e){}
}
async function uploadDashbirdPackage(event){
 event.preventDefault();
 const file=document.getElementById('dashbirdUpdateZip').files[0];
 if(!file){toast('Choose an update ZIP first.',true);return;}
 const button=document.getElementById('dashbirdUpdateUploadButton');
 button.disabled=true;button.textContent='Validating ZIP…';
 try{
  const form=new FormData();form.append('package',file);
  const response=await fetch('/dashboard/update-center/upload',{method:'POST',headers:{'X-CSRF-Token':csrf},body:form});
  const data=await readApi(response);
  dashbirdUpdateActiveJob=data.job;renderDashbirdUpdatePreview(data.job);
  toast('ZIP validated successfully. Review its contents before installing.');
 }catch(e){toast(e.message,true);}
 finally{button.disabled=false;button.textContent='Validate update ZIP';}
}
function renderDashbirdUpdatePreview(job){
 const root=document.getElementById('dashbirdUpdatePreview');root.replaceChildren();root.classList.remove('hidden');
 const panel=node('div','runner');
 panel.append(node('h3','runnername',job.version+' · '+job.title));
 panel.append(node('p','muted',job.summary||''));
 const improvements=node('ul','');(job.improvements||[]).forEach(x=>improvements.append(node('li','',x)));panel.append(improvements);
 panel.append(node('strong','', 'Files to replace'));
 const files=node('div','muted');Object.keys(job.files||{}).forEach(path=>files.append(node('div','',path+' · SHA-256 '+job.files[path].sha256)));panel.append(files);
 panel.append(node('strong','', 'Services to restart'));
 panel.append(node('div','muted',(job.restart_services||[]).join(', ')||'No service restart required'));
 const button=node('button','success','INSTALL UPDATE');button.onclick=()=>showDashbirdUpdateWarning('apply',job.job_id,job.version,job.title);panel.append(button);
 root.append(panel);
}
async function loadDashbirdUpdateCenter(){
 const history=document.getElementById('dashbirdUpdateHistory');if(!history)return;
 try{const data=await readApi(await fetch('/dashboard/update-center/status',{cache:'no-store'}));
  document.getElementById('dashbirdUpdateCurrent').textContent=data.current_version||'base';
  document.getElementById('dashbirdUpdateVersionBadge').textContent='CURRENT · '+(data.current_version||'base');
  const active=(data.updates||[]).filter(x=>x.active);
  document.getElementById('dashbirdUpdateCount').textContent=String(active.length);
  document.getElementById('dashbirdUpdateBackups').textContent=String((data.updates||[]).filter(x=>x.backup).length);
  renderDashbirdUpdateHistory(data);
 }catch(e){history.textContent='Unable to load update history: '+e.message;}
}
function renderDashbirdUpdateHistory(data){
 const root=document.getElementById('dashbirdUpdateHistory');if(!root)return;
 root.replaceChildren();
 const releases=data.updates||[];
 if(!releases.length){root.append(node('div','empty','No DASHBIRD updates have been installed yet.'));return;}
 releases.slice().reverse().forEach(item=>{
  const card=node('div','runner');const head=node('div','runnerhead');
  const left=node('div','');left.append(node('div','runnername',item.version+' · '+item.title));
  left.append(node('div','muted',(item.active?'ACTIVE':'DOWNGRADED')+' · '+(item.installed_at||'')+' · '+((item.files&&Object.keys(item.files).length)||0)+' file(s)'));
  head.append(left);head.append(node('span','badge '+(item.active?'online':'offline'),item.active?'INSTALLED':'RESTORED'));card.append(head);
  card.append(node('p','muted',item.summary||''));
  const details=node('div','muted');(item.improvements||[]).forEach(x=>details.append(node('div','', '• '+x)));card.append(details);
  const fileList=node('div','muted');fileList.append(node('strong','', 'Changed files:'));
  Object.entries(item.files||{}).forEach(([path,meta])=>fileList.append(node('div','',path+' · '+String(meta.sha256||'').slice(0,16)+'…')));
  card.append(fileList);
  card.append(node('div','muted','Services: '+((item.restart_services||[]).join(', ')||'none')));
  if(item.active){const b=node('button','danger','DOWNGRADE TO PREVIOUS VERSION');b.onclick=()=>showDashbirdUpdateWarning('downgrade','',item.version,item.title);card.append(b);}
  root.append(card);
 });
}

function showPage(name){
 if(criticalFullStopMode&&name!=="critical-control"&&name!=="critical-unavailable")name="critical-unavailable";
 currentPage=name;
 document.querySelectorAll('[id^="page-"]').forEach(x=>x.classList.toggle('hidden',x.id!=='page-'+name));
 document.querySelectorAll('.nav button').forEach(x=>x.classList.toggle('active',x.dataset.page===name));
 document.getElementById('crumbPage').textContent=name.toUpperCase();
 if(name==='management')renderManagement();
 if(name==='ssh')renderSshManagement();
 if(name==='activity')renderActivity();
 if(name==='certificates')loadCertificates();
 if(name==='updates')loadUmnReleases();
 if(name==='update-center')loadDashbirdUpdateCenter();
 if(name==='admin-mail'){loadAdminMailbox();loadNewsletter();loadBulwarkUpdates();}
 if(name==='security')loadSecurityState();
 if(name==='websites')loadWebsiteLicenses();
 if(name==='cloud')loadCloudManager();
 if(name==='gpus'){loadGpuManager();if(!gpuRefreshTimer)gpuRefreshTimer=setInterval(()=>{if(currentPage==='gpus'&&!gpuWaitingForPair)loadGpuManager();},2000);}
 if(name==='critical-control'){
  loadCriticalControl();
  if(!criticalControlTimer)criticalControlTimer=setInterval(()=>{if(currentPage==='critical-control')loadCriticalControl();},3000);
 }else if(criticalControlTimer){clearInterval(criticalControlTimer);criticalControlTimer=null;}
}

let criticalControlTimer=null;let criticalFullStopMode=false;
function openCriticalControlGate(){
 const modal=document.getElementById('criticalAuthModal');
 document.getElementById('criticalAuthError').textContent='';
 document.getElementById('criticalAdminPassword').value='';
 modal.classList.remove('hidden');
 setTimeout(()=>document.getElementById('criticalAdminPassword').focus(),40);
}
function closeCriticalControlGate(){document.getElementById('criticalAuthModal').classList.add('hidden');}
async function confirmCriticalControl(){
 const input=document.getElementById('criticalAdminPassword');
 const error=document.getElementById('criticalAuthError');
 const password=input.value||'';
 if(!password){error.textContent='Introdu parola Admin DASHBIRD.';return;}
 const processing=window.open('about:blank','_blank');
 if(!processing){error.textContent='Permite deschiderea filelor noi pentru a continua autentificarea.';return;}
 const started=Date.now();
 try{
  processing.document.open();
  processing.document.write('<!doctype html><html><head><meta charset="utf-8"></head><body style="margin:8px;background:#fff;color:#000;font:16px Arial,sans-serif">Processing authentication...</body></html>');
  processing.document.close();
 }catch(e){try{processing.close();}catch(x){}error.textContent='Pagina de autentificare nu a putut fi pregătită.';return;}
 let failure='';
 try{await api('/dashboard/critical-control/reauth',{password});}
 catch(e){failure=e.message||'Authentication failed.';}
 await new Promise(resolve=>setTimeout(resolve,Math.max(0,3000-(Date.now()-started))));
 try{processing.close();}catch(e){}
 input.value='';
 if(failure){error.textContent=failure;input.focus();return;}
 closeCriticalControlGate();
 showPage('critical-control');
 await loadCriticalControl();
}
function criticalDuration(seconds){
 let value=Math.max(0,Number(seconds||0));const days=Math.floor(value/86400);value%=86400;const hours=Math.floor(value/3600);value%=3600;const minutes=Math.floor(value/60);
 return (days?days+'d ':'')+(hours?hours+'h ':'')+minutes+'m';
}
function criticalBytes(n){
 const v=Number(n||0);if(v<1024)return v+' B';const u=['KB','MB','GB','TB'];let x=v/1024,i=0;while(x>=1024&&i<u.length-1){x/=1024;i++;}return x.toFixed(1)+' '+u[i];
}
function criticalRow(root,title,details,state,action,handler,disabled=false){
 const row=node('div','activityrow');row.style.cssText='display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;padding:12px 0;border-bottom:1px solid var(--line)';
 const left=node('div','');left.style.minWidth='0';left.append(node('strong','',title));left.append(node('div','muted',details||''));left.append(node('span','badge '+(state==='ONLINE'?'online':'offline'),state));
 const button=node('button',action==='STOP'?'danger':'',action);button.onclick=handler;button.disabled=!!disabled;row.append(left,button);root.append(row);
}
async function loadCriticalControl(){
 try{
  const d=await readApi(await fetch('/dashboard/critical-control/state',{cache:'no-store'}));
  const services=d.services||[],containers=d.containers||[],minecraft=d.minecraft_instances||[],runners=d.personal_runners||[],runnerWorkflows=d.personal_runner_workflows||[];
  criticalFullStopMode=!!d.full_stop_active;
  document.getElementById('criticalStatus').textContent=criticalFullStopMode?'● FULL STOP MODE · CONTROL ONLY':'● LIVE · '+new Date().toLocaleTimeString();
  document.getElementById('criticalServiceCount').textContent=services.length;
  document.getElementById('criticalContainerCount').textContent=containers.length;
  document.getElementById('criticalMinecraftCount').textContent=minecraft.length;
  document.getElementById('criticalRunnerCount').textContent=runnerWorkflows.filter(x=>!(d.offline_targets||[]).includes('runner:'+x.run_id)).length||runners.filter(x=>x.online).length;
  const host=d.host||{},hostRoot=document.getElementById('criticalHost');hostRoot.replaceChildren();
  const ramPercent=host.memory_total_bytes?Math.round(host.memory_used_bytes*100/host.memory_total_bytes):0;
  const disk=host.disk||{},diskPercent=disk.total_bytes?Math.round(disk.used_bytes*100/disk.total_bytes):0;
  const hostMetrics=[['HOST',host.hostname||'Admin Node'],['KERNEL',host.kernel||'—'],['CPU CORES',host.cpu_count||0],['LOAD AVG',(host.load_average||[]).join(' · ')||'—'],['RAM',criticalBytes(host.memory_used_bytes||0)+' / '+criticalBytes(host.memory_total_bytes||0)+' · '+ramPercent+'%'],['DISK',criticalBytes(disk.used_bytes||0)+' / '+criticalBytes(disk.total_bytes||0)+' · '+diskPercent+'%'],['FREE RAM',criticalBytes(host.memory_available_bytes||0)],['UPTIME',criticalDuration(host.uptime_seconds||0)]];
  hostMetrics.forEach(([label,value])=>{const box=node('div','stat');box.append(node('div','statlabel',label),node('div','statvalue',String(value)));hostRoot.append(box);});
  const serviceRoot=document.getElementById('criticalServices');serviceRoot.replaceChildren();
  services.forEach(x=>{
   const stopped=(d.offline_targets||[]).includes(x.id)||x.state!=='ACTIVE';
   const cpuSeconds=(Number(x.cpu_time_ns||0)/1000000000).toFixed(2);
   const details=(x.description||x.name)+' · PID '+(x.pid||0)+' · RAM '+criticalBytes(x.memory_bytes||0)+' · CPU '+cpuSeconds+'s · restarts '+(x.restarts||0)+' · tasks '+(x.tasks_current||'—')+'/'+(x.tasks_max||'—')+' · '+(x.enabled||'unknown')+' · '+(x.result||x.substate||'')+' · '+(x.started_at||'not started')+' · '+(x.fragment_path||'');
   criticalRow(serviceRoot,x.name,details,stopped?'OFFLINE':'ONLINE',stopped?'START':'STOP',()=>criticalServiceAction('service',x.name,stopped?'start':'stop'));
  });
  if(!services.length)serviceRoot.append(node('div','empty','No eligible systemd services were found.'));
  const containerRoot=document.getElementById('criticalContainers');containerRoot.replaceChildren();
  containers.forEach(x=>{
   const stopped=(d.offline_targets||[]).includes(x.id)||x.state!=='RUNNING';
   const containerDetails=(x.image||'Docker container')+' · '+(x.status||'')+' · ID '+(x.container_id||'—')+' · ports '+(x.ports||'none')+' · health '+(x.health||'unknown')+' · restart '+(x.restart_policy||'unknown')+' · IP '+(x.network_ip||'—')+' · networks '+((x.networks||[]).join(', ')||'—')+' · mounts '+JSON.stringify(x.mounts||[]);
   criticalRow(containerRoot,x.name,containerDetails,stopped?'OFFLINE':'ONLINE',stopped?'START':'STOP',()=>criticalServiceAction('container',x.name,stopped?'start':'stop'));
  });
  if(!containers.length)containerRoot.append(node('div','empty','No eligible containers were found.'));
  const minecraftRoot=document.getElementById('criticalMinecraft');minecraftRoot.replaceChildren();
  minecraft.forEach(x=>criticalRow(minecraftRoot,x.id,x.repository+' · run '+(x.run_id||'—')+' · '+(x.status||'unknown'),x.online?'ONLINE':'OFFLINE',x.online?'STOP':'START',()=>criticalMinecraftAction(x.id,x.online?'stop':'start')));
  if(!minecraft.length)minecraftRoot.append(node('div','empty','No eligible Minecraft Hosting instances.'));
  const runnerRoot=document.getElementById('criticalRunners');runnerRoot.replaceChildren();
  const peerRunIds=new Set(runners.map(x=>String(x.run_id)));
  runners.forEach(x=>criticalRow(runnerRoot,x.hostname,x.ip+' · workflow '+x.run_id+' · '+(x.last_seen||'unknown'),x.online?'ONLINE':'OFFLINE',x.online?'STOP':'START',()=>criticalRunnerAction(x.run_id,x.online?'stop':'start')));
  runnerWorkflows.filter(x=>!peerRunIds.has(String(x.run_id))).forEach(x=>{const stopped=(d.offline_targets||[]).includes('runner:'+x.run_id);criticalRow(runnerRoot,'RUNNER WORKFLOW · '+x.run_id,'GitHub Actions · '+(x.status||'active')+' · '+(x.created_at||''),stopped?'STOPPING':'STARTING',stopped?'WAIT':'STOP',()=>{if(!stopped)criticalRunnerAction(x.run_id,'stop');},stopped);});
  if(d.runner_error)runnerRoot.append(node('div','muted','Tailscale inventory: '+d.runner_error));
  if(d.runner_workflow_error)runnerRoot.append(node('div','muted','GitHub Actions inventory: '+d.runner_workflow_error));
  if(!runners.length&&!runnerWorkflows.length&&!d.runner_error&&!d.runner_workflow_error)runnerRoot.append(node('div','empty','No Personal Runner devices or active workflows were found.'));
  const protectedRoot=document.getElementById('criticalProtected');protectedRoot.replaceChildren();
  Object.entries(d.protected||{}).forEach(([k,v])=>protectedRoot.append(node('span','',k.replaceAll('_',' ').toUpperCase()),node('b','',v)));
  const job=d.job||{};document.getElementById('criticalJobBadge').textContent=(job.state||'idle').replaceAll('_',' ').toUpperCase();
  document.getElementById('criticalJobMessage').textContent=job.message||'No emergency operation is running.';
  document.getElementById('criticalJobPercent').textContent=(job.progress||0)+'%';
  document.getElementById('criticalJobFill').style.width=(job.progress||0)+'%';
  const steps=document.getElementById('criticalJobSteps');steps.replaceChildren();
  (job.steps||[]).slice().reverse().forEach(x=>{const row=node('div','activityrow');row.append(node('strong',x.ok?'':'error',x.ok?'✓':'✕'),node('span','',x.message),node('small','muted',new Date((x.at||0)*1000).toLocaleTimeString()));steps.append(row);});
  if(!(job.steps||[]).length)steps.append(node('div','empty','Progress events will appear here in real time.'));
  const running=job.state==='running';
  document.getElementById('criticalStopServices').disabled=running||!d.can_stop_services||!!d.full_stop_active;
  document.getElementById('criticalStartServices').disabled=running||!d.can_start_services||!!d.full_stop_active;
  document.getElementById('criticalFullStop').disabled=running||!!d.can_full_start;
  document.getElementById('criticalFullStart').disabled=running||!d.can_full_start;
 }catch(e){
  document.getElementById('criticalStatus').textContent='● INVENTORY ERROR';
  document.getElementById('criticalServices').replaceChildren(node('div','error',e.message));
 }
}
async function criticalServiceAction(type,name,action){
 if(!confirm((action==='stop'?'Stop ':'Start ')+name+'?'))return;
 try{await api('/dashboard/critical-control/service',{type,name,action});toast(name+' '+(action==='stop'?'is OFFLINE':'is ONLINE')+'.');await loadCriticalControl();}
 catch(e){toast(e.message,true);await loadCriticalControl();}
}
async function criticalMinecraftAction(instance_id,action){
 if(!confirm((action==='stop'?'Stop Minecraft Hosting instance ':'Start Minecraft Hosting instance ')+instance_id+'?'))return;
 try{await api('/dashboard/critical-control/minecraft',{instance_id,action});toast('Minecraft Hosting '+instance_id+' · '+action.toUpperCase()+' requested.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}
async function runCriticalStartPersonalRunner(){
 try{await api('/dashboard/critical-control/runner',{action:'start'});toast('Personal Runner start dispatched.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}
async function criticalRunnerAction(run_id,action){
 if(!confirm((action==='stop'?'Stop Personal Runner ':'Start a Personal Runner for ')+run_id+'?'))return;
 try{await api('/dashboard/critical-control/runner',{run_id,action});toast('Personal Runner '+action.toUpperCase()+' requested.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}
async function runCriticalStopServices(){
 if(!confirm('STOP SERVICES: stop all active UMN application systemd services and managed Docker containers? Minecraft Hosting and Personal Runners will remain running.'))return;
 try{await api('/dashboard/critical-control/stop-services',{});toast('STOP SERVICES accepted. Live progress is displayed below.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}
async function runCriticalStartServices(){
 if(!confirm('START SERVICES: restore the application services and containers saved by STOP SERVICES?'))return;
 try{await api('/dashboard/critical-control/start-services',{});toast('START SERVICES accepted. Live progress is displayed below.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}
async function runCriticalFullStop(){
 if(!confirm('FULL STOP: this will stop all active Minecraft Hosting workflows, Personal Runners, UMN application services and managed containers. DASHBIRD, Nginx, Tailscale and private DNS remain online. Continue?'))return;
 if(prompt('Type FULL STOP UMN to confirm:')!=='FULL STOP UMN')return;
 try{await api('/dashboard/critical-control/full-stop',{});toast('FULL STOP accepted. Live progress is displayed below.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}
async function runCriticalFullStart(){
 if(!confirm('FULL START: restore the services, containers and runner fleet saved by the last Full Stop?'))return;
 try{await api('/dashboard/critical-control/full-start',{});toast('FULL START accepted. Live progress is displayed below.');await loadCriticalControl();}
 catch(e){toast(e.message,true);}
}

let cloudUsersCache=[];
function cloudBytes(n){const v=Number(n||0);if(v<1024)return v+' B';const u=['KB','MB','GB'];let x=v/1024,i=0;while(x>=1024&&i<u.length-1){x/=1024;i++;}return x.toFixed(1)+' '+u[i];}
async function loadCloudManager(){
 const status=document.getElementById('cloudStatus');if(status)status.textContent='Refreshing account and storage inventory…';
 try{
  const r=await fetch('/api/dashboard/cloud',{cache:'no-store'});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Unable to load Cloud Manager');
  cloudUsersCache=d.users||[];
  document.getElementById('cloudUsers').textContent=d.total_users;
  document.getElementById('cloudUsed').textContent=cloudBytes(d.total_used);
  document.getElementById('cloudQuota').textContent=cloudBytes(d.total_quota);
  document.getElementById('cloudShares').textContent=d.active_shares;
  const vault=d.vault_sync||{};const vaultLabel=(vault.status||'unknown').toUpperCase()+(vault.last_success_at?' · last success '+new Date(vault.last_success_at*1000).toLocaleTimeString():'');
  if(status)status.textContent='Updated '+new Date().toLocaleTimeString()+' · Vault sync: '+vaultLabel+(vault.last_error?' · '+vault.last_error:'');
  renderCloudUsers();
  renderCloudInventory(d);
  const audit=document.getElementById('cloudAudit');audit.replaceChildren();
  (d.recent_audit||[]).slice(0,30).forEach(x=>{const row=node('div','activityrow');row.append(node('strong','',x.action),node('span','muted',x.detail||''),node('small','muted',new Date(x.created_at*1000).toLocaleString()));audit.append(row);});
  if(!(d.recent_audit||[]).length)audit.append(node('div','empty','No Cloud activity yet.'));
 }catch(e){if(status)status.textContent=e.message;document.getElementById('cloudUserList').textContent=e.message;}
}
function renderCloudUsers(){
 const root=document.getElementById('cloudUserList');if(!root)return;root.replaceChildren();
 const q=(document.getElementById('cloudSearch')?.value||'').toLowerCase();const f=document.getElementById('cloudFilter')?.value||'all';
 const users=cloudUsersCache.filter(u=>(f==='all'||u.status===f)&&(!q||String(u.username+' '+u.email).toLowerCase().includes(q)));
 users.forEach(u=>{
  const card=node('div','runner');const top=node('div','runnerhead');top.append(node('strong','runnername',u.username),node('span',u.status==='active'?'badge online':'badge offline',u.status.toUpperCase()));card.append(top);
  card.append(node('div','muted',u.email));
  card.append(node('div','muted',cloudBytes(u.used_bytes)+' used · '+cloudBytes(u.quota_bytes)+' quota · '+u.file_count+' files · Plan: '+String(u.plan||'free').toUpperCase()+' · Billing owner: '+(u.billing_owner||'not linked')+' · Created '+new Date(u.created_at*1000).toLocaleDateString()));
  const controls=node('div','actions');const owner=node('input');owner.type='text';owner.maxLength=128;owner.value=u.billing_owner||'';owner.placeholder='Exact UMN billing owner';owner.style.width='190px';controls.append(owner);
  const syncPlan=node('button','ghost','Sync subscription');syncPlan.onclick=()=>setCloudPlan(u.user_id,owner.value);controls.append(syncPlan);
  const quota=node('input');quota.type='number';quota.min='0';quota.max='5120';quota.step='1';quota.value=Math.round(Number(u.quota_bytes)/1048576);quota.placeholder='Quota MB';quota.style.width='110px';controls.append(quota);
  const save=node('button','ghost','Set quota MB');save.onclick=()=>setCloudQuota(u.user_id,Number(quota.value));controls.append(save);
  const toggle=node('button',u.status==='active'?'danger':'success',u.status==='active'?'Suspend account':'Reactivate account');toggle.onclick=()=>setCloudStatus(u.user_id,u.status==='active'?'suspended':'active');controls.append(toggle);
  const sharing=node('button',u.sharing_enabled?'warn':'success',u.sharing_enabled?'Disable sharing':'Enable sharing');sharing.onclick=()=>setCloudSharing(u.user_id,!u.sharing_enabled);controls.append(sharing);
  card.append(controls);root.append(card);
 });
 if(!users.length)root.append(node('div','empty','No accounts match this filter.'));
}
function renderCloudInventory(data){
 const files=document.getElementById('cloudFiles');files.replaceChildren();
 (data.files||[]).forEach(f=>{const row=node('div','runner');row.append(node('strong','runnername',f.username+' · '+f.path),node('div','muted',cloudBytes(f.size)+' encrypted · Modified '+new Date(f.modified*1000).toLocaleString()));const actions=node('div','actions');const h=node('button','ghost','History');h.onclick=()=>adminCloudHistory(f.user_id,f.path);actions.append(h);const b=node('button','danger','Move to recycle bin');b.onclick=()=>adminCloudTrash(f.user_id,f.path);actions.append(b);row.append(actions);files.append(row);});
 if(!(data.files||[]).length)files.append(node('div','empty','No files stored yet.'));
 const shares=document.getElementById('cloudShareList');shares.replaceChildren();
 (data.shares||[]).forEach(x=>{const row=node('div','runner');row.append(node('strong','runnername',x.username+' · '+x.relative_path),node('div','muted',(x.revoked_at?'REVOKED':(x.expires_at?'Expires '+new Date(x.expires_at*1000).toLocaleString():'No expiry'))+' · Created '+new Date(x.created_at*1000).toLocaleString()));if(!x.revoked_at){const b=node('button','danger','Revoke link');b.onclick=()=>adminCloudRevokeShare(x.share_id);row.append(b);}shares.append(row);});
 if(!(data.shares||[]).length)shares.append(node('div','empty','No share links have been created.'));
 const trash=document.getElementById('cloudTrash');trash.replaceChildren();
 (data.trash_items||[]).forEach(x=>{const row=node('div','runner');row.append(node('strong','runnername',x.username+' · '+x.original_path),node('div','muted','Deleted '+new Date(x.deleted_at*1000).toLocaleString()));const b=node('button','success','Restore');b.onclick=()=>adminCloudRestore(x.trash_id);row.append(b);trash.append(row);});
 if(!(data.trash_items||[]).length)trash.append(node('div','empty','Global recycle bin is empty.'));
}
async function setCloudSharing(userId,enabled){
 try{const r=await fetch('/api/dashboard/cloud/sharing',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({user_id:userId,enabled})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Sharing permission update failed');toast(enabled?'Sharing enabled.':'Sharing disabled and existing links revoked.');await loadCloudManager();}catch(e){toast(e.message);}
}
async function adminCloudHistory(userId,path){
 const root=document.getElementById('cloudFileHistory');root.replaceChildren(node('div','muted','Loading history for '+path+'…'));
 try{const r=await fetch('/api/dashboard/cloud/file-history?user_id='+encodeURIComponent(userId)+'&path='+encodeURIComponent(path));const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Unable to load file history');root.replaceChildren();
  (d.items||[]).forEach(x=>{const row=node('div','runner');row.append(node('strong','runnername',new Date(x.created_at*1000).toLocaleString()),node('div','muted',x.message));const b=node('button','ghost','Restore version');b.onclick=()=>adminCloudHistoryRestore(userId,path,x.commit);row.append(b);root.append(row);});
  if(!(d.items||[]).length)root.append(node('div','empty','No previous versions found.'));
 }catch(e){root.replaceChildren(node('div','empty',e.message));}
}
async function adminCloudHistoryRestore(userId,path,commit){
 if(!confirm('Restore this previous version for '+path+'? The current version will remain in Vault history.'))return;
 try{const r=await fetch('/api/dashboard/cloud/file-history/restore',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({user_id:userId,path,commit})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Version restore failed');toast('Previous version restored.');await loadCloudManager();await adminCloudHistory(userId,path);}catch(e){toast(e.message);}
}
async function adminCloudTrash(userId,path){
 if(!confirm('Move '+path+' to this user’s recycle bin?'))return;
 try{const r=await fetch('/api/dashboard/cloud/file-trash',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({user_id:userId,path})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'File move failed');toast('File moved to recycle bin.');await loadCloudManager();}catch(e){toast(e.message);}
}
async function adminCloudRestore(trashId){
 if(!confirm('Restore this item to its original location?'))return;
 try{const r=await fetch('/api/dashboard/cloud/file-restore',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({trash_id:trashId})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Restore failed');toast('File restored.');await loadCloudManager();}catch(e){toast(e.message);}
}
async function adminCloudRevokeShare(shareId){
 if(!confirm('Revoke this share link immediately?'))return;
 try{const r=await fetch('/api/dashboard/cloud/revoke-share',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({share_id:shareId})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Revoke failed');toast('Share link revoked.');await loadCloudManager();}catch(e){toast(e.message);}
}
async function setCloudPlan(userId,billingOwner){
 if(!billingOwner.trim()){toast('Enter the exact UMN Bank billing owner first.');return;}
 try{const r=await fetch('/api/dashboard/cloud/plan',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({user_id:userId,billing_owner:billingOwner.trim()})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.message||d.error||'Subscription sync failed');toast('Subscription matched: '+d.plan.toUpperCase()+' · '+cloudBytes(d.quota_bytes));await loadCloudManager();}catch(e){toast(e.message);}
}
async function setCloudQuota(userId,mb){
 if(!Number.isFinite(mb)||mb<0||mb>5120){toast('Quota must be between 0 and 5120 MB.');return;}
 try{const r=await fetch('/api/dashboard/cloud/quota',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({user_id:userId,quota_bytes:Math.round(mb*1048576)})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Quota update failed');toast('Cloud quota updated.');await loadCloudManager();}catch(e){toast(e.message);}
}
async function setCloudStatus(userId,status){
 if(!confirm((status==='suspended'?'Suspend':'Reactivate')+' this UMN Cloud account?'))return;
 try{const r=await fetch('/api/dashboard/cloud/status',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({user_id:userId,status})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Account update failed');toast('Cloud account status updated.');await loadCloudManager();}catch(e){toast(e.message);}
}

async function loadWebsiteLicenses(){
 const root=document.getElementById('websiteLicenseList');if(!root)return;
 try{const r=await fetch('/dashboard/websites/licenses',{cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||'Unable to load licenses');root.replaceChildren();
 (d.licenses||[]).forEach(x=>{const row=node('div','runner');row.append(node('strong','runnername',(x.kind||'').toUpperCase()+' · '+(x.recipient||'')),node('div','muted','Status: '+x.status+' · Expiry: '+new Date((x.expires_at||0)*1000).toLocaleString()+' · Activations: '+(x.activations||[]).length+'/'+x.max_activations+' · Instance: '+(x.instance_id||'unbound')));root.append(row);});
 if(!(d.licenses||[]).length)root.append(node('div','empty','No licenses have been issued.'));
 }catch(e){root.textContent=e.message;}
}
async function createWebsiteLicense(){
 const status=document.getElementById('websiteLicenseStatus');status.textContent='Creating license and sending UMN Mail…';
 const payload={csrf,kind:document.getElementById('websiteLicenseKind').value,recipient:document.getElementById('websiteLicenseRecipient').value.trim(),instance_id:document.getElementById('websiteLicenseInstance').value.trim(),days:Number(document.getElementById('websiteLicenseDays').value),max_activations:Number(document.getElementById('websiteLicenseActivations').value),features:document.getElementById('websiteLicenseFeatures').value.split(/\\r?\\n/).map(x=>x.trim()).filter(Boolean)};
 try{const r=await fetch('/dashboard/websites/licenses',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(payload)});const d=await r.json();if(!r.ok)throw Error(d.detail||d.error||'License creation failed');status.textContent='License created and sent to '+d.recipient+'.';await loadWebsiteLicenses();}
 catch(e){status.textContent=e.message;}
}

async function loadNewsletter(){
 const status=document.getElementById('newsletterStatus');
 if(status)status.textContent='Se încarcă lista de abonați…';
 try{
  const d=await readApi(await fetch('/dashboard/mail/newsletter',{cache:'no-store'}));
  document.getElementById('newsletterCount').textContent=String(d.subscriber_count||0);
  const list=document.getElementById('newsletterSubscribers');list.replaceChildren();
  if(!d.subscribers.length)list.append(node('div','empty','Nu există încă abonați. Utilizatorii aleg opțional în pasul 3 din crearea căsuței.'));
  d.subscribers.forEach(x=>{const row=node('div','runner');row.append(node('strong','runnername',x.email),node('div','muted','Abonat din: '+(x.subscribed_at||'—')));list.append(row);});
  const campaigns=document.getElementById('newsletterCampaigns');campaigns.replaceChildren();
  (d.campaigns||[]).forEach(x=>{const row=node('div','runner');row.append(node('strong','runnername',x.subject||'(fără subiect)'),node('div','muted',String(x.created_at||'')+' · '+String(x.status||'')+' · trimise '+String(x.sent_count||0)+'/'+String(x.recipient_count||0)+' · erori '+String(x.failed_count||0)));campaigns.append(row);});
  if(!(d.campaigns||[]).length)campaigns.append(node('div','empty','Nicio campanie înregistrată.'));
  if(status)status.textContent='Listă actualizată. Sunt afișați numai abonații activi.';
 }catch(e){if(status)status.textContent='Nu am putut încărca newsletterul: '+e.message;}
}
function previewNewsletter(){
 const html=document.getElementById('newsletterHtml').value;
 document.getElementById('newsletterPreview').srcdoc=html||'<p style="font:14px sans-serif;padding:20px">Previzualizarea HTML va apărea aici.</p>';
}
async function sendNewsletter(button){
 const subject=document.getElementById('newsletterSubject').value.trim();
 const textBody=document.getElementById('newsletterText').value;
 const htmlBody=document.getElementById('newsletterHtml').value;
 const status=document.getElementById('newsletterStatus');
 if(!subject||(!textBody.trim()&&!htmlBody.trim())){status.textContent='Completează subiectul și cel puțin o versiune a mesajului.';return;}
 if(!confirm('Trimiți newsletterul „'+subject+'” către toți abonații activi care au consimțit explicit?'))return;
 if(button)button.disabled=true;
 const bytes=crypto.getRandomValues(new Uint8Array(12));
 const campaignId=Array.from(bytes).map(x=>x.toString(16).padStart(2,'0')).join('');
 status.textContent='Se trimite newsletterul către abonații confirmați…';
 try{
  const d=await readApi(await fetch('/dashboard/mail/newsletter/send',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({csrf,campaign_id:campaignId,subject,text_body:textBody,html_body:htmlBody})}));
  await loadNewsletter();
  status.textContent='Campanie finalizată: '+d.sent_count+'/'+d.recipient_count+' mesaje trimise; '+d.failed_count+' erori.';
 }catch(e){status.textContent='Trimiterea nu a fost confirmată: '+e.message;}
 finally{if(button)button.disabled=false;}
}
async function loadAdminMailbox(){
 const status=document.getElementById('adminMailStatus');
 if(!status)return;
 status.textContent='Connecting to the persistent Stalwart directory…';
 try{
  const response=await fetch('/dashboard/mail/admin',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({csrf})});
  const d=await readApi(response);
  if(!d.active||d.email!=='admin@admin.umn.internal'||!d.password)throw new Error('Admin mailbox identity or credentials were not confirmed.');
  document.getElementById('adminMailAddress').value=d.email;
  document.getElementById('adminMailPassword').value=d.password;
  document.getElementById('bulwarkAdminPassword').value=d.webmail_admin_password||'Not provisioned yet';
  document.getElementById('adminMailCredentials').classList.remove('hidden');
  status.textContent='ACTIVE · admin@admin.umn.internal is reserved and persistent. Primary Bulwark Full: '+d.webmail_url;
 }catch(e){status.textContent='Admin Mail is unavailable: '+e.message;}
}
function renderBulwarkUpdateState(d){
 const installed=document.getElementById('bulwarkInstalledVersion');
 const latest=document.getElementById('bulwarkLatestVersion');
 const compatible=document.getElementById('bulwarkCompatibleVersion');
 const stalwart=document.getElementById('bulwarkStalwartVersion');
 const status=document.getElementById('bulwarkUpdateStatus');
 const button=document.getElementById('bulwarkUpdateNow');
 if(installed)installed.textContent=d.installed_version||'unknown';
 if(latest)latest.textContent=d.latest_upstream_version||'unknown';
 if(compatible)compatible.textContent=d.latest_compatible_version||'unknown';
 if(stalwart)stalwart.textContent=d.stalwart_version||'unknown';
 if(status)status.textContent=(d.message||'Update status checked.')+(d.blocked_reason&&d.blocked_reason!==d.message?' '+d.blocked_reason:'')+(d.catalog_error?' Catalog: '+d.catalog_error:'');
 if(button)button.disabled=!d.update_available;
}
async function loadBulwarkUpdates(){
 const status=document.getElementById('bulwarkUpdateStatus');
 if(status)status.textContent='Checking the official Bulwark releases and Stalwart compatibility…';
 try{
  const d=await readApi(await fetch('/dashboard/mail/bulwark/updates',{cache:'no-store'}));
  renderBulwarkUpdateState(d);
 }catch(e){if(status)status.textContent='Bulwark update check failed safely: '+e.message;}
}
async function runBulwarkUpdate(){
 const button=document.getElementById('bulwarkUpdateNow');
 const status=document.getElementById('bulwarkUpdateStatus');
 if(button)button.disabled=true;
 if(!confirm('Update Bulwark Full now? A backup will be created first. If readiness fails, the previous container and data backup will be restored.')){if(button)button.disabled=false;return;}
 if(status)status.textContent='Creating a verified backup and updating Bulwark… Mail may reconnect briefly.';
 try{
  const d=await readApi(await fetch('/dashboard/mail/bulwark/update',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({csrf})}));
  renderBulwarkUpdateState(d);
  if(status)status.textContent=d.message||'Bulwark update completed.';
 }catch(e){if(status)status.textContent='Bulwark update was not confirmed: '+e.message;await loadBulwarkUpdates();}
 finally{if(button)button.disabled=false;}
}
function toggleAdminMailPassword(){const el=document.getElementById('adminMailPassword');el.type=el.type==='password'?'text':'password';}
function toggleBulwarkAdminPassword(){const el=document.getElementById('bulwarkAdminPassword');el.type=el.type==='password'?'text':'password';}
async function copyBulwarkAdminPassword(){const el=document.getElementById('bulwarkAdminPassword');try{await navigator.clipboard.writeText(el.value);document.getElementById('adminMailStatus').textContent='Bulwark Admin Console password copied.';}catch(e){el.type='text';el.select();document.execCommand('copy');el.type='password';document.getElementById('adminMailStatus').textContent='Bulwark password copied if clipboard access was permitted.';}}
async function copyAdminMailPassword(){
 const el=document.getElementById('adminMailPassword');
 try{await navigator.clipboard.writeText(el.value);document.getElementById('adminMailStatus').textContent='Admin mailbox password copied.';}
 catch(e){el.type='text';el.select();document.execCommand('copy');el.type='password';document.getElementById('adminMailStatus').textContent='Password copied if clipboard access was permitted.';}
}
async function loadUmnReleases(){const box=document.getElementById("umnReleaseList");if(!box)return;try{const d=await readApi(await fetch("/dashboard/updates"));box.replaceChildren();if(!d.releases.length){box.textContent="No V-2.2+ updates published yet.";return;}d.releases.slice().reverse().forEach(x=>{const row=node("div","event");row.append(node("strong","",x.version+" · "+x.title),node("span","muted",x.description+" · SHA-256 "+x.sha256));const a=node("a","","Download ZIP");a.href="/dashboard/updates/"+encodeURIComponent(x.version)+"/download";a.style.color="var(--accent)";const del=node("button","danger","Delete published update");del.type="button";del.style.marginLeft="12px";del.onclick=()=>deleteUmnRelease(x.version);row.append(a,del);box.append(row);});}catch(e){box.textContent=e.message;}}
async function deleteUmnRelease(version){const confirmation="DELETE UMN UPDATE "+version;if(!confirm("Permanently remove published update "+version+" from the Admin release feed and repository? Already installed copies are not affected."))return;const typed=prompt("Type exactly: "+confirmation);if(typed!==confirmation)return;try{const d=await api("/dashboard/updates/"+encodeURIComponent(version)+"/delete",{confirmation});toast("Published update "+d.deleted_version+" deleted.");await loadUmnReleases();}catch(e){toast("Could not delete update: "+e.message,true);}}
async function uploadUmnRelease(event){event.preventDefault();const form=event.currentTarget;const version=String(new FormData(form).get("version")||"").trim();if(version.startsWith("alpha_")){if(!confirm("CRITICAL ALPHA WARNING: Alpha builds are experimental, may contain severe bugs, may fail to start and may require rollback. Publish this Alpha release anyway?"))return;}else if(version.startsWith("beta_")){if(!confirm("BETA WARNING: Beta builds may be unstable and can cause Minecraft Hosting interruptions or bugs. Publish this Beta release anyway?"))return;}try{const r=await fetch("/dashboard/updates/upload",{method:"POST",headers:{"X-CSRF-Token":csrf},body:new FormData(form)});const d=await readApi(r);toast("Signed release "+d.release.version+" published.");form.reset();loadUmnReleases();}catch(e){toast(e.message,true);}}
async function loadSecurityState(){try{const d=await readApi(await fetch('/dashboard/security'));const st=d.state||{};const blocked=st.status==='blocked';document.getElementById('securityBadge').textContent=blocked?'SECURITY LOCKED':'CLEAR';document.getElementById('securityBadge').className='badge '+(blocked?'offline':'online');document.getElementById('securityStateText').textContent=blocked?'Runner API access is blocked pending owner approval.':'No active security violation.';document.getElementById('securityDetails').textContent=JSON.stringify((st.violations||[]).slice(-5),null,2);document.getElementById('securityConfirmation').disabled=!blocked;}catch(e){document.getElementById('securityStateText').textContent=e.message;}}
async function approveSecurityRecovery(){if(document.getElementById('securityConfirmation').value!=='APPROVE SECURITY RECOVERY'){toast('Enter the exact recovery phrase.',true);return;}if(!confirm('Unlock UMN runner API access? Verify the violation details first.'))return;try{await api('/dashboard/security/approve',{confirmation:document.getElementById('securityConfirmation').value});toast('Security lock cleared by owner approval.');document.getElementById('securityConfirmation').value='';loadSecurityState();}catch(e){toast(e.message,true);}}
function toast(message,error=false){const el=document.getElementById('toast');el.textContent=message;el.className='toast '+(error?'error':'good');clearTimeout(toast.timer);toast.timer=setTimeout(()=>el.classList.add('hidden'),4200);}
async function api(path,body){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body||{})});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||('Request failed ('+r.status+')'));return d;}
async function readApi(response){let d={};try{d=await response.json()}catch(e){}if(!response.ok)throw new Error(d.error||('Request failed ('+response.status+')'));return d;}
function node(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;}
function renderRunner(x,compact=false){
 const card=node('article','runner'+(x.locked?' locked':'')+(x.resetted?' resetted':''));card.dataset.instanceId=x.instance_id||'';const head=node('div','runnerhead');const left=node('div','');left.append(node('div','runnername',x.instance_id||'Unknown runner'));const badges=node('div','badges');badges.dataset.role='runner-badges';badges.append(node('span','badge '+(x.resetted?'offline':(x.online?'online':'offline')),x.resetted?(x.runner_connected?'◌ RESETTED · RUNNER CONNECTED':'◌ RESETTED · RUNNER OFFLINE'):(x.online?'● ONLINE':'● OFFLINE')));badges.append(node('span','badge','MINECRAFT '+(x.minecraft_status||x.status||'UNKNOWN').toUpperCase()));if(x.resetted)badges.append(node('span','badge offline',x.runner_connected?'RESETTED · ONLY STOP AVAILABLE':'RESETTED · START / STOP AVAILABLE'));if(x.unregistered)badges.append(node('span','badge offline','UNREGISTERED · RE-REGISTRATION REQUIRED'));if(x.locked)badges.append(node('span','badge locked','🔒 LOCKED · ACCESS DENIED'));if(x.revoked)badges.append(node('span','badge revoked','REVOKED'));left.append(badges);head.append(left);const right=node('span','muted',x.resetted?(x.runner_connected?'STOP available · runner heartbeat live':'START / STOP available · runner offline'):(x.online?'Heartbeat live':'Waiting for runner'));head.append(right);card.append(head);
 const info=node('div','runnerinfo');[['Repository',x.repository],['Private DNS',x.dns_name],['Minecraft address',x.minecraft_address],['Software / version',(x.server_software||'—')+' · '+(x.minecraft_version||'—')],['Last heartbeat',x.last_seen||'Never'],['Policy version',String(x.policy_version||1)]].forEach(([k,v])=>info.append(node('span','',k),node('b','',v||'—')));card.append(info);
 if(!compact){const controls=node('div','runneractions');[['START','start','success'],['STATUS','status','ghost'],['RESTART','restart',''],['STOP','end_session','danger'],['Save world','save_all','ghost'],['Emergency stop','emergency','danger']].forEach(([label,action,cls])=>{const b=node('button',cls,x.resetted&&action!=='start'&&action!=='end_session'?'UNAVAILABLE':label);b.dataset.action=action;b.title=x.resetted&&action!=='start'&&action!=='end_session'?'UNAVAILABLE · Reset state':label;b.disabled=!!x.revoked||!!x.locked||(x.resetted&&action!=='start'&&action!=='end_session')||(action==='start'&&!x.resetted&&(x.status==='starting'||(x.online&&x.status==='online')))||(action==='end_session'&&!(x.resetted||x.online));b.onclick=()=>send(x.instance_id,action);controls.append(b);});
 const more=node('select','morecontrols');[['More commands…',''],['List players','list'],['TPS','tps'],['Help','help'],['Whitelist ON','whitelist_on'],['Whitelist OFF','whitelist_off'],['Clear weather','weather_clear'],['Rain','weather_rain'],['Thunder','weather_thunder'],['Set day','time_day'],['Set noon','time_noon'],['Set night','time_night'],['Midnight','time_midnight'],['Sunrise','time_sunrise'],['Sunset','time_sunset'],['Peaceful','difficulty_peaceful'],['Easy','difficulty_easy'],['Normal','difficulty_normal'],['Hard','difficulty_hard'],['Save ON','save_on'],['Save OFF','save_off'],['Keep inventory ON','keep_inventory_on'],['Keep inventory OFF','keep_inventory_off'],['Mob griefing ON','mob_griefing_on'],['Mob griefing OFF','mob_griefing_off'],['Daylight cycle ON','daylight_cycle_on'],['Daylight cycle OFF','daylight_cycle_off'],['Weather cycle ON','weather_cycle_on'],['Weather cycle OFF','weather_cycle_off'],['Fire tick ON','fire_tick_on'],['Fire tick OFF','fire_tick_off'],['Mob spawning ON','mob_spawning_on'],['Mob spawning OFF','mob_spawning_off'],['Insomnia ON','insomnia_on'],['Insomnia OFF','insomnia_off'],['Advancement announcements ON','announce_advancements_on'],['Advancement announcements OFF','announce_advancements_off'],['Command feedback ON','command_feedback_on'],['Command feedback OFF','command_feedback_off'],['Death messages ON','death_messages_on'],['Death messages OFF','death_messages_off'],['Set world spawn','set_world_spawn'],['Spawnpoint all','spawnpoint_all'],['Clear effects all','clear_effects_all'],['Unlock all recipes','recipe_unlock_all'],['Locate village','locate_village'],['Locate stronghold','locate_stronghold'],['Locate ancient city','locate_ancient_city'],['Locate trial chambers','locate_trial_chambers'],['Locate mansion','locate_mansion'],['Locate monument','locate_monument']].forEach(([label,value])=>{const o=node('option','',label);o.value=value;more.append(o);});const runMore=node('button','ghost',x.resetted?'UNAVAILABLE':'Run selected');more.disabled=!!x.revoked||!!x.locked||!!x.resetted;runMore.disabled=!!x.revoked||!!x.locked||!!x.resetted;more.title=x.resetted?'UNAVAILABLE · Reset state':'More commands';runMore.onclick=()=>{if(more.value)send(x.instance_id,more.value);};controls.append(more,runMore);
 const lock=node('button',x.locked?'success':'danger',x.resetted?'UNAVAILABLE':(x.locked?'Unlock runner':'Lock runner'));lock.disabled=!!x.revoked||!!x.resetted;lock.onclick=()=>setLock(x.instance_id,!x.locked);controls.append(lock);
 const reset=node('button','warn',x.resetted?'UNAVAILABLE':'Reset password');reset.disabled=!!x.revoked||!!x.resetted;reset.onclick=()=>resetPassword(x.instance_id);controls.append(reset);
 const share=node('button','success','Copy Tailscale share');share.disabled=!!x.revoked||!!x.resetted||!!x.unregistered;share.onclick=()=>copyTailscaleShare(x.instance_id);controls.append(share);
 const newShare=node('button','ghost','Regenerate share');newShare.disabled=!!x.revoked||!!x.resetted||!!x.unregistered;newShare.onclick=()=>regenerateTailscaleShare(x.instance_id);controls.append(newShare);
 const revoke=node('button','ghost',x.resetted?'UNAVAILABLE':'Revoke');revoke.disabled=!!x.revoked||!!x.resetted;revoke.onclick=()=>revokeInstance(x.instance_id);controls.append(revoke);card.append(controls);
 const consolebar=node('div','consolebar');const input=node('input');input.placeholder=x.resetted?'UNAVAILABLE · Reset state':'Minecraft console command…';input.disabled=!!x.resetted;input.setAttribute('aria-label','Minecraft console command');const consoleSendButton=node('button','',x.resetted?'UNAVAILABLE':'Send');consoleSendButton.disabled=!!x.revoked||!!x.locked||!!x.resetted;consoleSendButton.onclick=()=>{if(input.value.trim())sendCommand(x.instance_id,input.value.trim())};consolebar.append(input,consoleSendButton);card.append(consolebar);const live=node('section','liveconsole');const liveHead=node('div','liveconsolehead','● LIVE INSTANCE LOGS · HOSTING WORKFLOW');const archive=node('button','ghost',x.resetted?'UNAVAILABLE':'Full Actions log');archive.disabled=!!x.resetted;archive.onclick=()=>loadFullActionsLogs(x.instance_id);liveHead.append(archive);live.append(liveHead);const pre=node('pre','',liveLogCache[x.instance_id]?.text||'Waiting for this instance to connect and stream logs…');pre.id='live-log-'+x.instance_id;live.append(pre);card.append(live);}
 return card;
}
function renderManagement(){const root=document.getElementById('managementRunners');root.replaceChildren();let items=[...snapshot.instances];const q=(document.getElementById('runnerSearch')?.value||'').toLowerCase();const f=document.getElementById('runnerFilter')?.value||'all';const sort=document.getElementById('sortMode')?.value||'recent';items=items.filter(x=>{const hay=[x.instance_id,x.repository,x.dns_name,x.minecraft_address].join(' ').toLowerCase();return (!q||hay.includes(q))&&(f==='all'||(f==='online'&&x.online)||(f==='offline'&&!x.online&&!x.revoked)||(f==='locked'&&x.locked)||(f==='revoked'&&x.revoked)||(f==='resetted'&&x.resetted));});if(sort==='name')items.sort((a,b)=>(a.instance_id||'').localeCompare(b.instance_id||''));else if(sort==='locked')items.sort((a,b)=>Number(b.locked)-Number(a.locked));else items.sort((a,b)=>(b.last_seen||'').localeCompare(a.last_seen||''));if(!items.length){root.append(node('div','empty',snapshot.instances.length?'No runners match these filters.':'No registered runners yet.'));return;}items.forEach(x=>root.append(renderRunner(x)));refreshManagementStates();}

function refreshManagementStates(){
 const root=document.getElementById('managementRunners');if(!root)return;
 root.querySelectorAll('.runner[data-instance-id]').forEach(card=>{
  const x=snapshot.instances.find(item=>item.instance_id===card.dataset.instanceId);if(!x)return;
  card.classList.toggle('locked',!!x.locked);card.classList.toggle('resetted',!!x.resetted);
  const badges=card.querySelector('[data-role="runner-badges"]');
  if(badges){badges.replaceChildren();badges.append(node('span','badge '+(x.resetted?'offline':(x.online?'online':'offline')),x.resetted?(x.runner_connected?'◌ RESETTED · RUNNER CONNECTED':'◌ RESETTED · RUNNER OFFLINE'):(x.online?'● ONLINE':'● OFFLINE')));badges.append(node('span','badge','SERVER '+(x.resetted?'RESETTED':(x.status||'UNKNOWN')).toUpperCase()));if(x.resetted)badges.append(node('span','badge offline',x.runner_connected?'RESETTED · ONLY STOP AVAILABLE':'RESETTED · START / STOP AVAILABLE'));if(x.unregistered)badges.append(node('span','badge offline','UNREGISTERED · RE-REGISTRATION REQUIRED'));if(x.locked)badges.append(node('span','badge locked','🔒 LOCKED · ACCESS DENIED'));if(x.revoked)badges.append(node('span','badge revoked','REVOKED'));}
  const right=card.querySelector('.runnerhead .muted');if(right)right.textContent=x.resetted?(x.runner_connected?'STOP available · runner heartbeat live':'START / STOP available · runner offline'):(x.online?'Heartbeat live':'Waiting for runner');
  card.querySelectorAll('button[data-action]').forEach(b=>{const action=b.dataset.action,unavailable=x.resetted&&action!=='start'&&action!=='end_session';b.disabled=!!x.revoked||!!x.locked||unavailable||(action==='start'&&!x.resetted&&(x.status==='starting'||(x.online&&x.status==='online')))||(action==='start'&&x.resetted&&x.runner_connected)||(action==='end_session'&&!(x.resetted||x.online));const labels={start:'START',status:'STATUS',restart:'RESTART',end_session:'STOP',save_all:'Save world',emergency:'Emergency stop'};b.textContent=unavailable?'UNAVAILABLE':(labels[action]||b.textContent);b.title=unavailable?'UNAVAILABLE · Reset state':(labels[action]||'');});
  const more=card.querySelector('select.morecontrols');if(more){more.disabled=!!x.revoked||!!x.locked||!!x.resetted;if(x.resetted)more.options[0].textContent='UNAVAILABLE · Reset state';}
  const actionButtons=[...card.querySelectorAll('button')].filter(b=>!b.dataset.action);
  const runMore=actionButtons.find(b=>b.textContent==='Run selected'||b.dataset.kind==='more-run');if(runMore){runMore.dataset.kind='more-run';runMore.disabled=!!x.revoked||!!x.locked||!!x.resetted;runMore.textContent=x.resetted?'UNAVAILABLE':'Run selected';}
  const lock=actionButtons.find(b=>b.classList.contains('danger')||b.classList.contains('success'));if(lock){lock.disabled=!!x.revoked||!!x.resetted;if(x.resetted)lock.textContent='UNAVAILABLE';}
  const reset=actionButtons.find(b=>b.classList.contains('warn'));if(reset){reset.disabled=!!x.revoked||!!x.resetted;if(x.resetted)reset.textContent='UNAVAILABLE';}
  const revoke=actionButtons.find(b=>b.textContent==='Revoke'||(x.resetted&&b.textContent==='UNAVAILABLE'&&b.classList.contains('ghost')&&!b.dataset.kind));if(revoke){revoke.disabled=!!x.revoked||!!x.resetted;if(x.resetted)revoke.textContent='UNAVAILABLE';}
  const input=card.querySelector('.consolebar input');if(input){input.disabled=!!x.resetted;input.placeholder=x.resetted?'UNAVAILABLE · Reset state':'Minecraft console command…';}
  const send=card.querySelector('.consolebar button');if(send){send.disabled=!!x.revoked||!!x.locked||!!x.resetted;send.textContent=x.resetted?'UNAVAILABLE':'Send';}
  const archive=card.querySelector('.liveconsolehead button');if(archive){archive.disabled=!!x.resetted;archive.textContent=x.resetted?'UNAVAILABLE':'Full Actions log';}
 });
}


function renderSshManagement(){
 const root=document.getElementById('sshNodes');if(!root)return;root.replaceChildren();
 const addNode=(id,name,online,detail,isAdmin=false,stopRunId=null)=>{const card=node('article','ssh-node');const head=node('div','ssh-node-head');head.append(node('div','ssh-node-name',name),node('span','badge '+(online?'online':'offline'),online?'● ONLINE':'● OFFLINE'));card.append(head,node('small','',detail));const actions=node('div','actions');const button=node('button',online?'success':'ghost',isAdmin?'Open Admin root terminal':'Connect as root');button.disabled=!online;button.onclick=()=>connectSsh(id,name);actions.append(button);if(stopRunId){const stop=node('button','danger','Stop runner');stop.onclick=()=>stopPersonalRunner(stopRunId);actions.append(stop);}card.append(actions);root.append(card);};
 addNode('admin-node','UMN Admin Node',true,'Local Admin runner · sudo root shell',true);
 const instances=[...snapshot.instances].sort((a,b)=>(a.instance_id||'').localeCompare(b.instance_id||''));
 if(!instances.length)root.append(node('div','empty','No Minecraft Hosting instances are registered.'));
 for(const x of instances){const online=!!x.online&&!x.revoked&&!x.resetted&&!x.unregistered;addNode(x.instance_id,x.instance_id,online,online?'Live Admin heartbeat · Tailscale peer will be verified before connecting':(x.revoked?'Access revoked':(x.resetted?'Reset / re-registration required':'Runner offline · connection disabled')));}
 const personal=[...(snapshot.personal_runners||[])].sort((a,b)=>Number(b.run_id)-Number(a.run_id));
 if(!personal.length)root.append(node('div','empty','No Personal Runner devices are currently visible in Tailscale.'));
 for(const x of personal){addNode('personal-runner-'+x.run_id,'Personal Runner #'+x.run_id,!!x.online,(x.online?'Live Tailscale peer · ephemeral GitHub Actions runner':'Offline Tailscale peer · cleanup awaits workflow-stop confirmation'),false,x.run_id);}
}
async function startPersonalRunner(){
 if(!confirm('Start a new ephemeral UMN Personal Runner?'))return;
 try{const result=await api('/dashboard/ssh/personal/start',{});toast('Personal Runner dispatched · request '+result.request_id);await load(true);renderSshManagement();}
 catch(e){toast('Personal Runner start failed: '+e.message,true);}
}
async function stopPersonalRunner(runId){
 if(!confirm('Stop Personal Runner workflow #'+runId+' now? The runner will be retired and its Tailscale device removed after GitHub confirms completion.'))return;
 try{const result=await api('/dashboard/ssh/personal/'+encodeURIComponent(runId)+'/stop',{});toast(result.stop_signal_sent?'Stop signal sent · workflow cancellation requested':'Workflow cancellation requested · remote stop signal unavailable');await load(true);renderSshManagement();}
 catch(e){toast('Personal Runner stop failed: '+e.message,true);}
}
function cleanSshOutput(value){
 return String(value)
  .replace(/\\x1b\\][\\s\\S]*?(?:\\x07|\\x1b\\\\)/g,'')
  .replace(/\\x1b[P^_][\\s\\S]*?\\x1b\\\\/g,'')
  .replace(/\\x1b\\[[0-?]*[ -/]*[@-~]/g,'')
  .replace(/\\x1b[@-_]/g,'')
  .replace(/\\r/g,'')
  .replace(/[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]/g,'');
}
function renderSshSessionTabs(){const root=document.getElementById('sshSessionTabs');if(!root)return;root.replaceChildren();Object.entries(sshSessions).forEach(([id,s])=>{const b=node('button',id===sshSessionId?'success':'ghost',s.label+(s.alive?' · LIVE':' · ENDED'));b.onclick=()=>selectSshSession(id);root.append(b);});}
function selectSshSession(id){if(!sshSessions[id])return;sshSessionId=id;const s=sshSessions[id];document.getElementById('sshTerminal').classList.remove('hidden');document.getElementById('sshTerminalTitle').textContent=(s.alive?'CONNECTED':'SESSION ENDED')+' · '+s.label+' · ROOT';document.getElementById('sshTerminalOutput').textContent=s.output||'';document.getElementById('sshTerminalCommand').disabled=!s.alive;renderSshSessionTabs();const out=document.getElementById('sshTerminalOutput');out.scrollTop=out.scrollHeight;}
function appendSshOutput(value){const s=sshSessions[sshSessionId];if(!s)return;s.output+=cleanSshOutput(value);if(s.output.length>500000)s.output=s.output.slice(-500000);const out=document.getElementById('sshTerminalOutput');if(out){out.textContent=s.output;out.scrollTop=out.scrollHeight;}}
async function connectSsh(targetId,label){
 const terminal=document.getElementById('sshTerminal');terminal.classList.remove('hidden');
 const output=document.getElementById('sshTerminalOutput');
 const isAdmin=targetId==='admin-node';
 output.textContent='[UMN] '+(isAdmin?'Checking local Admin runner…':'Establishing encrypted Tailscale SSH connection…')+'\\n[UMN] Verifying target identity and online status…\\n';
 document.getElementById('sshTerminalTitle').textContent='CONNECTING · '+label+' · ROOT';
 document.getElementById('sshTerminalCommand').disabled=true;
 try{
  const result=await api('/dashboard/ssh/connect',{target_id:targetId});
  sshSessionId=result.session_id;
  sshSessions[sshSessionId]={label,targetId,output:'[OK] '+(isAdmin?'Admin runner verified.':'Encrypted Tailscale SSH connection established.')+'\\n[OK] Target identity verified.\\n[OK] Root shell started. Linux terminal output follows.\\n\\n',alive:true};
  selectSshSession(sshSessionId);
  document.getElementById('sshTerminalCommand').focus();
  if(!sshPollHandle)sshPollHandle=setInterval(pollSshOutput,300);
  await pollSshOutput();
 }catch(e){
  output.textContent+='[FAILED] '+(e.message||'SSH connection could not be established.')+'\\n';
  document.getElementById('sshTerminalTitle').textContent='CONNECTION FAILED · '+label;
  document.getElementById('sshTerminalCommand').disabled=true;
 }
}
async function pollSshOutput(){
 if(sshPollBusy)return;sshPollBusy=true;
 try{
  for(const id of Object.keys(sshSessions)){
   const s=sshSessions[id];if(!s.alive)continue;
   try{const r=await fetch('/dashboard/ssh/session/'+encodeURIComponent(id)+'/output',{cache:'no-store'});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||'SSH session unavailable');
    if(d.output){const bytes=Uint8Array.from(atob(d.output),ch=>ch.charCodeAt(0));s.output+=cleanSshOutput(new TextDecoder().decode(bytes));if(s.output.length>500000)s.output=s.output.slice(-500000);}
    if(!d.alive)s.alive=false;
   }catch(e){s.alive=false;s.output+='\\n[SESSION DISCONNECTED]\\n';}
  }
  if(sshSessionId&&sshSessions[sshSessionId]){const s=sshSessions[sshSessionId];const out=document.getElementById('sshTerminalOutput');if(out){const wasAtBottom=(out.scrollHeight-out.scrollTop-out.clientHeight)<32;const previousTop=out.scrollTop;const previousHeight=out.scrollHeight;const nextText=s.output;if(out.textContent!==nextText){out.textContent=nextText;if(wasAtBottom)out.scrollTop=out.scrollHeight;else out.scrollTop=Math.max(0,previousTop+(out.scrollHeight-previousHeight));}}document.getElementById('sshTerminalCommand').disabled=!s.alive;document.getElementById('sshTerminalTitle').textContent=(s.alive?'CONNECTED':'SESSION ENDED')+' · '+s.label+' · ROOT';}
  renderSshSessionTabs();
  if(!Object.values(sshSessions).some(s=>s.alive)&&sshPollHandle){clearInterval(sshPollHandle);sshPollHandle=null;}
 }finally{sshPollBusy=false;}
}
async function sendSshCommand(){
 if(!sshSessionId||!sshSessions[sshSessionId]?.alive)return;
 const input=document.getElementById('sshTerminalCommand');const value=input.value;if(!value)return;input.value='';
 try{await api('/dashboard/ssh/session/'+encodeURIComponent(sshSessionId)+'/input',{data:value+'\\n'});}catch(e){toast('SSH input failed: '+e.message,true);}
}
async function closeSshTerminal(hide=true){
 const id=sshSessionId;if(!id)return;
 try{await api('/dashboard/ssh/session/'+encodeURIComponent(id)+'/close',{});}catch(e){}
 delete sshSessions[id];sshSessionId=null;
 const next=Object.keys(sshSessions).pop();if(next){selectSshSession(next);}else{if(sshPollHandle)clearInterval(sshPollHandle);sshPollHandle=null;document.getElementById('sshTerminal').classList.add('hidden');renderSshSessionTabs();}
}
document.addEventListener('keydown',event=>{const input=document.getElementById('sshTerminalCommand');if(!input||document.activeElement!==input)return;if(event.key==='Enter'){event.preventDefault();sendSshCommand();}else if(event.ctrlKey&&event.key.toLowerCase()==='c'&&!input.value){event.preventDefault();if(sshSessionId)api('/dashboard/ssh/session/'+encodeURIComponent(sshSessionId)+'/input',{data:'\\u0003'}).catch(()=>{});}});

function renderActivity(){const root=document.getElementById('activityList');root.replaceChildren();const q=(document.getElementById('activitySearch')?.value||'').toLowerCase();const f=document.getElementById('activityFilter')?.value||'all';const items=snapshot.commands.filter(x=>(f==='all'||x.status===f)&&(!q||[x.instance_id,x.command,x.result,x.status].join(' ').toLowerCase().includes(q))).slice().reverse();document.getElementById('queueCount').textContent=items.length+' events';if(!items.length){root.append(node('div','empty','No matching command activity.'));return;}items.forEach(x=>{const row=node('div','event');const main=node('div','eventmain');main.append(node('b','',String(x.command||'COMMAND').toUpperCase()+' · '+(x.instance_id||'unknown')));main.append(node('div','muted',(x.result||x.reason||'Command '+(x.status||'queued'))));const right=node('div','eventtime',(x.created_at||'')+' · '+(x.status||'queued').toUpperCase());row.append(main,right);root.append(row);});}
function renderOverview(){document.getElementById('total').textContent=snapshot.total;document.getElementById('online').textContent=snapshot.connected;document.getElementById('offline').textContent=snapshot.total-snapshot.connected;document.getElementById('locked').textContent=snapshot.instances.filter(x=>x.locked).length;document.getElementById('sideUpdated').textContent='Updated '+(snapshot.updated_at||'—');document.getElementById('systemUpdated').textContent=snapshot.updated_at||'—';document.getElementById('systemTotal').textContent=snapshot.total;document.getElementById('systemEpoch').textContent=snapshot.registration_epoch||1;const a=document.getElementById('overviewRunners');a.replaceChildren();if(!snapshot.instances.length)a.append(node('div','empty','No runners registered yet.'));snapshot.instances.slice().sort((x,y)=>Number(y.locked)-Number(x.locked)).slice(0,4).forEach(x=>a.append(renderRunner(x,true)));const c=document.getElementById('overviewActivity');c.replaceChildren();if(!snapshot.commands.length)c.append(node('div','empty','No command activity yet.'));snapshot.commands.slice().reverse().slice(0,6).forEach(x=>{const row=node('div','event');row.append(node('div','eventmain',(x.instance_id||'runner')+' · '+(x.command||'command')+' · '+(x.status||'queued')),node('div','eventtime',x.created_at||''));c.append(row);});}
async function refreshLiveLogs(){if(currentPage!=='management')return;for(const x of snapshot.instances){const id=x.instance_id;if(!id)continue;const state=liveLogCache[id]||(liveLogCache[id]={seq:0,text:'',run_id:''});try{let r=await fetch('/dashboard/logs/'+encodeURIComponent(id)+'?after='+state.seq,{cache:'no-store'});if(!r.ok)continue;let d=await r.json();if(state.run_id&&state.run_id!==d.run_id){state.seq=0;state.text='';state.archive=false;r=await fetch('/dashboard/logs/'+encodeURIComponent(id)+'?after=0',{cache:'no-store'});if(!r.ok)continue;d=await r.json();}state.run_id=d.run_id||'';for(const event of (d.events||[])){state.seq=Math.max(state.seq,Number(event.seq)||0);state.text+='\\n['+(event.time||'')+'] ['+(event.source||'runner')+'] '+(event.text||'');}const textLimit=state.archive?10000000:8000000;if(state.text.length>textLimit)state.text=state.text.slice(-textLimit);const pre=document.getElementById('live-log-'+id);if(pre&&d.events&&d.events.length){const atBottom=pre.scrollHeight-pre.scrollTop-pre.clientHeight<45;pre.textContent=state.text.trimStart();if(atBottom)pre.scrollTop=pre.scrollHeight;}}catch(e){}}}
async function loadFullActionsLogs(id){try{const r=await fetch('/dashboard/logs/'+encodeURIComponent(id)+'/github',{cache:'no-store'});let d={};try{d=await r.json()}catch(e){}if(!r.ok)throw new Error(d.error||('GitHub log download failed ('+r.status+')'));const state=liveLogCache[id]||(liveLogCache[id]={seq:0,text:''});state.archive=true;state.run_id=d.run_id||state.run_id;state.text+='\\n\\n===== COMPLETE GITHUB ACTIONS LOG ARCHIVE · RUN '+d.run_id+' =====\\n'+(d.text||'(No job logs returned.)');if(state.text.length>10000000)state.text=state.text.slice(-10000000);const pre=document.getElementById('live-log-'+id);if(pre){pre.textContent=state.text;pre.scrollTop=pre.scrollHeight;}toast('Complete GitHub Actions logs loaded · '+id);}catch(e){toast(e.message,true);}}
async function load(manual=false){if(refreshInFlight)return;refreshInFlight=true;try{const r=await fetch('/dashboard/data',{cache:'no-store'});if(!r.ok)throw new Error('Dashboard session expired or registry unavailable');const d=await r.json();snapshot=d;renderOverview();if(manual&&currentPage==='management')renderManagement();if(manual&&currentPage==='activity')renderActivity();if(currentPage==='management')refreshManagementStates();if(currentPage==='ssh')renderSshManagement();await refreshLiveLogs();document.getElementById('connectionBadge').textContent='● LIVE';document.getElementById('connectionBadge').className='badge online';document.getElementById('healthBadge').textContent='CONNECTED';if(manual)toast('Registry refreshed.');}catch(e){document.getElementById('connectionBadge').textContent='● DISCONNECTED';document.getElementById('connectionBadge').className='badge offline';document.getElementById('healthBadge').textContent='UNAVAILABLE';if(manual)toast(e.message,true);}finally{refreshInFlight=false;}}
async function setLock(id,locked){if(!confirm((locked?'Lock ':'Unlock ')+id+'? '+(locked?'Minecraft will stop and future starts will be denied.':'Master policy will permit future starts.')))return;try{await api('/dashboard/'+(locked?'lock':'unlock'),{instance_id:id});toast(locked?'ACCESS DENIED policy enabled for '+id:'Runner unlocked: '+id);await load(true);}catch(e){toast(e.message,true);}}
async function waitForRunnerStart(id,previousSeen,workflowUrl){const deadline=Date.now()+360000;let runnerConnected=false;let lastState='not registered';while(Date.now()<deadline){await new Promise(resolve=>setTimeout(resolve,3000));const response=await fetch('/dashboard/data',{cache:'no-store'});if(!response.ok)throw new Error('GitHub accepted START, but DASHBIRD lost its registry connection while waiting for the runner.');const data=await response.json();const item=(data.instances||[]).find(x=>x.instance_id===id);if(!item)continue;if(item.revoked||item.locked)throw new Error('GitHub accepted START, but Admin policy blocked the runner: '+(item.lock_reason||'ACCESS DENIED'));if(item.online&&item.last_seen&&item.last_seen!==previousSeen){runnerConnected=true;lastState=item.status||'unknown';if(lastState==='online')return {item,ready:true};}}if(runnerConnected)throw new Error('The runner connected, but Minecraft did not report READY within 6 minutes (last state: '+lastState+'). Check the live console and workflow logs: '+(workflowUrl||'GitHub Actions'));throw new Error('GitHub accepted START, but the runner never checked in within 6 minutes. Check the workflow logs: '+(workflowUrl||'GitHub Actions'));}
async function send(id,action){const promptText=action==='start'?'START · '+id+'? DASHBIRD will launch this instance workflow and wait for its runner to check in.':action==='end_session'?'STOP · '+id+'? Minecraft will shut down gracefully and its GitHub Actions session will end.':action.toUpperCase()+' · '+id+'?';if(!confirm(promptText))return;try{const previousSeen=(snapshot.instances.find(x=>x.instance_id===id)||{}).last_seen||'';const d=await api('/dashboard/command',{instance_id:id,command:action});if(action==='start'&&d.dispatched){toast(d.already_active?'✓ Reusing the existing Hosting workflow · START command queued':(d.persistence_warning?'✓ GitHub accepted START · registry metadata will reconcile on the next heartbeat':'✓ GitHub accepted START · waiting for the instance runner…'));const result=await waitForRunnerStart(id,previousSeen,d.workflow_url);if(result.ready)toast('✓ START CONFIRMED · runner connected and Minecraft process is online · '+id);else toast('✓ RUNNER CONNECTED · workflow is active, but Minecraft is not yet reported online · '+id);}else{toast(d.dispatched?(action==='end_session'?'GitHub Actions STOP confirmed · '+id:'GitHub Actions command accepted · '+id):'Command queued · '+(d.command?.command_id||action));}await load(true);}catch(e){toast('START/COMMAND FAILED: '+e.message,true);}}
async function sendCommand(id,command){try{const d=await api('/dashboard/command',{instance_id:id,command:'console',console_command:command});toast('Console command queued · '+d.command.command_id);await load(true);}catch(e){toast(e.message,true);}}
async function copyTailscaleShare(id){try{const d=await readApi(await fetch('/dashboard/share/'+encodeURIComponent(id),{cache:'no-store'}));try{await navigator.clipboard.writeText(d.invite_url);}catch(e){}prompt('Official Tailscale invitation for '+id+':',d.invite_url);toast('Official Tailscale share link retrieved.');}catch(e){toast(e.message,true);}}
async function regenerateTailscaleShare(id){if(!confirm('Revoke the current invitation/share for '+id+' and create a new single-use Tailscale invitation?'))return;try{const d=await api('/dashboard/share',{instance_id:id});try{await navigator.clipboard.writeText(d.invite_url);}catch(e){}prompt('New official Tailscale invitation for '+id+':',d.invite_url);toast('New Tailscale share created; previous share revoked.');await load(true);}catch(e){toast('TAILSCALE SHARE FAILED: '+e.message,true);}}
async function revokeInstance(id){if(!confirm('Revoke '+id+'? This permanently blocks its current registration.'))return;try{await api('/dashboard/revoke',{instance_id:id});toast('Runner revoked.');await load(true);}catch(e){toast(e.message,true);}}
async function resetPassword(id){if(!confirm('Create a one-time Owner password reset link for '+id+'? Any older reset link for this runner will stop working.'))return;try{const d=await api('/dashboard/reset-password',{instance_id:id});const link=d.reset_url;try{await navigator.clipboard.writeText(link);}catch(e){}prompt('One-time reset link for '+id+' (also copied when clipboard access is available):',link);toast('Reset link created · expires in 30 minutes.');}catch(e){toast(e.message,true);}}
function showResetProgress(percent,message){const panel=document.getElementById('resetProgress');const fill=document.getElementById('resetProgressFill');const label=document.getElementById('resetProgressPercent');const detail=document.getElementById('resetProgressMessage');panel.classList.remove('hidden');const value=Math.max(0,Math.min(100,Number(percent)||0));fill.style.width=value+'%';label.textContent=value+'%';detail.textContent=message||'Working…';}
function hideResetProgress(){document.getElementById('resetProgress').classList.add('hidden');document.querySelectorAll('button[onclick="resetAllRunners()"]').forEach(button=>button.disabled=false);}
async function resetAllRunners(){if(window.resetAllInProgress)return;const phrase=prompt('This marks every registered instance RESETTED, clears stale commands and lock policies, and safely ends active workflows. START remains available. Type RESET ALL RUNNERS to confirm.');if(phrase!=='RESET ALL RUNNERS')return;window.resetAllInProgress=true;document.querySelectorAll('button[onclick="resetAllRunners()"]').forEach(button=>button.disabled=true);showResetProgress(2,'Starting the master reset…');try{const started=await api('/dashboard/reset-runners',{confirmation:phrase});if(!started.job_id)throw new Error('Admin did not return a reset job ID.');let result=null;while(true){await new Promise(resolve=>setTimeout(resolve,450));const response=await fetch('/dashboard/reset-runners/status/'+encodeURIComponent(started.job_id),{cache:'no-store'});let state={};try{state=await response.json()}catch(e){}if(!response.ok)throw new Error(state.error||('Reset status unavailable ('+response.status+').'));showResetProgress(state.progress,state.message);if(state.status==='completed'){result=state;break;}if(state.status==='failed')throw new Error(state.error||'The master reset failed.');}showResetProgress(100,'Instances preserved as RESETTED; active workflows safely closed.');await new Promise(resolve=>setTimeout(resolve,450));hideResetProgress();await load(true);toast('✓ RESET ALL COMPLETED · '+(result.resetted_runners||0)+' instances preserved as RESETTED · '+(result.shutdown_requested||0)+' safe shutdowns acknowledged · epoch '+result.registration_epoch);}catch(e){hideResetProgress();toast('RESET ALL FAILED: '+e.message,true);}finally{window.resetAllInProgress=false;document.querySelectorAll('button[onclick="resetAllRunners()"]').forEach(button=>button.disabled=false);}}
async function nuclearPurge(){
 if(window.nuclearPurgeBusy)return;
 if(!confirm('NUCLEAR PURGE permanently rewrites Admin and Admin-Vault history and removes repository data. This cannot be undone. Continue to the authorization challenge?'))return;
 const password=prompt('Re-enter the DASHBIRD Admin password to request a one-time purge challenge.');
 if(!password)return;
 window.nuclearPurgeBusy=true;
 try{
  const challenge=await api('/dashboard/nuclear-purge/challenge',{password});
  const phrase=prompt('Final confirmation. Type exactly: '+challenge.confirmation_phrase);
  if(phrase!==challenge.confirmation_phrase)return;
  const result=await api('/dashboard/nuclear-purge/execute',{password,request_id:challenge.request_id,confirmation:phrase});
  toast('Nuclear Purge dispatched to GitHub Actions · '+(result.workflow_url||'open Admin Actions to monitor'));
 }catch(e){toast('NUCLEAR PURGE NOT DISPATCHED: '+e.message,true);}
 finally{window.nuclearPurgeBusy=false;}
}

const caConfigFields=['caCommonName','caOrganization','caOrganizationalUnit','caCountry','caState','caLocality','caEmail','caValidity','caRsaBits','caSignatureHash','caPathLength','caDnsNames'];
function rootCaConfigFromForm(){return {
 common_name:document.getElementById('caCommonName').value.trim(),
 organization:document.getElementById('caOrganization').value.trim(),
 organizational_unit:document.getElementById('caOrganizationalUnit').value.trim(),
 country:document.getElementById('caCountry').value.trim(),
 state:document.getElementById('caState').value.trim(),
 locality:document.getElementById('caLocality').value.trim(),
 email:document.getElementById('caEmail').value.trim(),
 validity_days:Number(document.getElementById('caValidity').value),
 rsa_bits:Number(document.getElementById('caRsaBits').value),
 signature_hash:document.getElementById('caSignatureHash').value,
 path_length:Number(document.getElementById('caPathLength').value),
 permitted_dns_names:document.getElementById('caDnsNames').value.split(/[\\n,;]+/).map(x=>x.trim()).filter(Boolean)
};}
function fillRootCaConfig(config){if(!config)return;const map={caCommonName:'common_name',caOrganization:'organization',caOrganizationalUnit:'organizational_unit',caCountry:'country',caState:'state',caLocality:'locality',caEmail:'email',caValidity:'validity_days',caRsaBits:'rsa_bits',caSignatureHash:'signature_hash',caPathLength:'path_length',caDnsNames:'permitted_dns_names'};for(const [id,key] of Object.entries(map)){const el=document.getElementById(id);if(!el)continue;const value=config[key];if(value!==undefined&&value!==null)el.value=Array.isArray(value)?value.join('\\n'):String(value);}}
async function loadCertificates(){
 const badge=document.getElementById('caStateBadge');const waiting=document.getElementById('caWaiting');const details=document.getElementById('caDetails');const draft=document.getElementById('caDraftNote');
 if(!badge)return;badge.textContent='CHECKING';badge.className='badge';waiting.classList.remove('hidden');
 try{
  const d=await readApi(await fetch('/dashboard/certificates/status',{cache:'no-store'}));
  fillRootCaConfig(d.config||{});
  if(d.created){
   badge.textContent='● CREATED';badge.className='badge online';waiting.classList.add('hidden');details.classList.remove('hidden');draft.classList.add('hidden');
   document.getElementById('caCreatedAt').textContent=d.created_at||'—';
   document.getElementById('caUpdatedAt').textContent=d.updated_at||'—';
   document.getElementById('caNotAfter').textContent=d.not_after||'—';
   document.getElementById('caSerial').textContent=d.serial_number||'—';
   document.getElementById('caVersion').textContent=d.certificate_version||'X.509 v3';
   document.getElementById('caFingerprint').textContent=d.fingerprint_sha256||'—';
   document.getElementById('caSubject').textContent='Subject: '+(d.subject||'—')+' · Issuer: '+(d.issuer||'—');
  }else{
   badge.textContent=d.state==='draft'?'DRAFT · NOT CREATED':'NOT CREATED';badge.className='badge offline';
   waiting.classList.remove('hidden');details.classList.add('hidden');draft.classList.toggle('hidden',d.state!=='draft');
  }
 }catch(e){badge.textContent='STATUS UNAVAILABLE';badge.className='badge offline';waiting.classList.remove('hidden');details.classList.add('hidden');toast('Certificate status: '+e.message,true);}
}
function setCaProgress(percent,label,detail,isError=false){
 const panel=document.getElementById('caProgress');if(!panel)return;
 const value=Math.max(0,Math.min(100,Number(percent)||0));
 panel.classList.remove('hidden');
 document.getElementById('caProgressFill').style.width=value+'%';
 document.getElementById('caProgressPercent').textContent=value+'%';
 document.getElementById('caProgressLabel').textContent=label;
 document.getElementById('caProgressDetail').textContent=detail||'';
 document.getElementById('caProgressFill').style.background=isError?'var(--red)':'var(--green)';
}
async function saveRootCaConfig(){
 setCaProgress(10,'Validating certificate settings…','Checking required and optional X.509 fields.');
 try{
  await api('/dashboard/certificates/config',{config:rootCaConfigFromForm()});
  setCaProgress(100,'Configuration saved ✓','The configuration draft is committed to the persistent Admin database.');
  toast('✓ Root CA configuration saved to persistent Admin database.');
  await loadCertificates();
 }catch(e){setCaProgress(100,'Configuration save failed',e.message,true);toast('Configuration save failed: '+e.message,true);}
}
async function createRootCa(){
 const confirmation=prompt('Type exactly CREATE UMN ROOT CA to create the cryptographic root certificate.');
 if(confirmation!=='CREATE UMN ROOT CA')return;
 const password=prompt('Re-enter the current DASHBIRD Admin password to authorize Root CA creation.');
 if(!password)return;
 setCaProgress(8,'Validating and saving configuration…','The required certificate fields are checked before key generation.');
 try{
  await api('/dashboard/certificates/config',{config:rootCaConfigFromForm()});
  setCaProgress(28,'Generating the Root CA key pair…','Generating the RSA key and X.509 v3 certificate in the Admin process.');
  const d=await api('/dashboard/certificates/create',{password,confirmation,config:rootCaConfigFromForm()});
  setCaProgress(76,'Persisting encrypted Root CA…','The public certificate and AES-256-GCM encrypted private-key envelope have been committed.');
  setCaProgress(91,'Notifying Minecraft Hosting runners…','Queued refresh_ca for '+(d.notified_runners||0)+' registered runner(s). Online runners receive it on their next poll; offline runners receive it when they reconnect.');
  setCaProgress(100,'Root CA created and saved ✓','The private key remains encrypted in Admin. Mail TLS renewal: '+(d.mail_certificate||'deferred')+'.');
  toast('✓ UMN Root CA created and stored. Runner refresh commands queued: '+(d.notified_runners||0)+'. Mail TLS: '+(d.mail_certificate||'deferred')+'.');
  if(d.warning)toast(d.warning,true);
  await loadCertificates();
 }catch(e){setCaProgress(100,'Root CA creation failed',e.message,true);toast('Root CA creation failed: '+e.message,true);}
}
async function deleteRootCa(){
 if(!confirm('This deletes the active Root CA record and encrypted signing key from the current Admin database and queues removal of runner caches. Previously installed CA certificates remain trusted until removed manually from each device. Encrypted historical copies may remain in Git history until Nuclear Purge rewrites repository history. Continue?'))return;
 const confirmation=prompt('Type exactly DELETE UMN ROOT CA to confirm full deletion.');
 if(confirmation!=='DELETE UMN ROOT CA')return;
 const password=prompt('Re-enter the current DASHBIRD Admin password to authorize deletion.');
 if(!password)return;
 setCaProgress(20,'Authorizing Root CA deletion…','The Admin password and exact confirmation are required.');
 try{
  const d=await api('/dashboard/certificates/delete',{password,confirmation});
  setCaProgress(90,'Removing certificate from runner caches…','Removal commands queued for '+(d.notified_runners||0)+' registered runner(s). Already installed trust certificates still require manual removal from device trust stores.');
  setCaProgress(100,'Active Root CA deleted ✓','The current database record and encrypted key are removed. Historical Git commits may retain encrypted snapshots until Nuclear Purge.');
  toast('Root CA deleted. Runner refresh commands queued: '+(d.notified_runners||0)+'. Mail TLS fallback: '+(d.mail_certificate||'deferred')+'.');
  if(d.warning)toast(d.warning,true);
  await loadCertificates();
 }catch(e){setCaProgress(100,'Root CA deletion failed',e.message,true);toast('Root CA deletion failed: '+e.message,true);}
}

let gpuPairingCode='',gpuPairingTimer=null,gpuRefreshTimer=null,gpuWaitingForPair=false;
async function gpuRequest(url,payload){
 const r=await fetch(url,{method:payload?'POST':'GET',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:payload?JSON.stringify({...payload,csrf}):undefined,cache:'no-store'});
 const d=await r.json();if(!r.ok)throw Error(d.error||'GPU Manager request failed');return d;
}
function gpuEsc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function loadGpuManager(){
 const root=document.getElementById('gpuDeviceList');if(!root)return;
 try{
  const d=await gpuRequest('/dashboard/gpus/data');
  document.getElementById('gpuCount').textContent=(d.devices||[]).length+' device(s)';
  root.replaceChildren();
  if(!(d.devices||[]).length)root.innerHTML='<div class="empty">No GPUs associated yet. Connect a Colab or Kaggle session to begin.</div>';
  (d.devices||[]).forEach(g=>{
   const card=document.createElement('article');card.className='runner';
   const online=!!g.online;
   const title=document.createElement('div');title.className='runnerhead';
   title.innerHTML='<div><div class="runnername">'+gpuEsc(g.gpu_name||'GPU not detected')+'</div><div class="badges"><span class="badge '+(online?'online':'offline')+'">'+(online?'● ONLINE':'● OFFLINE')+'</span><span class="badge '+(g.inference_ready?'online':'offline')+'">'+(g.inference_ready?(g.worker_state==='ready'||g.worker_state==='busy'?'AI OPERATIONAL':'AI PARTIAL'):(online?'VERIFYING AI':'AI OFFLINE'))+'</span><span class="badge">'+gpuEsc(g.provider||g.runtime||'GPU provider').toUpperCase()+'</span><span class="badge">PYTHON 3</span></div></div><div class="muted" style="font-size:11px">'+gpuEsc(g.device_id)+'</div>';
   const info=document.createElement('div');info.className='runnerinfo';
   const sessionLabel=g.stop_reason==='cell_interrupted'?'Stopped by notebook cell · confirmed':(online?'Active · heartbeat flowing':'Offline · heartbeat timeout');
   const inferenceLabel=g.inference_ready?((g.worker_state==='ready'||g.worker_state==='busy'?'Operational':'Partially verified')+' · '+(g.models_supported||[]).join(', ')):(online?'Verifying CUDA inference':'Unavailable');
   const metrics=[['Session',sessionLabel],['AI inference',inferenceLabel],['Verified models',(g.models_supported||[]).join(', ')||'Not verified'],['Worker state',g.worker_state||'—'],['Stopped at',g.stopped_at?new Date(g.stopped_at).toLocaleString():'—'],['Driver',g.driver_version||'Not reported'],['CUDA',g.cuda_version||'Not reported'],['VRAM',g.memory_total_mb?g.memory_used_mb+' / '+g.memory_total_mb+' MB':'Not reported'],['GPU load',g.utilization_gpu_percent+'%'],['Memory load',g.utilization_memory_percent+'%'],['Temperature',g.temperature_c?g.temperature_c+' °C':'Not reported'],['GPU count',g.gpu_count],['Compute capability',g.compute_capability||'Not reported'],['PyTorch',g.torch_version||'Not reported'],['CPU cores',g.cpu_count??'Not reported'],['CPU usage',Number(g.cpu_percent||0)+'%'],['CPU load (1m)',g.cpu_load_1m??'Not reported'],['RAM',g.ram_total_mb?(g.ram_used_mb+' / '+g.ram_total_mb+' MB · '+g.ram_available_mb+' MB available'):'Not reported'],['Disk',g.disk_total_gb?(g.disk_free_gb+' / '+g.disk_total_gb+' GB free/total'):'Not reported'],['Processes',g.process_count??'Not reported'],['Python',g.python_version||'Not reported'],['Platform',g.platform||'Not reported'],['Last heartbeat',g.last_seen?new Date(g.last_seen).toLocaleString():'Never']];
   info.innerHTML=metrics.map(x=>'<span><b>'+gpuEsc(x[0])+':</b> '+gpuEsc(x[1])+'</span>').join('');
   const progress=document.createElement('section');progress.style.cssText='margin-top:12px;padding:12px;border:1px solid #344968;border-radius:12px;background:#0b1427';
   const pct=Math.max(0,Math.min(100,Number(g.progress_percent)||0));const ps=String(g.progress_status||'running');
   const heading=document.createElement('div');heading.style.cssText='display:flex;justify-content:space-between;gap:12px;font-weight:700;font-size:13px';heading.append(node('span','',g.progress_step||'Waiting for worker progress…'),node('strong','',pct.toFixed(1)+'%'));
   const track=document.createElement('div');track.style.cssText='height:9px;margin:9px 0;background:#24364f;border-radius:99px;overflow:hidden';
   const fill=document.createElement('div');fill.style.cssText='height:100%;width:'+pct+'%;border-radius:99px;background:'+(ps==='error'?'#ff6464':ps==='success'?'#53d69a':'#63c8f5')+';transition:width .25s ease';track.append(fill);
   const detail=node('div','muted',(g.progress_detail||'Waiting for detailed worker status.')+' · Updated '+(g.progress_updated_at?Math.max(0,Math.round(Date.now()/1000-Number(g.progress_updated_at)))+'s ago':'—'));detail.style.cssText='font-size:12px;line-height:1.5;overflow-wrap:anywhere';progress.append(heading,track,detail);
   if(g.progress_error){const err=node('div','','ERROR: '+g.progress_error);err.style.cssText='color:#ff8585;font-size:12px;margin-top:8px;white-space:pre-wrap;overflow-wrap:anywhere';progress.append(err);}card.append(progress);
   const tests=Array.isArray(g.model_test_results)?g.model_test_results:[];
   if(tests.length){const results=document.createElement('section');results.style.cssText='margin-top:10px;padding:12px;border:1px solid #344968;border-radius:12px;background:#0b1427';
    results.append(node('div','', 'MODEL TEST RESULTS'));tests.forEach(t=>{const row=document.createElement('div');row.style.cssText='padding:8px 0;border-top:1px solid #263852;font-size:12px;line-height:1.5';
     const passed=t.status==='passed';row.append(node('div','', (passed?'✓ ':'✕ ')+t.model+' · '+String(t.status||'unknown').toUpperCase()+(t.elapsed_seconds?' · '+t.elapsed_seconds+'s':'')));
     if(t.gpu_process_memory_mb)row.append(node('div','muted','GPU memory evidence: '+t.gpu_process_memory_mb+' MB · '+(t.gpu_verification_method==='device_memory_delta'?'device memory delta':'process-attributed VRAM')+(t.gpu_count?' · '+t.gpu_count+' GPU(s)':'')));
     if(t.response)row.append(node('div','muted','Test response: '+t.response));
     if(t.error){const err=node('div','', 'Test error: '+t.error);err.style.cssText='color:#ff8585;white-space:pre-wrap;overflow-wrap:anywhere';row.append(err);}
     results.append(row);
    });card.append(results);
   }card.append(progress);
   const actions=document.createElement('div');actions.className='runneractions';
   const replace=document.createElement('button');replace.className='warn';replace.textContent='Replace GPU';replace.disabled=online;replace.onclick=()=>replaceGpu(g.device_id);
   const del=document.createElement('button');del.className='danger';del.textContent='Delete';del.onclick=()=>deleteGpu(g.device_id);
   actions.append(replace,del);card.append(title,info,actions);root.append(card);
  });
  if(gpuWaitingForPair)await pollGpuPairing();
 }catch(e){root.innerHTML='<div class="empty">'+gpuEsc(e.message)+'</div>';}
}
async function startGpuPairing(replaceId=''){
 try{
  const provider=document.getElementById('gpuProvider').value;
  const providerLink=document.getElementById('gpuProviderLink');
  if(providerLink){providerLink.href=provider==='kaggle'?'https://www.kaggle.com/code':'https://colab.research.google.com';providerLink.textContent=provider==='kaggle'?'Open Kaggle Notebooks ↗':'Open Google Colab ↗';}
  const d=await gpuRequest('/dashboard/gpus/session/start',{provider,environment:document.getElementById('gpuEnvironment').value,replace_id:replaceId});
  gpuPairingCode=d.code;document.getElementById('gpuPairCode').textContent=d.code;
  document.getElementById('gpuCodeWrap').classList.remove('hidden');
  document.getElementById('gpuPairingStatus').textContent='Private Tailscale route ready · '+d.private_api+' · Pairing code expires in 10 minutes.';
  gpuWaitingForPair=false;if(gpuPairingTimer)clearInterval(gpuPairingTimer);
  toast('Private Tailscale GPU pairing created.');
 }catch(e){toast('GPU pairing could not start: '+e.message,true);document.getElementById('gpuPairingStatus').textContent=e.message;}
}
async function copyGpuCode(){
 try{await navigator.clipboard.writeText(document.getElementById('gpuPairCode').textContent);toast('GPU worker cell copied. Paste it into the selected provider’s Python, R or Julia notebook.');}
 catch(e){const el=document.getElementById('gpuPairCode');const range=document.createRange();range.selectNodeContents(el);const sel=window.getSelection();sel.removeAllRanges();sel.addRange(range);toast('Select and copy the code manually.');}
}
function gpuCopiedAndWait(){
 gpuWaitingForPair=true;document.getElementById('gpuPairingWait').classList.remove('hidden');document.getElementById('gpuPairingStatus').textContent='Waiting for the Colab notebook to send its one-time pairing signal…';
 if(gpuPairingTimer)clearInterval(gpuPairingTimer);
 gpuPairingTimer=setInterval(pollGpuPairing,2500);pollGpuPairing();
}
async function pollGpuPairing(){
 if(!gpuWaitingForPair)return;
 try{
  const d=await gpuRequest('/dashboard/gpus/pairing');
  if(d.paired){gpuWaitingForPair=false;document.getElementById('gpuPairingWait').classList.add('hidden');clearInterval(gpuPairingTimer);gpuPairingTimer=null;gpuPairingCode='';document.getElementById('gpuCodeWrap').classList.add('hidden');document.getElementById('gpuPairingStatus').textContent='GPU paired. The selected provider is preparing CUDA llama.cpp and testing the three models; it becomes selectable only after a real inference test passes.';toast('GPU paired; verifying real AI inference.');await loadGpuManager();return;}
  if(!d.waiting){gpuWaitingForPair=false;document.getElementById('gpuPairingWait').classList.add('hidden');clearInterval(gpuPairingTimer);gpuPairingTimer=null;document.getElementById('gpuPairingStatus').textContent='Pairing request expired or was cancelled. Start a new session.';return;}
 }catch(e){document.getElementById('gpuPairingStatus').textContent=e.message;}
}
async function stopGpuPairing(){
 try{await gpuRequest('/dashboard/gpus/session/stop',{});gpuWaitingForPair=false;document.getElementById('gpuPairingWait').classList.add('hidden');if(gpuPairingTimer)clearInterval(gpuPairingTimer);gpuPairingTimer=null;gpuPairingCode='';document.getElementById('gpuCodeWrap').classList.add('hidden');document.getElementById('gpuPairingStatus').textContent='Private GPU pairing stopped.';toast('GPU pairing stopped.');}
 catch(e){toast(e.message,true);}
}
async function replaceGpu(deviceId){
 if(!confirm('Replace this OFFLINE GPU after a new Colab GPU pairs successfully? The old entry will be removed only when the replacement pairs.'))return;
 await startGpuPairing(deviceId);
}
async function deleteGpu(deviceId){
 if(!confirm('Delete GPU '+deviceId+' from DASHBIRD? Its session token will be revoked.'))return;
 try{await gpuRequest('/dashboard/gpus/delete',{device_id:deviceId});toast('GPU entry deleted.');await loadGpuManager();}
 catch(e){toast(e.message,true);}
}
gpuRefreshTimer=setInterval(()=>{const page=document.getElementById('page-gpus');if(page&&!page.classList.contains('hidden'))loadGpuManager()},5000);

load();refreshHandle=setInterval(()=>load(false),1000);
</script></body></html>"""


@app.get("/api/v1/updates/latest/<instance_id>")
def runner_latest_update(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    instance = load_registry().get("instances", {}).get(instance_id)
    if (not instance or instance.get("revoked") or instance.get("resetted")
            or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
        abort(403)
    index = read_json(RELEASES_INDEX_PATH, {"schema_version": 1, "releases": []})
    releases = index.get("releases", [])
    latest = releases[-1] if releases else None
    return jsonify(ok=True, current_version=CURRENT_UMN_VERSION, latest=latest,
                   releases=releases, public_key=public_key_pem())


@app.get("/api/v1/updates/<version>/download/<instance_id>")
def runner_download_update(version, instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        abort(404)
    try:
        version_tuple(version)
    except ValueError:
        abort(404)
    instance = load_registry().get("instances", {}).get(instance_id)
    if (not instance or instance.get("revoked") or instance.get("resetted")
            or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
        abort(403)
    target = RELEASES_DIR / (version + ".zip")
    if not target.is_file():
        abort(404)
    return send_file(target, mimetype="application/zip", as_attachment=True,
                     download_name=target.name, conditional=True)


@app.get("/dashboard/security")
def dashboard_security():
    if not dashboard_authenticated():
        abort(401)
    return jsonify(ok=True, state=security_state())


@app.post("/dashboard/security/approve")
def dashboard_security_approve():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    if str(payload.get("confirmation", "")) != "APPROVE SECURITY RECOVERY":
        return jsonify(ok=False, error="Exact confirmation phrase is required."), 400
    state = security_state()
    if state.get("status") != "blocked":
        return jsonify(ok=False, error="No active security lock exists."), 409
    state.update({"status": "clear", "pending_approval": False, "approved_at": utc_now(),
                  "unlocked_at_epoch": time.time(),
                  "approved_by": "authenticated DASHBIRD owner", "updated_at": utc_now()})
    approved = read_json(APPROVED_WORKFLOW_SHAS_PATH, {
        "schema_version": 1, "approved_workflow_shas": [], "approved_workflow_blob_shas": []
    })
    allowed = set(str(x).lower() for x in approved.get("approved_workflow_shas", []) if isinstance(x, str))
    allowed_blobs = set(str(x).lower() for x in approved.get("approved_workflow_blob_shas", []) if isinstance(x, str))
    if state.get("violations"):
        latest = state["violations"][-1]
        for sha_field, ref_field in (("workflow_sha", "workflow_ref"),
                                     ("job_workflow_sha", "job_workflow_ref")):
            candidate = str(latest.get(sha_field, ""))
            ref_value = str(latest.get(ref_field, ""))
            if re.fullmatch(r"[0-9a-fA-F]{40}", candidate):
                path = _workflow_ref_path(ref_value)
                if not path:
                    return jsonify(ok=False, error="The pending workflow reference is not an approved UMN workflow path."), 409
                blob_sha, lookup_error = _lookup_workflow_blob_sha(path, candidate)
                if lookup_error == "unavailable":
                    return jsonify(ok=False, error="GitHub could not verify the pending workflow file. Retry approval later."), 503
                if lookup_error == "not_found" or not blob_sha:
                    return jsonify(ok=False, error="GitHub did not return the exact workflow file for this commit. No approval was saved; retry after GitHub finishes publishing the commit."), 503
                # Trust immutable file content across later commits; do not rely
                # only on a commit SHA that changes even when workflow bytes do not.
                allowed.add(candidate.lower())
                allowed_blobs.add(blob_sha)
    approved["approved_workflow_shas"] = sorted(allowed)
    approved["approved_workflow_blob_shas"] = sorted(allowed_blobs)
    approved["updated_at"] = utc_now()
    atomic_json(SECURITY_STATE_PATH, state)
    persist_paths([APPROVED_WORKFLOW_SHAS_PATH, SECURITY_STATE_PATH], "DASHBIRD owner approved UMN security recovery")
    return jsonify(ok=True, state=state)



# DASHBIRD self-update center. Update packages contain real repository-relative
# files; ZIP paths and file hashes are checked before any write is made.
DASHBIRD_UPDATE_HISTORY_PATH = ROOT / "database" / "dashbird-update-history.json"
DASHBIRD_UPDATE_RUNTIME_DIR = ROOT / "runtime" / "dashbird-updates"
DASHBIRD_UPDATE_JOB_PATH = DASHBIRD_UPDATE_RUNTIME_DIR / "active-job.json"
DASHBIRD_UPDATE_LOCK = threading.RLock()
DASHBIRD_PROCESS_BOOT_ID = secrets.token_hex(12)
DASHBIRD_UPDATE_MIN_SECONDS = 10


def _dashbird_update_read_job():
    try:
        return read_json(DASHBIRD_UPDATE_JOB_PATH, {})
    except Exception:
        return {}


def _dashbird_update_write_job(job):
    DASHBIRD_UPDATE_RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
    atomic_json(DASHBIRD_UPDATE_JOB_PATH, job)


def _dashbird_update_history():
    data = read_json(DASHBIRD_UPDATE_HISTORY_PATH, {"schema_version": 1, "updates": []})
    if data.get("schema_version") != 1 or not isinstance(data.get("updates"), list):
        raise RuntimeError("DASHBIRD update history is invalid.")
    return data



def _dashbird_update_persist(paths, message):
    """Update releases are always committed to Admin/main, regardless of runner ref."""
    global BRANCH
    with PERSIST_LOCK:
        previous_branch = BRANCH
        BRANCH = "main"
        try:
            result = _persist_paths(paths, message)
            sync_admin_vault_snapshot()
            return result
        finally:
            BRANCH = previous_branch



def _dashbird_update_sync_systemd_units(paths):
    units = [str(path) for path in paths if str(path).startswith("systemd/")]
    if not units:
        return
    for relative in units:
        name = Path(relative).name
        if name not in {"umn-llama.service", "umn-llama-gemma.service", "postgresql.service", "stalwart.service"}:
            raise RuntimeError("Unsupported systemd unit installation target.")
        source = ROOT / relative
        target = "/etc/systemd/system/" + name
        if source.is_file():
            result = subprocess.run(
                ["sudo", "-n", "install", "-m", "0644", str(source), target],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False,
            )
        else:
            result = subprocess.run(
                ["sudo", "-n", "rm", "-f", target],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, check=False,
            )
        if result.returncode:
            raise RuntimeError("Unable to install updated service unit " + name + ": " +
                               (result.stderr or result.stdout or "install failed")[:300])
    result = subprocess.run(["sudo", "-n", "systemctl", "daemon-reload"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=30, check=False)
    if result.returncode:
        raise RuntimeError("systemd daemon-reload failed: " +
                           (result.stderr or result.stdout or "")[:300])


def _dashbird_update_service_restart(services):
    for service in services:
        if service == "admin_api":
            continue
        if service in {"umn-llama", "umn-llama-gemma", "postgresql", "stalwart"}:
            command = ["sudo", "-n", "systemctl", "restart", service + ".service"]
        elif service == "umn-coredns":
            command = ["sudo", "-n", "docker", "restart", "umn-coredns"]
        else:
            raise RuntimeError("Unrecognized service restart target: " + str(service))
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=90, check=False)
        if result.returncode:
            detail = (result.stderr or result.stdout or "service restart failed").strip()
            raise RuntimeError(service + " restart failed: " + detail[:400])


def _dashbird_update_backup(path, existed, contents, modes=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"schema_version": 1, "existed": sorted(existed),
                "modes": {name: int(mode) for name, mode in (modes or {}).items()}}
    temporary = path.with_suffix(path.suffix + ".tmp")
    with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=6) as archive:
        archive.writestr("backup-manifest.json", json.dumps(manifest, sort_keys=True))
        for name, data in contents.items():
            archive.writestr("payload/" + name, data)
    os.replace(temporary, path)


def _dashbird_update_restore_backup(backup_path, file_paths):
    with zipfile.ZipFile(backup_path, "r") as archive:
        manifest = json.loads(archive.read("backup-manifest.json").decode("utf-8"))
        existed = set(manifest.get("existed") or [])
        changed = []
        for name in file_paths:
            target = ROOT / name
            if name in existed:
                data = archive.read("payload/" + name)
                target.parent.mkdir(parents=True, exist_ok=True)
                temporary = target.with_name(target.name + ".dashbird-restore.tmp")
                temporary.write_bytes(data)
                mode = int((manifest.get("modes") or {}).get(name, 0o644))
                os.chmod(temporary, mode & 0o777)
                os.replace(temporary, target)
            else:
                target.unlink(missing_ok=True)
            changed.append(target)
    return changed


def _dashbird_update_atomic_write(path, data, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".dashbird-update.tmp")
    temporary.write_bytes(data)
    if mode is not None:
        os.chmod(temporary, int(mode) & 0o777)
    os.replace(temporary, path)


def _dashbird_update_worker(job_id, action, version=None):
    started = time.monotonic()
    backup_path = None
    changed_paths = []
    services = []
    history = None
    history_before = None
    release = None
    transaction_paths = []
    rollback_backup_path = None
    try:
        with DASHBIRD_UPDATE_LOCK:
            job = _dashbird_update_read_job()
            if job.get("job_id") != job_id:
                return
            job.update(state="applying" if action == "apply" else "downgrading",
                       action=action, progress=8, message="Preparing a transactional backup…",
                       boot_id=DASHBIRD_PROCESS_BOOT_ID, updated_at=utc_now())
            _dashbird_update_write_job(job)

        history = _dashbird_update_history()
        history_before = json.loads(json.dumps(history))
        if action == "apply":
            pending = DASHBIRD_UPDATE_RUNTIME_DIR / (job_id + ".pending.zip")
            raw = pending.read_bytes()
            inspected = inspect_dashbird_update_package(raw)
            manifest = inspected["manifest"]
            files = inspected["files"]
            services = manifest["restart_services"]
            job.update(progress=18, message="Validating every file and SHA-256 checksum…",
                       version=manifest["version"], title=manifest["title"])
            _dashbird_update_write_job(job)
            if any(item.get("version") == manifest["version"] for item in history["updates"]):
                raise RuntimeError("This update version already exists in update history; publish a new version number.")
            paths = sorted(files)
            transaction_paths = paths
            contents = {}
            existed = []
            modes = {}
            for name in paths:
                target = ROOT / name
                if target.is_symlink():
                    raise RuntimeError("Refusing to overwrite a symbolic link: " + name)
                if target.is_file():
                    existed.append(name)
                    contents[name] = target.read_bytes()
                    modes[name] = target.stat().st_mode & 0o777
            backup_rel = "database/dashbird-update-backups/" + job_id + ".zip"
            backup_path = ROOT / backup_rel
            _dashbird_update_backup(backup_path, existed, contents, modes)
            job.update(progress=32, message="Backup created; applying verified files…")
            _dashbird_update_write_job(job)
            for name, data in files.items():
                target = ROOT / name
                resolved = target.resolve()
                if ROOT.resolve() not in resolved.parents:
                    raise RuntimeError("Update target resolves outside the Admin repository: " + name)
                parent = target.parent
                while parent != ROOT and parent != parent.parent:
                    if parent.is_symlink():
                        raise RuntimeError("Refusing to write through a symbolic-link directory: " + name)
                    parent = parent.parent
                file_mode = (target.stat().st_mode & 0o777) if target.is_file() else (0o755 if target.suffix.lower() == ".sh" else 0o644)
                _dashbird_update_atomic_write(target, data, file_mode)
                changed_paths.append(target)
            _dashbird_update_sync_systemd_units(paths)
            release = {
                "job_id": job_id, "version": manifest["version"],
                "title": manifest["title"], "summary": manifest["summary"],
                "improvements": manifest["improvements"], "files": manifest["files"],
                "restart_services": services, "backup": backup_rel,
                "installed_at": utc_now(), "active": True,
                "archive_sha256": inspected["archive_sha256"],
            }
            history["updates"].append(release)
            history["updated_at"] = utc_now()
            history_path = DASHBIRD_UPDATE_HISTORY_PATH
            atomic_json(history_path, history)
            changed_paths.extend([backup_path, history_path])
            job.update(progress=56, message="Committing only changed files and rollback backup to Admin/main…")
            _dashbird_update_write_job(job)
            _dashbird_update_persist(changed_paths, "DASHBIRD: install " + manifest["version"] + " · " + manifest["title"])
            pending.unlink(missing_ok=True)
        elif action == "downgrade":
            release = next((item for item in history["updates"]
                            if item.get("version") == version and item.get("active")), None)
            if release is None:
                raise RuntimeError("The selected active update was not found.")
            backup_path = ROOT / str(release.get("backup") or "")
            if not backup_path.is_file() or backup_path.resolve().parent != (ROOT / "database" / "dashbird-update-backups").resolve():
                raise RuntimeError("The verified rollback archive is missing or unsafe.")
            file_paths = sorted((release.get("files") or {}).keys())
            for name in file_paths:
                current = ROOT / name
                if current.is_symlink():
                    raise RuntimeError("Refusing to downgrade a symbolic link: " + name)
                if current.is_file():
                    digest = hashlib.sha256(current.read_bytes()).hexdigest()
                    expected = str((release["files"].get(name) or {}).get("sha256") or "")
                    if digest != expected:
                        raise RuntimeError("Downgrade conflict: " + name + " changed after this update. Downgrade newer updates first.")
            services = list(release.get("restart_services") or [])
            transaction_paths = file_paths
            rollback_rel = "database/dashbird-update-backups/" + job_id + "-pre-downgrade.zip"
            rollback_backup_path = ROOT / rollback_rel
            rollback_contents = {name: (ROOT / name).read_bytes() for name in file_paths if (ROOT / name).is_file()}
            rollback_existed = list(rollback_contents)
            rollback_modes = {name: (ROOT / name).stat().st_mode & 0o777 for name in rollback_existed}
            _dashbird_update_backup(rollback_backup_path, rollback_existed, rollback_contents, rollback_modes)
            release["rollback_backup"] = rollback_rel
            job.update(progress=28, message="Restoring the exact pre-update file versions…",
                       version=release["version"], title=release.get("title", ""))
            _dashbird_update_write_job(job)
            changed_paths = _dashbird_update_restore_backup(backup_path, file_paths)
            _dashbird_update_sync_systemd_units(file_paths)
            release["active"] = False
            release["downgraded_at"] = utc_now()
            history["updated_at"] = utc_now()
            atomic_json(DASHBIRD_UPDATE_HISTORY_PATH, history)
            changed_paths.extend([DASHBIRD_UPDATE_HISTORY_PATH, rollback_backup_path])
            job.update(progress=58, message="Committing restored files and downgrade history to Admin/main…")
            _dashbird_update_write_job(job)
            _dashbird_update_persist(changed_paths, "DASHBIRD: downgrade " + str(release["version"]))
        else:
            raise RuntimeError("Unknown update operation.")

        job.update(progress=72, message="Restarting only affected services…")
        _dashbird_update_write_job(job)
        _dashbird_update_service_restart(services)
        minimum_wait = DASHBIRD_UPDATE_MIN_SECONDS - (time.monotonic() - started)
        if minimum_wait > 0:
            job.update(progress=88, message="Finalizing update safely…")
            _dashbird_update_write_job(job)
            time.sleep(minimum_wait)
        if "admin_api" in services:
            job.update(state="restarting", progress=96,
                       message="Restarting DASHBIRD API with the newly installed code…",
                       boot_id=DASHBIRD_PROCESS_BOOT_ID, updated_at=utc_now())
            _dashbird_update_write_job(job)
            time.sleep(0.5)
            # Exit with a dedicated code. The workflow-owned supervisor starts a
            # fresh interpreter after this process releases its listening sockets.
            os._exit(75)
        job.update(state="completed", progress=100,
                   message="Update operation completed successfully.",
                   completed_at=utc_now(), updated_at=utc_now())
        _dashbird_update_write_job(job)
    except Exception as exc:
        app.logger.exception("DASHBIRD update transaction %s failed.", job_id)
        try:
            restore_archive = backup_path if action == "apply" else rollback_backup_path
            if restore_archive and restore_archive.is_file() and transaction_paths:
                restore_paths = _dashbird_update_restore_backup(restore_archive, transaction_paths)
                _dashbird_update_sync_systemd_units(transaction_paths)
                if history_before is not None:
                    atomic_json(DASHBIRD_UPDATE_HISTORY_PATH, history_before)
                    restore_paths.append(DASHBIRD_UPDATE_HISTORY_PATH)
                _dashbird_update_persist(restore_paths, "DASHBIRD: rollback failed " + action + " transaction " + job_id)
                _dashbird_update_service_restart(services)
        except Exception:
            app.logger.exception("Automatic rollback for DASHBIRD update %s also failed.", job_id)
        job = _dashbird_update_read_job()
        job.update(state="failed", progress=100,
                   message="Update failed: " + str(exc)[:500],
                   error=str(exc)[:500], updated_at=utc_now())
        try:
            _dashbird_update_write_job(job)
        except Exception:
            app.logger.exception("Unable to persist DASHBIRD update failure state.")


@app.get("/dashboard/update-center/status")
def dashboard_update_center_status():
    if not dashboard_authenticated():
        abort(401)
    job = _dashbird_update_read_job()
    if job.get("state") == "restarting" and job.get("boot_id") != DASHBIRD_PROCESS_BOOT_ID:
        job.update(state="completed", progress=100,
                   message="DASHBIRD restarted successfully with the new version.",
                   completed_at=utc_now(), boot_id=DASHBIRD_PROCESS_BOOT_ID)
        _dashbird_update_write_job(job)
    history = _dashbird_update_history()
    active = [item for item in history["updates"] if item.get("active")]
    current_version = active[-1]["version"] if active else "base"
    return jsonify(ok=True, current_version=current_version, job=job,
                   updates=history["updates"])


@app.post("/dashboard/update-center/upload")
def dashboard_update_center_upload():
    if not dashboard_authenticated():
        abort(401)
    if not dashboard_csrf_ok():
        abort(403)
    current_job = _dashbird_update_read_job()
    if current_job.get("state") in {"queued", "applying", "downgrading", "restarting"}:
        return jsonify(ok=False, error="A DASHBIRD update operation is already running."), 409
    upload = request.files.get("package")
    if upload is None:
        return jsonify(ok=False, error="Choose a DASHBIRD update ZIP."), 400
    raw = upload.stream.read(128 * 1024 * 1024 + 1)
    if len(raw) > 128 * 1024 * 1024:
        return jsonify(ok=False, error="Update ZIP exceeds 128 MiB."), 413
    try:
        inspected = inspect_dashbird_update_package(raw)
        DASHBIRD_UPDATE_RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        job_id = secrets.token_hex(12)
        pending = DASHBIRD_UPDATE_RUNTIME_DIR / (job_id + ".pending.zip")
        _dashbird_update_atomic_write(pending, raw)
        manifest = inspected["manifest"]
        job = {
            "job_id": job_id, "state": "validated", "action": "apply",
            "progress": 0, "message": "ZIP validated. Waiting for owner approval.",
            "version": manifest["version"], "title": manifest["title"],
            "summary": manifest["summary"], "improvements": manifest["improvements"],
            "files": manifest["files"], "restart_services": manifest["restart_services"],
            "archive_sha256": inspected["archive_sha256"], "updated_at": utc_now(),
            "boot_id": DASHBIRD_PROCESS_BOOT_ID,
        }
        _dashbird_update_write_job(job)
        return jsonify(ok=True, job=job)
    except Exception as exc:
        app.logger.warning(
            "Rejected DASHBIRD update ZIP (%s): %s",
            type(exc).__name__, str(exc)[:240]
        )
        return jsonify(ok=False, error=str(exc)[:400]), 400


@app.post("/dashboard/update-center/<job_id>/apply")
def dashboard_update_center_apply(job_id):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    job = _dashbird_update_read_job()
    if job.get("job_id") != job_id or job.get("state") != "validated":
        return jsonify(ok=False, error="The validated update package is no longer available."), 409
    job.update(state="queued", action="apply", progress=1,
               message="Owner approved update. Preparing installation…", updated_at=utc_now())
    _dashbird_update_write_job(job)
    threading.Thread(target=_dashbird_update_worker, args=(job_id, "apply"),
                     daemon=True, name="dashbird-update-" + job_id).start()
    return jsonify(ok=True, job=job)


@app.post("/dashboard/update-center/downgrade")
def dashboard_update_center_downgrade():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    version = str(payload.get("version") or "").strip()
    if not version:
        return jsonify(ok=False, error="Select an update version to downgrade."), 400
    job = _dashbird_update_read_job()
    if job.get("state") in {"queued", "applying", "downgrading", "restarting"}:
        return jsonify(ok=False, error="Another DASHBIRD update operation is already running."), 409
    history = _dashbird_update_history()
    release = next((item for item in history["updates"]
                    if item.get("version") == version and item.get("active")), None)
    if release is None:
        return jsonify(ok=False, error="The selected active update was not found."), 404
    job_id = secrets.token_hex(12)
    job = {"job_id": job_id, "state": "queued", "action": "downgrade",
           "version": version, "title": release.get("title", ""),
           "progress": 1, "message": "Owner approved downgrade. Preparing rollback…",
           "updated_at": utc_now(), "boot_id": DASHBIRD_PROCESS_BOOT_ID}
    _dashbird_update_write_job(job)
    threading.Thread(target=_dashbird_update_worker, args=(job_id, "downgrade", version),
                     daemon=True, name="dashbird-downgrade-" + job_id).start()
    return jsonify(ok=True, job=job)

@app.get("/dashboard/updates")
def dashboard_updates():
    if not dashboard_authenticated():
        abort(401)
    index = read_json(RELEASES_INDEX_PATH, {"schema_version": 1, "releases": []})
    return jsonify(ok=True, current_version=CURRENT_UMN_VERSION, releases=index.get("releases", []), public_key=public_key_pem())


@app.post("/dashboard/updates/upload")
def dashboard_updates_upload():
    if not dashboard_authenticated():
        abort(401)
    form = request.form
    if not dashboard_csrf_ok({"csrf": form.get("csrf", "")}):
        abort(403)
    version = str(form.get("version", "")).strip()
    title = str(form.get("title", "")).strip()
    description = str(form.get("description", "")).strip()
    upload = request.files.get("package")
    if not version or not title or upload is None:
        return jsonify(ok=False, error="Version, title and ZIP package are required."), 400
    raw = upload.stream.read(128 * 1024 * 1024 + 1)
    if len(raw) > 128 * 1024 * 1024:
        return jsonify(ok=False, error="Package exceeds 128 MiB."), 413
    try:
        RELEASES_DIR.mkdir(parents=True, exist_ok=True)
        index = read_json(RELEASES_INDEX_PATH, {"schema_version": 1, "releases": []})
        releases = index.setdefault("releases", [])
        version_floor = max([CURRENT_UMN_VERSION] + [str(item.get("version", "")) for item in releases], key=version_tuple)
        manifest, signature, signed_package = build_release(raw, version, title, description, version_floor)
        if any(item.get("version") == version for item in releases):
            return jsonify(ok=False, error="This version already exists."), 409
        target = RELEASES_DIR / (version + ".zip")
        temporary = target.with_suffix(".zip.tmp")
        temporary.write_bytes(signed_package)
        os.replace(temporary, target)
        release = {"version": version, "title": title, "description": description, "sha256": hashlib.sha256(signed_package).hexdigest(), "size": len(signed_package), "uploaded_at": utc_now(), "package": target.name}
        releases.append(release)
        releases.sort(key=lambda item: version_tuple(item["version"]))
        index["updated_at"] = utc_now()
        atomic_json(RELEASES_INDEX_PATH, index)
        # A GitHub Actions Admin session runs on an ephemeral hosted runner.
        # Publish both the signed ZIP and its index to the durable repository
        # before acknowledging success, otherwise the next workflow checkout
        # starts with an empty releases directory.
        try:
            with PERSIST_LOCK:
                _persist_paths(
                    [RELEASES_INDEX_PATH, target],
                    f"UMN: publish signed Hosting release {version}",
                )
                try:
                    sync_admin_vault_snapshot()
                except Exception:
                    # Admin/main already contains the signed ZIP and index.
                    # The independent Vault mirror retries on its normal cycle.
                    app.logger.warning(
                        "Hosting release %s is durable in Admin/main; Vault mirror is pending.",
                        version, exc_info=True,
                    )
        except Exception as persist_exc:
            app.logger.exception("Signed Hosting release %s was created locally but could not be durably published.", version)
            return jsonify(
                ok=False,
                error=f"Release was signed but durable publication failed: {type(persist_exc).__name__}. Retry after checking Admin repository synchronization.",
            ), 503
        return jsonify(ok=True, release=release)
    except Exception as exc:
        app.logger.warning("Rejected UMN update package: %s", type(exc).__name__)
        return jsonify(ok=False, error=str(exc)[:300]), 400


@app.post("/dashboard/updates/<version>/delete")
def dashboard_updates_delete(version):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    try:
        version_tuple(version)
    except ValueError:
        abort(404)
    confirmation = "DELETE UMN UPDATE " + version
    if str(payload.get("confirmation", "")) != confirmation:
        return jsonify(ok=False, error="Exact update deletion confirmation is required."), 400

    with LOCK:
        index = read_json(RELEASES_INDEX_PATH, {"schema_version": 1, "releases": []})
        releases = index.get("releases", [])
        selected = next((item for item in releases if str(item.get("version", "")) == version), None)
        if selected is None:
            return jsonify(ok=False, error="Published update was not found."), 404
        target = RELEASES_DIR / (version + ".zip")
        if target.exists() and (target.is_symlink() or target.resolve().parent != RELEASES_DIR.resolve()):
            return jsonify(ok=False, error="Release package path failed safety validation."), 400
        previous_bytes = target.read_bytes() if target.is_file() else None
        previous_index = copy.deepcopy(index)
        index["releases"] = [item for item in releases if str(item.get("version", "")) != version]
        index["updated_at"] = utc_now()
        atomic_json(RELEASES_INDEX_PATH, index)
        target.unlink(missing_ok=True)

    try:
        with PERSIST_LOCK:
            _persist_paths([RELEASES_INDEX_PATH, target], f"UMN: delete published Hosting release {version}")
            try:
                sync_admin_vault_snapshot()
            except Exception:
                app.logger.warning(
                    "Hosting release %s was deleted durably from Admin/main; Vault mirror is pending.",
                    version, exc_info=True,
                )
        return jsonify(ok=True, deleted_version=version, remaining_releases=len(index["releases"]))
    except Exception as exc:
        app.logger.exception("Unable to persist deletion of Hosting release %s.", version)
        with LOCK:
            if previous_bytes is not None:
                temporary = target.with_suffix(".zip.restore.tmp")
                temporary.write_bytes(previous_bytes)
                os.replace(temporary, target)
            atomic_json(RELEASES_INDEX_PATH, previous_index)
        return jsonify(ok=False, error=f"Release deletion could not be committed: {type(exc).__name__}."), 503


@app.get("/dashboard/updates/<version>/download")
def dashboard_updates_download(version):
    if not dashboard_authenticated():
        abort(401)
    try:
        version_tuple(version)
    except ValueError:
        abort(404)
    target = RELEASES_DIR / (version + ".zip")
    if not target.is_file():
        abort(404)
    return send_file(target, mimetype="application/zip", as_attachment=True, download_name=target.name, conditional=True)



def ensure_stalwart_domain(domain_name):
    query = stalwart_jmap("x:Domain/query", {"filter": {"name": domain_name}})
    ids = query.get("ids", []) if isinstance(query, dict) else []
    if ids:
        result = stalwart_jmap("x:Domain/get", {"ids": ids})
        matches = [item for item in result.get("list", [])
                   if str(item.get("name", "")).lower() == domain_name.lower()]
        if len(matches) != 1:
            raise RuntimeError(f"Stalwart domain lookup for {domain_name} is ambiguous.")
        return str(matches[0]["id"])
    created = stalwart_jmap("x:Domain/set", {
        "create": {"umn-admin-domain": {
            "name": domain_name,
            "description": "UMN private Admin mailbox domain",
            "aliases": {},
            "certificateManagement": {"@type": "Manual"},
            "dkimManagement": {"@type": "Manual"},
            "dnsManagement": {"@type": "Manual"},
            "subAddressing": {"@type": "Disabled"},
            "enable": True,
        }}
    })
    item = (created.get("created") or {}).get("umn-admin-domain")
    if not isinstance(item, dict) or not item.get("id"):
        raise RuntimeError(f"Stalwart did not confirm creation of {domain_name}.")
    return str(item["id"])


def ensure_admin_mailbox():
    """Create the reserved Admin mailbox once and keep its credential encrypted in Admin state."""
    domain_id = ensure_stalwart_domain("admin.umn.internal")
    account = find_stalwart_account("admin", domain_id)
    with LOCK:
        data = load_mailboxes()
        entries = data.setdefault("mailboxes", {})
        entry = entries.get("__admin_mailbox__")
        if not isinstance(entry, dict):
            password = secrets.token_urlsafe(36)
            entry = {
                "email": "admin@admin.umn.internal",
                "localpart": "admin",
                "domain": "admin.umn.internal",
                "password_ciphertext": encrypt_mail_password(password),
                "status": "pending",
                "created_at": utc_now(),
            }
            entries["__admin_mailbox__"] = entry
            data["updated_at"] = utc_now()
            atomic_json(MAILBOXES_PATH, data)
            persist_paths([MAILBOXES_PATH], "UMN Mail: reserve persistent Admin mailbox")
        else:
            password = decrypt_mail_password(str(entry.get("password_ciphertext", "")))
        if account is None:
            created = stalwart_jmap("x:Account/set", {
                "create": {"umn-admin-mailbox": {
                    "@type": "User",
                    "name": "admin",
                    "domainId": domain_id,
                    "description": "UMN Admin mailbox",
                    "credentials": {"0": {"@type": "Password", "secret": password}},
                    "aliases": {},
                    "roles": {"@type": "User"},
                    "permissions": {"@type": "Inherit"},
                    "quotas": {"maxDiskQuota": 2147483648},
                    "encryptionAtRest": {"@type": "Disabled"},
                }}
            })
            account = (created.get("created") or {}).get("umn-admin-mailbox")
            if not isinstance(account, dict) or not account.get("id"):
                raise RuntimeError("Stalwart did not confirm creation of admin@admin.umn.internal.")
        elif not entry.get("stalwart_id"):
            # A pre-existing account with no recoverable UMN credential record is adopted
            # without touching its mailbox data; only its login secret is re-established.
            result = stalwart_jmap("x:Account/set", {
                "update": {str(account["id"]): {"credentials/0/secret": password}}
            })
            if (result.get("notUpdated") or {}).get(str(account["id"])):
                raise RuntimeError("Stalwart refused to establish the persistent Admin mailbox credential.")
        verify_stalwart_mail_login("admin@admin.umn.internal", password)
        entry["stalwart_id"] = str(account.get("id"))
        entry["status"] = "active"
        entry["updated_at"] = utc_now()
        data = load_mailboxes()
        data.setdefault("mailboxes", {})["__admin_mailbox__"] = entry
        data["updated_at"] = utc_now()
        atomic_json(MAILBOXES_PATH, data)
        persist_paths([MAILBOXES_PATH], "UMN Mail: activate persistent Admin mailbox")
        result = {
            "ok": True,
            "active": True,
            "email": "admin@admin.umn.internal",
            "password": decrypt_mail_password(str(entry["password_ciphertext"])),
            "webmail_url": "https://mail.umn.internal",
            "webmail_admin_url": "https://mail.umn.internal/admin",
            "server": "mail.umn.internal",
            "imap_port": 993,
            "smtp_port": 465,
        }
        # The credential files are root-owned (0600). Read them through a
        # fixed, non-interactive sudo command instead of silently omitting the
        # console password when the API service runs as the unprivileged runner.
        password_file = "/var/lib/umn-bulwark-admin-password"
        password_result = subprocess.run(
            ["sudo", "-n", "cat", password_file],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=5, check=False,
        )
        bulwark_admin_password = password_result.stdout.strip() if password_result.returncode == 0 else ""
        if len(bulwark_admin_password) < 32:
            env_result = subprocess.run(
                ["sudo", "-n", "cat", "/etc/umn-bulwark.env"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=5, check=False,
            )
            if env_result.returncode == 0:
                for line in env_result.stdout.splitlines():
                    if line.startswith("ADMIN_PASSWORD="):
                        bulwark_admin_password = line.split("=", 1)[1].strip()
                        break
        if len(bulwark_admin_password) < 32:
            raise RuntimeError("Bulwark Admin Console password is not provisioned or cannot be read from its protected root-owned credential file.")
        result["webmail_admin_password"] = bulwark_admin_password
        return result


@app.post("/dashboard/mail/admin")
def dashboard_admin_mail():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    try:
        result = ensure_admin_mailbox()
        response = jsonify(result)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    except Exception as exc:
        app.logger.exception("Unable to provision or recover the reserved UMN Admin mailbox.")
        return jsonify(ok=False, error=str(exc)[:300]), 503

@app.get("/dashboard/mail/bulwark/updates")
def dashboard_bulwark_updates():
    if not dashboard_authenticated():
        abort(401)
    try:
        result = subprocess.run(
            ["sudo", "-n", "/usr/local/sbin/umn-bulwark-update", "check"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=45, check=False,
        )
        data = json.loads(result.stdout or "{}")
        if result.returncode != 0 or not data.get("ok"):
            return jsonify(ok=False, error=data.get("error") or data.get("message") or "Bulwark update status is unavailable."), 503
        response = jsonify(data)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    except Exception as exc:
        app.logger.exception("Unable to check the Stalwart-aware Bulwark update status.")
        return jsonify(ok=False, error=str(exc)[:300]), 503


@app.post("/dashboard/mail/bulwark/update")
def dashboard_bulwark_update():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    try:
        result = subprocess.run(
            ["sudo", "-n", "/usr/local/sbin/umn-bulwark-update", "update"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=900, check=False,
        )
        data = json.loads(result.stdout or "{}")
        if result.returncode != 0 or not data.get("ok"):
            response = jsonify(ok=False, error=data.get("error") or data.get("message") or "Bulwark update was not completed.", update_state=data)
            response.status_code = 503
            response.headers["Cache-Control"] = "no-store"
            return response
        response = jsonify(data)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return response
    except Exception as exc:
        app.logger.exception("Unable to execute the controlled Bulwark update.")
        return jsonify(ok=False, error=str(exc)[:300]), 503



def load_newsletter_campaigns():
    data = read_json(MAIL_NEWSLETTERS_PATH, {"schema_version": 1, "campaigns": []})
    if not isinstance(data.get("campaigns"), list):
        raise RuntimeError("Invalid UMN newsletter campaign registry.")
    if not isinstance(data.get("unsubscribe_tokens", {}), dict):
        raise RuntimeError("Invalid UMN newsletter unsubscribe-token registry.")
    return data


def newsletter_unsubscribe_page(title, message, form_action=None, button_label="Confirmă dezabonarea", success=False):
    safe_title = html.escape(str(title))
    safe_message = html.escape(str(message))
    if form_action:
        safe_action = html.escape(str(form_action), quote=True)
        action = (
            '<form method="post" action="' + safe_action + '">'
            '<input type="hidden" name="confirm" value="1">'
            '<button type="submit">' + html.escape(button_label) + '</button></form>'
        )
    else:
        action = '<a class="back" href="https://mail.umn.internal">Înapoi la UMN Mail</a>'
    accent = "#16845b" if success else "#1762ad"
    page = """<!doctype html><html lang="ro"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>UMN — Dezabonare newsletter</title>
<style>
*{box-sizing:border-box}body{margin:0;padding:24px;background:#eef2f8;color:#172033;font-family:Arial,Helvetica,sans-serif;min-height:100vh;display:grid;place-items:center}
main{width:100%;max-width:540px;background:#fff;border-radius:20px;padding:38px;box-shadow:0 14px 45px #17203318;text-align:center}
.brand{font-size:13px;font-weight:800;letter-spacing:4px;color:#2879c7}
h1{font-size:27px;margin:22px 0 12px;color:#142d49}
p{font-size:15px;line-height:1.8;color:#536078;margin:0 0 24px}
button,.back{display:inline-block;border:0;border-radius:10px;padding:14px 22px;background:ACCENT;color:#fff;text-decoration:none;font-weight:700;font-size:14px;cursor:pointer}
small{display:block;margin-top:24px;color:#8793a6;line-height:1.6}
</style></head><body><main><div class="brand">UMN · MAIL</div>
<h1>TITLE</h1><p>MESSAGE</p>ACTION
<small>Serviciu automat UMN · Dacă ai nevoie de ajutor, contactează admin@admin.umn.internal.</small>
</main></body></html>"""
    return (page.replace("TITLE", safe_title).replace("MESSAGE", safe_message)
            .replace("ACTION", action).replace("ACCENT", accent))


def newsletter_unsubscribe_lookup(token):
    digest = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
    data = load_newsletter_campaigns()
    record = data.get("unsubscribe_tokens", {}).get(digest)
    if not isinstance(record, dict) or record.get("status") != "pending":
        return None, None, None
    if int(record.get("expires_at", 0) or 0) < int(time.time()):
        return None, data, digest
    return record, data, digest


@app.route("/newsletter/unsubscribe/<token>", methods=["GET", "POST"])
def newsletter_unsubscribe(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,60}", str(token)):
        page = newsletter_unsubscribe_page(
            "Link indisponibil", "Acest link de dezabonare nu este valid sau nu mai este disponibil."
        )
        return page, 404, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                           "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}
    try:
        if request.method == "GET":
            with LOCK:
                record, data, digest = newsletter_unsubscribe_lookup(token)
                if record is None:
                    title = "Link expirat sau utilizat"
                    message = "Linkul nu mai poate fi folosit. Dacă abonarea este încă activă, contactează administratorul UMN."
                    status = 410
                    form_action = None
                else:
                    title = "Dezabonare newsletter UMN"
                    message = "Confirmă mai jos dacă dorești să oprești primirea newsletterelor UMN. Deschiderea acestui link nu te dezabonează încă."
                    status = 200
                    form_action = request.path
            page = newsletter_unsubscribe_page(title, message, form_action=form_action)
            return page, status, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                                  "Pragma": "no-cache", "Referrer-Policy": "no-referrer",
                                  "X-Content-Type-Options": "nosniff",
                                  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}

        # The token is a bearer credential and acts as the CSRF protection for
        # this narrowly scoped, one-time preference change.
        with LOCK:
            record, campaigns_data, digest = newsletter_unsubscribe_lookup(token)
            if record is None:
                page = newsletter_unsubscribe_page(
                    "Link expirat sau utilizat",
                    "Acest link a expirat sau a fost deja utilizat. Nu este necesară nicio altă acțiune."
                )
                return page, 410, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                                   "Referrer-Policy": "no-referrer"}
            mailboxes_data = load_mailboxes()
            account_id = str(record.get("account_id", ""))
            entry = mailboxes_data.get("mailboxes", {}).get(account_id)
            if not isinstance(entry, dict) or entry.get("status") != "active":
                record["status"] = "revoked"
                record["revoked_at"] = utc_now()
                atomic_json(MAIL_NEWSLETTERS_PATH, campaigns_data)
                persist_paths([MAIL_NEWSLETTERS_PATH], "UMN Newsletter: revoke invalid unsubscribe token")
                page = newsletter_unsubscribe_page(
                    "Cont indisponibil", "Acest cont UMN nu mai este activ, deci linkul nu mai poate fi utilizat."
                )
                return page, 410, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                                   "Referrer-Policy": "no-referrer"}
            entry["newsletter_subscribed"] = False
            entry["newsletter_updated_at"] = utc_now()
            entry["newsletter_unsubscribed_at"] = entry["newsletter_updated_at"]
            entry["newsletter_consent_version"] = 1
            mailboxes_data["updated_at"] = entry["newsletter_updated_at"]
            record["status"] = "used"
            record["used_at"] = utc_now()
            for other_digest, other in campaigns_data.get("unsubscribe_tokens", {}).items():
                if (other_digest != digest and isinstance(other, dict)
                        and other.get("account_id") == account_id and other.get("status") == "pending"):
                    other["status"] = "revoked"
                    other["revoked_at"] = utc_now()
            atomic_json(MAILBOXES_PATH, mailboxes_data)
            atomic_json(MAIL_NEWSLETTERS_PATH, campaigns_data)
            persist_paths([MAILBOXES_PATH, MAIL_NEWSLETTERS_PATH],
                          "UMN Newsletter: unsubscribe account " + account_id)

        confirmation_sent = False
        confirmation_error = None
        try:
            address = str(record.get("email", "")).strip().lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", address):
                raise RuntimeError("Stored newsletter recipient address is invalid.")
            sender_email, sender_password = ensure_umn_welcome_sender()
            confirmation = EmailMessage()
            confirmation["Subject"] = "Dezabonare confirmată — Newsletter UMN"
            confirmation["From"] = "noreply-system <" + sender_email + ">"
            confirmation["To"] = address
            confirmation["Reply-To"] = "admin@admin.umn.internal"
            confirmation["Auto-Submitted"] = "auto-generated"
            confirmation["X-UMN-Notification"] = "newsletter-unsubscribed"
            confirmation.set_content(
                "Bună!\n\n"
                "Îți confirmăm că dezabonarea de la newsletterul UMN a fost efectuată cu succes. "
                "Nu vei mai primi campanii newsletter la această adresă.\n\n"
                "Această confirmare este un mesaj administrativ unic. Dacă dorești să te abonezi din nou, "
                "poți modifica preferința din Minecraft Hosting → Mail.\n\n"
                "Cu respect,\nEchipa UMN"
            )
            confirmation.add_alternative(
                '<!doctype html><html lang="ro"><body style="margin:0;padding:28px;background:#eef2f8;font-family:Arial,sans-serif">'
                '<div style="max-width:560px;margin:auto;padding:30px;background:#fff;border-radius:16px">'
                '<div style="font-size:12px;font-weight:bold;letter-spacing:3px;color:#2879c7">UMN · MAIL</div>'
                '<h1 style="font-size:24px;color:#173d75">Dezabonare confirmată ✓</h1>'
                '<p style="font-size:15px;line-height:1.8;color:#526078">Dezabonarea de la newsletterul UMN a fost efectuată cu succes. Nu vei mai primi campanii newsletter la această adresă.</p>'
                '<p style="font-size:13px;line-height:1.8;color:#718096">Dacă dorești să te abonezi din nou, poți modifica preferința din Minecraft Hosting → Mail.</p>'
                '<p style="font-size:13px;color:#718096">Echipa UMN</p></div></body></html>',
                subtype="html"
            )
            with smtplib.SMTP_SSL("127.0.0.1", 465, context=ssl._create_unverified_context(), timeout=30) as smtp:
                smtp.ehlo()
                smtp.login(sender_email, sender_password)
                refused = smtp.sendmail(sender_email, [address], confirmation.as_bytes())
                if refused:
                    raise RuntimeError("SMTP recipient refused")
            confirmation_sent = True
        except Exception as exc:
            confirmation_error = type(exc).__name__
            app.logger.exception("UMN newsletter unsubscribe confirmation email failed.")

        if confirmation_sent:
            title = "Te-ai dezabonat cu succes!"
            message = "Preferința ta a fost actualizată. Nu vei mai primi newslettere UMN. Ți-am trimis și un e-mail de confirmare."
        else:
            title = "Dezabonarea a fost efectuată"
            message = "Preferința ta a fost actualizată și newsletterele au fost dezactivate. E-mailul de confirmare nu a putut fi trimis acum; dacă ai nevoie, contactează admin@admin.umn.internal."
        page = newsletter_unsubscribe_page(title, message, success=True)
        return page, 200, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                           "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
                           "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}
    except Exception as exc:
        app.logger.exception("UMN newsletter unsubscribe request failed.")
        page = newsletter_unsubscribe_page(
            "Nu am putut procesa solicitarea",
            "A apărut o problemă temporară. Preferința ta nu a fost modificată dacă nu ai primit mesajul de succes."
        )
        return page, 503, {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
                           "Referrer-Policy": "no-referrer"}


@app.get("/dashboard/mail/newsletter")
def dashboard_newsletter_list():
    if not dashboard_authenticated():
        abort(401)
    try:
        data = load_mailboxes()
        subscribers = []
        for account_id, entry in data.get("mailboxes", {}).items():
            if (not isinstance(entry, dict) or entry.get("status") != "active"
                    or entry.get("newsletter_subscribed") is not True):
                continue
            email_address = str(entry.get("selected_email") or entry.get("email") or "").strip().lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", email_address):
                continue
            subscribers.append({"account_id": str(account_id), "email": email_address,
                                "subscribed_at": entry.get("newsletter_updated_at") or entry.get("created_at")})
        campaigns = load_newsletter_campaigns().get("campaigns", [])
        summary = [{k: item.get(k) for k in ("campaign_id", "subject", "created_at", "status",
                                              "recipient_count", "sent_count", "failed_count")}
                   for item in campaigns[-20:][::-1] if isinstance(item, dict)]
        return jsonify(ok=True, subscriber_count=len(subscribers), subscribers=subscribers, campaigns=summary)
    except Exception as exc:
        app.logger.exception("Unable to load UMN newsletter subscribers.")
        return jsonify(ok=False, error="newsletter_list_failed: " + type(exc).__name__), 503


@app.post("/dashboard/mail/newsletter/send")
def dashboard_newsletter_send():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    subject = str(payload.get("subject", "")).strip()
    text_body = str(payload.get("text_body", "")).strip()
    html_body = str(payload.get("html_body", "")).strip()
    campaign_id = str(payload.get("campaign_id", "")).strip()
    if not re.fullmatch(r"[a-f0-9]{24}", campaign_id):
        return jsonify(ok=False, error="A valid campaign ID is required."), 400
    if not subject or len(subject) > 200 or len(text_body) > 120000 or len(html_body) > 300000:
        return jsonify(ok=False, error="Subject is required (max 200 chars); text and HTML are limited to 120 KB and 300 KB."), 400
    if not text_body and not html_body:
        return jsonify(ok=False, error="Provide plain text, HTML, or both."), 400
    try:
        campaigns_data = load_newsletter_campaigns()
        campaigns = campaigns_data.setdefault("campaigns", [])
        if any(item.get("campaign_id") == campaign_id for item in campaigns if isinstance(item, dict)):
            return jsonify(ok=False, error="This campaign ID has already been accepted. Refresh history instead of resending it.",
                           campaign_id=campaign_id), 409
        mailboxes = load_mailboxes().get("mailboxes", {})
        recipients = []
        for account_id, entry in mailboxes.items():
            if (not isinstance(entry, dict) or entry.get("status") != "active"
                    or entry.get("newsletter_subscribed") is not True):
                continue
            address = str(entry.get("selected_email") or entry.get("email") or "").strip().lower()
            if re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", address):
                recipients.append((str(account_id), address))
        if not recipients:
            return jsonify(ok=False, error="There are no active, explicitly subscribed UMN Mail accounts."), 409
        sender_email, sender_password = ensure_umn_welcome_sender()
        campaign = {
            "campaign_id": campaign_id, "subject": subject, "text_body": text_body,
            "html_body": html_body, "sender": sender_email, "created_at": utc_now(),
            "status": "sending", "recipient_count": len(recipients), "sent_count": 0,
            "failed_count": 0, "results": [],
        }
        campaigns.append(campaign)
        campaigns_data["campaigns"] = campaigns[-30:]
        atomic_json(MAIL_NEWSLETTERS_PATH, campaigns_data)
        persist_paths([MAIL_NEWSLETTERS_PATH], "UMN Newsletter: reserve campaign " + campaign_id)
        for recipient_index, (account_id, address) in enumerate(recipients, 1):
            message = EmailMessage()
            message["Subject"] = subject
            message["From"] = "noreply-system <" + sender_email + ">"
            message["To"] = address
            message["Reply-To"] = "admin@admin.umn.internal"
            message["Auto-Submitted"] = "auto-generated"
            message["X-UMN-Newsletter-ID"] = campaign_id
            raw_unsubscribe_token = secrets.token_urlsafe(32)
            unsubscribe_digest = hashlib.sha256(raw_unsubscribe_token.encode("utf-8")).hexdigest()
            unsubscribe_url = NEWSLETTER_PUBLIC_BASE_URL + "/newsletter/unsubscribe/" + raw_unsubscribe_token
            campaigns_data.setdefault("unsubscribe_tokens", {})[unsubscribe_digest] = {
                "account_id": account_id, "email": address, "campaign_id": campaign_id,
                "created_at": utc_now(), "expires_at": int(time.time()) + 180 * 24 * 60 * 60,
                "status": "pending"
            }
            # Persist the token hash before sending so a delivered email never
            # contains a link whose server-side record has not been committed.
            atomic_json(MAIL_NEWSLETTERS_PATH, campaigns_data)
            persist_paths([MAIL_NEWSLETTERS_PATH], "UMN Newsletter: issue one-time unsubscribe token for " + campaign_id)
            message["List-Unsubscribe"] = "<" + unsubscribe_url + ">"
            message["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
            preference_text = (
                "\n\n---\nDezabonare newsletter UMN: " + unsubscribe_url
                + "\nLink individual, cu utilizare unică. Dacă nu ai solicitat această acțiune, ignoră-l."
            )
            message.set_content((text_body or "Acest mesaj este disponibil în format HTML. Deschide-l într-un client compatibil.") + preference_text)
            preference_html = (
                '<div style="margin-top:30px;padding:20px 0 0;border-top:1px solid #dce5ef;'
                'font:13px/1.7 Arial,sans-serif;color:#66758a;text-align:center">'
                '<p style="margin:0 0 12px">Nu mai dorești să primești newsletterul UMN?</p>'
                '<a href="' + html.escape(unsubscribe_url, quote=True) + '" '
                'style="display:inline-block;padding:12px 22px;border-radius:8px;'
                'background:#eef2f8;color:#29486b;text-decoration:none;font-weight:bold">'
                'Dezabonează-mă</a>'
                '<p style="margin:12px 0 0;font-size:11px">Link securizat, individual și cu utilizare unică.</p></div>'
            )
            if html_body:
                recipient_html_body = html_body
            else:
                safe_text_html = html.escape(text_body).replace("\n", "<br>")
                recipient_html_body = (
                    '<!doctype html><html lang="ro"><body style="font-family:Arial,sans-serif;'
                    'font-size:14px;line-height:1.8;color:#26384d">' + safe_text_html
                )
            if re.search(r"</body\s*>", recipient_html_body, flags=re.IGNORECASE):
                recipient_html_body = re.sub(r"</body\s*>", preference_html + "</body>", recipient_html_body, count=1, flags=re.IGNORECASE)
            else:
                recipient_html_body += preference_html + "</body></html>"
            message.add_alternative(recipient_html_body, subtype="html")
            try:
                with smtplib.SMTP_SSL("127.0.0.1", 465, context=ssl._create_unverified_context(), timeout=30) as smtp:
                    smtp.ehlo()
                    smtp.login(sender_email, sender_password)
                    refused = smtp.sendmail(sender_email, [address], message.as_bytes())
                    if refused:
                        raise RuntimeError("SMTP recipient refused")
                campaign["sent_count"] += 1
                campaign["results"].append({"account_id": account_id, "email": address, "status": "sent", "at": utc_now()})
            except Exception as exc:
                campaign["failed_count"] += 1
                campaign["results"].append({"account_id": account_id, "email": address, "status": "failed",
                                            "error": type(exc).__name__ + ": " + str(exc)[:180], "at": utc_now()})
            campaign["status"] = "sending"
            campaigns_data["updated_at"] = utc_now()
            atomic_json(MAIL_NEWSLETTERS_PATH, campaigns_data)
            if recipient_index % 10 == 0 or recipient_index == len(recipients):
                persist_paths([MAIL_NEWSLETTERS_PATH], "UMN Newsletter: record delivery batch for campaign " + campaign_id)
        campaign["status"] = "completed" if campaign["failed_count"] == 0 else "completed_with_errors"
        campaign["completed_at"] = utc_now()
        atomic_json(MAIL_NEWSLETTERS_PATH, campaigns_data)
        persist_paths([MAIL_NEWSLETTERS_PATH], "UMN Newsletter: complete campaign " + campaign_id)
        return jsonify(ok=True, campaign_id=campaign_id, recipient_count=campaign["recipient_count"],
                       sent_count=campaign["sent_count"], failed_count=campaign["failed_count"],
                       status=campaign["status"])
    except Exception as exc:
        app.logger.exception("UMN newsletter campaign failed.")
        return jsonify(ok=False, error="newsletter_send_failed: " + type(exc).__name__ + ": " + str(exc)[:250]), 503


@app.get("/dashboard")
def dashboard():
    if not _dashboard_password:
        return "Dashboard password is not configured for this run.", 503
    if not dashboard_authenticated():
        return DASHBOARD_LOGIN.replace("{error}", "")
    csrf = session.setdefault("umn_dashboard_csrf", secrets.token_urlsafe(24))
    page = DASHBOARD_PAGE.replace("{{csrf}}", csrf).replace("{{csrf_json}}", json.dumps(csrf))
    return page


@app.post("/dashboard/login")
def dashboard_login():
    if not _dashboard_password:
        abort(503)
    supplied = request.form.get("password", "")
    if not hmac.compare_digest(supplied, _dashboard_password):
        return DASHBOARD_LOGIN.replace("{error}", '<p class="error">Invalid password.</p>'), 401
    session.clear()
    session["umn_dashboard_authenticated"] = True
    session["umn_dashboard_csrf"] = secrets.token_urlsafe(24)
    return redirect("/dashboard", code=303)


DASHBOARD_RECOVERY_RESULT = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>DASHBIRD · Password recovery</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(ellipse at 70% 0,#263d75,transparent 45%),#0b1020;color:#edf3ff;font:15px system-ui}.card{width:min(480px,92vw);padding:32px;border:1px solid #344968;border-radius:24px;background:linear-gradient(145deg,#182641,#111a2d);box-shadow:0 24px 80px #02061799}h1{margin:0 0 8px;font-size:25px}p{color:#91a2c2;line-height:1.55}.password{padding:14px;background:#0b1427;border:1px solid #344968;border-radius:11px;overflow-wrap:anywhere;font:13px ui-monospace,monospace;color:#7fe8d8;margin:18px 0}button{width:100%;padding:13px;border-radius:11px;font:inherit;font-weight:800;border:0;background:linear-gradient(135deg,#577dff,#7665df);color:white;cursor:pointer;margin-top:10px}.secondary{background:#263653;border:1px solid #3a5075}.hint{font-size:12px;margin-top:18px}</style></head><body><main class="card"><h1>DASHBIRD · Recovery complete</h1><p>Your current session password is ready. It changes whenever the Admin workflow starts again.</p><div class="password" id="sessionPassword">{password}</div><button type="button" id="copyPassword">Copy password</button><form method="post" action="/dashboard/recovery/sign-in"><button type="submit" class="secondary">Direct sign in →</button></form><p class="hint">This recovery page expires automatically. Keep the password private and do not share this page.</p></main><script>document.getElementById("copyPassword").addEventListener("click",async function(){const value=document.getElementById("sessionPassword").textContent;try{await navigator.clipboard.writeText(value);this.textContent="Copied ✓";}catch(e){this.textContent="Copy unavailable — select the password above";}});</script></body></html>"""


def dashboard_recovery_attempts(ip_address):
    now = time.time()
    with DASHBOARD_RECOVERY_ATTEMPTS_LOCK:
        attempts = [stamp for stamp in DASHBOARD_RECOVERY_ATTEMPTS.get(ip_address, [])
                    if now - stamp < DASHBOARD_RECOVERY_WINDOW_SECONDS]
        DASHBOARD_RECOVERY_ATTEMPTS[ip_address] = attempts
        if len(attempts) >= DASHBOARD_RECOVERY_MAX_ATTEMPTS:
            return max(1, int(DASHBOARD_RECOVERY_WINDOW_SECONDS - (now - attempts[0])))
    return 0


@app.post("/dashboard/recovery")
def dashboard_recovery():
    if not _dashboard_recovery_password:
        return DASHBOARD_LOGIN.replace("{error}",
            '<p class="error">Password recovery is not configured for this Admin session.</p>'), 503
    ip_address = str(request.remote_addr or "unknown")
    retry_after = dashboard_recovery_attempts(ip_address)
    if retry_after:
        response = app.make_response((DASHBOARD_LOGIN.replace("{error}",
            '<p class="error">Too many attempts. Try again later.</p>'), 429))
        response.headers["Retry-After"] = str(retry_after)
        return response
    supplied = request.form.get("recovery_password", "")
    if not supplied or not hmac.compare_digest(supplied, _dashboard_recovery_password):
        with DASHBOARD_RECOVERY_ATTEMPTS_LOCK:
            attempts = DASHBOARD_RECOVERY_ATTEMPTS.setdefault(ip_address, [])
            attempts.append(time.time())
        app.logger.warning("Rejected DASHBIRD recovery attempt from the private Admin network.")
        return DASHBOARD_LOGIN.replace("{error}",
            '<p class="error">Recovery password was not accepted.</p>'), 401
    with DASHBOARD_RECOVERY_ATTEMPTS_LOCK:
        DASHBOARD_RECOVERY_ATTEMPTS.pop(ip_address, None)
    session.clear()
    session["umn_dashboard_recovery_ticket"] = secrets.token_urlsafe(32)
    session["umn_dashboard_recovery_expires"] = int(time.time()) + 120
    response = app.make_response(DASHBOARD_RECOVERY_RESULT.replace(
        "{password}", html.escape(_dashboard_password, quote=True)))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.post("/dashboard/recovery/sign-in")
def dashboard_recovery_sign_in():
    ticket = session.get("umn_dashboard_recovery_ticket", "")
    expires = int(session.get("umn_dashboard_recovery_expires", 0) or 0)
    if not ticket or expires < int(time.time()):
        session.clear()
        abort(403)
    session.clear()
    session["umn_dashboard_authenticated"] = True
    session["umn_dashboard_csrf"] = secrets.token_urlsafe(24)
    return redirect("/dashboard", code=303)


@app.post("/dashboard/logout")
def dashboard_logout():
    if not dashboard_authenticated() or not dashboard_csrf_ok(request.form):
        abort(403)
    session.clear()
    return redirect("/dashboard", code=303)


@app.get("/dashboard/data")
def dashboard_data():
    if not dashboard_authenticated():
        abort(401)
    registry = load_registry()
    now = datetime.now(timezone.utc)
    items = list(registry.get("instances", {}).values())
    for item in items:
        item["resetted"] = bool(item.get("resetted"))
        item["unregistered"] = bool(item.get("unregistered", item["resetted"]))
        item["locked"] = bool(item.get("locked"))
        try:
            last = datetime.fromisoformat(str(item.get("last_seen", "")).replace("Z", "+00:00"))
            item["heartbeat_recent"] = (now-last).total_seconds() <= 30
            item["runner_connected"] = not item.get("revoked") and item["heartbeat_recent"]
            # "online" means the Hosting workflow agent is connected. The
            # RESETTED registration flag is reported separately and must not
            # make a live runner appear offline in the dashboard/filter.
            item["online"] = item["runner_connected"]
            item["registration_active"] = not item["resetted"] and not item["unregistered"]
            item["minecraft_status"] = str(item.get("minecraft_status") or item.get("status") or "unknown")
        except Exception:
            item["heartbeat_recent"] = False
            item["runner_connected"] = False
            item["online"] = False
    commands = load_commands().get("commands", [])[-25:]
    try:
        personal_runners = _personal_runner_peers(_personal_runner_tailscale_snapshot())
    except Exception as exc:
        app.logger.warning("Unable to refresh Personal Runner inventory for DASHBIRD SSH: %s", exc)
        personal_runners = []
    return jsonify(ok=True, total=len(items),
                   online=sum(1 for x in items if x["online"]),
                   connected=sum(1 for x in items if x["runner_connected"]),
                   updated_at=registry.get("updated_at"),
                   registration_epoch=int(registry.get("registration_epoch", 1)),
                   instances=items, commands=commands, personal_runners=personal_runners)



@app.post("/dashboard/ssh/personal/start")
def dashboard_ssh_personal_start():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    try:
        result = _start_personal_runner(ADMIN_IP)
    except Exception as exc:
        app.logger.exception("DASHBIRD could not start a Personal Runner.")
        return jsonify(ok=False, error=f"Personal Runner start failed: {type(exc).__name__}: {str(exc)[:240]}"), 503
    app.logger.warning("DASHBIRD dispatched a new Personal Runner request %s.", result["request_id"])
    return jsonify(ok=True, request_id=result["request_id"], message="Personal Runner workflow dispatched."), 202


@app.post("/dashboard/ssh/personal/<run_id>/stop")
def dashboard_ssh_personal_stop(run_id):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    try:
        snapshot = _personal_runner_tailscale_snapshot()
        result = _stop_personal_runner(run_id, snapshot)
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:
        app.logger.exception("DASHBIRD could not stop Personal Runner workflow %s.", run_id)
        return jsonify(ok=False, error=f"Personal Runner stop failed: {type(exc).__name__}: {str(exc)[:240]}"), 503
    app.logger.warning("DASHBIRD requested stop for Personal Runner workflow %s (remote stop signal=%s).", run_id, result["stop_signal_sent"])
    return jsonify(ok=True, **result), 202


@app.post("/dashboard/ssh/connect")
def dashboard_ssh_connect():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    target_id = str(payload.get("target_id", "")).strip()
    if target_id == "admin-node":
        try:
            result = subprocess.run(["tailscale", "status", "--json"], text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    timeout=8, check=True)
            state = json.loads(result.stdout)
            if str(state.get("BackendState", "")).lower() != "running" or not state.get("Self", {}).get("ID"):
                return jsonify(ok=False, error="The Admin Tailscale node is not online."), 409
        except Exception as exc:
            return jsonify(ok=False, error=f"Unable to verify Admin Tailscale state: {type(exc).__name__}."), 503
        command = ["sudo", "-n", "-i"] if os.geteuid() != 0 else ["/bin/bash", "-l"]
        label = "UMN Admin Node"
    elif re.fullmatch(r"personal-runner-\d{6,20}", target_id):
        run_id = target_id.removeprefix("personal-runner-")
        try:
            runner_snapshot = _personal_runner_tailscale_snapshot()
            runner = next((item for item in _personal_runner_peers(runner_snapshot)
                           if item["run_id"] == run_id and item["online"]), None)
        except Exception as exc:
            return jsonify(ok=False, error=f"Unable to verify Personal Runner Tailscale identity: {type(exc).__name__}."), 503
        if not runner:
            return jsonify(ok=False, error="This Personal Runner is not online in Tailscale; SSH was not attempted."), 409
        command = ["tailscale", "ssh", f"root@{runner['ip']}"]
        label = f"UMN Personal Runner #{run_id}"
    else:
        if not INSTANCE_ID_RE.fullmatch(target_id):
            return jsonify(ok=False, error="Invalid SSH target."), 400
        instance = load_registry().get("instances", {}).get(target_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered")):
            return jsonify(ok=False, error="Only an active, registered Hosting instance can be selected."), 409
        try:
            last_seen = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - last_seen).total_seconds() > 30:
                return jsonify(ok=False, error="This Hosting runner is offline; SSH selection is disabled."), 409
        except Exception:
            return jsonify(ok=False, error="This Hosting runner has no valid recent heartbeat."), 409
        if not tailscale_peer_is_online(instance):
            return jsonify(ok=False, error="The exact registered Tailscale device is not online. SSH was not attempted."), 409
        command = ["tailscale", "ssh", f"root@{target_id}"]
        label = target_id

    cleanup_ssh_sessions()
    owner = session.get("umn_dashboard_csrf", "")
    master_fd, slave_fd = pty.openpty()
    try:
        environment = os.environ.copy()
        environment["TERM"] = "xterm-256color"
        environment["LANG"] = environment.get("LANG", "C.UTF-8")
        process = subprocess.Popen(command, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                                   cwd=str(ROOT), env=environment, close_fds=True,
                                   start_new_session=True)
    except Exception as exc:
        os.close(master_fd)
        return jsonify(ok=False, error=f"Unable to start root SSH terminal: {type(exc).__name__}: {str(exc)[:240]}"), 503
    finally:
        try:
            os.close(slave_fd)
        except OSError:
            pass
    session_id = secrets.token_urlsafe(24)
    with SSH_SESSIONS_LOCK:
        SSH_SESSIONS[session_id] = {"process": process, "master_fd": master_fd, "owner": owner,
                                    "target_id": target_id, "label": label,
                                    "created_at": utc_now(), "last_activity": time.time()}
    app.logger.warning("Privileged SSH terminal opened by dashboard session for target %s (pid=%s).", target_id, process.pid)
    return jsonify(ok=True, session_id=session_id)


@app.get("/dashboard/ssh/session/<session_id>/output")
def dashboard_ssh_output(session_id):
    if not dashboard_authenticated():
        abort(401)
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.get(session_id)
        if not state or state.get("owner") != session.get("umn_dashboard_csrf", ""):
            abort(404)
        # Polling output must not extend the idle lease; only actual input does.
        fd, process = state["master_fd"], state["process"]
    chunks = []
    try:
        while select.select([fd], [], [], 0)[0]:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) >= 262144:
                break
    except (OSError, ValueError):
        pass
    return jsonify(ok=True, output=base64.b64encode(b"".join(chunks)).decode("ascii"),
                   alive=process.poll() is None)


@app.post("/dashboard/ssh/session/<session_id>/input")
def dashboard_ssh_input(session_id):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    data = payload.get("data", "")
    if not isinstance(data, str) or not data or len(data.encode("utf-8")) > 8192:
        return jsonify(ok=False, error="SSH input must contain 1–8192 UTF-8 bytes."), 400
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.get(session_id)
        if not state or state.get("owner") != session.get("umn_dashboard_csrf", ""):
            abort(404)
        state["last_activity"] = time.time()
        fd, process = state["master_fd"], state["process"]
    if process.poll() is not None:
        return jsonify(ok=False, error="SSH process has already exited."), 409
    try:
        os.write(fd, data.encode("utf-8"))
    except OSError:
        return jsonify(ok=False, error="SSH terminal input pipe is closed."), 409
    return jsonify(ok=True)


@app.post("/dashboard/ssh/session/<session_id>/close")
def dashboard_ssh_close(session_id):
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    with SSH_SESSIONS_LOCK:
        state = SSH_SESSIONS.get(session_id)
        if not state or state.get("owner") != session.get("umn_dashboard_csrf", ""):
            abort(404)
    close_ssh_session(session_id)
    app.logger.warning("Privileged SSH terminal closed for target %s.", state.get("target_id", "unknown"))
    return jsonify(ok=True)


@app.get("/dashboard/logs/<instance_id>/github")
def dashboard_github_logs(instance_id):
    if not dashboard_authenticated():
        abort(401)
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    record = load_registry().get("instances", {}).get(instance_id)
    if not record or record.get("revoked"):
        return jsonify(ok=False, error="Instance is not available."), 404
    repository = str(record.get("repository", ""))
    run_id = str(record.get("run_id", ""))
    if not REPOSITORY_RE.fullmatch(repository) or not run_id.isdigit():
        return jsonify(ok=False, error="No valid GitHub Actions run is registered for this instance."), 409
    try:
        token = github_installation_token(repository)
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        run_data = lookup_workflow_run(repository, run_id, headers)
        if run_data is None:
            return jsonify(ok=False, error=f"GitHub no longer lists workflow run {run_id}."), 404
        if str(run_data.get("status", "")).lower() != "completed":
            return jsonify(ok=False, error="GitHub exposes the complete job log archive after the workflow run has completed. The live instance log stream remains available above."), 409
        jobs_response = requests.get(
            f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/jobs",
            headers=headers, timeout=20
        )
        if jobs_response.status_code != 200:
            return jsonify(ok=False, error=f"GitHub could not list workflow jobs (HTTP {jobs_response.status_code})."), 502
        sections = []
        for job in jobs_response.json().get("jobs", []):
            job_id = int(job.get("id", 0))
            if not job_id:
                continue
            log_response = requests.get(
                f"https://api.github.com/repos/{repository}/actions/jobs/{job_id}/logs",
                headers=headers, timeout=45, allow_redirects=True
            )
            if log_response.status_code == 200:
                sections.append(f"===== JOB: {job.get('name', job_id)} ({job.get('conclusion', job.get('status', 'unknown'))}) =====\n{log_response.text}")
            else:
                sections.append(f"===== JOB: {job.get('name', job_id)} =====\nLog download unavailable (HTTP {log_response.status_code}).")
        full_text = "\n\n".join(sections)
        if len(full_text) > 1500000:
            full_text = "[Earlier log content trimmed to fit the dashboard response.]\n" + full_text[-1500000:]
        return jsonify(ok=True, run_id=run_id, status=run_data.get("conclusion", "completed"), text=full_text)
    except Exception as exc:
        app.logger.exception("Unable to download completed GitHub Actions logs for %s", instance_id)
        return jsonify(ok=False, error=f"GitHub Actions log download failed: {type(exc).__name__}: {str(exc)[:300]}"), 502


@app.get("/dashboard/logs/<instance_id>")
def dashboard_live_logs(instance_id):
    if not dashboard_authenticated():
        abort(401)
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    try:
        after = max(0, int(request.args.get("after", "0")))
    except ValueError:
        after = 0
    with LIVE_LOGS_LOCK:
        state = LIVE_LOGS.get(instance_id, {"run_id": "", "seq": 0, "events": []})
        events = [event for event in state.get("events", []) if int(event.get("seq", 0)) > after]
        return jsonify(ok=True, run_id=state.get("run_id", ""), latest_seq=state.get("seq", 0), events=events)


def password_reset_html(token, entry, error_text=""):
    runner_id = html.escape(str(entry.get("instance_id", "")))
    owner_login = html.escape(str(entry.get("owner_login", "runner owner")))
    escaped_token = html.escape(token, quote=True)
    error_html = f'<p class="error">{html.escape(error_text)}</p>' if error_text else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">
<title>UMN · Reset Owner password</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background:radial-gradient(ellipse at 70% 0,#263d75,transparent 45%),#0b1020;color:#edf3ff;font:15px system-ui}}
.card{{width:min(520px,96vw);padding:30px;border:1px solid #344968;border-radius:22px;background:linear-gradient(145deg,#182641,#111a2d);box-shadow:0 24px 80px #02061799}}
.mark{{width:48px;height:48px;border-radius:15px;background:linear-gradient(135deg,#4de1d2,#6c8cff,#a78bfa);display:grid;place-items:center;color:#071426;font-size:23px;font-weight:950;margin-bottom:18px}}
h1{{margin:0 0 8px;font-size:26px}}p{{color:#9eafce;line-height:1.5}}.identity{{padding:14px;border:1px solid #344968;border-radius:12px;background:#0b1427;margin:18px 0}}.identity b{{display:block;color:#fff;margin-top:5px;overflow-wrap:anywhere}}
label{{display:block;color:#b9c9e5;font-size:12px;font-weight:750;margin:14px 0 7px}}input[type=text],input[type=password]{{width:100%;padding:12px;border-radius:10px;background:#0b1427;color:white;border:1px solid #344968;font:inherit}}
.check{{display:flex;gap:10px;align-items:flex-start;margin:16px 0;color:#b9c9e5;font-size:13px}}.check input{{margin-top:3px}}button{{width:100%;padding:13px;border:0;border-radius:11px;background:linear-gradient(135deg,#577dff,#7665df);color:white;font:inherit;font-weight:850;cursor:pointer}}.error{{color:#ff9bad}}small{{display:block;color:#8296b8;margin-top:15px;line-height:1.5}}
</style></head><body><main class="card"><div class="mark">D</div><h1>Reset Owner password</h1>
<p>This one-time recovery link is valid for 30 minutes. Confirm the runner identity before choosing a new password.</p>
<div class="identity"><span>RUNNER</span><b>{runner_id}</b><span>GitHub owner</span><b>{owner_login}</b></div>
{error_html}
<form method="post" action="/reset/{escaped_token}">
<label for="runner_confirmation">Type the exact runner ID to confirm ownership</label>
<input id="runner_confirmation" name="runner_confirmation" type="text" autocomplete="off" required>
<label for="new_password">New password (at least 12 characters)</label>
<input id="new_password" name="new_password" type="password" minlength="12" maxlength="256" autocomplete="new-password" required>
<label for="confirm_password">Confirm new password</label>
<input id="confirm_password" name="confirm_password" type="password" minlength="12" maxlength="256" autocomplete="new-password" required>
<label class="check"><input type="checkbox" name="owner_confirmation" value="yes" required><span>I confirm that this runner belongs to me and I am authorized to change its Owner password.</span></label>
<button type="submit">Confirm and reset password</button>
</form><small>The password is stored as a PBKDF2-SHA256 hash. It is never shown in workflow logs or saved as plaintext.</small>
</main></body></html>"""


@app.post("/dashboard/reset-password")
def dashboard_create_password_reset():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid runner ID."), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked"):
            return jsonify(ok=False, error="Runner not found or revoked."), 404
        if instance.get("resetted"):
            return jsonify(ok=False, error="UNAVAILABLE: Reset password is disabled while this instance is RESETTED."), 423
        credential_path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(credential_path, {}) if credential_path.exists() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        if not isinstance(owner, dict) or owner.get("role") != "Owner" or not re.fullmatch(r"[a-f0-9]{32}\$[a-f0-9]{64}", str(owner.get("password", ""))):
            return jsonify(ok=False, error="Private Owner credential record is unavailable."), 409
        store = load_password_resets()
        tokens = store.setdefault("tokens", {})
        now_epoch = int(time.time())
        for old_digest, old_entry in list(tokens.items()):
            expired = not isinstance(old_entry, dict) or int(old_entry.get("expires_at_epoch", 0)) <= now_epoch
            if expired or old_entry.get("instance_id") == instance_id:
                tokens.pop(old_digest, None)
        token = secrets.token_urlsafe(128)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires = int(time.time()) + PASSWORD_RESET_TTL_SECONDS
        tokens[digest] = {
            "instance_id": instance_id,
            "owner_login": str(instance.get("account_login", "runner owner")),
            "repository": str(instance.get("repository", "")),
            "created_at": utc_now(),
            "expires_at_epoch": expires,
            "used": False,
        }
        atomic_json(PASSWORD_RESETS_PATH, store)
        persist_paths([PASSWORD_RESETS_PATH], f"UMN: issue one-time Owner password reset for {instance_id}")
    return jsonify(ok=True, instance_id=instance_id,
                   reset_url=f"{RESET_BASE_URL}/reset/{token}",
                   expires_at=datetime.fromtimestamp(expires, timezone.utc).isoformat(timespec="seconds"),
                   expires_in_seconds=PASSWORD_RESET_TTL_SECONDS)


@app.get("/reset/<token>")
def password_reset_form(token):
    _, _, entry = lookup_password_reset(token)
    response = app.make_response(password_reset_html(token, entry))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


@app.post("/reset/<token>")
def password_reset_submit(token):
    digest, store, entry = lookup_password_reset(token)
    runner_confirmation = request.form.get("runner_confirmation", "")
    password = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    if runner_confirmation != str(entry.get("instance_id", "")):
        response = app.make_response(password_reset_html(token, entry, "Runner identity did not match."))
        response.status_code = 400
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    if request.form.get("owner_confirmation") != "yes":
        response = app.make_response(password_reset_html(token, entry, "Ownership confirmation is required."))
        response.status_code = 400
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    if len(password) < 12 or len(password) > 256 or password != confirm:
        reason = "Passwords must match and contain between 12 and 256 characters."
        response = app.make_response(password_reset_html(token, entry, reason))
        response.status_code = 400
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
    instance_id = str(entry.get("instance_id", ""))
    with LOCK:
        # Re-read token and all records under the lock to prevent replay/race conditions.
        _, store, entry = lookup_password_reset(token)
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked"):
            abort(404)
        credential_path = CREDENTIALS_DIR / f"{instance_id}.json"
        users = read_json(credential_path, {}) if credential_path.exists() else {}
        owner = users.get("owner") if isinstance(users, dict) else None
        if not isinstance(owner, dict) or owner.get("role") != "Owner":
            abort(404)
        salt = secrets.token_hex(16)
        digest_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 260000).hex()
        owner["password"] = salt + "$" + digest_hash
        owner["password_ciphertext"] = encrypt_owner_password(password)
        atomic_json(credential_path, users)
        now = utc_now()
        instance["credential_version"] = int(instance.get("credential_version", 1)) + 1
        instance["credential_update_pending"] = True
        instance["credential_update_created_at"] = now
        registry["updated_at"] = now
        atomic_json(DB_PATH, registry)
        store.setdefault("tokens", {}).pop(hashlib.sha256(token.encode("ascii")).hexdigest(), None)
        atomic_json(PASSWORD_RESETS_PATH, store)
        persist_paths([credential_path, DB_PATH, PASSWORD_RESETS_PATH],
                      f"UMN: Owner password reset completed for {instance_id}")
    response = app.make_response("""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Password updated</title><body style="font:16px system-ui;background:#0b1020;color:#edf3ff;display:grid;place-items:center;min-height:100vh"><main style="max-width:520px;padding:32px;background:#182641;border:1px solid #344968;border-radius:18px"><h1>Password updated ✓</h1><p>Your Owner password was changed successfully. An online runner will receive the update from Admin; an offline runner will apply it during its next startup.</p><p>You can now close this page.</p></main></body></html>""")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/dashboard/share/<instance_id>")
def dashboard_get_share(instance_id):
    if not dashboard_authenticated():
        abort(401)
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    try:
        return jsonify(ok=True, invite_url=get_tailscale_share_url(instance_id))
    except Exception as exc:
        return jsonify(ok=False, error=str(exc)), 503


@app.post("/dashboard/share")
def dashboard_create_share():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    try:
        created = create_tailscale_share(instance_id, force=True)
        return jsonify(ok=True, invite_url=created["invite_url"], invite_id=created["invite_id"])
    except Exception as exc:
        app.logger.warning("Manual Tailscale share creation failed for %s: %s", instance_id, exc)
        return jsonify(ok=False, error=str(exc)), 503


@app.post("/dashboard/revoke")
def dashboard_revoke():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Invalid instance ID."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify(ok=False, error="Instance not found."), 404
        record["revoked"] = True
        record["status"] = "revoked"
        record["last_seen"] = utc_now()
        registry["updated_at"] = record["last_seen"]
        atomic_json(DB_PATH, registry)
        write_hosts(registry)
        commit_registry(f"UMN: revoke instance {instance_id}")
    return jsonify(ok=True, revoked=True, instance_id=instance_id)


@app.post("/dashboard/lock")
def dashboard_lock():
    if not dashboard_authenticated(): abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload): abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id): return jsonify(ok=False, error="Invalid instance ID."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record: return jsonify(ok=False, error="Instance not found."), 404
        now = utc_now()
        record.update(locked=True, lock_reason="Locked by Master Admin", lock_updated_at=now,
                      lock_updated_by="master-admin", policy_version=int(record.get("policy_version", 1))+1,
                      status="locked")
        registry["updated_at"] = now
        atomic_json(DB_PATH, registry); write_hosts(registry)
        commit_registry(f"UMN: lock instance {instance_id}")
        commands = load_commands()
        cancelled = 0
        for queued in commands.setdefault("commands", []):
            if queued.get("instance_id") == instance_id and queued.get("status") == "queued":
                queued["status"] = "failed"
                queued["result"] = "Cancelled by Master Admin lock; will not execute after Unlock."
                queued["completed_at"] = now
                cancelled += 1
        commands["updated_at"] = now
        atomic_json(COMMANDS_PATH, commands)
        persist_paths([COMMANDS_PATH], f"UMN: lock {instance_id}; cancel {cancelled} queued commands")
    return jsonify(ok=True, locked=True, instance_id=instance_id)


@app.post("/dashboard/unlock")
def dashboard_unlock():
    if not dashboard_authenticated(): abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload): abort(403)
    instance_id = str(payload.get("instance_id", ""))
    if not INSTANCE_ID_RE.fullmatch(instance_id): return jsonify(ok=False, error="Invalid instance ID."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record: return jsonify(ok=False, error="Instance not found."), 404
        now = utc_now()
        record.update(locked=False, lock_reason="", lock_updated_at=now, lock_updated_by="master-admin",
                      policy_version=int(record.get("policy_version", 1))+1, status="offline")
        registry["updated_at"] = now
        atomic_json(DB_PATH, registry); write_hosts(registry)
        commit_registry(f"UMN: unlock instance {instance_id}")
        commands = load_commands()
        cancelled = 0
        for queued in commands.setdefault("commands", []):
            if queued.get("instance_id") == instance_id and queued.get("status") == "queued":
                queued["status"] = "failed"
                queued["result"] = "Stale command discarded during Unlock; issue a new command."
                queued["completed_at"] = now
                cancelled += 1
        if cancelled:
            commands["updated_at"] = now
            atomic_json(COMMANDS_PATH, commands)
            persist_paths([COMMANDS_PATH], f"UMN: discard stale commands on unlock for {instance_id}")
    return jsonify(ok=True, locked=False, instance_id=instance_id)


def cancel_instance_workflow(instance):
    """Cancel and confirm only the GitHub Actions run bound to this instance."""
    repository = str(instance.get("repository", ""))
    run_id = str(instance.get("run_id", ""))
    if not REPOSITORY_RE.fullmatch(repository) or not run_id.isdigit():
        raise RuntimeError("Cannot safely cancel this runner: its repository or workflow run ID is missing.")
    token = github_installation_token(repository)
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    run_url = f"https://api.github.com/repos/{repository}/actions/runs/{run_id}"
    current = lookup_workflow_run(repository, run_id, headers)
    if current is None or current.get("status") == "completed":
        return {
            "run_id": run_id, "status": "completed",
            "conclusion": str((current or {}).get("conclusion") or "not_found"),
            "html_url": str((current or {}).get("html_url") or ""),
        }
    cancel_response = requests.post(run_url + "/cancel", headers=headers, timeout=20)
    if cancel_response.status_code == 404:
        current = lookup_workflow_run(repository, run_id, headers)
        if current is None or current.get("status") == "completed":
            return {
                "run_id": run_id, "status": "completed",
                "conclusion": str((current or {}).get("conclusion") or "not_found"),
                "html_url": str((current or {}).get("html_url") or ""),
            }
    if cancel_response.status_code not in (202, 409):
        raise RuntimeError(
            f"GitHub rejected the safe-shutdown fallback for {repository} run {run_id} "
            f"(HTTP {cancel_response.status_code})."
        )
    deadline = time.time() + 90
    while time.time() < deadline:
        run = lookup_workflow_run(repository, run_id, headers)
        if run is None or run.get("status") == "completed":
            return {
                "run_id": run_id, "status": "completed",
                "conclusion": str((run or {}).get("conclusion") or "not_found"),
                "html_url": str((run or {}).get("html_url") or ""),
            }
        time.sleep(2)
    raise RuntimeError(f"GitHub accepted cancellation, but run {run_id} did not finish within 90 seconds.")


def restore_reset_jobs():
    global RESET_ACTIVE_JOB
    data = read_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": {}})
    jobs = data.get("jobs", {})
    if not isinstance(jobs, dict):
        raise RuntimeError("Invalid persistent Reset All job store.")
    with RESET_JOBS_LOCK:
        RESET_JOBS.clear()
        RESET_JOBS.update({str(key): value for key, value in jobs.items() if isinstance(value, dict)})
        active = [
            (str(key), value) for key, value in RESET_JOBS.items()
            if value.get("status") in {"queued", "running"}
        ]
        RESET_ACTIVE_JOB = max(active, key=lambda pair: str(pair[1].get("updated_at", "")))[0] if active else None

        # A previous build could mark Reset All failed solely because an
        # unrelated stale START remained queued after the shutdown had already
        # been confirmed. That is a recoverable checkpoint, not a terminal
        # reset failure. Re-open only this known-safe failure signature.
        if RESET_ACTIVE_JOB is None:
            retryable = [
                (key, value) for key, value in RESET_JOBS.items()
                if value.get("status") == "failed"
                and value.get("reset_applied") is True
                and str(value.get("error", "")) == "A stale command remained in the queue after Reset All."
            ]
            if retryable:
                recovery_id, recovery_job = max(
                    retryable, key=lambda pair: str(pair[1].get("updated_at", ""))
                )
                recovery_job.update({
                    "status": "running",
                    "phase": "recovery",
                    "progress": max(62, min(95, int(recovery_job.get("progress", 62)))),
                    "message": "Recovering a previously interrupted Reset All verification checkpoint…",
                    "error": None,
                    "updated_at": utc_now(),
                })
                RESET_ACTIVE_JOB = recovery_id
                atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})

    # Upgrade recovery for Reset All jobs created by the older in-memory-only
    # implementation. The registry epoch and reset_command_id are durable, so
    # safely reconstruct the unfinished shutdown-verification phase once.
    registry = load_registry()
    registry_epoch = int(registry.get("registration_epoch", 1))
    known_epochs = [
        int(value.get("registration_epoch") or 0)
        for value in RESET_JOBS.values() if isinstance(value, dict)
    ]
    if RESET_ACTIVE_JOB is None and registry_epoch > max(known_epochs or [0]):
        reset_records = {
            str(instance_id): dict(record)
            for instance_id, record in registry.get("instances", {}).items()
            if record.get("resetted") and record.get("unregistered") and record.get("reset_command_id")
        }
        if reset_records:
            recovery_id = f"legacy-reset-recovery-{registry_epoch}"
            with RESET_JOBS_LOCK:
                RESET_JOBS[recovery_id] = {
                    "ok": True, "job_id": recovery_id, "status": "running",
                    "phase": "legacy_recovery", "progress": 72,
                    "message": "Recovering a Reset All interrupted before job-state persistence was introduced…",
                    "registration_epoch": registry_epoch,
                    "shutdown_targets": reset_records, "reset_applied": True,
                    "created_at": utc_now(), "updated_at": utc_now(),
                }
                RESET_ACTIVE_JOB = recovery_id
                atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})
            try:
                persist_paths([RESET_JOB_PATH], f"UMN: recover legacy Reset All epoch {registry_epoch}")
            except Exception:
                app.logger.warning("Legacy Reset All recovery state could not be pushed yet; the worker will retry at its first checkpoint.", exc_info=True)
    if RESET_ACTIVE_JOB:
        try:
            persist_paths([RESET_JOB_PATH],
                          f"UMN: resume recoverable Reset All checkpoint {RESET_ACTIVE_JOB}")
        except Exception:
            app.logger.warning(
                "Recoverable Reset All checkpoint %s is active locally; its durable update will retry at the next worker checkpoint.",
                RESET_ACTIVE_JOB, exc_info=True
            )
    return RESET_ACTIVE_JOB


def update_reset_job(job_id, **changes):
    with RESET_JOBS_LOCK:
        job = RESET_JOBS.get(job_id)
        if job is not None:
            job.update(changes)
            job["updated_at"] = utc_now()
            atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})
    if job is not None:
        try:
            persist_paths([RESET_JOB_PATH], f"UMN: update Reset All job {job_id}")
        except Exception:
            # Progress is already atomically written to the runner's local
            # registry. Do not abort the reset worker on a transient Git push;
            # the next checkpoint retries the latest complete job snapshot.
            app.logger.warning("Reset All job %s progress persistence is pending; worker will continue and retry.", job_id, exc_info=True)


def run_reset_all_job(job_id):
    global RESET_ACTIVE_JOB
    try:
        saved_job = RESET_JOBS.get(job_id, {})
        if saved_job.get("reset_applied"):
            # A cancelled Admin workflow restarts this worker from the durable
            # checkpoint. Preserve the last completed phase/progress instead
            # of visually restarting Reset All at 5%.
            update_reset_job(
                job_id,
                status="running",
                phase=str(saved_job.get("phase") or "recovery"),
                progress=max(0, min(99, int(saved_job.get("progress", 0)))),
                message=f"Resuming Reset All from saved phase: {saved_job.get('phase') or 'recovery'}…",
            )
        else:
            update_reset_job(job_id, status="running", phase="preparing", progress=5,
                             message="Preparing the master reset…")
        shutdown_ids = []
        shutdown_targets = {}
        with LOCK:
            registry = load_registry()
            commands = load_commands()
            job = RESET_JOBS.get(job_id, {})
            epoch = int(job.get("registration_epoch") or (int(registry.get("registration_epoch", 1)) + 1))
            now = utc_now()
            instances = registry.setdefault("instances", {})
            reset_already_applied = (
                int(registry.get("registration_epoch", 1)) >= epoch
                and all(bool(record.get("resetted")) and bool(record.get("unregistered"))
                        for record in instances.values())
            )
            if reset_already_applied:
                saved_targets = job.get("shutdown_targets", {})
                if isinstance(saved_targets, dict):
                    shutdown_targets = {str(key): value for key, value in saved_targets.items()
                                        if isinstance(value, dict)}
                shutdown_ids = list(shutdown_targets)

                # A stale START may have been queued by an older Admin process
                # while the reset checkpoint was active. It must never survive
                # into the next registration epoch. Keep it as audit history,
                # but mark it cancelled rather than deleting its record.
                stale_commands_changed = False
                stale_start_lock_cleared = False
                for queued in commands.get("commands", []):
                    if (queued.get("instance_id") in shutdown_targets
                            and queued.get("status") == "queued"
                            and queued.get("command") != "end_session"):
                        queued["status"] = "cancelled"
                        queued["completed_at"] = utc_now()
                        queued["result"] = "Cancelled by resumed Reset All; command belongs to the previous registration epoch."
                        stale_commands_changed = True
                for instance_id in shutdown_targets:
                    current_record = instances.get(instance_id)
                    if current_record and (
                        current_record.get("start_requested_at")
                        or current_record.get("start_dispatch_url")
                    ):
                        current_record["start_requested_at"] = ""
                        current_record["start_dispatch_url"] = ""
                        stale_start_lock_cleared = True
                if stale_commands_changed or stale_start_lock_cleared:
                    now = utc_now()
                    commands["updated_at"] = now
                    registry["updated_at"] = now
                    atomic_json(COMMANDS_PATH, commands)
                    atomic_json(DB_PATH, registry)
                    write_hosts(registry)
                    persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                                  f"UMN: reconcile stale START locks and commands during Reset All recovery {job_id}")

                update_reset_job(job_id, progress=max(62, int(job.get("progress", 0))),
                                 phase="shutdown_wait",
                                 message="Resuming the interrupted Reset All shutdown verification…")
            else:
                reset_commands = []
                update_reset_job(job_id, progress=18, phase="marking_instances",
                                 registration_epoch=epoch,
                                 message="Marking every registered instance RESETTED…")
                for instance_id, record in instances.items():
                    record["resetted"] = True
                    record["unregistered"] = True
                    record["reset_at"] = record.get("reset_at") or now
                    record["reset_reason"] = "DASHBIRD Reset All"
                    record["status"] = "resetted"
                    record["locked"] = False
                    record["lock_reason"] = ""
                    record["lock_updated_at"] = now
                    record["lock_updated_by"] = "DASHBIRD Reset All"
                    record["revoked"] = False
                    record["policy_version"] = int(record.get("policy_version", 1)) + 1
                    record["credential_update_pending"] = False
                    record["start_requested_at"] = ""
                    record["start_dispatch_url"] = ""
                    try:
                        last = datetime.fromisoformat(str(record.get("last_seen", "")).replace("Z", "+00:00"))
                        runner_recent = (datetime.now(timezone.utc) - last).total_seconds() <= 90
                    except Exception:
                        runner_recent = False
                    if runner_recent:
                        command_id = f"cmd-{int(time.time())}-{os.urandom(4).hex()}"
                        reset_commands.append({
                            "command_id": command_id, "instance_id": instance_id,
                            "command": "end_session", "console_command": "",
                            "created_at": now, "status": "queued",
                            "reason": "DASHBIRD Reset All",
                        })
                        record["reset_command_id"] = command_id
                        shutdown_ids.append(instance_id)
                        shutdown_targets[instance_id] = dict(record)
                    else:
                        record["reset_command_id"] = ""
                # Save the resume targets before publishing the registry transition.
                update_reset_job(job_id, shutdown_targets=shutdown_targets,
                                 reset_applied=True, phase="publishing_reset",
                                 progress=55, message="Saving RESETTED states and safe-shutdown targets…")
                commands = {"schema_version": 1, "updated_at": now, "commands": reset_commands}
                registry["registration_epoch"] = epoch
                registry["updated_at"] = now
                atomic_json(DB_PATH, registry)
                write_hosts(registry)
                atomic_json(COMMANDS_PATH, commands)
                persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                              "UMN: Reset All - preserve instances as RESETTED and request safe shutdown")
                update_reset_job(job_id, progress=62, phase="shutdown_wait",
                                 message="RESETTED states and safe-shutdown requests saved.")
        update_reset_job(job_id, progress=72, message=f"Waiting for safe shutdown acknowledgements ({len(shutdown_ids)} active instances)…")
        # Give the signed agent command a short window to stop gracefully.
        # Older runners may reject the RESETTED policy before processing it;
        # those are cancelled through the already-installed GitHub App below.
        deadline = time.time() + 20
        pending_ids = set(shutdown_ids)
        failed_ids = set()
        while pending_ids and time.time() < deadline:
            with LOCK:
                current = load_commands().get("commands", [])
                for instance_id in list(pending_ids):
                    target = shutdown_targets.get(instance_id, {})
                    reset_command_id = str(target.get("reset_command_id") or "")
                    item = next((
                        entry for entry in current
                        if reset_command_id and entry.get("command_id") == reset_command_id
                    ), None)
                    if item is None:
                        # Legacy recovery may have a replacement end_session
                        # acknowledgement but retain an older reset_command_id.
                        # Match a confirmed shutdown, never the last arbitrary
                        # command for this instance (which may be a stale START).
                        item = next((
                            entry for entry in current
                            if entry.get("instance_id") == instance_id
                            and entry.get("command") == "end_session"
                            and entry.get("status") in {"completed", "failed"}
                        ), None)
                    if item and item.get("status") == "completed":
                        pending_ids.discard(instance_id)
                    elif item and item.get("status") == "failed":
                        pending_ids.discard(instance_id)
                        failed_ids.add(instance_id)
                    elif item is None:
                        # No durable shutdown acknowledgement exists. Fall back
                        # to the exact workflow ID captured in the reset snapshot.
                        pending_ids.discard(instance_id)
                        failed_ids.add(instance_id)
            if pending_ids:
                time.sleep(1)
        fallback_ids = pending_ids | failed_ids
        for instance_id in sorted(fallback_ids):
            update_reset_job(
                job_id, progress=82,
                message=f"Agent did not acknowledge shutdown for {instance_id}; requesting verified GitHub workflow cancellation…"
            )
            cancellation = cancel_instance_workflow(shutdown_targets[instance_id])
            with LOCK:
                commands = load_commands()
                target = shutdown_targets.get(instance_id, {})
                reset_command_id = str(target.get("reset_command_id") or "")
                item = next((
                    entry for entry in commands.get("commands", [])
                    if reset_command_id and entry.get("command_id") == reset_command_id
                ), None)
                if item is None:
                    item = next((
                        entry for entry in commands.get("commands", [])
                        if entry.get("instance_id") == instance_id
                        and entry.get("command") == "end_session"
                    ), None)
                if item is not None:
                    item["status"] = "completed"
                    item["result"] = (
                        "GitHub Actions cleanup confirmed: "
                        + cancellation["conclusion"]
                    )
                    item["completed_at"] = utc_now()
                    commands["updated_at"] = item["completed_at"]
                    atomic_json(COMMANDS_PATH, commands)
                    persist_paths(
                        [COMMANDS_PATH],
                        f"UMN: confirm fallback workflow shutdown for {instance_id}",
                    )
            pending_ids.discard(instance_id)
            failed_ids.discard(instance_id)

        if pending_ids or failed_ids:
            raise RuntimeError(
                "Safe shutdown could not be confirmed for: "
                + ", ".join(sorted(pending_ids | failed_ids))
            )

        # Keep completed shutdown acknowledgements as audit history. The
        # command poller selects only queued items, so completed entries cannot
        # be replayed and no extra Git push is needed for cosmetic cleanup.

        update_reset_job(job_id, progress=92, message="Verifying preserved instances and cleared command queue…")
        with LOCK:
            verified_registry = load_registry()
            verified_commands = load_commands()
            verified_instances = verified_registry.get("instances", {})
            if set(verified_instances) != set(instances):
                raise RuntimeError("One or more registered instances were lost during Reset All.")
            if any(not item.get("resetted") or item.get("status") != "resetted" for item in verified_instances.values()):
                raise RuntimeError("One or more instances did not retain the RESETTED state.")
            if any(item.get("status") == "queued" and item.get("command") != "end_session"
                   for item in verified_commands.get("commands", [])):
                raise RuntimeError("A stale non-shutdown command remained queued after Reset All.")
            if not DB_PATH.is_file() or not COMMANDS_PATH.is_file() or not HOSTS_PATH.is_file():
                raise RuntimeError("One or more central database files are missing after reset.")
        update_reset_job(job_id, status="completed", phase="completed", progress=100,
                         message="Reset All complete. Instances preserved as RESETTED; active workflows acknowledged safe shutdown.",
                         registration_epoch=epoch, registered_runners=len(instances),
                         resetted_runners=len(instances), shutdown_requested=len(shutdown_ids),
                         locked_states=0, error=None)
    except Exception as exc:
        app.logger.exception("DASHBIRD master reset job failed")
        update_reset_job(job_id, status="failed", phase="failed",
                         message="Reset All marked instances RESETTED, but safe shutdown/verification did not fully complete.",
                         error=str(exc)[:700])
    finally:
        with RESET_JOBS_LOCK:
            if RESET_ACTIVE_JOB == job_id:
                RESET_ACTIVE_JOB = None

@app.post("/dashboard/reset-runners")
def dashboard_reset_runners():
    global RESET_ACTIVE_JOB
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload) or payload.get("confirmation") != "RESET ALL RUNNERS":
        abort(403)
    with RESET_JOBS_LOCK:
        if RESET_ACTIVE_JOB and RESET_JOBS.get(RESET_ACTIVE_JOB, {}).get("status") in {"queued", "running"}:
            return jsonify(ok=True, job_id=RESET_ACTIVE_JOB, status="running",
                           message="A master reset is already in progress."), 202
        job_id = secrets.token_urlsafe(18)
        RESET_JOBS[job_id] = {
            "ok": True,
            "job_id": job_id,
            "status": "queued",
            "phase": "queued",
            "progress": 0,
            "message": "Reset queued…",
            "registration_epoch": None,
            "shutdown_targets": {},
            "reset_applied": False,
            "created_at": utc_now(),
            "updated_at": utc_now(),
        }
        RESET_ACTIVE_JOB = job_id
        atomic_json(RESET_JOB_PATH, {"schema_version": 1, "jobs": RESET_JOBS})
        persist_paths([RESET_JOB_PATH], f"UMN: queue Reset All job {job_id}")
        for old_id in list(RESET_JOBS)[:-20]:
            RESET_JOBS.pop(old_id, None)
    worker = threading.Thread(target=run_reset_all_job, args=(job_id,), daemon=True,
                              name="umn-master-reset")
    worker.start()
    return jsonify(ok=True, job_id=job_id, status="queued", message="Master reset started."), 202


@app.get("/dashboard/reset-runners/status/<job_id>")
def dashboard_reset_runners_status(job_id):
    if not dashboard_authenticated():
        abort(401)
    with RESET_JOBS_LOCK:
        job = RESET_JOBS.get(job_id)
        if job is None:
            return jsonify(ok=False, error="Reset job not found in the persistent Admin registry."), 404
        return jsonify(dict(job))



@app.get("/dashboard/certificates/status")
def dashboard_certificates_status():
    if not dashboard_authenticated():
        abort(401)
    try:
        return jsonify(root_ca_status_document())
    except Exception as exc:
        app.logger.exception("Unable to read UMN Root CA configuration")
        return jsonify(ok=False, error=f"certificate_state_unavailable: {type(exc).__name__}"), 503


@app.get("/dashboard/certificates/download")
def dashboard_certificates_download():
    if not dashboard_authenticated():
        abort(401)
    if not ROOT_CA_PATH.is_file():
        abort(404)
    record = read_json(ROOT_CA_PATH, {})
    certificate_pem = str(record.get("certificate_pem", ""))
    if record.get("state") != "created" or not certificate_pem.startswith("-----BEGIN CERTIFICATE-----"):
        abort(404)
    response = app.response_class(certificate_pem, mimetype="application/x-pem-file")
    response.headers["Content-Disposition"] = 'attachment; filename="umn-root-ca.crt"'
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.post("/dashboard/certificates/config")
def dashboard_certificates_save_config():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    try:
        config = normalize_root_ca_config(payload.get("config", payload))
        current = read_json(ROOT_CA_PATH, {}) if ROOT_CA_PATH.is_file() else {}
        if current.get("state") == "created":
            return jsonify(ok=False, error="A Root CA already exists. Delete it explicitly before creating a replacement."), 409
        record = {
            "schema_version": 1,
            "state": "draft",
            "config": config,
            "updated_at": utc_now(),
        }
        atomic_json(ROOT_CA_PATH, record)
        persist_paths([ROOT_CA_PATH], "UMN: save Root CA configuration draft")
        return jsonify(ok=True, created=False, state="draft", config=config, updated_at=record["updated_at"])
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:
        app.logger.exception("Unable to save UMN Root CA configuration")
        return jsonify(ok=False, error=f"certificate_config_save_failed: {type(exc).__name__}"), 503


@app.post("/dashboard/certificates/create")
def dashboard_certificates_create():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    supplied = str(payload.get("password", ""))
    if not _dashboard_password or not hmac.compare_digest(supplied, _dashboard_password):
        return jsonify(ok=False, error="Admin password re-entry failed."), 403
    if payload.get("confirmation") != "CREATE UMN ROOT CA":
        return jsonify(ok=False, error="Exact certificate creation confirmation is required."), 400
    try:
        existing = read_json(ROOT_CA_PATH, {}) if ROOT_CA_PATH.is_file() else {}
        if existing.get("state") == "created":
            return jsonify(ok=False, error="A Root CA already exists. Delete it explicitly before creating another."), 409
        config = normalize_root_ca_config(existing.get("config", payload.get("config", {})))
        record = build_root_ca_record(config)
        atomic_json(ROOT_CA_PATH, record)
        try:
            persist_paths([ROOT_CA_PATH], "UMN: create encrypted persistent Root CA")
        except Exception:
            # Do not advertise a certificate that was not durably committed.
            if existing:
                atomic_json(ROOT_CA_PATH, existing)
            else:
                ROOT_CA_PATH.unlink(missing_ok=True)
            raise
        admin_https_listener = "deferred"
        try:
            admin_https_listener = "updated" if reload_admin_tls_listener() else "disabled"
        except Exception:
            app.logger.exception("Root CA was created, but the Admin HTTPS listener could not be refreshed.")
        queued = 0
        notification_warning = None
        try:
            queued = queue_root_ca_refresh_commands()
        except Exception as exc:
            notification_warning = f"Root CA is durable, but runner notifications could not be queued ({type(exc).__name__})."
            app.logger.exception("Unable to queue Root CA refresh notifications")
        mail_refresh = "deferred"
        try:
            service = subprocess.run(
                ["python3", str(ROOT / "scripts" / "umn-mail-service.py"), "renew-certificate"],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=150, check=False,
            )
            mail_refresh = "updated" if service.returncode == 0 else "deferred"
            if service.returncode != 0:
                app.logger.warning("Root CA created; mail TLS refresh deferred: %s", (service.stderr or service.stdout or "")[-1000:])
        except Exception:
            app.logger.exception("Root CA created; mail TLS certificate refresh deferred.")
        status = root_ca_status_document()
        return jsonify(ok=True, **{k: v for k, v in status.items() if k != "ok"},
                       notified_runners=queued, mail_certificate=mail_refresh,
                       admin_https_listener=admin_https_listener,
                       warning=notification_warning)
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    except Exception as exc:
        app.logger.exception("Unable to create UMN Root CA")
        return jsonify(ok=False, error=f"certificate_creation_failed: {type(exc).__name__}"), 503


@app.post("/dashboard/certificates/delete")
def dashboard_certificates_delete():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    supplied = str(payload.get("password", ""))
    if not _dashboard_password or not hmac.compare_digest(supplied, _dashboard_password):
        return jsonify(ok=False, error="Admin password re-entry failed."), 403
    if payload.get("confirmation") != "DELETE UMN ROOT CA":
        return jsonify(ok=False, error="Exact certificate deletion confirmation is required."), 400
    previous = read_json(ROOT_CA_PATH, {}) if ROOT_CA_PATH.is_file() else None
    if previous is None:
        return jsonify(ok=True, created=False, state="not_created", notified_runners=0)
    try:
        ROOT_CA_PATH.unlink(missing_ok=True)
        try:
            persist_paths([ROOT_CA_PATH], "UMN: delete persistent Root CA and encrypted signing key")
        except Exception:
            atomic_json(ROOT_CA_PATH, previous)
            raise
        admin_https_listener = "deferred"
        try:
            reload_admin_tls_listener()
            admin_https_listener = "disabled"
        except Exception:
            app.logger.exception("Root CA was deleted, but the Admin HTTPS listener could not be disabled cleanly.")
        queued = 0
        notification_warning = None
        try:
            queued = queue_root_ca_refresh_commands()
        except Exception as exc:
            notification_warning = f"Root CA was deleted, but runner notifications could not be queued ({type(exc).__name__})."
            app.logger.exception("Unable to queue Root CA deletion notifications")
        mail_refresh = "deferred"
        try:
            service = subprocess.run(
                ["python3", str(ROOT / "scripts" / "umn-mail-service.py"), "renew-certificate"],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                timeout=150, check=False,
            )
            mail_refresh = "updated" if service.returncode == 0 else "deferred"
        except Exception:
            app.logger.exception("Root CA deleted; private mail fallback certificate refresh deferred.")
        return jsonify(ok=True, created=False, state="not_created",
                       notified_runners=queued, mail_certificate=mail_refresh,
                       admin_https_listener=admin_https_listener,
                       warning=notification_warning)
    except Exception as exc:
        app.logger.exception("Unable to delete UMN Root CA")
        return jsonify(ok=False, error=f"certificate_deletion_failed: {type(exc).__name__}"), 503


@app.post("/dashboard/nuclear-purge/challenge")
def dashboard_nuclear_purge_challenge():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    supplied = str(payload.get("password", ""))
    if not _dashboard_password or not hmac.compare_digest(supplied, _dashboard_password):
        return jsonify(ok=False, error="Admin password re-entry failed."), 403
    request_id = secrets.token_hex(32)
    csrf = str(session.get("umn_dashboard_csrf", ""))
    with NUCLEAR_PURGE_CHALLENGES_LOCK:
        now = time.time()
        for key in list(NUCLEAR_PURGE_CHALLENGES):
            if NUCLEAR_PURGE_CHALLENGES[key].get("expires_at", 0) <= now:
                NUCLEAR_PURGE_CHALLENGES.pop(key, None)
        NUCLEAR_PURGE_CHALLENGES[request_id] = {
            "expires_at": now + 120,
            "csrf_hash": hashlib.sha256(csrf.encode()).hexdigest(),
            "remote_addr": request.remote_addr or "",
            "consumed": False,
        }
    return jsonify(ok=True, request_id=request_id,
                   confirmation_phrase="ERASE ADMIN + VAULT HISTORY",
                   expires_in_seconds=120)


@app.post("/dashboard/nuclear-purge/execute")
def dashboard_nuclear_purge_execute():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    supplied = str(payload.get("password", ""))
    if not _dashboard_password or not hmac.compare_digest(supplied, _dashboard_password):
        return jsonify(ok=False, error="Admin password re-entry failed."), 403
    request_id = str(payload.get("request_id", ""))
    if not re.fullmatch(r"[a-f0-9]{64}", request_id):
        abort(403)
    if payload.get("confirmation") != "ERASE ADMIN + VAULT HISTORY":
        abort(403)
    csrf = str(session.get("umn_dashboard_csrf", ""))
    with NUCLEAR_PURGE_CHALLENGES_LOCK:
        challenge = NUCLEAR_PURGE_CHALLENGES.get(request_id)
        if not challenge or challenge.get("consumed"):
            return jsonify(ok=False, error="Purge challenge is missing, expired, or already used."), 403
        if challenge.get("expires_at", 0) <= time.time():
            NUCLEAR_PURGE_CHALLENGES.pop(request_id, None)
            return jsonify(ok=False, error="Purge challenge expired. Request a new challenge."), 403
        if not hmac.compare_digest(challenge.get("csrf_hash", ""),
                                   hashlib.sha256(csrf.encode()).hexdigest()):
            abort(403)
        if challenge.get("remote_addr", "") != (request.remote_addr or ""):
            abort(403)
        challenge["consumed"] = True
    try:
        token = github_installation_token("Iustin-dev2014/Admin")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        response = requests.post(
            "https://api.github.com/repos/Iustin-dev2014/Admin/actions/workflows/umn-admin-node.yml/dispatches",
            headers=headers,
            json={"ref": "main", "inputs": {
                "service_minutes": "340",
                "operation": "nuclear_purge",
                "request_id": request_id,
                "confirmation": "ERASE ADMIN + VAULT HISTORY",
            }},
            timeout=20,
        )
        if response.status_code not in (200, 201, 204):
            raise RuntimeError(f"GitHub workflow dispatch failed (HTTP {response.status_code}).")
        return jsonify(ok=True, dispatched=True,
                       workflow_url="https://github.com/Iustin-dev2014/Admin/actions")
    except Exception as exc:
        app.logger.exception("DASHBIRD Nuclear Purge dispatch failed")
        return jsonify(ok=False, error=str(exc)[:500]), 502


@app.post("/dashboard/command")
def dashboard_command():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    instance_id = str(payload.get("instance_id", ""))
    command = str(payload.get("command", "")).lower()
    console_command = str(payload.get("console_command", "")).strip()
    if not INSTANCE_ID_RE.fullmatch(instance_id) or command not in {"start", "stop", "restart", "status", "console", "end_session", "emergency", "save_all", "list", "tps", "help", "whitelist_on", "whitelist_off", "weather_clear", "time_day", "time_night", "difficulty_peaceful", "difficulty_easy", "difficulty_normal", "difficulty_hard", "save_on", "save_off", "keep_inventory_on", "keep_inventory_off", "mob_griefing_on", "mob_griefing_off", "daylight_cycle_on", "daylight_cycle_off", "weather_cycle_on", "weather_cycle_off", "fire_tick_on", "fire_tick_off", "mob_spawning_on", "mob_spawning_off", "insomnia_on", "insomnia_off", "announce_advancements_on", "announce_advancements_off", "command_feedback_on", "command_feedback_off", "death_messages_on", "death_messages_off", "weather_rain", "weather_thunder", "time_noon", "time_midnight", "time_sunrise", "time_sunset", "set_world_spawn", "spawnpoint_all", "clear_effects_all", "recipe_unlock_all", "locate_village", "locate_stronghold", "locate_ancient_city", "locate_trial_chambers", "locate_mansion", "locate_monument"}:
        return jsonify(ok=False, error="Invalid command."), 400
    if command == "console" and (not console_command or len(console_command) > 256 or "\n" in console_command or "\r" in console_command):
        return jsonify(ok=False, error="Console command must be 1–256 characters on one line."), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record:
            return jsonify(ok=False, error="Instance not found."), 404
        if record.get("revoked"):
            return jsonify(ok=False, error="ACCESS DENIED: this instance has been revoked."), 423
        if record.get("locked"):
            return jsonify(ok=False, error="ACCESS DENIED: runner is locked by Master Admin."), 423
        if command == "start":
            # Check both memory and the durable job file. This prevents a START
            # from slipping through after an Admin restart but before a resumed
            # Reset All worker has re-established its in-memory lock.
            persisted_reset_jobs = read_json(
                RESET_JOB_PATH, {"schema_version": 1, "jobs": {}}
            ).get("jobs", {})
            persisted_active = [
                value for value in persisted_reset_jobs.values()
                if isinstance(value, dict) and value.get("status") in {"queued", "running"}
            ] if isinstance(persisted_reset_jobs, dict) else []
            with RESET_JOBS_LOCK:
                active_reset = RESET_JOBS.get(RESET_ACTIVE_JOB) if RESET_ACTIVE_JOB else None
                if (active_reset and active_reset.get("status") in {"queued", "running"}) or persisted_active:
                    return jsonify(
                        ok=False,
                        error="Reset All is still running or recovering from its last checkpoint; START is locked until recovery completes.",
                        active_reset_job=(active_reset or max(
                            persisted_active, key=lambda value: str(value.get("updated_at", ""))
                        )).get("job_id")
                    ), 409
        resetted = bool(record.get("resetted"))
        try:
            last = datetime.fromisoformat(str(record.get("last_seen", "")).replace("Z", "+00:00"))
            heartbeat_recent = (datetime.now(timezone.utc)-last).total_seconds() <= 30
        except Exception:
            heartbeat_recent = False
        runner_connected = heartbeat_recent and not bool(record.get("revoked"))
        online = runner_connected
        minecraft_status = str(record.get("minecraft_status") or record.get("status") or "unknown")
        if resetted and command not in {"start", "stop", "end_session"}:
            return jsonify(ok=False, error="UNAVAILABLE: only START or STOP is available while this instance is RESETTED."), 423
        if resetted and command == "start" and runner_connected:
            return jsonify(
                ok=False,
                error=f"The Hosting workflow agent is still connected (Minecraft reported: {minecraft_status}). Use STOP and wait for the runner heartbeat to expire before starting a fresh registration."
            ), 409
        # RESETTED runners accept only the explicitly permitted end_session
        # command under their signed policy. Translate the dashboard STOP
        # action to that safe command so it is actually delivered.
        if resetted and command == "stop":
            command = "end_session"
        if command == "start" and not runner_connected:
            requested_at = str(record.get("start_requested_at", ""))
            try:
                recent_start = (datetime.now(timezone.utc) - datetime.fromisoformat(requested_at.replace("Z", "+00:00"))).total_seconds() < 150
            except Exception:
                recent_start = False
            if recent_start:
                return jsonify(ok=False, error="A start request for this instance is already being processed."), 409

            # Persist the START reservation and its command together before
            # dispatch. A freshly booted Hosting runner will receive this exact
            # command after registration; its workflow intentionally does not
            # start Minecraft merely because infrastructure came online.
            now = utc_now()
            previous_requested_at = record.get("start_requested_at", "")
            previous_dispatch_url = record.get("start_dispatch_url", "")
            record["start_requested_at"] = now
            record["start_dispatch_url"] = ""
            commands = load_commands()
            existing_start = next((
                item for item in commands.get("commands", [])
                if item.get("instance_id") == instance_id
                and item.get("command") == "start"
                and item.get("status") == "queued"
            ), None)
            start_item = existing_start or {
                "command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}",
                "instance_id": instance_id,
                "command": "start",
                "console_command": "",
                "created_at": now,
                "status": "queued",
                "reason": "DASHBIRD START",
            }
            if existing_start is None:
                commands.setdefault("commands", []).append(start_item)
            commands["updated_at"] = now
            registry["updated_at"] = now
            try:
                atomic_json(DB_PATH, registry)
                atomic_json(COMMANDS_PATH, commands)
                persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                              f"UMN: reserve START and queue Minecraft start for {instance_id}")
            except Exception as exc:
                record["start_requested_at"] = previous_requested_at
                record["start_dispatch_url"] = previous_dispatch_url
                commands["commands"] = [
                    item for item in commands.get("commands", [])
                    if item.get("command_id") != start_item.get("command_id")
                    or existing_start is not None
                ]
                atomic_json(DB_PATH, registry)
                atomic_json(COMMANDS_PATH, commands)
                app.logger.exception("Unable to persist START reservation and command for %s", instance_id)
                return jsonify(
                    ok=False,
                    error="START was not dispatched because the Admin registry could not safely persist its duplicate-prevention lock and start command.",
                    detail=f"{type(exc).__name__}: {str(exc)[:240]}",
                    retry_safe=False,
                ), 503

            try:
                dispatch = dispatch_instance_start(record)
            except Exception as exc:
                app.logger.exception("Unable to start registered instance %s", instance_id)
                record["start_requested_at"] = ""
                record["start_dispatch_url"] = ""
                commands = load_commands()
                commands["commands"] = [
                    item for item in commands.get("commands", [])
                    if item.get("command_id") != start_item.get("command_id")
                ]
                registry["updated_at"] = utc_now()
                commands["updated_at"] = registry["updated_at"]
                try:
                    atomic_json(DB_PATH, registry)
                    atomic_json(COMMANDS_PATH, commands)
                    persist_paths([DB_PATH, COMMANDS_PATH, HOSTS_PATH],
                                  f"UMN: release failed START reservation for {instance_id}")
                except Exception:
                    app.logger.exception("Unable to release failed START reservation for %s", instance_id)
                return jsonify(ok=False, error=f"GitHub START failed: {type(exc).__name__}: {str(exc)[:350]}"), 502

            # GitHub has accepted the workflow at this point. Never turn that
            # successful dispatch into an HTTP 500 merely because the optional
            # post-dispatch URL/metadata update could not be pushed. The durable
            # pre-dispatch reservation prevents duplicate STARTs; the next
            # authenticated heartbeat reconciles the runner identity.
            persistence_warning = False
            record["start_dispatch_url"] = dispatch.get("html_url", "")
            registry["updated_at"] = utc_now()
            try:
                atomic_json(DB_PATH, registry)
                commit_registry(f"UMN: record START dispatch for {instance_id}")
            except Exception:
                persistence_warning = True
                app.logger.exception(
                    "GitHub accepted START for %s, but post-dispatch metadata persistence is pending",
                    instance_id,
                )
            return jsonify(ok=True, dispatched=True, instance_id=instance_id,
                           workflow_run_id=dispatch.get("workflow_run_id"),
                           workflow_url=dispatch.get("html_url"), ref=dispatch.get("ref"),
                           already_active=bool(dispatch.get("already_active")),
                           persistence_warning=persistence_warning)
        if command == "end_session" and not runner_connected:
            try:
                cancelled = cancel_active_hosting_workflows(record)
            except Exception as exc:
                app.logger.exception("Unable to stop disconnected Hosting workflow for %s", instance_id)
                return jsonify(ok=False, error=f"STOP could not safely verify workflow cancellation: {type(exc).__name__}: {str(exc)[:300]}"), 502
            if not cancelled:
                return jsonify(ok=False, error="Runner is disconnected and no active Hosting workflow was found to stop."), 409
            return jsonify(ok=True, dispatched=True, cancelled_workflows=cancelled,
                           instance_id=instance_id,
                           message="GitHub confirmed cancellation of the active Hosting workflow(s).")
        # Online START/STOP commands are delivered to the existing runner agent.
        commands = load_commands()
        previous_commands = copy.deepcopy(commands)
        item = {"command_id": f"cmd-{int(time.time())}-{os.urandom(4).hex()}", "instance_id": instance_id, "command": command, "console_command": console_command if command == "console" else "", "created_at": utc_now(), "status": "queued"}
        commands.setdefault("commands", []).append(item)
        commands["updated_at"] = item["created_at"]
        atomic_json(COMMANDS_PATH, commands)
        try:
            persist_paths([COMMANDS_PATH], f"UMN: queue {command} for {instance_id}")
        except Exception as exc:
            # Do not leave an uncommitted command in the live queue. Restore the
            # exact pre-command snapshot; the durable repository remains the
            # source of truth and the user may retry safely after recovery.
            atomic_json(COMMANDS_PATH, previous_commands)
            app.logger.exception("Unable to persist %s command for %s; queue snapshot restored.", command, instance_id)
            return jsonify(
                ok=False,
                error=f"{command.upper()} was not queued because Admin could not durably save the command.",
                detail=f"{type(exc).__name__}: {str(exc)[:300]}",
                retry_safe=True,
            ), 503
    return jsonify(ok=True, command=item, dispatched=False)


@app.post("/api/v1/commands/result")
def command_result():
    remote_ip = require_tag("tag:umn-instance")
    payload = request.get_json(silent=True) or {}
    instance_id = str(payload.get("instance_id", ""))
    command_id = str(payload.get("command_id", ""))
    result = str(payload.get("result", ""))[:500]
    status = str(payload.get("status", "completed"))
    if status not in {"completed", "failed"}:
        return jsonify(ok=False, error="invalid_status"), 400
    with LOCK:
        registry = load_registry()
        record = registry.get("instances", {}).get(instance_id)
        if not record or record.get("tailscale_ip") != remote_ip:
            abort(403)
        commands = load_commands()
        previous_commands = copy.deepcopy(commands)
        item = next((x for x in commands.get("commands", []) if x.get("command_id") == command_id and x.get("instance_id") == instance_id), None)
        if not item:
            return jsonify(ok=False, error="command_not_found"), 404
        item["status"] = status
        item["result"] = result
        item["completed_at"] = utc_now()
        commands["updated_at"] = item["completed_at"]
        atomic_json(COMMANDS_PATH, commands)
        try:
            persist_paths([COMMANDS_PATH], f"UMN: {status} command {command_id}")
        except Exception as exc:
            atomic_json(COMMANDS_PATH, previous_commands)
            app.logger.exception("Unable to persist result for command %s; prior queue state restored.", command_id)
            return jsonify(
                ok=False,
                error="Command result was not committed; the previous durable command state was restored.",
                detail=f"{type(exc).__name__}: {str(exc)[:300]}",
                retry_safe=True,
            ), 503
    return jsonify(ok=True, command_id=command_id, status=status)



def ensure_admin_tls_certificate():
    if not ROOT_CA_PATH.is_file():
        app.logger.warning("UMN Root CA is not created; HTTPS listener remains disabled until a CA is created and Admin restarts.")
        return None
    record = read_json(ROOT_CA_PATH, {})
    if record.get("state") != "created":
        app.logger.warning("UMN Root CA is not active; HTTPS listener remains disabled.")
        return None
    ca_certificate = x509.load_pem_x509_certificate(
        str(record.get("certificate_pem", "")).encode("ascii")
    )
    ca_private_key = serialization.load_pem_private_key(
        decrypt_root_ca_private_key(record.get("encrypted_private_key", {})),
        password=None,
    )
    if ca_private_key.public_key().public_numbers() != ca_certificate.public_key().public_numbers():
        raise RuntimeError("Admin HTTPS refused to start: Root CA key/certificate mismatch.")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if hasattr(ca_certificate, "not_valid_after_utc"):
        ca_expiry = ca_certificate.not_valid_after_utc.replace(tzinfo=None)
    else:
        ca_expiry = ca_certificate.not_valid_after.replace(tzinfo=timezone.utc).replace(tzinfo=None)
    not_after = min(now + timedelta(days=30), ca_expiry)
    if not_after <= now + timedelta(days=1):
        raise RuntimeError("Admin HTTPS refused to start: Root CA expires too soon.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "UMN"),
        x509.NameAttribute(NameOID.COMMON_NAME, "api.umn.internal"),
    ])
    # Reserve the Shop and Checkout SANs on Admin now; DNS cutover waits until
    # the complete Shop/Checkout application and encrypted data migration land here.
    names = ["admin.umn.internal", "api.umn.internal", "auth.api.umn.internal", "identity.umn.internal", "mail.umn.internal", "shop.umn.internal", "checkout.api.umn.internal", "cloud.umn.internal", "legacy.cloud.umn.internal", "signup.api.umn.internal", "nexora.umn.internal", "pages.umn.internal", "*.pages.umn.internal", "pypi.api.umn.internal", "vgpu.umn.internal", "share.cloud.umn.internal", "files.cloud.umn.internal", "umn.internal"]
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=True, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=None, decipher_only=None,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name) for name in names]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()), critical=False)
        .sign(ca_private_key, hashes.SHA256())
    )
    ROOT_CA_PUBLIC_PATH.parent.mkdir(parents=True, exist_ok=True)
    ROOT_CA_PUBLIC_PATH.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    os.chmod(ROOT_CA_PUBLIC_PATH, 0o644)
    for path, data, mode in (
        (ADMIN_TLS_KEY_PATH, private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()), 0o600),
        (ADMIN_TLS_CERT_PATH, leaf.public_bytes(serialization.Encoding.PEM), 0o644),
    ):
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_bytes(data)
        os.chmod(temporary, mode)
        temporary.replace(path)
    return ADMIN_TLS_CERT_PATH, ADMIN_TLS_KEY_PATH


def reload_admin_tls_listener(host=None):
    """Regenerate and hot-reload Admin HTTPS whenever the persistent Root CA changes."""
    global ADMIN_TLS_SERVER, ADMIN_TLS_SERVER_HOST
    with ADMIN_TLS_SERVER_LOCK:
        if host:
            ADMIN_TLS_SERVER_HOST = host
        previous = ADMIN_TLS_SERVER
        ADMIN_TLS_SERVER = None
        if previous is not None:
            try:
                previous.shutdown()
            finally:
                previous.server_close()

        record = read_json(ROOT_CA_PATH, {}) if ROOT_CA_PATH.is_file() else {}
        if record.get("state") != "created":
            for path in (ADMIN_TLS_CERT_PATH, ADMIN_TLS_KEY_PATH, ROOT_CA_PUBLIC_PATH):
                path.unlink(missing_ok=True)
            app.config["SESSION_COOKIE_SECURE"] = False
            app.logger.info("UMN Root CA is absent; Admin HTTPS listener is disabled.")
            return False

        try:
            tls_files = ensure_admin_tls_certificate()
            bind_host = ADMIN_TLS_SERVER_HOST or ADMIN_IP or "127.0.0.1"
            server = make_server(
                bind_host, 8443, app, threaded=True,
                ssl_context=(str(tls_files[0]), str(tls_files[1])),
            )
            thread = threading.Thread(
                target=server.serve_forever, daemon=True, name="umn-admin-https"
            )
            ADMIN_TLS_SERVER = server
            app.config["SESSION_COOKIE_SECURE"] = True
            thread.start()
            app.logger.info(
                "Admin HTTPS listener refreshed with the current UMN Root CA on %s:8443.",
                bind_host,
            )
            return True
        except Exception:
            ADMIN_TLS_SERVER = None
            app.config["SESSION_COOKIE_SECURE"] = False
            for path in (ADMIN_TLS_CERT_PATH, ADMIN_TLS_KEY_PATH, ROOT_CA_PUBLIC_PATH):
                path.unlink(missing_ok=True)
            raise


def retry_pending_umn_welcome_emails():
    """Retry only welcome messages explicitly recorded as failed; never touch mailbox contents."""
    now = datetime.now(timezone.utc)
    delivered = 0
    attempted = 0
    with LOCK:
        data = load_mailboxes()
        entries = data.get("mailboxes", {})
        changed = False
        for owner_id, entry in entries.items():
            if not isinstance(entry, dict) or entry.get("status") != "active":
                continue
            recipient = str(entry.get("email") or "").strip()
            instance_id = str(entry.get("instance_id") or "").strip()
            if not recipient or not instance_id:
                continue

            # Older releases marked SMTP acceptance as "sent" without checking
            # the real mailbox. Reconcile those records once against IMAP before
            # deciding whether a welcome message must be retried.
            if (entry.get("welcome_email_sent") is True
                    and entry.get("welcome_email_verified") is not True):
                try:
                    already_in_inbox = check_umn_welcome_message_in_inbox(recipient, instance_id)
                except Exception:
                    app.logger.warning(
                        "Unable to verify legacy UMN welcome status for %s; will check again next cycle.",
                        recipient, exc_info=True
                    )
                    continue
                if already_in_inbox:
                    entry["welcome_email_verified"] = True
                    entry["welcome_email_verified_at"] = utc_now()
                    changed = True
                    continue
                entry["welcome_email_sent"] = False
                entry["welcome_email_verified"] = False
                entry["welcome_email_last_error"] = (
                    "Previous SMTP acceptance was not confirmed in the recipient inbox."
                )
                entry["welcome_email_next_retry_at"] = now.isoformat()
                changed = True

            if entry.get("welcome_email_sent") is not False:
                continue
            retry_at = str(entry.get("welcome_email_next_retry_at") or "").strip()
            if retry_at:
                try:
                    due = datetime.fromisoformat(retry_at.replace("Z", "+00:00"))
                    if due.tzinfo is None:
                        due = due.replace(tzinfo=timezone.utc)
                    if due > now:
                        continue
                except ValueError:
                    # An invalid retry timestamp must not strand a failed notice.
                    pass
            attempted += 1
            send_error = None
            try:
                send_umn_welcome_email(recipient, instance_id)
            except Exception as exc:
                send_error = exc

            # Sending provisions/persists the system sender too. Reload the
            # registry before writing retry metadata so that sender credentials
            # and any concurrent durable fields are never overwritten by a stale
            # pre-send snapshot.
            data = load_mailboxes()
            entries = data.get("mailboxes", {})
            entry = entries.get(owner_id)
            if not isinstance(entry, dict) or entry.get("status") != "active":
                continue

            if send_error is not None:
                attempts = int(entry.get("welcome_email_attempts", 0)) + 1
                delay = min(30 * (2 ** min(max(attempts - 1, 0), 6)), 1800)
                entry["welcome_email_attempts"] = attempts
                entry["welcome_email_last_error"] = str(send_error)[:240]
                entry["welcome_email_updated_at"] = utc_now()
                entry["welcome_email_next_retry_at"] = (
                    datetime.now(timezone.utc) + timedelta(seconds=delay)
                ).isoformat()
                app.logger.warning(
                    "UMN welcome email remains pending for %s (attempt %s; retry in %ss): %s",
                    recipient, attempts, delay, str(send_error)[:240], exc_info=(
                        type(send_error), send_error, send_error.__traceback__
                    )
                )
            else:
                entry["welcome_email_sent"] = True
                entry["welcome_email_verified"] = True
                entry["welcome_email_verified_at"] = utc_now()
                entry["welcome_email_attempts"] = int(entry.get("welcome_email_attempts", 0)) + 1
                entry["welcome_email_updated_at"] = utc_now()
                entry["welcome_email_delivered_at"] = entry["welcome_email_updated_at"]
                entry.pop("welcome_email_next_retry_at", None)
                entry.pop("welcome_email_last_error", None)
                delivered += 1
                app.logger.info("UMN welcome email delivered to %s after background retry.", recipient)
            changed = True
        if changed:
            data["updated_at"] = utc_now()
            atomic_json(MAILBOXES_PATH, data)
            try:
                persist_paths(
                    [MAILBOXES_PATH],
                    "UMN Mail: persist automatic welcome-email delivery retries",
                )
            except Exception:
                app.logger.warning(
                    "Welcome-email retry state is saved locally but durable persistence is pending.",
                    exc_info=True,
                )
    if attempted:
        app.logger.info(
            "UMN welcome-email retry cycle completed: %s attempted, %s delivered.",
            attempted, delivered
        )
    return delivered


def umn_system_sender_worker():
    """Provision the outbound-only sender, then keep retrying failed welcome notices."""
    attempt = 0
    while True:
        try:
            with LOCK:
                ensure_umn_welcome_sender()
            app.logger.info(
                "UMN Mail internal sender is ready: noreply-system@admin.umn.internal "
                "(SMTP send/receive enabled; automatic reply configured and verified)."
            )
            break
        except Exception:
            attempt += 1
            delay = min(30 * attempt, 300)
            app.logger.warning(
                "UMN Mail internal sender bootstrap is waiting for Stalwart "
                "(attempt %s; retry in %ss).",
                attempt, delay, exc_info=True
            )
            time.sleep(delay)

    while True:
        try:
            retry_pending_umn_welcome_emails()
        except Exception:
            app.logger.exception("UMN welcome-email retry worker encountered an unexpected error.")
        time.sleep(30)



# UMN Finance — central Admin-controlled balance authority.
FINANCE_LEDGER_PATH = ROOT / "database" / "finance-ledger.json"
FINANCE_LOCK = threading.RLock()

def load_finance_ledger():
    data = read_json(FINANCE_LEDGER_PATH, {"schema_version": 1, "accounts": {}, "transactions": []})
    if data.get("schema_version") != 1 or not isinstance(data.get("accounts"), dict) or not isinstance(data.get("transactions"), list):
        raise RuntimeError("Invalid UMN Finance ledger; refusing to overwrite it.")
    return data

@app.get("/dashboard/finance")
def dashboard_finance_page():
    if not dashboard_authenticated():
        return redirect("/dashboard", code=303)
    csrf = session.setdefault("umn_dashboard_csrf", secrets.token_urlsafe(24))
    page = r'''<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>DASHBIRD · UMN Finance</title>
<style>*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#edf3ff;font:15px system-ui}.wrap{max-width:1050px;margin:32px auto;padding:18px}.panel{background:#17243a;border:1px solid #344968;border-radius:18px;padding:20px;margin:14px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}input,select{width:100%;padding:12px;margin:6px 0 14px;border:1px solid #405474;border-radius:10px;background:#0b1427;color:white}button{padding:12px 16px;border:0;border-radius:10px;background:#587dff;color:white;font-weight:800;cursor:pointer}.muted{color:#9aabc7}.entry{padding:12px 0;border-bottom:1px solid #344968;overflow-wrap:anywhere}#notice{white-space:pre-wrap;color:#9ff0d0}</style>
<main class="wrap"><a href="/dashboard" style="color:#9aabc7">← DASHBIRD</a><h1>🏦 UMN Finance Control</h1><p class="muted">Control central pentru soldurile virtuale UMN. Modificările sunt rezervate exclusiv sesiunii Master Admin și sunt înregistrate într-un jurnal persistent.</p>
<section class="panel"><h2>Creditare / retragere</h2><div class="grid"><label>Identificator cont / utilizator<input id="owner" maxlength="128" autocomplete="off"></label><label>Identificator instanță (pentru sold de card)<input id="instance_id" maxlength="110" autocomplete="off"></label><label>ID card (gol = sold cont)<input id="card_id" maxlength="40" autocomplete="off"></label><label>Operațiune<select id="kind"><option value="CREDIT">Adaugă fonduri</option><option value="DEBIT">Retrage fonduri</option></select></label><label>Sumă (RON)<input id="amount" type="number" min="0.01" max="10000000" step="0.01"></label></div><label>Motiv obligatoriu<input id="reason" maxlength="240" placeholder="Motivul operațiunii"></label><label>Confirmare exactă<input id="confirm" placeholder="CONFIRM UMN FINANCE"></label><button id="submit">Execută operațiunea</button><p id="notice"></p></section>
<section class="panel"><h2>Conturi</h2><div id="accounts" class="muted">Se încarcă…</div></section><section class="panel"><h2>Solduri carduri virtuale</h2><div id="card_accounts" class="muted">Se încarcă…</div></section><section class="panel"><h2>Jurnal tranzacții</h2><div id="transactions"></div></section></main>
<script>
const csrf=__CSRF__;
async function call(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body?JSON.stringify({...body,csrf}):undefined,cache:'no-store'});const d=await r.json();if(!r.ok)throw Error(d.error||'Operațiunea a eșuat');return d}
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function load(){try{const d=await call('/dashboard/finance/data');document.getElementById('accounts').innerHTML=d.accounts.length?d.accounts.map(x=>'<div class="entry"><b>'+esc(x.owner)+'</b> · '+(x.balance_minor/100).toFixed(2)+' RON</div>').join(''):'Nu există conturi.';document.getElementById('card_accounts').innerHTML=d.card_accounts.length?d.card_accounts.map(x=>'<div class="entry"><b>'+esc(x.owner)+'</b> · '+esc(x.card_id)+' · '+esc(x.instance_id)+' · '+(x.balance_minor/100).toFixed(2)+' RON</div>').join(''):'Niciun card înregistrat.';document.getElementById('transactions').innerHTML=d.transactions.length?d.transactions.map(x=>'<div class="entry"><b>'+esc(x.kind)+'</b> · '+esc(x.owner)+' · '+(x.amount_minor/100).toFixed(2)+' RON · '+esc(x.reason)+'<div class="muted">'+esc(x.reference)+' · '+esc(x.created_at)+'</div></div>').join(''):'Nicio operațiune.'}catch(e){document.getElementById('notice').textContent=e.message}}
document.getElementById('submit').onclick=async()=>{const b={owner:document.getElementById('owner').value,instance_id:document.getElementById('instance_id').value,card_id:document.getElementById('card_id').value,kind:document.getElementById('kind').value,amount:document.getElementById('amount').value,reason:document.getElementById('reason').value,confirmation:document.getElementById('confirm').value};try{const target=b.card_id?'/dashboard/finance/card-adjust':'/dashboard/finance/adjust';const d=await call(target,b);document.getElementById('notice').textContent='Operațiune înregistrată: '+d.reference+' · sold nou '+(d.balance_minor/100).toFixed(2)+' RON';document.getElementById('amount').value='';document.getElementById('reason').value='';document.getElementById('confirm').value='';load()}catch(e){document.getElementById('notice').textContent=e.message}};
load();
</script></html>'''
    return page.replace("__CSRF__", json.dumps(csrf))

@app.get("/dashboard/finance/data")
def dashboard_finance_data():
    if not dashboard_authenticated():
        abort(401)
    with FINANCE_LOCK:
        data = load_finance_ledger()
        accounts = [{"owner": owner, "balance_minor": int(item.get("balance_minor", 0))}
                    for owner, item in data["accounts"].items() if isinstance(item, dict)]
        accounts.sort(key=lambda item: item["owner"].casefold())
        transactions = list(reversed(data["transactions"][-100:]))
        card_accounts = [{"owner": item.get("owner", ""), "instance_id": item.get("instance_id", ""),
                          "card_id": item.get("card_id", ""), "balance_minor": int(item.get("balance_minor", 0))}
                         for item in data.get("card_accounts", {}).values() if isinstance(item, dict)]
        card_accounts.sort(key=lambda item: (item["owner"].casefold(), item["card_id"]))
    return jsonify(ok=True, accounts=accounts, card_accounts=card_accounts, transactions=transactions)

@app.post("/dashboard/finance/adjust")
def dashboard_finance_adjust():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    owner = str(payload.get("owner", "")).strip()
    kind = str(payload.get("kind", "")).upper()
    reason = str(payload.get("reason", "")).strip()
    confirmation = str(payload.get("confirmation", ""))
    try:
        amount = round(float(payload.get("amount")), 2)
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Sumă invalidă."), 400
    if not owner or len(owner) > 128 or any(ord(ch) < 32 for ch in owner):
        return jsonify(ok=False, error="Identificator de cont invalid."), 400
    if kind not in {"CREDIT", "DEBIT"} or not 0.01 <= amount <= 10000000:
        return jsonify(ok=False, error="Operațiune sau sumă în afara limitelor."), 400
    if not reason or len(reason) > 240:
        return jsonify(ok=False, error="Motivul este obligatoriu (maxim 240 caractere)."), 400
    if not hmac.compare_digest(confirmation, "CONFIRM UMN FINANCE"):
        return jsonify(ok=False, error="Confirmarea exactă nu a fost introdusă."), 403
    amount_minor = int(round(amount * 100))
    with FINANCE_LOCK:
        data = load_finance_ledger()
        account = data["accounts"].setdefault(owner, {"balance_minor": 0, "created_at": utc_now()})
        balance = int(account.get("balance_minor", 0))
        delta = amount_minor if kind == "CREDIT" else -amount_minor
        if balance + delta < 0:
            return jsonify(ok=False, error="Sold insuficient pentru retragere."), 409
        account["balance_minor"] = balance + delta
        account["updated_at"] = utc_now()
        reference = "UMN-FIN-" + secrets.token_hex(12).upper()
        data["transactions"].append({
            "reference": reference, "owner": owner, "kind": kind,
            "amount_minor": delta, "balance_after_minor": balance + delta,
            "reason": reason, "created_at": utc_now(),
            "admin_session": hashlib.sha256(str(session.get("umn_dashboard_csrf", "")).encode()).hexdigest()[:16]
        })
        data["transactions"] = data["transactions"][-10000:]
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: " + kind + " " + reference)
    app.logger.warning("UMN Finance %s recorded for account %s (%s minor units), reference %s",
                       kind, owner, amount_minor, reference)
    return jsonify(ok=True, reference=reference, balance_minor=balance + delta)




@app.post("/dashboard/finance/card-adjust")
def dashboard_finance_card_adjust():
    if not dashboard_authenticated():
        abort(401)
    payload = request.get_json(silent=True) or {}
    if not dashboard_csrf_ok(payload):
        abort(403)
    owner = str(payload.get("owner", "")).strip()
    instance_id = str(payload.get("instance_id", "")).strip()
    card_id = str(payload.get("card_id", "")).strip().upper()
    kind = str(payload.get("kind", "")).upper()
    reason = str(payload.get("reason", "")).strip()
    confirmation = str(payload.get("confirmation", ""))
    try:
        amount = round(float(payload.get("amount")), 2)
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Sumă invalidă."), 400
    if not owner or len(owner) > 128 or not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="Cont sau instanță invalidă."), 400
    if not re.fullmatch(r"UMN-CARD-[A-F0-9]{18}", card_id):
        return jsonify(ok=False, error="Identificator card invalid."), 400
    if kind not in {"CREDIT", "DEBIT"} or not 0.01 <= amount <= 10000000:
        return jsonify(ok=False, error="Operațiune sau sumă în afara limitelor."), 400
    if not reason or len(reason) > 240:
        return jsonify(ok=False, error="Motivul este obligatoriu (maxim 240 caractere)."), 400
    if not hmac.compare_digest(confirmation, "CONFIRM UMN FINANCE"):
        return jsonify(ok=False, error="Confirmarea exactă nu a fost introdusă."), 403
    amount_minor = int(round(amount * 100))
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or str(instance.get("account_login") or "").strip() != owner):
            return jsonify(ok=False, error="Instanța nu aparține contului selectat sau nu este activă."), 403
        data = load_finance_ledger()
        cards = data.setdefault("card_accounts", {})
        key = instance_id + ":" + card_id
        account = cards.get(key)
        if not isinstance(account, dict):
            return jsonify(ok=False, error="card_finance_account_not_registered"), 404
        if account.get("owner") != owner:
            return jsonify(ok=False, error="Cardul este asociat altui cont."), 403
        balance = int(account.get("balance_minor", 0))
        delta = amount_minor if kind == "CREDIT" else -amount_minor
        if balance + delta < 0:
            return jsonify(ok=False, error="Sold insuficient pentru retragere."), 409
        account["balance_minor"] = balance + delta
        account["updated_at"] = utc_now()
        reference = "UMN-CARD-FIN-" + secrets.token_hex(10).upper()
        data["transactions"].append({
            "reference": reference, "owner": owner, "kind": "CARD_" + kind,
            "amount_minor": delta, "balance_after_minor": balance + delta,
            "reason": reason, "created_at": utc_now(), "instance_id": instance_id,
            "card_id": card_id
        })
        data["transactions"] = data["transactions"][-10000:]
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: " + kind + " card " + reference)
    app.logger.warning("UMN Finance card %s recorded for %s / %s (%s minor units), reference %s",
                       kind, owner, card_id, amount_minor, reference)
    return jsonify(ok=True, reference=reference, balance_minor=balance + delta)



@app.post("/api/v1/finance/<instance_id>/credit")
def credit_runner_finance_account(instance_id):
    """Credit a virtual UMN account for an approved internal subscription refund."""
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner", "")).strip()
    reference = str(payload.get("reference", "")).strip()
    reason = str(payload.get("reason", "UMN Premium virtual refund")).strip()[:240]
    try:
        amount_minor = int(payload.get("amount_minor"))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="invalid_amount"), 400
    if not re.fullmatch(r"UMN-SHOP-SUB-REFUND-UMN-(?:PREMIUM|MAX)-[A-Fa-f0-9]{20,64}", reference):
        return jsonify(ok=False, error="invalid_refund_reference"), 400
    if not 1 <= amount_minor <= 1000000000 or not reason:
        return jsonify(ok=False, error="invalid_refund_amount_or_reason"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        existing = next((item for item in data["transactions"] if item.get("reference") == reference), None)
        if existing:
            if existing.get("owner") != owner or int(existing.get("amount_minor", 0)) != amount_minor:
                return jsonify(ok=False, error="idempotency_reference_conflict"), 409
            balance = int(data["accounts"].get(owner, {}).get("balance_minor", 0))
            return jsonify(ok=True, credited=True, replayed=True, reference=reference, balance_minor=balance)
        account = data.setdefault("accounts", {}).setdefault(owner, {"balance_minor": 0})
        balance = int(account.get("balance_minor", 0))
        account["balance_minor"] = balance + amount_minor
        account["updated_at"] = utc_now()
        data["transactions"].append({
            "reference": reference, "owner": owner, "kind": "SUBSCRIPTION_REFUND",
            "amount_minor": amount_minor, "balance_after_minor": balance + amount_minor,
            "reason": reason, "created_at": utc_now(), "instance_id": instance_id
        })
        data["transactions"] = data["transactions"][-10000:]
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: credit virtual subscription refund " + reference)
    return jsonify(ok=True, credited=True, replayed=False, reference=reference,
                   balance_minor=balance + amount_minor), 201


@app.get("/api/v1/finance/<instance_id>/cards")
def get_runner_finance_cards(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    owner = str(request.args.get("owner", "")).strip()
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        cards = []
        for key, item in data.setdefault("card_accounts", {}).items():
            if item.get("instance_id") == instance_id and item.get("owner") == owner:
                cards.append({"card_id": item.get("card_id"), "balance_minor": int(item.get("balance_minor", 0))})
    return jsonify(ok=True, owner=owner, cards=cards, authority="DASHBIRD_ADMIN")


@app.post("/api/v1/finance/<instance_id>/cards/register")
def register_runner_finance_card(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner", "")).strip()
    card_id = str(payload.get("card_id", "")).strip().upper()
    if not re.fullmatch(r"UMN-CARD-[A-F0-9]{18}", card_id):
        return jsonify(ok=False, error="invalid_card_id"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        cards = data.setdefault("card_accounts", {})
        key = instance_id + ":" + card_id
        existing = cards.get(key)
        if existing and existing.get("owner") != owner:
            return jsonify(ok=False, error="card_owner_conflict"), 409
        if not existing:
            cards[key] = {"owner": owner, "instance_id": instance_id, "card_id": card_id,
                          "balance_minor": 0, "created_at": utc_now()}
            atomic_json(FINANCE_LEDGER_PATH, data)
            persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: register zero-balance card " + card_id)
        return jsonify(ok=True, card_id=card_id,
                       balance_minor=int(cards[key].get("balance_minor", 0)), created=not bool(existing)), 201


@app.post("/api/v1/finance/<instance_id>/cards/<card_id>/debit")
def debit_runner_finance_card(instance_id, card_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id) or not re.fullmatch(r"UMN-CARD-[A-F0-9]{18}", card_id):
        return jsonify(ok=False, error="invalid_instance_or_card_id"), 400
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner", "")).strip()
    reference = str(payload.get("reference", "")).strip()
    try:
        amount_minor = int(payload.get("amount_minor"))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="invalid_amount"), 400
    if not re.fullmatch(r"UMN-(?:SHOP|AI-CREDITS)-[A-Za-z0-9-]{8,120}", reference) or not 1 <= amount_minor <= 1000000000:
        return jsonify(ok=False, error="invalid_payment"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        cards = data.setdefault("card_accounts", {})
        key = instance_id + ":" + card_id
        account = cards.get(key)
        if not isinstance(account, dict) or account.get("owner") != owner:
            return jsonify(ok=False, error="card_finance_account_not_registered"), 404
        existing = next((item for item in data["transactions"] if item.get("reference") == reference), None)
        if existing:
            if (existing.get("owner") != owner or existing.get("card_id") != card_id
                    or int(existing.get("amount_minor", 0)) != -amount_minor):
                return jsonify(ok=False, error="idempotency_reference_conflict"), 409
            return jsonify(ok=True, debited=True, replayed=True, reference=reference,
                           balance_minor=int(account.get("balance_minor", 0)))
        balance = int(account.get("balance_minor", 0))
        if balance < amount_minor:
            return jsonify(ok=False, error="insufficient_funds", balance_minor=balance), 402
        account["balance_minor"] = balance - amount_minor
        account["updated_at"] = utc_now()
        data["transactions"].append({
            "reference": reference, "owner": owner,
            "kind": ("CARD_AI_CREDITS_PAYMENT" if reference.startswith("UMN-AI-CREDITS-") else "CARD_SHOP_PAYMENT"),
            "amount_minor": -amount_minor, "balance_after_minor": balance - amount_minor,
            "reason": ("UMN AI credits card payment" if reference.startswith("UMN-AI-CREDITS-") else "UMN Shop card payment"), "created_at": utc_now(),
            "instance_id": instance_id, "card_id": card_id
        })
        data["transactions"] = data["transactions"][-10000:]
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: debit card payment " + reference)
    return jsonify(ok=True, debited=True, replayed=False, reference=reference,
                   balance_minor=balance - amount_minor)

@app.get("/api/v1/finance/<instance_id>")
def get_runner_finance_account(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    owner = str(request.args.get("owner", "")).strip()
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        account = data["accounts"].get(owner, {})
        return jsonify(ok=True, owner=owner, balance_minor=int(account.get("balance_minor", 0)),
                       currency="RON", authority="DASHBIRD_ADMIN")

@app.post("/api/v1/finance/<instance_id>/debit")
def debit_runner_finance_account(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner", "")).strip()
    reference = str(payload.get("reference", "")).strip()
    try:
        amount_minor = int(payload.get("amount_minor"))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="invalid_amount"), 400
    if not re.fullmatch(r"UMN-SHOP-[A-Za-z0-9-]{8,100}", reference):
        return jsonify(ok=False, error="invalid_reference"), 400
    if not 1 <= amount_minor <= 1000000000:
        return jsonify(ok=False, error="invalid_amount"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        existing = next((item for item in data["transactions"] if item.get("reference") == reference), None)
        if existing:
            if existing.get("owner") != owner or int(existing.get("amount_minor", 0)) != -amount_minor:
                return jsonify(ok=False, error="idempotency_reference_conflict"), 409
            balance = int(data["accounts"].get(owner, {}).get("balance_minor", 0))
            return jsonify(ok=True, debited=True, replayed=True, reference=reference, balance_minor=balance)
        account = data["accounts"].get(owner)
        balance = int(account.get("balance_minor", 0)) if isinstance(account, dict) else 0
        if balance < amount_minor:
            return jsonify(ok=False, error="insufficient_funds", balance_minor=balance), 402
        account["balance_minor"] = balance - amount_minor
        account["updated_at"] = utc_now()
        data["transactions"].append({
            "reference": reference, "owner": owner, "kind": "SHOP_PAYMENT",
            "amount_minor": -amount_minor, "balance_after_minor": balance - amount_minor,
            "reason": "UMN Shop order payment", "created_at": utc_now(),
            "instance_id": instance_id
        })
        data["transactions"] = data["transactions"][-10000:]
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: debit Shop payment " + reference)
    return jsonify(ok=True, debited=True, replayed=False, reference=reference,
                   balance_minor=balance - amount_minor)



def _finance_send_message(recipient, subject, plain, html_body, notification):
    sender, password = ensure_umn_welcome_sender()
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = "UMN Shop <" + sender + ">"
    message["To"] = recipient
    message["Reply-To"] = "admin@admin.umn.internal"
    message["Auto-Submitted"] = "auto-generated"
    message["X-UMN-Notification"] = notification
    message.set_content(plain)
    message.add_alternative(html_body, subtype="html")
    with smtplib.SMTP_SSL("127.0.0.1", 465, context=ssl._create_unverified_context(), timeout=30) as smtp:
        smtp.ehlo()
        smtp.login(sender, password)
        refused = smtp.sendmail(sender, [recipient], message.as_bytes())
        if refused:
            raise RuntimeError("Stalwart refused the UMN Shop notification.")


def _finance_persistent_encryption_root():
    private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    private_key = private_key.replace("\r\n", "\n").replace("\\n", "\n")
    if private_key:
        material = b"UMN-FINANCE-PERSISTENT-ROOT-v1\0" + private_key.encode("utf-8")
    else:
        # The Admin node also receives this stable recovery secret at service
        # startup. It is a deterministic fallback, never a per-process random key.
        recovery = os.environ.get("UMN_DASHBOARD_RECOVERY_PASSWORD", "").strip()
        if len(recovery) < 32:
            raise RuntimeError("The persistent Admin encryption root is unavailable.")
        material = b"UMN-FINANCE-PERSISTENT-ROOT-RECOVERY-v1\0" + recovery.encode("utf-8")
    return hashlib.sha256(material).digest()


def _finance_wrap_order_license_key(license_key, order_id):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    wrapping_key = hashlib.sha256(
        b"UMN-FINANCE-ORDER-LICENSE-v2\0" + _finance_persistent_encryption_root()
    ).digest()
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(wrapping_key).encrypt(
        nonce, license_key.encode("ascii"), order_id.encode("ascii")
    )
    return {"version": 2, "nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def _finance_unwrap_order_license_key(record, order_id):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not isinstance(record, dict):
        raise RuntimeError("finance_order_license_key_unavailable")
    if record.get("version") == 2:
        wrapping_key = hashlib.sha256(
            b"UMN-FINANCE-ORDER-LICENSE-v2\0" + _finance_persistent_encryption_root()
        ).digest()
    elif record.get("version") == 1:
        # Legacy records remain readable while the old recovery secret is configured.
        legacy_password = str(_dashboard_recovery_password or "")
        if len(legacy_password) < 32:
            raise RuntimeError("finance_legacy_order_key_needs_recovery_secret")
        wrapping_key = hashlib.sha256(
            b"UMN-FINANCE-ORDER-LICENSE-v1" + legacy_password.encode()
        ).digest()
    else:
        raise RuntimeError("finance_order_license_key_unavailable")
    return AESGCM(wrapping_key).decrypt(
        bytes.fromhex(record["nonce"]), bytes.fromhex(record["ciphertext"]),
        order_id.encode("ascii")
    ).decode("ascii")


def _finance_persist_order_delivery(order_record):
    data = load_finance_ledger()
    data.setdefault("orders", {})[order_record["order_id"]] = order_record
    atomic_json(FINANCE_LEDGER_PATH, data)
    persist_paths([FINANCE_LEDGER_PATH], "UMN Shop: delivery status " + order_record["order_id"])


def _finance_deliver_order_emails(order_record, license_key):
    order_id = order_record["order_id"]
    recipient = order_record["recipient"]
    invoice = order_record["invoice"]
    plan = order_record["plan"]
    months = int(order_record["months"])
    amount_minor = int(order_record["amount_minor"])
    license_id = order_record["license_id"]
    expires = int(order_record["expires"])
    feature_text = "Pachet complet UMN" if plan == "FULL" else ", ".join(order_record["features"])
    amount_text = f"{amount_minor / 100:.2f} RON"
    expiry_text = datetime.fromtimestamp(expires, timezone.utc).isoformat()

    if not order_record.get("receipt_delivered_at"):
        receipt_plain = (
            "Confirmare comandă UMN Shop\n\n"
            f"Comandă: {order_id}\nFactură: {invoice}\nPachet: {plan}\n"
            f"Durată: {months} luni\nTotal achitat: {amount_text}\n"
            "Metodă: sold virtual intern UMN\n"
            f"Licență: {license_id}\nValabilă până la: {expiry_text}\n"
            "Codul licenței este trimis separat într-un al doilea e-mail.\n"
            "Dacă nu ai autorizat această comandă, contactează imediat admin@admin.umn.internal.\n"
        )
        receipt_details = {
            "order_id": order_id, "invoice": invoice,
            "quantity": feature_text,
            "amount": amount_text + " achitați",
            "owner": order_record.get("owner"),
            "instance_id": order_record.get("instance_id"),
            "duration": str(months) + " luni",
            "license_id": license_id,
            "expires": expiry_text,
            "transaction": order_record.get("debit_reference"),
            "method": "Card virtual UMN · sold intern",
            "currency": "RON",
            "created_at": order_record.get("created_at"),
            "recipient": recipient,
        }
        receipt_html = render_shop_receipt_html(receipt_details)
        _finance_send_message(recipient, "UMN Shop — confirmare comandă " + order_id,
                              receipt_plain, receipt_html, "shop-order-receipt")
        order_record["receipt_delivered_at"] = int(time.time())
        _finance_persist_order_delivery(order_record)

    if not order_record.get("license_delivered_at"):
        license_plain = (
            "Livrare licență UMN Website Hosting\n\n"
            f"Comandă: {order_id}\nPachet: {plan}\nDurată: {months} luni\n"
            f"Licență: {license_key}\nIdentificator licență: {license_id}\n"
            f"Valabilă până la: {expiry_text}\nFuncții: {feature_text}\n\n"
            "Păstrează acest cod în siguranță și introdu-l în secțiunea Website Hosting → Licență.\n"
            "Dacă nu ai autorizat această comandă, contactează imediat admin@admin.umn.internal.\n"
        )
        license_html = (
            '<div style="background:#eef3f8;padding:28px;font-family:Arial;color:#172033"><div style="max-width:620px;margin:auto;background:#fff;border-radius:18px;padding:30px">'
            '<div style="font-size:12px;letter-spacing:3px;color:#2879c7;font-weight:bold">UMN · LICENSE DELIVERY</div>'
            '<h1>Licența ta este pregătită ✓</h1><p>Comanda ' + html.escape(order_id) + ' a fost livrată.</p>'
            '<div style="padding:18px;background:#101a2d;color:#fff;border-radius:12px;font:700 20px ui-monospace,monospace;overflow-wrap:anywhere">'
            + html.escape(license_key) + '</div>'
            '<p><b>Pachet:</b> ' + html.escape(plan) + ' · <b>Durată:</b> ' + str(months) + ' luni</p>'
            '<p><b>Valabilă până la:</b> ' + html.escape(expiry_text) + '</p>'
            '<p><b>Funcții:</b> ' + html.escape(feature_text) + '</p>'
            '<p>Activează codul în Website Hosting → Licență. Nu îl distribui altor persoane.</p>'
            '<p style="color:#a22">Nu recunoști această achiziție? Raporteaz-o imediat la admin@admin.umn.internal.</p>'
            '<small>UMN Shop · Licență internă UMN</small></div></div>'
        )
        _finance_send_message(recipient, "UMN Shop — livrare licență " + order_id,
                              license_plain, license_html, "shop-license-delivery")
        order_record["license_delivered_at"] = int(time.time())
        _finance_persist_order_delivery(order_record)

    order_record["status"] = "FULFILLED"
    order_record["delivered_at"] = int(time.time())
    _finance_persist_order_delivery(order_record)

@app.post("/api/v1/finance/<instance_id>/fulfill")
def fulfill_runner_finance_order(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner", "")).strip()
    order_id = str(payload.get("order_id", "")).strip()
    invoice = str(payload.get("invoice", "")).strip()
    plan = str(payload.get("plan", "")).upper()
    try:
        months = int(payload.get("months"))
        amount_minor = int(payload.get("amount_minor"))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="invalid_order_amount_or_duration"), 400
    features = payload.get("features", [])
    if (not re.fullmatch(r"UMN-ORDER-[A-F0-9]{20}", order_id)
            or not re.fullmatch(r"UMN-INV-[A-F0-9]{18}", invoice)
            or plan not in {"FULL", "CUSTOM"} or not 1 <= months <= 24
            or not isinstance(features, list) or len(set(features)) != len(features)
            or any(not isinstance(x, str) or not re.fullmatch(r"[a-z][a-z0-9_]{1,48}", x) for x in features)):
        return jsonify(ok=False, error="invalid_order_details"), 400
    if (plan == "FULL" and features) or (plan == "CUSTOM" and not features):
        return jsonify(ok=False, error="invalid_plan_features"), 400
    expected_amount = (3000 if plan == "FULL" else 1000 + 500 * len(features)) * months
    if amount_minor != expected_amount:
        return jsonify(ok=False, error="server_price_mismatch"), 409
    debit_reference = "UMN-SHOP-" + order_id
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        data = load_finance_ledger()
        debit = next((x for x in data["transactions"] if x.get("reference") == debit_reference), None)
        if (not debit or debit.get("owner") != owner
                or int(debit.get("amount_minor", 0)) != -amount_minor):
            return jsonify(ok=False, error="payment_debit_not_found"), 409
        existing = data.setdefault("orders", {}).get(order_id)
        if existing and existing.get("status") == "FULFILLED":
            return jsonify(ok=True, order_id=order_id, license_id=existing["license_id"],
                           expires=existing["expires"], replayed=True)
        if existing and existing.get("status") == "DELIVERY_PENDING":
            try:
                pending_key = _finance_unwrap_order_license_key(existing.get("license_key_cipher"), order_id)
                _finance_deliver_order_emails(existing, pending_key)
            except Exception:
                app.logger.exception("UMN Shop pending e-mail delivery failed for %s", order_id)
                return jsonify(ok=False, error="payment_recorded_license_delivery_pending", order_id=order_id), 503
            return jsonify(ok=True, order_id=order_id, license_id=existing["license_id"],
                           expires=existing["expires"], delivered_to=existing["recipient"], replayed=True)
        account_id = str(instance.get("account_id") or "")
        mailbox_data = load_mailboxes()
        mailbox = mailbox_data.get("mailboxes", {}).get(account_id)
        if not account_id or not isinstance(mailbox, dict) or mailbox.get("status") != "active":
            return jsonify(ok=False, error="active_umn_mailbox_required_for_receipt"), 409
        recipient = str(mailbox.get("selected_email") or mailbox.get("email") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", recipient):
            return jsonify(ok=False, error="invalid_umn_mailbox"), 409
        license_features = (WEBSITE_SIMPLE_FEATURE_IDS + WEBSITE_ADVANCED_FEATURE_IDS) if plan == "FULL" else features
        license_key, license_claims = _website_license_issue(
            instance_id, account_id, recipient, plan.lower(), months * 30, 1, license_features
        )
        license_id = str(license_claims["license_id"])
        now = int(time.time())
        expires = int(license_claims["expires_at"])
        order_record = {
            "order_id": order_id, "invoice": invoice, "owner": owner, "instance_id": instance_id,
            "account_id": account_id, "recipient": recipient, "plan": plan, "months": months,
            "features": features, "amount_minor": amount_minor, "license_id": license_id,
            "license_digest": hashlib.sha256(license_key.encode("ascii")).hexdigest(),
            "license_key_cipher": _finance_wrap_order_license_key(license_key, order_id),
            "created_at": now, "expires": expires, "status": "DELIVERY_PENDING",
            "debit_reference": debit_reference
        }
        data.setdefault("orders", {})[order_id] = order_record
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Shop: persist fulfillment and encrypted license delivery " + order_id)
        try:
            _finance_deliver_order_emails(order_record, license_key)
        except Exception:
            app.logger.exception("UMN Shop e-mail delivery pending for %s", order_id)
            return jsonify(ok=False, error="payment_recorded_license_delivery_pending", order_id=order_id), 503
    return jsonify(ok=True, order_id=order_id, license_id=license_id, expires=expires,
                   delivered_to=recipient, replayed=False), 201

@app.post("/api/v1/finance/<instance_id>/notify")
def notify_runner_finance_decline(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    payload = request.get_json(silent=True) or {}
    owner = str(payload.get("owner", "")).strip()
    order_id = str(payload.get("order_id", "")).strip()
    reason = str(payload.get("reason", "Plata nu a putut fi procesată.")).strip()[:240]
    success = payload.get("success") is True
    if not re.fullmatch(r"UMN-ORDER-[A-F0-9]{20}", order_id):
        return jsonify(ok=False, error="invalid_order_id"), 400
    with LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if (not instance or instance.get("revoked") or instance.get("resetted")
                or instance.get("unregistered") or instance.get("tailscale_ip") != remote_ip):
            abort(403)
        authorized_owner = str(instance.get("account_login") or "").strip()
        if not authorized_owner or not owner or not hmac.compare_digest(owner, authorized_owner):
            abort(403)
        account_id = str(instance.get("account_id") or "")
        mailbox = load_mailboxes().get("mailboxes", {}).get(account_id)
        recipient = str((mailbox or {}).get("selected_email") or (mailbox or {}).get("email") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@mail\.umn\.internal", recipient):
            return jsonify(ok=False, error="active_umn_mailbox_required"), 409
        data = load_finance_ledger()
        notices = data.setdefault("declined_notifications", {})
        existing_notice = notices.get(order_id)
        if isinstance(existing_notice, dict) and existing_notice.get("delivered_at"):
            return jsonify(ok=True, delivered_to=recipient, replayed=True,
                           success=bool(existing_notice.get("success", False)))
        try:
            amount_minor = int(payload.get("amount_minor", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            amount_minor = 0
        try:
            months = int(payload.get("months")) if payload.get("months") is not None else None
        except (TypeError, ValueError, OverflowError):
            months = None
        features = payload.get("features") if isinstance(payload.get("features"), list) else []
        features = [str(item)[:80] for item in features[:40]]
        plan = str(payload.get("plan") or "UMN Premium")[:100]
        invoice = str(payload.get("invoice") or "")[:80]
        billing = payload.get("billing_address") if isinstance(payload.get("billing_address"), dict) else {}
        billing = {str(k)[:40]: str(v)[:160] for k, v in billing.items()
                   if str(k) in {"name", "street", "city", "region", "postal_code", "country"}}
        amount_text = (f"{amount_minor / 100:.2f} RON" if amount_minor > 0
                       else "Suma nu a putut fi confirmată")
        details = {
            "order_id": order_id,
            "invoice": invoice,
            "quantity": plan + ((" · " + ", ".join(features)) if features else ""),
            "amount": amount_text + (" achitați" if success else " solicitați"),
            "owner": owner,
            "instance_id": instance_id,
            "duration": (str(months) + (" luni" if months != 1 else " lună")) if months else "",
            "reason": reason,
            "transaction": str(payload.get("transaction") or
                               ("Plată confirmată în UMN Bank" if success else "Nicio debitare confirmată"))[:120],
            "method": "Card virtual UMN · sold virtual intern",
            "currency": "RON",
            "created_at": int(time.time()),
            "billing_address": billing,
        }
        if success:
            plain = (
                "UMN PREMIUM · PLATĂ CONFIRMATĂ\n\n"
                f"Comandă: {order_id}\nFactură: {invoice or '—'}\n"
                f"Abonament: {plan}\nDurată: {details['duration'] or '—'}\n"
                f"Total debitat: {amount_text}\n"
                f"Cont UMN: {owner}\n"
                f"Referință: {details['transaction']}\n"
                "Abonamentul a fost activat în contul UMN. Website Hosting Full este inclus cât timp abonamentul rămâne activ.\n"
                "Metodă: sold virtual intern UMN. Aceasta nu este o plată bancară reală.\n"
                "Nu trimite niciodată numărul complet al cardului sau CVV-ul prin e-mail.\n"
                "Pentru ajutor: admin@admin.umn.internal.\n"
            )
            subject = "UMN Premium — abonament activat " + order_id
            body = render_shop_receipt_html(details)
            message_kind = "premium-subscription-receipt"
        else:
            plain = (
                "UMN PREMIUM · PLATĂ NEFINALIZATĂ\n\n"
                f"Comandă: {order_id}\nFactură: {invoice or '—'}\n"
                f"Motiv: {reason}\nAbonament: {plan}\n"
                f"Durată: {details['duration'] or '—'}\n"
                f"Suma solicitată: {amount_text}\n"
                "Nu presupune că plata a fost efectuată. Verifică starea comenzii înainte de o nouă încercare.\n"
                "Nu trimite niciodată numărul complet al cardului sau CVV-ul prin e-mail.\n"
                "Pentru ajutor: admin@admin.umn.internal.\n"
            )
            subject = "UMN Premium — plata nu a fost acceptată " + order_id
            body = render_shop_decline_html(details)
            message_kind = "premium-subscription-declined"
        _finance_send_message(recipient, subject, plain, body, message_kind)
        notices[order_id] = {
            "owner": owner, "instance_id": instance_id,
            "invoice": invoice, "reason": reason,
            "success": success, "delivered_at": int(time.time()),
        }
        data["declined_notifications"] = dict(list(notices.items())[-1000:])
        atomic_json(FINANCE_LEDGER_PATH, data)
        persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: persist subscription payment notice " + order_id)
    return jsonify(ok=True, delivered_to=recipient, success=success)

@app.post("/api/v1/finance/<instance_id>/shop/handoff")
def create_admin_shop_handoff(instance_id):
    remote_ip = require_tag("tag:umn-instance")
    owner_mailbox_context(instance_id, remote_ip)
    instance = load_registry().get("instances", {}).get(instance_id) or {}
    registered_owner = str(instance.get("account_login") or "").strip()
    payload = request.get_json(silent=True) or {}
    supplied_owner = str(payload.get("owner") or "").strip()
    if (not registered_owner or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", registered_owner)
            or (supplied_owner and not hmac.compare_digest(supplied_owner.casefold(), registered_owner.casefold()))):
        return jsonify(ok=False, error="shop_owner_identity_mismatch"), 403
    if app.config.get("UMN_FINANCE_DB_READY") is not True:
        return jsonify(ok=False, error="shop_database_unavailable"), 503
    try:
        token = _umn_financial.issue_domain_handoff(registered_owner, "shop.umn.internal")
        return jsonify(ok=True, token=token, target="https://shop.umn.internal/shop")
    except Exception as exc:
        app.logger.exception("Unable to create Admin-owned Shop handoff.")
        return jsonify(ok=False, error="shop_handoff_unavailable"), 503


@app.get("/api/v1/finance/<instance_id>/card-key")
def get_runner_finance_card_key(instance_id):
    # This route is pinned to the registered runner's exact Tailscale address.
    # Do not additionally require a mutable ACL tag: the registry identity and
    # source IP together authorize this one instance-scoped key retrieval.
    if _finance_internal_request_valid():
        remote_ip = _finance_internal_runner_ip()
        if not remote_ip:
            return jsonify(ok=False, error="finance_internal_instance_invalid"), 403
    else:
        remote_text, remote = normalized_remote_ip()
        if not isinstance(remote, ipaddress.IPv4Address) or remote not in ipaddress.ip_network("100.64.0.0/10"):
            return jsonify(ok=False, error="tailscale_ipv4_peer_required"), 403
        remote_ip = remote_text
    if not INSTANCE_ID_RE.fullmatch(instance_id):
        return jsonify(ok=False, error="invalid_instance_id"), 400
    with LOCK, FINANCE_LOCK:
        registry = load_registry()
        instance = registry.get("instances", {}).get(instance_id)
        if not instance or instance.get("revoked") or instance.get("resetted") or instance.get("unregistered"):
            return jsonify(ok=False, error="runner_not_registered"), 403
        if str(instance.get("tailscale_ip", "")) != remote_ip:
            app.logger.warning("UMN Finance key request rejected for %s: registered runner address mismatch.", instance_id)
            return jsonify(ok=False, error="runner_tailscale_identity_mismatch"), 403
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            # Stable across Admin restarts; derived from the private Admin App credential.
            wrapping_key = hashlib.sha256(
                b"UMN-FINANCE-CARD-KEY-WRAP-v2\0" + _finance_persistent_encryption_root()
            ).digest()
            data = load_finance_ledger()
            record = data.get("card_key_record")
            migrated = False
            if not isinstance(record, dict):
                key = secrets.token_bytes(32)
                migrated = True
            elif record.get("version") == 3:
                nonce = bytes.fromhex(record["nonce"])
                ciphertext = bytes.fromhex(record["ciphertext"])
                key = AESGCM(wrapping_key).decrypt(
                    nonce, ciphertext, b"UMN-FINANCE-CARD-KEY-v1"
                )
            elif record.get("version") == 2:
                # Two incompatible v2 derivations were shipped. The first used
                # the raw GitHub App PEM directly with a literal \\0 suffix;
                # the later stable-root release wrapped the same card key with
                # the Admin root. Try the stable derivation first, then migrate
                # the legacy direct-PEM envelope without changing the card key.
                nonce = bytes.fromhex(record["nonce"])
                ciphertext = bytes.fromhex(record["ciphertext"])
                try:
                    key = AESGCM(wrapping_key).decrypt(
                        nonce, ciphertext, b"UMN-FINANCE-CARD-KEY-v1"
                    )
                except Exception:
                    legacy_private_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
                    legacy_private_key = legacy_private_key.replace("\\r\\n", "\\n").replace("\\n", "\\n")
                    if not legacy_private_key:
                        raise RuntimeError("Legacy v2 finance card key needs the original Admin GitHub App credential.")
                    legacy_wrapping_key = hashlib.sha256(
                        b"UMN-FINANCE-CARD-KEY-WRAP-v2\\0" + legacy_private_key.encode("utf-8")
                    ).digest()
                    key = AESGCM(legacy_wrapping_key).decrypt(
                        nonce, ciphertext, b"UMN-FINANCE-CARD-KEY-v1"
                    )
                migrated = True
            elif record.get("version") == 1:
                # Backward compatibility: migrate the original recovery-secret
                # envelope while preserving the underlying card key.
                legacy_password = str(_dashboard_recovery_password or "")
                if len(legacy_password) < 32:
                    raise RuntimeError("Legacy finance card key needs the configured recovery password for migration.")
                legacy_wrapping_key = hashlib.sha256(
                    b"UMN-FINANCE-CARD-KEY-WRAP-v1" + legacy_password.encode()
                ).digest()
                key = AESGCM(legacy_wrapping_key).decrypt(
                    bytes.fromhex(record["nonce"]),
                    bytes.fromhex(record["ciphertext"]),
                    b"UMN-FINANCE-CARD-KEY-v1",
                )
                migrated = True
            else:
                raise RuntimeError("Unsupported finance card-key version.")
            if migrated:
                nonce = secrets.token_bytes(12)
                ciphertext = AESGCM(wrapping_key).encrypt(
                    nonce, key, b"UMN-FINANCE-CARD-KEY-v1"
                )
                data["card_key_record"] = {
                    "version": 3, "nonce": nonce.hex(), "ciphertext": ciphertext.hex()
                }
                atomic_json(FINANCE_LEDGER_PATH, data)
                persist_paths([FINANCE_LEDGER_PATH], "UMN Finance: migrate persistent card key to stable Admin root v3")
            if len(key) != 32:
                raise RuntimeError("Stored finance card key has an invalid length.")
            return jsonify(ok=True, key=key.hex(), version=3)
        except RuntimeError as exc:
            app.logger.exception("UMN Finance card-key retrieval failed.")
            if "persistent Admin encryption root" in str(exc):
                return jsonify(ok=False, error="persistent_encryption_root_unavailable"), 503
            if "Legacy finance card key" in str(exc):
                return jsonify(ok=False, error="legacy_card_key_recovery_secret_unavailable"), 503
            return jsonify(ok=False, error="finance_card_key_unavailable"), 503
        except Exception:
            app.logger.exception("UMN Finance card-key retrieval failed.")
            return jsonify(ok=False, error="stored_finance_card_key_unreadable_or_persistence_failed"), 503




@app.get("/processing/<token>")
def umn_checkout_processing(token):
    # The central API host serves only the requested plain-text interstitial.
    # Payment credentials stay in checkout.api's origin-scoped sessionStorage.
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}", str(token or "")):
        abort(404)
    destination = "https://checkout.api.umn.internal/checkout/payment/session/" + token + "?process=1"
    page = (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<meta name='referrer' content='no-referrer'><title>UMN</title>"
        "<body>Processing...<script>setTimeout(function(){window.location.replace("
        + json.dumps(destination) +
        ");},5000);</script></body></html>"
    )
    response = app.response_class(page, status=200, content_type="text/html; charset=utf-8")
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'none'; script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    return response

def _umn_finance_owner_instance(owner):
    registry = load_registry()
    candidates = []
    for instance_id, instance in registry.get("instances", {}).items():
        if (not isinstance(instance, dict)
                or str(instance.get("repository", "")).strip().lower() != "iustin-dev2014/minecraft-hosting"
                or instance.get("revoked") or instance.get("resetted") or instance.get("unregistered")
                or not INSTANCE_ID_RE.fullmatch(str(instance_id))):
            continue
        if str(instance.get("account_login") or "").strip().casefold() != str(owner or "").strip().casefold():
            continue
        try:
            ip = ipaddress.ip_address(str(instance.get("tailscale_ip") or ""))
            seen = datetime.fromisoformat(str(instance.get("last_seen") or "").replace("Z", "+00:00"))
        except Exception:
            continue
        if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
            candidates.append((seen, str(instance_id), instance))
    if not candidates:
        raise RuntimeError("Registered UMN Owner instance was not found in Admin.")
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1], candidates[0][2]


def _umn_owner_2fa_internal_call(method, owner, action=None, payload=None):
    instance_id, instance = _umn_finance_owner_instance(owner)
    path = f"/api/v1/owner-2fa/{instance_id}" + (("/" + str(action)) if action else "")
    verb = str(method or "GET").upper()
    body = b"" if verb == "GET" or payload is None else json.dumps(
        payload, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    timestamp = int(time.time())
    nonce = secrets.token_urlsafe(24)
    key = hashlib.sha256(
        b"UMN-FINANCE-INTERNAL-API-v1\\0" + _finance_persistent_encryption_root()
    ).digest()
    message = "\\n".join((
        str(timestamp), nonce, verb, path, hashlib.sha256(body).hexdigest()
    )).encode("utf-8")
    headers = {
        "X-UMN-Finance-Internal": "v1",
        "X-UMN-Finance-Timestamp": str(timestamp),
        "X-UMN-Finance-Nonce": nonce,
        "X-UMN-Finance-Signature": hmac.new(key, message, hashlib.sha256).hexdigest(),
    }
    kwargs = {
        "method": verb, "environ_overrides": {"REMOTE_ADDR": ADMIN_IP},
        "headers": headers,
    }
    if body:
        kwargs["data"] = body
        kwargs["content_type"] = "application/json"
    with app.test_client() as client:
        response = client.open(path, **kwargs)
        data = response.get_json(silent=True)
        if not isinstance(data, dict):
            data = {"ok": False, "error": "admin_owner_2fa_internal_non_json_response"}
        return data, response.status_code, instance_id, instance


@app.post("/api/finance/reauth/start")
def umn_finance_reauth_start():
    owner = str(session.get("username") or "").strip()
    if not owner or not _umn_finance_owner_session_valid(owner):
        return jsonify(ok=False, error="Owner session required."), 401
    if not hmac.compare_digest(
        str(request.headers.get("X-CSRF-Token") or ""),
        str(session.get("csrf") or ""),
    ):
        return jsonify(ok=False, error="CSRF validation failed."), 403
    parent_origin = str(request.headers.get("Origin") or "").strip().rstrip("/").lower()
    if not owner_2fa_parent_origin_allowed(parent_origin):
        return jsonify(ok=False, error="Finance reauthentication is not available on this host."), 403
    try:
        status, status_code, instance_id, instance = _umn_owner_2fa_internal_call("GET", owner)
        if status_code >= 400:
            return jsonify(ok=False, error=str(status.get("error") or "Admin Auth status unavailable.")), status_code
        if status.get("enabled") is not True:
            session.pop("owner_finance_reauth_until", None)
            session.pop("owner_finance_password_allowed_until", None)
            challenge, challenge_status, _, _ = _umn_owner_2fa_internal_call(
                "POST", owner, "finance-password",
                {"username": owner, "parent_origin": parent_origin},
            )
            if challenge_status >= 400:
                return jsonify(ok=False, error=str(challenge.get("error") or "UMN Auth could not create the password challenge.")), challenge_status
            login_url = str(challenge.get("url") or "")
            if not re.fullmatch(r"https://auth[.]api[.]umn[.]internal:8443/account/password/login/[A-Za-z0-9_-]{40,80}", login_url):
                return jsonify(ok=False, error="Admin Auth returned an invalid one-time password page."), 502
            session["owner_finance_password_allowed_until"] = int(time.time()) + 120
            return jsonify(ok=True, requires_password=True, login_url=login_url)
        session.pop("owner_finance_password_allowed_until", None)
        session.pop("owner_finance_reauth_until", None)
        nonce = secrets.token_urlsafe(32)
        challenge, challenge_status, instance_id, instance = _umn_owner_2fa_internal_call(
            "POST", owner, "login",
            {"nonce": nonce, "username": owner, "parent_origin": parent_origin},
        )
        if challenge_status >= 400:
            return jsonify(ok=False, error=str(challenge.get("error") or "UMN Auth could not create the 2FA challenge.")), challenge_status
        login_url = str(challenge.get("url") or "")
        if not re.fullmatch(r"https://auth[.]api[.]umn[.]internal:8443/account/2fa/login/[A-Za-z0-9_-]{40,60}", login_url):
            return jsonify(ok=False, error="Admin Auth returned an invalid one-time 2FA page."), 502
        now = time.time()
        with PENDING_FINANCE_2FA_LOGINS_LOCK:
            for key, item in list(PENDING_FINANCE_2FA_LOGINS.items()):
                if float(item.get("expires_at", 0)) < now:
                    PENDING_FINANCE_2FA_LOGINS.pop(key, None)
            PENDING_FINANCE_2FA_LOGINS[nonce] = {
                "username": owner, "instance_id": instance_id,
                "account_id": str(instance.get("account_id") or ""),
                "expires_at": now + 240,
            }
        return jsonify(ok=True, requires_2fa=True, login_url=login_url, nonce=nonce)
    except Exception as exc:
        app.logger.warning("Admin-hosted UMN Finance reauthentication could not start: %s", type(exc).__name__)
        return jsonify(ok=False, error="UMN Auth nu a putut pregăti confirmarea securizată: " + str(exc)[:240]), 503


@app.post("/api/finance/reauth/complete")
def umn_finance_reauth_complete():
    owner = str(session.get("username") or "").strip()
    if not owner or not _umn_finance_owner_session_valid(owner):
        return jsonify(ok=False, error="Owner session required."), 401
    if not hmac.compare_digest(
        str(request.headers.get("X-CSRF-Token") or ""),
        str(session.get("csrf") or ""),
    ):
        return jsonify(ok=False, error="CSRF validation failed."), 403
    now = int(time.time())
    if int(session.get("owner_finance_password_allowed_until") or 0) < now:
        return jsonify(ok=False, error="Cererea de reautentificare a expirat. Reia operația din UMN."), 410
    attempt_window = int(session.get("owner_finance_password_attempt_window") or 0)
    attempts = int(session.get("owner_finance_password_attempts") or 0)
    if now - attempt_window >= 600:
        attempt_window, attempts = now, 0
    if attempts >= 5:
        return jsonify(ok=False, reauthenticated=False, error="Prea multe încercări. Reia autentificarea peste câteva minute."), 429
    payload = request.get_json(silent=True) or {}
    password = str(payload.get("password") or "")
    if not password or len(password) > 256:
        return jsonify(ok=False, reauthenticated=False, error="Parola Owner este invalidă."), 400
    try:
        _, instance = _umn_finance_owner_instance(owner)
        dashboard_url = str(instance.get("dashboard_url") or "").strip()
        match = re.fullmatch(r"https://([A-Za-z0-9.-]+)(?::[0-9]{1,5})?", dashboard_url)
        if not match or not match.group(1).lower().endswith(".dashboard.umn.internal"):
            return jsonify(ok=False, reauthenticated=False, error="Dashboard-ul Owner înregistrat nu este valid."), 503
        if not ROOT_CA_PUBLIC_PATH.is_file():
            return jsonify(ok=False, reauthenticated=False, error="UMN Root CA nu este disponibil în Admin pentru verificarea parolei."), 503
        target = f"https://{match.group(1)}:8443/api/internal/finance/reauth/verify"
        response = requests.post(
            target, json={"owner": owner, "password": password},
            verify=str(ROOT_CA_PUBLIC_PATH), timeout=(5, 20),
        )
        try:
            result = response.json()
        except Exception:
            result = {}
        if response.status_code >= 500:
            return jsonify(ok=False, reauthenticated=False, error="Serviciul de verificare a parolei Owner nu este disponibil."), 503
        if response.status_code >= 400 or result.get("reauthenticated") is not True:
            session["owner_finance_password_attempt_window"] = attempt_window or now
            session["owner_finance_password_attempts"] = attempts + 1
            return jsonify(ok=False, reauthenticated=False, error=str(result.get("error") or "Parola Owner este incorectă.")), 401
        session.pop("owner_finance_password_allowed_until", None)
        session.pop("owner_finance_password_attempt_window", None)
        session.pop("owner_finance_password_attempts", None)
        session["owner_finance_reauth_until"] = now + 300
        return jsonify(ok=True, reauthenticated=True, expires_in=300)
    except requests.RequestException:
        return jsonify(ok=False, reauthenticated=False, error="Nu am putut contacta în siguranță Dashboard-ul Owner pentru verificarea parolei."), 503
    except Exception as exc:
        app.logger.warning("Admin-hosted UMN Finance password verification failed: %s", type(exc).__name__)
        return jsonify(ok=False, reauthenticated=False, error="Verificarea parolei Owner a eșuat în Admin."), 503


@app.post("/api/login/2fa/complete")
def umn_finance_2fa_reauth_complete():
    owner = str(session.get("username") or "").strip()
    if not owner or not _umn_finance_owner_session_valid(owner):
        return jsonify(ok=False, error="Owner session required."), 401
    payload = request.get_json(silent=True) or {}
    assertion = str(payload.get("assertion") or "")
    public_key_path = ROOT / "runtime" / "umn-policy-public.pem"
    if not assertion or not public_key_path.is_file():
        return jsonify(ok=False, error="Dovada semnată de Admin lipsește."), 401
    try:
        claims = jwt.decode(
            assertion, public_key_path.read_text(encoding="utf-8"),
            algorithms=["RS256"], audience="umn-hosting-login",
            issuer="umn-admin-hosting-2fa",
        )
    except Exception:
        return jsonify(ok=False, error="Codul 2FA nu a fost confirmat de Admin sau dovada a expirat."), 401
    nonce = str(claims.get("nonce") or "")
    username = str(claims.get("username") or "")
    instance_id = str(claims.get("instance_id") or "")
    account_id = str(claims.get("account_id") or "")
    jti = str(claims.get("jti") or "")
    if not nonce or username != owner or not instance_id or not account_id or not jti:
        return jsonify(ok=False, error="Dovada 2FA nu aparține acestei sesiuni Owner."), 403
    registry_instance = load_registry().get("instances", {}).get(instance_id) or {}
    if (str(registry_instance.get("account_login") or "").strip().casefold() != owner.casefold()
            or str(registry_instance.get("account_id") or "") != account_id):
        return jsonify(ok=False, error="Dovada 2FA nu aparține instanței Owner înregistrate."), 403
    now = time.time()
    with PENDING_FINANCE_2FA_LOGINS_LOCK:
        pending = PENDING_FINANCE_2FA_LOGINS.pop(nonce, None)
        for used_jti, expiry in list(USED_FINANCE_2FA_ASSERTIONS.items()):
            if expiry < now:
                USED_FINANCE_2FA_ASSERTIONS.pop(used_jti, None)
        if (not pending or float(pending.get("expires_at", 0)) < now
                or pending.get("username") != owner
                or pending.get("instance_id") != instance_id
                or pending.get("account_id") != account_id
                or jti in USED_FINANCE_2FA_ASSERTIONS):
            return jsonify(ok=False, error="Cererea de autentificare a expirat sau a fost deja folosită."), 401
        USED_FINANCE_2FA_ASSERTIONS[jti] = now + 240
    session["owner_finance_reauth_until"] = int(now) + 300
    return jsonify(ok=True, reauthenticated=True, expires_in=300)


def _umn_finance_shop_db_path():
    return Path(os.environ.get("UMN_BANK_DATA") or (ROOT / "database" / "finance-shop")) / "bank.sqlite3"


def _umn_finance_db_persist():
    path = _umn_finance_shop_db_path()
    if not path.is_file():
        raise RuntimeError("UMN Shop database disappeared before persistence.")
    persist_paths([path], "UMN Shop/Bank: persist encrypted-card database transaction")


def finance_shop_restore_worker():
    """Retry the independent Shop/Bank restore until the verified database is ready."""
    while app.config.get("UMN_FINANCE_DB_READY") is not True:
        time.sleep(30)
        try:
            # Retry Vault restoration first. Never fall back to an older public
            # migration snapshot when a newer private Vault snapshot is unreadable.
            restore_admin_vault_snapshot()
            restore_finance_shop_database()
        except Exception:
            app.logger.exception("UMN Shop/Bank database restore retry failed; the next cycle will retry.")


def restore_finance_shop_database():
    import sqlite3
    path = _umn_finance_shop_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file():
        # One-time migration source: the current Hosting runtime's committed
        # SQLite state. It is copied only into Admin's private Vault; the Admin
        # public source repository never receives the raw database.
        source = (
            "https://raw.githubusercontent.com/Iustin-dev2014/Minecraft-Hosting/"
            "main/server-data/umn-bank/bank.sqlite3"
        )
        response = requests.get(source, timeout=(10, 45))
        response.raise_for_status()
        temporary = path.with_suffix(".sqlite3.migrating")
        temporary.write_bytes(response.content)
        try:
            if temporary.stat().st_size < 4096:
                raise RuntimeError("The legacy UMN Shop database snapshot is unexpectedly small.")
            connection = sqlite3.connect(str(temporary), timeout=15)
            try:
                integrity = connection.execute("PRAGMA integrity_check").fetchone()
                tables = {
                    row[0] for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
            finally:
                connection.close()
            if not integrity or integrity[0] != "ok" or not {"cards", "orders", "ledger"}.issubset(tables):
                raise RuntimeError("The legacy UMN Shop database failed integrity/schema validation.")
            os.replace(temporary, path)
            persist_paths([path], "UMN Shop/Bank: one-time SQLite migration from Hosting into private Admin Vault")
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except Exception:
                pass
    connection = sqlite3.connect(str(path), timeout=15)
    try:
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
    finally:
        connection.close()
    if not integrity or integrity[0] != "ok" or not {"cards", "orders", "ledger"}.issubset(tables):
        raise RuntimeError("The restored UMN Shop database failed integrity/schema validation.")
    app.config["UMN_FINANCE_DB_READY"] = True
    app.logger.info("UMN Shop/Bank SQLite database is restored and integrity-checked on Admin.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=ADMIN_IP or "127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    if not ADMIN_IP:
        app.logger.warning("UMN_ADMIN_TAILSCALE_IP is not set; API will bind to the supplied host.")
    vault_restore_ok = True
    try:
        restore_admin_vault_snapshot()
    except Exception:
        vault_restore_ok = False
        app.logger.exception("Admin Vault restoration failed; finance database migration is paused to protect newer data.")
    try:
        sync_admin_vault_snapshot()
    except Exception:
        app.logger.exception("Admin Vault startup synchronization is unavailable; background retry remains active.")
    if vault_restore_ok:
        try:
            restored_hosts = _umn_restore_critical_control_maintenance_map()
            app.logger.info("Emergency Control Nginx 503 map restored from Admin Vault (%s hosts).", len(restored_hosts))
        except Exception:
            app.logger.exception("Emergency Control Nginx maintenance map restore failed; saved service state remains available for retry.")
    if vault_restore_ok:
        try:
            restore_finance_shop_database()
        except Exception:
            app.logger.exception("UMN Shop/Bank database startup restore failed; the dedicated restore worker will retry.")
    threading.Thread(target=admin_vault_sync_worker, daemon=True,
                     name="umn-admin-vault-sync").start()
    threading.Thread(target=finance_shop_restore_worker, daemon=True,
                     name="umn-finance-shop-db-restore").start()
    threading.Thread(target=umn_system_sender_worker, daemon=True,
                     name="umn-mail-system-sender-bootstrap").start()
    active_reset = restore_reset_jobs()
    if active_reset:
        app.logger.warning("Resuming persisted Reset All job %s after Admin session restart.", active_reset)
        threading.Thread(target=run_reset_all_job, args=(active_reset,), daemon=True,
                         name="umn-reset-resume").start()
    threading.Thread(target=stale_instance_sweeper, daemon=True).start()
    threading.Thread(target=ssh_session_sweeper, daemon=True, name="umn-ssh-session-sweeper").start()
    threading.Thread(target=_personal_runner_cleanup_worker, daemon=True, name="umn-personal-runner-tailscale-cleanup").start()
    try:
        write_hosts(load_registry())
    except Exception:
        app.logger.exception("Unable to refresh private Minecraft DNS aliases during startup.")
    def _resolve_mc_domain(hostname):
        domains = load_domains().get("domains", {})
        for iid, domain in domains.items():
            if not isinstance(domain, dict) or domain.get("status") != "active":
                continue
            fqdn = str(domain.get("fqdn", "")).lower().rstrip(".")
            slug = fqdn.split(".", 1)[0] if fqdn else ""
            if hostname == fqdn or hostname == (slug + ".mc-gateway." + DOMAIN.lower()):
                instance = load_registry().get("instances", {}).get(iid)
                if isinstance(instance, dict) and not instance.get("revoked") and not instance.get("resetted"):
                    return {"instance": instance}
        return None
    def _mc_online(instance):
        if not isinstance(instance, dict) or str(instance.get("minecraft_status", "")).lower() != "online":
            return False
        try:
            last = datetime.fromisoformat(str(instance.get("last_seen", "")).replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - last).total_seconds() > 45:
                return False
            return tailscale_peer_is_online(instance)
        except Exception:
            return False
    def _mc_status(instance, message):
        return {"version": {"name": "UMN V-2.0", "protocol": -1}, "players": {"max": 20, "online": 0}, "description": {"text": message}}
    start_gateway(args.host, _resolve_mc_domain, _mc_online, dispatch_instance_start, _mc_status)
    app.logger.info("UMN V-2.0 Minecraft Java gateway listening on %s:25565.", args.host)
    if reload_admin_tls_listener(args.host):
        app.logger.info("UMN Admin HTTPS is listening on https://admin.umn.internal:8443 and https://api.umn.internal:8443")
    app.run(host=args.host, port=args.port, threaded=True)


# UMN Shop/Bank is served by Admin. The registered Hosting runner remains
# the identity-bound caller for central finance ledger operations; this internal
# Flask client preserves the same tag/IP/Owner checks without exposing a bypass.
def _umn_finance_admin_call(method, owner, payload=None, action=""):
    registry = load_registry()
    candidates = []
    for instance_id, instance in registry.get("instances", {}).items():
        if (not isinstance(instance, dict)
                or str(instance.get("repository", "")).strip().lower() != "iustin-dev2014/minecraft-hosting"
                or instance.get("revoked") or instance.get("resetted") or instance.get("unregistered")):
            continue
        if owner and str(instance.get("account_login") or "").strip().casefold() != str(owner).strip().casefold():
            continue
        if not INSTANCE_ID_RE.fullmatch(str(instance_id)):
            continue
        try:
            ip = ipaddress.ip_address(str(instance.get("tailscale_ip") or ""))
            if not isinstance(ip, ipaddress.IPv4Address) or ip not in ipaddress.ip_network("100.64.0.0/10"):
                continue
            seen = datetime.fromisoformat(str(instance.get("last_seen") or "").replace("Z", "+00:00"))
        except Exception:
            continue
        candidates.append((seen, str(instance_id), str(ip)))
    if not candidates:
        return {"ok": False, "error": "finance_owner_instance_not_registered"}, 403
    candidates.sort(reverse=True)
    instance_id = candidates[0][1]
    path = f"/api/v1/finance/{instance_id}" + str(action or "")
    verb = str(method or "GET").upper()
    query = {"owner": owner} if verb == "GET" and owner else None
    body = b"" if verb == "GET" or payload is None else json.dumps(
        payload, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    timestamp = int(time.time())
    nonce = secrets.token_urlsafe(24)
    query_text = ("?" + urlencode(query)) if query else ""
    target = path + query_text
    key = hashlib.sha256(
        b"UMN-FINANCE-INTERNAL-API-v1\\0" + _finance_persistent_encryption_root()
    ).digest()
    message = "\\n".join((
        str(timestamp), nonce, verb, target, hashlib.sha256(body).hexdigest()
    )).encode("utf-8")
    signature = hmac.new(key, message, hashlib.sha256).hexdigest()
    headers = {
        "X-UMN-Finance-Internal": "v1",
        "X-UMN-Finance-Timestamp": str(timestamp),
        "X-UMN-Finance-Nonce": nonce,
        "X-UMN-Finance-Signature": signature,
    }
    kwargs = {
        "method": verb, "query_string": query,
        "environ_overrides": {"REMOTE_ADDR": ADMIN_IP},
        "headers": headers,
    }
    if body:
        kwargs["data"] = body
        kwargs["content_type"] = "application/json"
    with app.test_client() as client:
        response = client.open(path, **kwargs)
        data = response.get_json(silent=True)
        if not isinstance(data, dict):
            data = {"ok": False, "error": "admin_finance_internal_non_json_response"}
        return data, response.status_code


def _umn_finance_owner_session_valid(owner):
    return bool(
        str(session.get("username") or "").strip() == str(owner or "").strip()
        and session.get("owner_2fa_verified") is True
        and session.get("umn_finance_owner_handoff_verified") == str(owner or "").strip()
        and int(session.get("umn_finance_owner_handoff_expires") or 0) >= int(time.time())
    )


os.environ.setdefault("UMN_BANK_DATA", str(ROOT / "database" / "finance-shop"))
import umn_financial as _umn_financial
app.config["UMN_FINANCE_ADMIN_CALL"] = _umn_finance_admin_call
app.config["UMN_FINANCE_OWNER_SESSION_VALID"] = _umn_finance_owner_session_valid
app.config["UMN_FINANCE_DB_READY"] = False
app.config["UMN_FINANCE_DB_PERSIST"] = _umn_finance_db_persist
app.register_blueprint(_umn_financial.bp)


from umn_gpu_manager import register_gpu_manager_routes as _umn_register_gpu_manager_routes


def _umn_gpu_owner_account():
    """Allow Colab pairing only when this DASHBIRD control plane has one verified Owner."""
    instances = load_registry().get("instances", {})
    accounts = {
        str(item.get("account_id") or "").strip()
        for item in instances.values()
        if isinstance(item, dict) and item.get("account_id")
        and not item.get("revoked") and not item.get("resetted")
        and not item.get("unregistered")
    }
    accounts.discard("")
    return next(iter(accounts)) if len(accounts) == 1 else ""


_umn_register_gpu_manager_routes(
    app, ROOT, dashboard_authenticated, dashboard_csrf_ok,
    persist_paths, owner_account_provider=_umn_gpu_owner_account
)

from umn_ai import register_ai_routes as _umn_register_ai_routes
_umn_register_ai_routes(app, require_tag, owner_mailbox_context, INSTANCE_ID_RE, load_mailboxes, decrypt_mail_password, atomic_json, persist_paths, dashboard_authenticated, dashboard_csrf_ok, load_registry, load_finance_ledger, _finance_send_message)


def _umn_cloud_send_email(recipient, subject, plain_body, html_body):
    recipient = str(recipient or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,62}@mail\.umn\.internal", recipient):
        raise RuntimeError("UMN Cloud verification recipient is not a valid UMN Mail address.")
    sender, password = ensure_umn_welcome_sender()
    message = EmailMessage()
    message["Subject"] = str(subject)
    message["From"] = "UMN Cloud <" + sender + ">"
    message["To"] = recipient
    message["Reply-To"] = "admin@admin.umn.internal"
    message["Auto-Submitted"] = "auto-generated"
    message["X-UMN-Notification"] = "cloud-account-security"
    message.set_content(str(plain_body))
    message.add_alternative(str(html_body), subtype="html")
    with smtplib.SMTP_SSL("127.0.0.1", 465, context=ssl._create_unverified_context(), timeout=25) as smtp:
        smtp.ehlo()
        smtp.login(sender, password)
        refused = smtp.sendmail(sender, [recipient], message.as_bytes())
        if refused:
            raise RuntimeError("Stalwart refused the UMN Cloud notification email.")
    logging.getLogger(__name__).info("UMN Cloud email accepted by authenticated Stalwart SMTP for %s (message=%s).", recipient, subject)
    return True


app.config["UMN_DASHBOARD_AUTH_CHECK"] = dashboard_authenticated
app.config["UMN_DASHBOARD_CSRF_CHECK"] = dashboard_csrf_ok
_umn_register_cloud_routes(app, _umn_cloud_send_email)

from umn_critical_control import register_critical_control_routes as _umn_register_critical_control_routes, restore_critical_control_maintenance_map as _umn_restore_critical_control_maintenance_map
_umn_register_critical_control_routes(
    app, dashboard_authenticated, dashboard_csrf_ok, _dashboard_password,
    load_registry, cancel_active_hosting_workflows, dispatch_instance_start,
    _personal_runner_peers, _personal_runner_tailscale_snapshot,
    _stop_personal_runner, _start_personal_runner, _active_personal_runner_runs, sync_admin_vault_snapshot,
)


@app.get("/api/v1/ai/capabilities/<instance_id>")
def umn_ai_capabilities(instance_id):
    """Serve the versioned UMN AI tool registry only to its authenticated Hosting instance."""
    if not INSTANCE_ID_RE.fullmatch(str(instance_id or "")):
        return jsonify(ok=False, error="Invalid UMN instance identity."), 400
    remote_ip = require_tag("tag:umn-instance")
    owner_mailbox_context(instance_id, remote_ip)
    try:
        manifest = read_json(AI_CAPABILITIES_PATH, {})
        if manifest.get("schema_version") != 1:
            raise RuntimeError("The UMN AI capability registry has an unsupported schema.")
        return jsonify(ok=True, capabilities=manifest)
    except Exception as exc:
        app.logger.error("UMN AI capability registry unavailable: %s", type(exc).__name__)
        return jsonify(ok=False, error="The UMN AI capability registry is unavailable."), 503


if __name__ == "__main__":
    main()
