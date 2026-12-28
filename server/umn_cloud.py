#!/usr/bin/env python3
"""UMN Cloud beta: isolated accounts, verified signup, private file spaces and sharing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import html
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
import io
import sys
import json
import zipfile
import tarfile
import requests
import xml.etree.ElementTree as ET
from urllib.parse import quote, unquote, urlsplit
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import (
    Blueprint, abort, current_app, flash, jsonify, make_response, redirect,
    render_template_string, request, send_file, session, url_for, Response,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

bp = Blueprint("umn_cloud", __name__)
ROOT = Path(__file__).resolve().parents[1]
DB_PATH = Path(os.environ.get("UMN_CLOUD_DB_PATH", ROOT / "database" / "umn-cloud" / "umn-cloud.sqlite3"))
DATA_ROOT = Path(os.environ.get("UMN_CLOUD_DATA_DIR", ROOT / "runtime" / "umn-cloud-data"))
CACHE_INDEX_PATH = Path(os.environ.get("UMN_CLOUD_CACHE_INDEX_PATH", ROOT / "runtime" / "umn-cloud-cache-index.json"))
CACHE_BRIDGE_TOKEN_PATH = Path(os.environ.get("UMN_CLOUD_CACHE_BRIDGE_TOKEN_FILE", ROOT / "runtime" / "umn-cloud-cache-bridge.token"))
CACHE_RESTORE_JOBS = {}
CACHE_RESTORE_LOCK = threading.RLock()
CACHE_SNAPSHOT_JOBS = {}
CACHE_SNAPSHOT_LATEST = {}
CACHE_SNAPSHOT_LATEST_ERRORS = {}
VAULT_SYNC_STATE_LOCK = threading.Lock()
VAULT_SYNC_PROCESS = None
VAULT_SYNC_PENDING = False
VAULT_SYNC_TIMER = None
CLOUD_HOST = os.environ.get("UMN_CLOUD_HOST", "legacy.cloud.umn.internal")
NEXTCLOUD_HOST = os.environ.get("UMN_CLOUD_NEXTCLOUD_HOST", "cloud.umn.internal")
SHARE_HOST = os.environ.get("UMN_CLOUD_SHARE_HOST", "share.cloud.umn.internal")
SIGNUP_HOST = os.environ.get("UMN_CLOUD_SIGNUP_HOST", "signup.api.umn.internal")
FILESTASH_HOST = os.environ.get("UMN_CLOUD_FILESTASH_HOST", "files.cloud.umn.internal")
CLOUD_BASE = os.environ.get("UMN_CLOUD_BASE_URL", "https://legacy.cloud.umn.internal")
SIGNUP_BASE = os.environ.get("UMN_CLOUD_SIGNUP_BASE_URL", "https://signup.api.umn.internal")
TERMS_VERSION = "2026-12-15"
FREE_QUOTA = 100 * 1024 * 1024
PREMIUM_QUOTA = 500 * 1024 * 1024
MAX_PLAN_QUOTA = 1024 * 1024 * 1024
DEFAULT_QUOTA = FREE_QUOTA
# GitHub recommends keeping repositories below 5 GiB; reserve a safety ceiling.
MAX_REPOSITORY_QUOTA = 5 * 1024 * 1024 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_SHARE_ARCHIVE_BYTES = 256 * 1024 * 1024
BANK_DB_PATH = Path(os.environ.get("UMN_BANK_DB_PATH") or (Path(os.environ.get("UMN_BANK_DATA", ROOT / "database" / "finance-shop")) / "bank.sqlite3"))
PLAN_QUOTAS = {"free": FREE_QUOTA, "premium": PREMIUM_QUOTA, "max": MAX_PLAN_QUOTA}
FILE_MAGIC = b"UMNCLOUD1"
VAULT_SYNC_LOCK = threading.RLock()
OTP_TTL = 600
OTP_RESEND_SECONDS = 60
MAX_OTP_ATTEMPTS = 5
PBKDF2_ROUNDS = 310000
USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,31}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,62}@mail\.umn\.internal$", re.I)


def now():
    return int(time.time())


def utc_iso(stamp=None):
    return datetime.fromtimestamp(stamp or now(), timezone.utc).isoformat(timespec="seconds")


def _subscription_plan_for_owner(owner):
    owner = str(owner or "").strip()
    if not owner or not BANK_DB_PATH.is_file():
        return None
    try:
        connection = sqlite3.connect(str(BANK_DB_PATH), timeout=3)
        connection.row_factory = sqlite3.Row
        try:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
            if "subscriptions" not in tables:
                return None
            row = connection.execute(
                "SELECT plan FROM subscriptions WHERE lower(owner)=lower(?) "
                "AND upper(status)='ACTIVE' AND period_end>? "
                "ORDER BY CASE WHEN plan LIKE 'max_%' THEN 0 ELSE 1 END, created_at DESC LIMIT 1",
                (owner, now()),
            ).fetchone()
            if not row:
                return None
            value = str(row["plan"] or "").lower()
            return "max" if value.startswith("max") else ("premium" if value in {"monthly", "annual"} or value.startswith("premium_") else None)
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        current_app.logger.exception("UMN Cloud could not read the verified UMN Bank subscription.")
        return None


def _account_entitlement(username, email, billing_owner=""):
    candidates = [str(billing_owner or "").strip(), str(username or "").strip(),
                  str(email or "").strip(), str(email or "").split("@", 1)[0].strip()]
    seen = set()
    for owner in candidates:
        if not owner or owner.casefold() in seen:
            continue
        seen.add(owner.casefold())
        plan = _subscription_plan_for_owner(owner)
        if plan:
            return owner, plan, PLAN_QUOTAS[plan]
    return (str(billing_owner or username or "").strip(), "free", FREE_QUOTA)


def _refresh_plan_entitlement(user):
    if user.get("quota_source", "plan") != "plan":
        return user
    owner, plan, quota = _account_entitlement(
        user.get("username"), user.get("email"), user.get("billing_owner", "")
    )
    if plan != user.get("plan") or quota != int(user.get("quota_bytes", 0)) or owner != user.get("billing_owner", ""):
        with db() as conn:
            allocated_elsewhere = int(conn.execute(
                "SELECT COALESCE(SUM(quota_bytes),0) AS n FROM accounts WHERE user_id<>?",
                (user["user_id"],),
            ).fetchone()["n"])
            if allocated_elsewhere + quota > MAX_REPOSITORY_QUOTA:
                current_app.logger.warning(
                    "UMN Cloud plan quota refresh deferred for %s: repository allocation ceiling reached.",
                    user["user_id"],
                )
                return user
            conn.execute(
                "UPDATE accounts SET billing_owner=?,plan=?,quota_bytes=? WHERE user_id=? AND quota_source='plan'",
                (owner, plan, quota, user["user_id"]),
            )
        user = dict(user)
        user.update({"billing_owner": owner, "plan": plan, "quota_bytes": quota})
    return user


@contextmanager
def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=20000")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            user_id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            quota_bytes INTEGER NOT NULL,
            plan TEXT NOT NULL DEFAULT 'free',
            billing_owner TEXT NOT NULL DEFAULT '',
            quota_source TEXT NOT NULL DEFAULT 'plan',
            status TEXT NOT NULL DEFAULT 'active',
            email_verified_at INTEGER NOT NULL,
            terms_version TEXT NOT NULL,
            terms_accepted_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            last_login_at INTEGER,
            session_version INTEGER NOT NULL DEFAULT 1,
            sharing_enabled INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS pending_signups (
            pending_id TEXT PRIMARY KEY,
            username TEXT NOT NULL COLLATE NOCASE,
            email TEXT NOT NULL COLLATE NOCASE,
            password_salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            otp_hash BLOB NOT NULL,
            expires_at INTEGER NOT NULL,
            resend_after INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            verified_at INTEGER,
            created_at INTEGER NOT NULL,
            ip_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            token_hash BLOB PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            used_at INTEGER,
            request_ip_hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_password_reset_user ON password_reset_tokens(user_id,created_at);
        CREATE TABLE IF NOT EXISTS handoffs (
            token_hash BLOB PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS shares (
            share_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
            relative_path TEXT NOT NULL,
            token_hash BLOB NOT NULL UNIQUE,
            expires_at INTEGER,
            password_salt BLOB,
            password_hash BLOB,
            created_at INTEGER NOT NULL,
            revoked_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS trash (
            trash_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
            original_path TEXT NOT NULL,
            stored_path TEXT NOT NULL,
            deleted_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id TEXT,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
            attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_pending_email ON pending_signups(email);
        CREATE INDEX IF NOT EXISTS idx_login_ip ON login_attempts(ip_hash,created_at);
        CREATE INDEX IF NOT EXISTS idx_shares_user ON shares(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit(created_at);
        """)
        pending_columns = {row["name"] for row in conn.execute("PRAGMA table_info(pending_signups)")}
        if "encrypted_password" in pending_columns:
            # New signup flow stores only the salted password hash in the
            # shared accounts database; the old encrypted duplicate is obsolete.
            conn.execute("ALTER TABLE pending_signups DROP COLUMN encrypted_password")
        account_columns = {row["name"] for row in conn.execute("PRAGMA table_info(accounts)")}
        if "session_version" not in account_columns:
            conn.execute("ALTER TABLE accounts ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1")
        if "sharing_enabled" not in account_columns:
            conn.execute("ALTER TABLE accounts ADD COLUMN sharing_enabled INTEGER NOT NULL DEFAULT 1")
        if "plan" not in account_columns:
            conn.execute("ALTER TABLE accounts ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'")
        if "billing_owner" not in account_columns:
            conn.execute("ALTER TABLE accounts ADD COLUMN billing_owner TEXT NOT NULL DEFAULT ''")
        if "quota_source" not in account_columns:
            conn.execute("ALTER TABLE accounts ADD COLUMN quota_source TEXT NOT NULL DEFAULT 'plan'")
        for table in ("oidc_refresh_tokens", "oidc_authorization_codes",
                      "oidc_auth_requests", "oidc_signing_keys"):
            conn.execute("DROP TABLE IF EXISTS " + table)
        share_columns = {row["name"] for row in conn.execute("PRAGMA table_info(shares)")}
        if "password_salt" not in share_columns:
            conn.execute("ALTER TABLE shares ADD COLUMN password_salt BLOB")
        if "password_hash" not in share_columns:
            conn.execute("ALTER TABLE shares ADD COLUMN password_hash BLOB")


def _pepper():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not raw:
        raise RuntimeError("The persistent UMN Cloud verification key is unavailable.")
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    return hashlib.sha256(b"UMN-CLOUD-OTP-PEPPER-v1\\0" + raw.encode("utf-8")).digest()


def _hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=32)


def _otp_digest(code, pending_id):
    return hmac.new(_pepper(), (pending_id + ":" + code).encode("ascii"), hashlib.sha256).digest()


def _token_digest(token):
    return hmac.new(_pepper(), token.encode("ascii"), hashlib.sha256).digest()


def _file_key(user_id):
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not raw:
        raise RuntimeError("The persistent UMN Cloud file-encryption key is unavailable.")
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    return hashlib.sha256(b"UMN-CLOUD-FILE-KEY-v1\\0" + raw.encode("utf-8") + b"\\0" + str(user_id).encode("ascii")).digest()


def _encrypt_file(user_id, plaintext):
    nonce = os.urandom(12)
    return FILE_MAGIC + nonce + AESGCM(_file_key(user_id)).encrypt(nonce, plaintext, str(user_id).encode("ascii"))


def _decrypt_file(user_id, ciphertext):
    if not ciphertext.startswith(FILE_MAGIC):
        return ciphertext
    nonce = ciphertext[len(FILE_MAGIC):len(FILE_MAGIC) + 12]
    if len(nonce) != 12:
        raise RuntimeError("Encrypted UMN Cloud file header is corrupt.")
    return AESGCM(_file_key(user_id)).decrypt(
        nonce, ciphertext[len(FILE_MAGIC) + 12:], str(user_id).encode("ascii")
    )


def _plaintext_file_size(path):
    """Return a file's plaintext length without reading/decrypting its full payload."""
    path = Path(path)
    stored_size = path.stat().st_size
    with path.open("rb") as stream:
        magic = stream.read(len(FILE_MAGIC))
    if magic != FILE_MAGIC:
        return stored_size
    overhead = len(FILE_MAGIC) + 12 + 16  # magic + AES-GCM nonce + authentication tag
    if stored_size < overhead:
        raise RuntimeError("Encrypted UMN Cloud file header is corrupt.")
    return stored_size - overhead


def _durable_replace(target, payload, suffix):
    """Atomically persist encrypted bytes and their directory entry before acknowledging WebDAV."""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + str(suffix) + secrets.token_hex(8))
    try:
        with temporary.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
        directory_fd = os.open(str(target.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


def _sync_vault():
    with VAULT_SYNC_LOCK:
        try:
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "umn-cloud-vault-sync.py"), "sync"],
                cwd=ROOT, env={**os.environ.copy(), "UMN_CLOUD_DATA_DIR": str(DATA_ROOT)},
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode:
                current_app.logger.error("UMN Cloud Vault sync failed: %s", (result.stderr or result.stdout)[-1200:])
                return False
            current_app.logger.info("UMN Cloud Vault sync completed: %s", (result.stdout or "").strip()[-500:])
            return True
        except Exception:
            current_app.logger.exception("UMN Cloud Vault sync could not run.")
            return False


def _queue_vault_sync():
    """Debounce non-blocking Admin-Vault syncs so rapid uploads share one checkpoint."""
    global VAULT_SYNC_PROCESS, VAULT_SYNC_PENDING, VAULT_SYNC_TIMER

    def launch_locked():
        global VAULT_SYNC_PROCESS, VAULT_SYNC_PENDING
        log_path = ROOT / "logs" / "umn-cloud-vault-sync.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        stream = log_path.open("ab")
        try:
            sync_env = {
                **os.environ.copy(),
                # Pin the Vault worker to the exact directory written by the
                # WebDAV/API upload handler; never rely on a different default.
                "UMN_CLOUD_DATA_DIR": str(DATA_ROOT),
                "UMN_CLOUD_VAULT_SYNC_WAIT": "1",
            }
            process = subprocess.Popen(
                [sys.executable, str(ROOT / "scripts" / "umn-cloud-vault-sync.py"), "sync"],
                cwd=ROOT, env=sync_env, stdout=stream, stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            stream.close()
        VAULT_SYNC_PROCESS = process
        logging.getLogger(__name__).info("UMN Cloud Admin-Vault sync queued in background (pid=%s).", process.pid)

        def monitor():
            global VAULT_SYNC_PROCESS, VAULT_SYNC_PENDING
            code = process.wait()
            with VAULT_SYNC_STATE_LOCK:
                if VAULT_SYNC_PROCESS is process:
                    VAULT_SYNC_PROCESS = None
                logging.getLogger(__name__).info("UMN Cloud Admin-Vault background sync finished (pid=%s, exit=%s).", process.pid, code)
                if VAULT_SYNC_PENDING:
                    VAULT_SYNC_PENDING = False
                    schedule_locked()

        threading.Thread(target=monitor, name="umn-cloud-vault-sync", daemon=True).start()

    def schedule_locked():
        global VAULT_SYNC_TIMER
        if VAULT_SYNC_TIMER is not None:
            return

        def start_after_quiet_window():
            global VAULT_SYNC_TIMER, VAULT_SYNC_PENDING
            with VAULT_SYNC_STATE_LOCK:
                VAULT_SYNC_TIMER = None
                if VAULT_SYNC_PROCESS is not None and VAULT_SYNC_PROCESS.poll() is None:
                    VAULT_SYNC_PENDING = True
                    return
                try:
                    launch_locked()
                except Exception:
                    logging.getLogger(__name__).exception("UMN Cloud Admin-Vault background sync could not start.")

        # Let consecutive WebDAV PUTs finish first; one Git scan/commit then
        # captures the whole burst instead of competing with each upload.
        VAULT_SYNC_TIMER = threading.Timer(2.0, start_after_quiet_window)
        VAULT_SYNC_TIMER.daemon = True
        VAULT_SYNC_TIMER.start()

    with VAULT_SYNC_STATE_LOCK:
        if VAULT_SYNC_PROCESS is not None and VAULT_SYNC_PROCESS.poll() is None:
            VAULT_SYNC_PENDING = True
            logging.getLogger(__name__).info("UMN Cloud Admin-Vault sync coalesced; another pass is queued for new file changes.")
            return True
        schedule_locked()
        return True


def _session_serializer():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not raw:
        raise RuntimeError("The persistent UMN Cloud session-signing key is unavailable.")
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    secret = hashlib.sha256(b"UMN-CLOUD-SESSION-KEY-v1\\0" + raw.encode("utf-8")).hexdigest()
    return URLSafeTimedSerializer(secret, salt="umn-cloud-session-v1")


def _cloud_session():
    token = request.cookies.get("umn_cloud_session", "")
    if not token:
        return None
    try:
        value = _session_serializer().loads(token, max_age=60 * 60 * 24 * 30)
        if not isinstance(value, dict) or not value.get("user_id") or not value.get("csrf"):
            return None
        return value
    except (BadSignature, SignatureExpired):
        return None


def _set_cloud_session(response, user_id):
    with db() as conn:
        account = conn.execute("SELECT session_version FROM accounts WHERE user_id=?", (str(user_id),)).fetchone()
    if not account:
        raise RuntimeError("Cannot create a Cloud session for an unknown account.")
    value = {"user_id": str(user_id), "session_version": int(account["session_version"]),
             "csrf": secrets.token_urlsafe(32), "issued_at": now()}
    token = _session_serializer().dumps(value)
    response.set_cookie(
        "umn_cloud_session", token, max_age=60 * 60 * 24 * 30,
        httponly=True, secure=True, samesite="Lax", path="/",
    )
    return response


def _csrf():
    cloud_session = _cloud_session()
    if cloud_session:
        return cloud_session["csrf"]
    value = session.get("umn_cloud_csrf")
    if not value:
        value = secrets.token_urlsafe(32)
        session["umn_cloud_csrf"] = value
    return value


def _check_csrf():
    supplied = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
    expected = _csrf()
    return bool(expected) and hmac.compare_digest(str(supplied), str(expected))


def _current_user():
    cloud_session = _cloud_session()
    user_id = cloud_session.get("user_id") if cloud_session else None
    if not user_id:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT user_id, username, email, quota_bytes, plan, billing_owner, quota_source, status, session_version, sharing_enabled FROM accounts WHERE user_id=?",
            (user_id,),
        ).fetchone()
    if (not row or row["status"] != "active"
            or int(row["session_version"]) != int(cloud_session.get("session_version", 0))):
        session.clear()
        return None
    return _refresh_plan_entitlement(dict(row))


def _audit(user_id, action, detail=""):
    with db() as conn:
        conn.execute(
            "INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)",
            (user_id, action[:80], detail[:500], now()),
        )


def _safe_relative(value):
    raw = str(value or "").replace("\\", "/").strip("/")
    if not raw:
        return PurePosixPath(".")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ValueError("Invalid file path.")
    # Nextcloud probes and writes dot-prefixed transfer files (for example
    # .umn-progress-smoke-*.txt and .ocTransferId*.part) before committing
    # an upload. They are ordinary user files, not system paths. Keep only
    # UMN's own folder marker reserved; traversal and symlinks remain blocked.
    if any(part == ".umn-folder" for part in path.parts):
        raise ValueError("Reserved UMN system path is not accessible.")
    return path


def _user_root(user):
    root = (DATA_ROOT / "users" / str(user["user_id"])).resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    marker = root / ".umn-folder"
    if not marker.exists():
        marker.write_text("UMN Cloud private folder marker\\n", encoding="utf-8")
    return root


def _resolve_user_path(user, relative, allow_missing=False):
    rel = _safe_relative(relative)
    root = _user_root(user)
    target = (root / Path(*rel.parts)).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Path escapes the private user directory.")
    cursor = root
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("Symbolic links are not allowed in UMN Cloud.")
    if not allow_missing and not target.exists():
        raise FileNotFoundError("File or folder not found.")
    return target


def _usage(user):
    root = _user_root(user)
    indexed = [entry for entry in _read_cache_index().get("entries", [])
               if str(entry.get("user_id")) == str(user["user_id"])
               and entry.get("kind") == "file"
               and not str(entry.get("path", "")).startswith(".trash/")]
    indexed_paths = {str(entry.get("path")) for entry in indexed}
    total = sum(int(entry.get("size", 0) or 0) for entry in indexed)
    count = len(indexed)
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d != ".trash" and not (Path(base) / d).is_symlink()]
        for name in files:
            path = Path(base) / name
            if path.is_symlink() or path.name == ".umn-folder":
                continue
            relative = path.relative_to(root).as_posix()
            if relative in indexed_paths:
                continue
            try:
                total += path.stat().st_size
                count += 1
            except OSError:
                continue
    return total, count



def _read_cache_index():
    try:
        payload = json.loads(CACHE_INDEX_PATH.read_text(encoding="utf-8"))
        return payload if isinstance(payload.get("entries"), list) else {"schema": 1, "entries": []}
    except (OSError, ValueError):
        return {"schema": 1, "entries": []}


def _write_cache_index(payload):
    CACHE_INDEX_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = CACHE_INDEX_PATH.with_suffix(CACHE_INDEX_PATH.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(CACHE_INDEX_PATH)


def _cache_object(user_id, relative, kind):
    for entry in _read_cache_index().get("entries", []):
        if str(entry.get("user_id")) == str(user_id) and entry.get("path") == str(relative) and entry.get("kind") == kind:
            return entry
    return None


def _cache_is_loaded(user_id, relative):
    entries = [entry for entry in _read_cache_index().get("entries", [])
               if str(entry.get("user_id")) == str(user_id)
               and entry.get("path") == str(relative)
               and entry.get("kind") in {"file", "folder"}]
    return not entries or all(bool(entry.get("loaded")) for entry in entries)


def _cache_index_remove(user_id, relative):
    payload = _read_cache_index()
    prefix = str(relative).rstrip("/") + "/"
    payload["entries"] = [
        entry for entry in payload.get("entries", [])
        if not (str(entry.get("user_id")) == str(user_id)
                and (entry.get("path") == str(relative)
                     or str(entry.get("path", "")).startswith(prefix)))
    ]
    _write_cache_index(payload)


def _cache_tree_digest(root):
    records = []
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(base) / d).is_symlink() and not re.search(r"\.(?:upload|restore|restore-tree|restore-old|webdav|admin-restore)-[a-f0-9]{6,}$", d, re.I))
        for name in sorted(names):
            path = Path(base) / name
            if path.is_symlink():
                raise RuntimeError("Symbolic link found in restored UMN Cloud folder.")
            rel = path.relative_to(root).as_posix()
            if name == ".umn-folder" or re.search(r"\.(?:upload|restore|restore-tree|restore-old|webdav|admin-restore)-[a-f0-9]{6,}$", name, re.I):
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            records.append("F\0" + rel + "\0" + digest)
        for directory in dirs:
            rel = (Path(base) / directory).relative_to(root).as_posix()
            records.append("D\0" + rel)
    return hashlib.sha256("\n".join(sorted(records)).encode("utf-8")).hexdigest()


def _cache_snapshot_start(user, relative, kind):
    """Queue an immediate immutable GitHub Actions cache snapshot for a Cloud mutation."""
    user_id = str(user["user_id"])
    def fail(code):
        with CACHE_RESTORE_LOCK:
            CACHE_SNAPSHOT_LATEST[user_id] = None
            CACHE_SNAPSHOT_LATEST_ERRORS[user_id] = str(code)
        return None, str(code)
    if not CACHE_BRIDGE_TOKEN_PATH.is_file():
        return fail("cache_bridge_unavailable")
    try:
        token = CACHE_BRIDGE_TOKEN_PATH.read_text(encoding="utf-8").strip()
        if not token:
            return fail("cache_bridge_auth_unavailable")
        with requests.Session() as client:
            client.trust_env = False
            response = client.post(
                "http://127.0.0.1:8765/snapshot",
                json={"path": str(relative), "kind": str(kind), "user_id": str(user["user_id"])},
                headers={"Authorization": "Bearer " + token},
                timeout=(2, 8),
            )
        if response.status_code != 202:
            return fail("cache_snapshot_rejected")
        job_id = str(response.json().get("job_id") or "")
        if not re.fullmatch(r"[a-f0-9]{32}", job_id):
            return fail("cache_snapshot_invalid_job")
        with CACHE_RESTORE_LOCK:
            CACHE_SNAPSHOT_JOBS[job_id] = {
                "user_id": str(user["user_id"]), "path": str(relative),
                "kind": str(kind), "created_at": now(),
            }
            CACHE_SNAPSHOT_LATEST[user_id] = job_id
            CACHE_SNAPSHOT_LATEST_ERRORS.pop(user_id, None)
            if len(CACHE_SNAPSHOT_JOBS) > 500:
                oldest = sorted(CACHE_SNAPSHOT_JOBS, key=lambda key: CACHE_SNAPSHOT_JOBS[key]["created_at"])
                for stale in oldest[:-400]:
                    CACHE_SNAPSHOT_JOBS.pop(stale, None)
        logging.getLogger(__name__).info("UMN Cloud cache snapshot queued for %s (%s).", str(relative), str(kind))
        return job_id, None
    except Exception:
        logging.getLogger(__name__).exception("UMN Cloud cache snapshot could not be queued.")
        return fail("cache_snapshot_unavailable")


def _cache_job_update(job_id, **values):
    with CACHE_RESTORE_LOCK:
        job = CACHE_RESTORE_JOBS.get(job_id)
        if job is not None:
            job.update(values, updated_at=now())


def _cache_restore_worker(job_id, user, relative, kind, entry):
    temporary = None
    extract_root = None
    try:
        _cache_job_update(job_id, stage="Connecting to server...", status="running", percent=0,
                          transferred=0, total=0, speed=0, eta=None)
        if not CACHE_BRIDGE_TOKEN_PATH.is_file():
            raise RuntimeError("UMN Cloud cache bridge is unavailable. Please retry after Admin reconnects.")
        bridge_token = CACHE_BRIDGE_TOKEN_PATH.read_text(encoding="utf-8").strip()
        if not bridge_token:
            raise RuntimeError("UMN Cloud cache bridge authentication is unavailable.")
        _cache_job_update(job_id, stage="Checking key for this file/folder...", percent=2)
        response = requests.post(
            "http://127.0.0.1:8765/restore",
            headers={"Authorization": "Bearer " + bridge_token},
            json={"key": entry["key"], "sha256": entry["sha256"], "kind": kind},
            stream=True, timeout=(15, 600),
        )
        if response.status_code == 404:
            raise RuntimeError("Backup cache missing: this file or folder is no longer available in GitHub Actions Cache.")
        if response.status_code == 401:
            raise RuntimeError("UMN Cloud cache bridge rejected authentication. Please retry.")
        if response.status_code != 200:
            try:
                detail = response.json().get("error", "cache_restore_failed")
            except Exception:
                detail = "cache_restore_failed"
            raise RuntimeError("Cache restore failed: " + str(detail))
        if response.headers.get("X-UMN-Cache-SHA256") != entry["sha256"] or response.headers.get("X-UMN-Cache-Kind") != kind:
            raise RuntimeError("Cache response metadata did not match the requested object.")
        total = int(response.headers.get("Content-Length", "0") or 0)
        if total <= 0:
            raise RuntimeError("Cache returned an empty payload.")
        target = _resolve_user_path(user, relative, allow_missing=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.parent / (target.name + ".restore-" + secrets.token_hex(8))
        started = time.monotonic()
        transferred = 0
        _cache_job_update(job_id, stage="Starting...", total=total, percent=3)
        with temporary.open("wb") as stream:
            for chunk in response.iter_content(chunk_size=256 * 1024):
                with CACHE_RESTORE_LOCK:
                    if CACHE_RESTORE_JOBS.get(job_id, {}).get("cancel_requested"):
                        raise RuntimeError("Restore cancelled by user.")
                if not chunk:
                    continue
                stream.write(chunk)
                transferred += len(chunk)
                elapsed = max(0.001, time.monotonic() - started)
                speed = transferred / elapsed
                percent = min(95, 3 + int(92 * transferred / total))
                eta = max(0, int((total - transferred) / speed)) if speed else None
                _cache_job_update(job_id, stage="Transferring and restoring...", transferred=transferred,
                                  total=total, percent=percent, speed=speed, eta=eta)
        with CACHE_RESTORE_LOCK:
            if CACHE_RESTORE_JOBS.get(job_id, {}).get("cancel_requested"):
                raise RuntimeError("Restore cancelled by user.")
        if kind == "file":
            _cache_job_update(job_id, stage="Verifying SHA-256 integrity...", percent=97)
            actual = hashlib.sha256(temporary.read_bytes()).hexdigest()
            if actual != entry["sha256"]:
                raise RuntimeError("Restored file failed SHA-256 integrity verification.")
            _decrypt_file(user["user_id"], temporary.read_bytes())
            with CACHE_RESTORE_LOCK:
                if CACHE_RESTORE_JOBS.get(job_id, {}).get("cancel_requested"):
                    raise RuntimeError("Restore cancelled by user.")
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
            temporary = None
        else:
            _cache_job_update(job_id, stage="Verifying folder tree and encrypted files...", percent=96)
            extract_root = target.parent / (target.name + ".restore-tree-" + secrets.token_hex(8))
            extract_root.mkdir(mode=0o700)
            with tarfile.open(temporary, "r:gz") as archive:
                for member in archive.getmembers():
                    member_path = PurePosixPath(member.name)
                    if member_path.is_absolute() or any(part in {"", ".", ".."} for part in member_path.parts):
                        raise RuntimeError("Unsafe path in restored folder archive.")
                    if not (member.isdir() or member.isfile()):
                        raise RuntimeError("Links and special files are not allowed in UMN Cloud folders.")
                    destination = extract_root.joinpath(*member_path.parts)
                    if member.isdir():
                        destination.mkdir(parents=True, exist_ok=True)
                    else:
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        source = archive.extractfile(member)
                        if source is None:
                            raise RuntimeError("Folder archive contains an unreadable file.")
                        with source, destination.open("wb") as output:
                            shutil.copyfileobj(source, output)
                        os.chmod(destination, 0o600)
            tree = extract_root / "tree"
            if not tree.is_dir():
                raise RuntimeError("Restored folder archive is missing its tree root.")
            if _cache_tree_digest(tree) != entry["sha256"]:
                raise RuntimeError("Restored folder failed SHA-256 tree verification.")
            for base, dirs, names in os.walk(tree, followlinks=False):
                dirs[:] = [d for d in dirs if not (Path(base) / d).is_symlink()]
                for name in names:
                    file_path = Path(base) / name
                    if name != ".umn-folder":
                        _decrypt_file(user["user_id"], file_path.read_bytes())
            with CACHE_RESTORE_LOCK:
                if CACHE_RESTORE_JOBS.get(job_id, {}).get("cancel_requested"):
                    raise RuntimeError("Restore cancelled by user.")
            backup = target.parent / (target.name + ".restore-old-" + secrets.token_hex(8))
            if target.exists():
                target.rename(backup)
            try:
                tree.rename(target)
            except Exception:
                if backup.exists() and not target.exists():
                    backup.rename(target)
                raise
            if backup.exists():
                shutil.rmtree(backup, ignore_errors=True)
            shutil.rmtree(extract_root, ignore_errors=True)
            temporary.unlink(missing_ok=True)
            temporary = None
        payload = _read_cache_index()
        prefix = str(relative).rstrip("/") + "/"
        for item in payload.get("entries", []):
            if str(item.get("user_id")) == str(user["user_id"]):
                item_path = str(item.get("path", ""))
                if item_path == str(relative) or (kind == "folder" and item_path.startswith(prefix)):
                    item["loaded"] = True
        _write_cache_index(payload)
        _audit(user["user_id"], "cache_restore", kind + ":" + str(relative))
        _cache_job_update(job_id, stage="Restore complete", status="complete", percent=100,
                          transferred=transferred, total=total, speed=0, eta=0)
    except Exception as exc:
        cancelled = "cancelled by user" in str(exc).lower()
        _cache_job_update(job_id, stage="Restore cancelled" if cancelled else "Restore failed",
                          status="cancelled" if cancelled else "failed", error=str(exc)[:500])
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        if extract_root is not None and extract_root.exists():
            shutil.rmtree(extract_root, ignore_errors=True)


def _html_page(title, body, *, signup=False):
    csrf = _csrf()
    brand = "UMN CLOUD"
    css = """
    :root{color-scheme:dark;--bg:#08111f;--panel:#111f35;--line:#29415f;--text:#edf5ff;--muted:#9bb0cc;--cyan:#51e2d2;--blue:#6c8cff;--red:#ff6e86}
    *{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 70% -10%,#244b72 0,transparent 45%),var(--bg);color:var(--text);font:15px Inter,system-ui,sans-serif;display:grid;place-items:center;padding:22px}
    .wrap{width:min(980px,100%)}.brand{font-size:12px;letter-spacing:.24em;color:var(--cyan);font-weight:900;margin-bottom:16px}
    .panel{border:1px solid var(--line);border-radius:24px;background:linear-gradient(145deg,#172943,#0f1a2c);padding:clamp(22px,5vw,44px);box-shadow:0 24px 80px #02061799}
    h1{font-size:clamp(26px,4vw,38px);letter-spacing:-.04em;margin:0 0 10px}p{color:var(--muted);line-height:1.6}
    label{display:block;color:#c5d5e9;font-size:13px;font-weight:700;margin:16px 0 7px}
    input{width:100%;padding:13px 14px;border:1px solid #385273;border-radius:11px;background:#091426;color:white;font:inherit}
    input:focus{outline:2px solid #51e2d277;border-color:var(--cyan)}
    button,.btn{display:inline-flex;justify-content:center;align-items:center;padding:13px 18px;border:0;border-radius:11px;background:linear-gradient(135deg,#4cdbcf,#6488ff);color:#061427;font-weight:850;font:inherit;text-decoration:none;cursor:pointer;margin-top:18px}
    .ghost{background:#263b57;color:#e8f1ff}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
    .error{color:#ff9eae}.ok{color:#7ee9c3}.hint{font-size:12px}.code{font:800 30px ui-monospace,monospace;letter-spacing:.45em}
    .check{display:flex;align-items:flex-start;gap:10px}.check input{width:auto;margin-top:4px}.check label{margin:0;line-height:1.5}
    .bar{display:flex;gap:12px;flex-wrap:wrap;margin-top:22px}.filelist{width:100%;border-collapse:collapse;margin-top:18px}.filelist td,.filelist th{text-align:left;padding:12px;border-bottom:1px solid #29415f}
    .muted{color:var(--muted)}.danger{color:#ff9eae}.small{font-size:12px}.top{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}.modal[hidden]{display:none}.modal{position:fixed;inset:0;z-index:1000;background:#020817cc;display:grid;place-items:center;padding:18px;backdrop-filter:blur(8px)}.modal-card{width:min(520px,100%);padding:26px;border:1px solid #385273;border-radius:22px;background:#102039;box-shadow:0 28px 90px #000b}.modal-card h2{margin:0;font-size:25px}.modal-card select{width:100%;padding:13px;border:1px solid #385273;border-radius:11px;background:#091426;color:white;font:inherit}.modal-card .bar{margin-top:24px}
    .progress-track{height:11px;overflow:hidden;border-radius:999px;background:#071426;border:1px solid #385273;margin:16px 0 8px}.progress-fill{height:100%;width:0;background:linear-gradient(90deg,#51e2d2,#6c8cff);transition:width .25s ease}.progress-meta{display:flex;justify-content:space-between;font-size:13px;font-weight:800}.cache-key{display:block;overflow-wrap:anywhere;padding:10px;border-radius:9px;background:#081426;color:#8eece0;font:11px ui-monospace,monospace}
    @media(max-width:650px){.grid{grid-template-columns:1fr}.filelist td:nth-child(3){display:none}}
    """
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>{html.escape(title)} · UMN</title><style>{css}</style></head>
    <body><main class="wrap"><div class="brand">{brand} · PRIVATE STORAGE</div><section class="panel">{body}</section><p class="small">UMN Cloud Beta · Your files are private to your account.</p></main></body></html>"""


def _render(body, title="UMN Cloud"):
    return _html_page(title, body)


def _send_verification(send_email, recipient, code, username):
    subject = "UMN Cloud — confirmă adresa de email"
    plain = (
        "Bun venit la UMN Cloud!\n\n"
        f"Salut, {username}!\n\n"
        f"Codul tău de verificare este: {code}\n\n"
        "Codul expiră în 10 minute și poate fi folosit o singură dată. "
        "Dacă nu ai inițiat această înregistrare, ignoră mesajul.\n\n"
        "UMN Cloud · Stocarea ta privată."
    )
    body = (
        '<div style="margin:0;background:#08111f;padding:32px 12px;font-family:Arial,sans-serif;color:#eaf3ff">'
        '<div style="max-width:620px;margin:auto;background:#12213a;border:1px solid #2b4567;border-radius:20px;overflow:hidden">'
        '<div style="padding:24px 30px;background:linear-gradient(120deg,#163d59,#26366c)"><div style="font-size:12px;letter-spacing:4px;color:#65e8d8;font-weight:bold">UMN · CLOUD</div>'
        '<h1 style="margin:14px 0 0;font-size:28px">Confirmă adresa ta de email</h1></div>'
        '<div style="padding:30px"><p style="font-size:16px;line-height:1.7">Salut, <strong>' + html.escape(username) + '</strong>!</p>'
        '<p style="line-height:1.7;color:#b5c7df">Mai avem un singur pas înainte să-ți pregătim spațiul privat de stocare. Introdu codul de mai jos în fereastra de înregistrare.</p>'
        '<div style="margin:26px 0;padding:22px;text-align:center;background:#081426;border:1px solid #365779;border-radius:15px">'
        '<div style="font-size:12px;letter-spacing:3px;color:#82a8ca">CODUL TĂU UMN</div>'
        '<div style="font-size:38px;letter-spacing:12px;font-weight:bold;color:#67e7d8;margin-top:10px">' + code + '</div></div>'
        '<p style="color:#b5c7df;line-height:1.7">Codul este valabil <strong>10 minute</strong>, poate fi utilizat o singură dată și nu trebuie transmis nimănui. Dacă nu ai solicitat acest cod, poți ignora mesajul.</p>'
        '<hr style="border:0;border-top:1px solid #304663;margin:26px 0"><p style="font-size:12px;color:#8da5c4">UMN Cloud · Fișierele tale, spațiul tău privat.<br>Mesaj automat de securitate. Nu răspunde la acest email.</p>'
        '</div></div></div>'
    )
    send_email(recipient, subject, plain, body)




def _webdav_auth_user():
    auth = request.authorization
    if not auth or str(auth.type or "").lower() != "basic" or not auth.username or auth.password is None:
        return None
    with db() as conn:
        row = conn.execute(
            "SELECT user_id,username,email,password_salt,password_hash,quota_bytes,plan,billing_owner,quota_source,status,sharing_enabled "
            "FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",
            (auth.username.strip(), auth.username.strip()),
        ).fetchone()
    if not row or row["status"] != "active":
        return None
    if not hmac.compare_digest(bytes(row["password_hash"]),
                               _hash_password(str(auth.password), bytes(row["password_salt"]))):
        return None
    return _refresh_plan_entitlement(dict(row))

def _webdav_error(status, message=""):
    response = Response(message, status=status)
    response.headers["WWW-Authenticate"] = 'Basic realm="UMN Cloud WebDAV", charset="UTF-8"'
    return response


def _webdav_xml(user, relative, depth):
    root_path = _resolve_user_path(user, relative)
    paths = [root_path]
    if root_path.is_dir() and depth != "0":
        for item in sorted(root_path.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold())):
            if item.name.startswith(".") or item.is_symlink():
                continue
            paths.append(item)
    multistatus = ET.Element("{DAV:}multistatus")
    for item in paths:
        rel = item.relative_to(_user_root(user)).as_posix()
        href = "/cloud/webdav/" if rel in {"", "."} else "/cloud/webdav/" + quote(rel, safe="/")
        if item.is_dir():
            href = href.rstrip("/") + "/"
        response = ET.SubElement(multistatus, "{DAV:}response")
        ET.SubElement(response, "{DAV:}href").text = href
        propstat = ET.SubElement(response, "{DAV:}propstat")
        prop = ET.SubElement(propstat, "{DAV:}prop")
        ET.SubElement(prop, "{DAV:}displayname").text = item.name or user["username"]
        resource_type = ET.SubElement(prop, "{DAV:}resourcetype")
        if item.is_dir():
            ET.SubElement(resource_type, "{DAV:}collection")
        stat = item.stat()
        plain_size = _plaintext_file_size(item) if item.is_file() else 0
        ET.SubElement(prop, "{DAV:}getcontentlength").text = str(plain_size)
        ET.SubElement(prop, "{DAV:}getlastmodified").text = datetime.fromtimestamp(
            stat.st_mtime, timezone.utc
        ).strftime("%a, %d %b %Y %H:%M:%S GMT")
        ET.SubElement(prop, "{DAV:}getetag").text = '"' + str(stat.st_mtime_ns) + "-" + str(stat.st_size) + '"'
        if rel in {"", "."}:
            used_bytes, _ = _usage(user)
            quota_bytes = max(0, int(user.get("quota_bytes", FREE_QUOTA)))
            ET.SubElement(prop, "{DAV:}quota-used-bytes").text = str(used_bytes)
            ET.SubElement(prop, "{DAV:}quota-available-bytes").text = str(max(0, quota_bytes - used_bytes))
        ET.SubElement(propstat, "{DAV:}status").text = "HTTP/1.1 200 OK"
    body = ET.tostring(multistatus, encoding="utf-8", xml_declaration=True)
    return Response(body, status=207, content_type="application/xml; charset=utf-8")




filestash_proxy_bp = Blueprint("umn_filestash_proxy", __name__)


@filestash_proxy_bp.route("/", defaults={"filestash_path": ""}, methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "MKCALENDAR", "ACL"])
@filestash_proxy_bp.route("/<path:filestash_path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH", "MKCALENDAR", "ACL"])
def filestash_proxy(filestash_path):
    host = (request.host or "").split(":", 1)[0].lower().rstrip(".")
    if host == CLOUD_HOST:
        return redirect("https://" + CLOUD_HOST + "/cloud/", code=308)
    if host in {NEXTCLOUD_HOST, SHARE_HOST}:
        upstream_url = "http://127.0.0.1:8081/" + filestash_path
    elif host == FILESTASH_HOST:
        upstream_url = "http://127.0.0.1:8334/" + filestash_path
    else:
        abort(404)
    excluded = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
                "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
                "accept-encoding"}
    headers = {key: value for key, value in request.headers.items()
               if key.lower() not in excluded}
    headers.update({"Host": host, "X-Forwarded-Host": host,
                    "X-Forwarded-Proto": "https", "X-Forwarded-For": request.remote_addr or ""})
    if request.content_length is not None:
        headers["Content-Length"] = str(request.content_length)
    try:
        # These are host-local services. Do not let runner-wide HTTP(S)_PROXY
        # settings redirect 127.0.0.1 traffic away from Nextcloud/Filestash.
        with requests.Session() as local_session:
            local_session.trust_env = False
            # Preserve the browser's Cookie header byte-for-byte. Werkzeug's
            # request.cookies mapping collapses duplicate cookie names; browsers
            # can send same-name cookies with different legacy paths, and dropping
            # one can invalidate Nextcloud's CSRF session. Keep this raw-header path covered by the main CI suite.
            upstream = local_session.request(
                request.method, upstream_url, params=request.args, data=request.get_data(cache=True),
                headers=headers, allow_redirects=False,
                stream=True, timeout=(5, 300),
            )
    except requests.RequestException:
        current_app.logger.exception("UMN Cloud local upstream is unavailable: %s", upstream_url)
        return jsonify(ok=False, error="cloud_upstream_unavailable"), 503
    response_headers = {}
    for key, value in upstream.headers.items():
        # Requests' CaseInsensitiveDict folds repeated Set-Cookie headers into
        # one comma-separated value. Browsers then lose Nextcloud's separate
        # session/security cookies and authentication loops back to login.
        if key.lower() not in excluded and key.lower() not in {
            "content-encoding", "content-length", "set-cookie"
        }:
            response_headers[key] = value
    share_create_response = (
        host == NEXTCLOUD_HOST and request.method == "POST"
        and request.path.rstrip("/").endswith("/ocs/v2.php/apps/files_sharing/api/v1/shares")
    )
    if share_create_response:
        # Keep the Nextcloud UI on cloud.umn.internal while publishing every
        # generated public URL on the dedicated share.cloud.umn.internal host.
        body = upstream.content.replace(
            ("https://" + NEXTCLOUD_HOST).encode("utf-8"),
            ("https://" + SHARE_HOST).encode("utf-8"),
        )
        response = Response(body, status=upstream.status_code, headers=response_headers)
    else:
        response = Response(upstream.iter_content(chunk_size=64 * 1024),
                            status=upstream.status_code, headers=response_headers)
    raw_headers = getattr(getattr(upstream, "raw", None), "headers", None)
    if raw_headers is not None:
        get_all = getattr(raw_headers, "getlist", None)
        if callable(get_all):
            for cookie in get_all("Set-Cookie"):
                response.headers.add("Set-Cookie", cookie)
    if host in {NEXTCLOUD_HOST, SHARE_HOST} and upstream.headers.get("Content-Type", "").lower().startswith("text/html"):
        # Never let an intermediary or browser reuse a login page containing a
        # session-bound request token. A cached HTML response can pair an old
        # requesttoken with a newer PHP session and trigger Nextcloud's CSRF logout.
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
        vary = response.headers.get("Vary", "")
        vary_tokens = {item.strip().lower() for item in vary.split(",") if item.strip()}
        if "cookie" not in vary_tokens:
            response.headers["Vary"] = (vary + ", Cookie").strip(", ")
    response.call_on_close(upstream.close)
    return response


def register_cloud_routes(app, send_email):
    global bp
    bp = Blueprint("umn_cloud", __name__)
    init_db()
    app.config.setdefault("PERMANENT_SESSION_LIFETIME", 60 * 60 * 24 * 30)
    # Allow the advertised 50 MiB file limit plus multipart framing. Without this,
    # Flask may emit an HTML 413 page before the upload view can return JSON.
    current_limit = app.config.get("MAX_CONTENT_LENGTH")
    required_limit = MAX_FILE_BYTES + 2 * 1024 * 1024
    if current_limit is None or int(current_limit) < required_limit:
        app.config["MAX_CONTENT_LENGTH"] = required_limit

    @app.errorhandler(413)
    def _cloud_request_too_large(error):
        if request.path == "/cloud/api/upload":
            return jsonify(ok=False, error="request_too_large", max_file_bytes=MAX_FILE_BYTES), 413
        return error

    @bp.get("/cloud/sign-up")
    @bp.get("/nextcloud/sign-up")
    def signup_form():
        session.permanent = True
        body = """
        <h1>Creează-ți contul UMN Cloud</h1>
        <p>Înregistrează-te cu numele de utilizator și adresa ta de email UMN. Îți vom trimite un cod de verificare din 6 cifre.</p>
        <form method="post" action="{{ signup_action }}">
          <input type="hidden" name="csrf" value="{{ csrf }}">
          <div class="grid">
            <div><label>Nume de utilizator</label><input name="username" minlength="3" maxlength="32" autocomplete="username" required></div>
            <div><label>Email UMN</label><input name="email" type="email" placeholder="nume@mail.umn.internal" autocomplete="email" required></div>
          </div>
          <label>Parolă</label><input name="password" type="password" minlength="12" autocomplete="new-password" required>
          <label>Confirmă parola</label><input name="password_confirm" type="password" minlength="12" autocomplete="new-password" required>
          <button type="submit">Trimite codul de verificare →</button>
        </form>
        <p class="hint">Prin continuare nu se creează încă un cont. Contul va fi creat numai după verificarea emailului și acceptarea acordului UMN Cloud.</p>
        <p class="hint">Ai deja un cont UMN? Folosește aceleași date pentru autentificare în <a href="https://cloud.umn.internal/index.php/login">Nextcloud</a>.</p>
        """
        return _render(render_template_string(body, csrf=_csrf(), signup_action=request.path), "Create account")

    @bp.post("/cloud/sign-up")
    @bp.post("/nextcloud/sign-up")
    def signup_start():
        if not _check_csrf():
            abort(400)
        username = str(request.form.get("username", "")).strip()
        email = str(request.form.get("email", "")).strip().lower()
        password = str(request.form.get("password", ""))
        confirm = str(request.form.get("password_confirm", ""))
        if not USERNAME_RE.fullmatch(username):
            return _render("<h1>Nume de utilizator invalid</h1><p>Folosește 3–32 de caractere: litere, cifre, punct, cratimă sau underscore.</p><a class='btn' href='/cloud/sign-up'>Încearcă din nou</a>"), 400
        if not EMAIL_RE.fullmatch(email):
            return _render("<h1>Adresă UMN invalidă</h1><p>Folosește adresa ta UMN de forma nume@mail.umn.internal.</p><a class='btn' href='/cloud/sign-up'>Încearcă din nou</a>"), 400
        if len(password) < 12 or len(password) > 256 or password != confirm:
            return _render("<h1>Parola nu este validă</h1><p>Parola trebuie să aibă cel puțin 12 caractere, iar confirmarea trebuie să coincidă.</p><a class='btn' href='/cloud/sign-up'>Încearcă din nou</a>"), 400
        with db() as conn:
            if conn.execute("SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE", (username, email)).fetchone():
                return _render("<h1>Cont deja existent</h1><p>Numele de utilizator sau adresa de email sunt deja înregistrate.</p><a class='btn' href='/cloud/sign-up'>Înapoi</a>"), 409
            recent = conn.execute("SELECT created_at FROM pending_signups WHERE email=? ORDER BY created_at DESC LIMIT 1", (email,)).fetchone()
            if recent and now() - int(recent["created_at"]) < OTP_RESEND_SECONDS:
                return _render("<h1>Așteaptă puțin</h1><p>Poți solicita un alt cod după 60 de secunde.</p>"), 429
            ip_hash = hmac.new(_pepper(), str(request.remote_addr or "").encode(), hashlib.sha256).hexdigest()
            recent_ip = conn.execute("SELECT COUNT(*) AS n FROM pending_signups WHERE ip_hash=? AND created_at>=?",
                                     (ip_hash, now() - 3600)).fetchone()["n"]
            if int(recent_ip) >= 5:
                return _render("<h1>Prea multe solicitări</h1><p>Ai atins limita temporară de înregistrări. Încearcă mai târziu.</p>"), 429
            conn.execute("DELETE FROM pending_signups WHERE expires_at < ? OR email=?", (now(), email))
            pending_id = secrets.token_urlsafe(24)
            salt = os.urandom(16)
            password_hash = _hash_password(password, salt)
            code = f"{secrets.randbelow(1000000):06d}"
            conn.execute(
                "INSERT INTO pending_signups(pending_id,username,email,password_salt,password_hash,otp_hash,expires_at,resend_after,attempts,created_at,ip_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (pending_id, username, email, salt, password_hash, _otp_digest(code, pending_id),
                 now() + OTP_TTL, now() + OTP_RESEND_SECONDS, 0, now(), ip_hash),
            )
        try:
            _send_verification(send_email, email, code, username)
        except Exception:
            with db() as conn:
                conn.execute("DELETE FROM pending_signups WHERE pending_id=?", (pending_id,))
            current_app.logger.exception("UMN Cloud verification email delivery failed.")
            return _render("<h1>Emailul nu a putut fi trimis</h1><p>Serviciul UMN Mail nu a confirmat livrarea. Niciun cont nu a fost creat. Încearcă din nou mai târziu.</p>"), 503
        body = f"""
        <h1>Verifică-ți emailul</h1><p>Am trimis un cod de 6 cifre la <strong>{html.escape(email)}</strong>. Codul expiră în 10 minute.</p>
        <form method="post" action="/cloud/verify">
          <input type="hidden" name="csrf" value="{html.escape(_csrf())}">
          <input type="hidden" name="pending_id" value="{html.escape(pending_id)}">
          <label>Cod de verificare</label><input name="code" inputmode="numeric" pattern="[0-9]{{6}}" minlength="6" maxlength="6" class="code" autocomplete="one-time-code" required>
          <button type="submit">Verifică adresa →</button>
        </form><p class="hint">Nu ai solicitat acest cod? Poți închide această pagină. Contul încă nu există.</p>
        """
        return _render(body, "Verify email")

    @bp.post("/cloud/verify")
    def signup_verify():
        if not _check_csrf():
            abort(400)
        pending_id = str(request.form.get("pending_id", ""))
        code = str(request.form.get("code", "")).strip()
        if not re.fullmatch(r"\d{6}", code):
            return _render("<h1>Cod invalid</h1><p>Introdu exact cele 6 cifre primite.</p>"), 400
        with db() as conn:
            row = conn.execute("SELECT * FROM pending_signups WHERE pending_id=?", (pending_id,)).fetchone()
            if not row or int(row["expires_at"]) < now() or int(row["attempts"]) >= MAX_OTP_ATTEMPTS:
                return _render("<h1>Cod expirat</h1><p>Solicită o nouă înregistrare pentru a primi un alt cod.</p><a class='btn' href='/cloud/sign-up'>Începe din nou</a>"), 410
            if not hmac.compare_digest(bytes(row["otp_hash"]), _otp_digest(code, pending_id)):
                conn.execute("UPDATE pending_signups SET attempts=attempts+1 WHERE pending_id=?", (pending_id,))
                remaining = max(0, MAX_OTP_ATTEMPTS - int(row["attempts"]) - 1)
                body = f"""
                <h1>Cod incorect</h1><p>Codul nu corespunde. Mai ai <strong>{remaining}</strong> încercări.</p>
                <form method="post" action="/cloud/verify">
                  <input type="hidden" name="csrf" value="{html.escape(_csrf())}">
                  <input type="hidden" name="pending_id" value="{html.escape(pending_id)}">
                  <label>Cod de verificare</label><input name="code" inputmode="numeric" pattern="[0-9]{{6}}" minlength="6" maxlength="6" class="code" autocomplete="one-time-code" required>
                  <button type="submit">Încearcă din nou →</button>
                </form>
                """
                return _render(body, "Verify email"), 400
            conn.execute("UPDATE pending_signups SET verified_at=? WHERE pending_id=?", (now(), pending_id))
        body = f"""
        <h1>Email confirmat ✓</h1><p>Adresa <strong>{html.escape(row["email"])}</strong> a fost verificată. Ultimul pas este acceptarea acordului UMN Cloud.</p>
        <div style="max-height:230px;overflow:auto;padding:16px;border:1px solid #385273;border-radius:12px;background:#091426">
          <h3>Acord UMN Cloud — Beta</h3>
          <p>Serviciul UMN Cloud este oferit în regim beta. Utilizatorul este responsabil pentru conținutul încărcat și trebuie să păstreze copii ale fișierelor importante.</p>
          <p>Nu încărca materiale ilegale, malware, date obținute fără drept sau conținut care încalcă drepturile altor persoane. UMN poate suspenda accesul în cazul abuzului, al încălcării securității sau al utilizării contrare regulilor platformei.</p>
          <p>În perioada beta, stocarea folosește un repository Git privat Admin-Vault. Pot exista limite de dimensiune, spațiu, viteză și disponibilitate. Istoricul Git poate păstra copii ale fișierelor șterse anterior, chiar dacă acestea nu mai sunt vizibile în interfață.</p>
          <p>Partajarea prin link oferă acces oricui deține linkul până la revocare sau expirare. Nu partaja linkuri către documente sensibile.</p>
          <p>Prin acceptare, confirmi că ai citit aceste condiții și ești de acord cu prelucrarea datelor necesare furnizării serviciului și securizării contului.</p>
        </div>
        <form method="post" action="/cloud/complete">
          <input type="hidden" name="csrf" value="{html.escape(_csrf())}">
          <input type="hidden" name="pending_id" value="{html.escape(pending_id)}">
          <div class="check" style="margin-top:18px"><input id="agree" type="checkbox" name="agree" value="yes" required><label for="agree">Am citit și accept Acordul UMN Cloud Beta, versiunea {TERMS_VERSION}.</label></div>
          <button type="submit">Acceptă și creează contul →</button>
        </form>
        """
        return _render(body, "Terms and conditions")

    @bp.post("/cloud/complete")
    def signup_complete():
        if not _check_csrf():
            abort(400)
        pending_id = str(request.form.get("pending_id", ""))
        if request.form.get("agree") != "yes":
            return _render("<h1>Acordul este necesar</h1><p>Contul nu poate fi creat fără acceptarea acordului.</p>"), 400
        try:
            # One atomic transaction creates the sole UMN identity record.
            # Nextcloud reads this same accounts table through the UMN Shared
            # Identity user backend; no second local Nextcloud user is created.
            with db() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM pending_signups WHERE pending_id=?",
                    (pending_id,),
                ).fetchone()
                if not row or not row["verified_at"] or int(row["expires_at"]) < now():
                    return _render("<h1>Înregistrare expirată</h1><p>Reia procesul de înregistrare.</p><a class='btn' href='/cloud/sign-up'>Începe din nou</a>"), 410
                if conn.execute(
                    "SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",
                    (row["username"], row["email"]),
                ).fetchone():
                    return _render("<h1>Cont deja existent</h1><p>Numele sau emailul au fost deja utilizate.</p><a class='btn' href='/cloud/sign-up'>Înapoi</a>"), 409

                allocated = int(conn.execute(
                    "SELECT COALESCE(SUM(quota_bytes),0) AS n FROM accounts"
                ).fetchone()["n"])
                billing_owner, assigned_plan, assigned_quota = _account_entitlement(
                    row["username"], row["email"]
                )
                if allocated + int(assigned_quota) > MAX_REPOSITORY_QUOTA:
                    return _render("<h1>Capacitatea beta este ocupată</h1><p>Nu mai există suficient spațiu rezervabil pentru un cont nou. Încearcă mai târziu sau contactează administratorul UMN.</p>"), 507

                user_id = uuid.uuid4().hex
                stamp = now()
                conn.execute(
                    "INSERT INTO accounts(user_id,username,email,password_salt,password_hash,quota_bytes,plan,billing_owner,quota_source,status,email_verified_at,terms_version,terms_accepted_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (user_id, row["username"], row["email"], row["password_salt"], row["password_hash"],
                     assigned_quota, assigned_plan, billing_owner, "plan", "active", row["verified_at"],
                     TERMS_VERSION, stamp, stamp),
                )
                handoff = secrets.token_urlsafe(32)
                conn.execute(
                    "INSERT INTO handoffs(token_hash,user_id,expires_at) VALUES(?,?,?)",
                    (_token_digest(handoff), user_id, stamp + 300),
                )
                conn.execute("DELETE FROM pending_signups WHERE pending_id=?", (pending_id,))
                conn.execute(
                    "INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                    (user_id, "account_created",
                     "Email verified; shared UMN identity created; terms accepted " + TERMS_VERSION,
                     stamp),
                )
        except Exception:
            current_app.logger.exception("UMN shared-identity signup transaction failed.")
            body = """
            <h1>Contul nu a putut fi creat încă</h1>
            <p>Înregistrarea nu a fost finalizată și nu a fost creat un cont duplicat. Reîncearcă în siguranță.</p>
            <form method="post" action="/cloud/complete">
              <input type="hidden" name="csrf" value="{{ csrf }}">
              <input type="hidden" name="pending_id" value="{{ pending_id }}">
              <input type="hidden" name="agree" value="yes">
              <button type="submit">Reîncearcă →</button>
            </form>
            """
            return _render(render_template_string(
                body, csrf=_csrf(), pending_id=html.escape(pending_id)
            ), "Account creation"), 503
        return redirect(CLOUD_BASE.rstrip("/") + "/cloud/auth/complete?token=" + handoff, code=303)

    @bp.get("/cloud/auth/complete")
    def signup_handoff():
        token = str(request.args.get("token", ""))
        if not token:
            abort(400)
        with db() as conn:
            row = conn.execute(
                "SELECT h.user_id FROM handoffs h JOIN accounts a ON a.user_id=h.user_id "
                "WHERE h.token_hash=? AND h.consumed_at IS NULL AND h.expires_at>=? AND a.status='active'",
                (_token_digest(token), now()),
            ).fetchone()
            if not row:
                abort(410)
            conn.execute("UPDATE handoffs SET consumed_at=? WHERE token_hash=?", (now(), _token_digest(token)))
            user_id = row["user_id"]
            conn.execute("UPDATE accounts SET last_login_at=? WHERE user_id=?", (now(), user_id))
        session.clear()
        response = redirect("/", code=303)
        return _set_cloud_session(response, user_id)

    @bp.get("/cloud/")
    def cloud_home():
        user = _current_user()
        if user:
            return _file_manager(user)
        body = """
        <h1>Fișierele tale. Spațiul tău privat.</h1>
        <p>UMN Cloud este spațiul personal pentru stocarea, organizarea și partajarea fișierelor în ecosistemul UMN.</p>
        <div class="grid">
          <div><h2>Ai deja un cont?</h2><p>Intră în spațiul tău privat.</p><a class="btn" href="/cloud/sign-in">Sign in →</a></div>
          <div><h2>Ești nou aici?</h2><p>Creează un cont UMN Cloud cu email verificat.</p><a class="btn ghost" href="{signup_url}/cloud/sign-up" target="_blank" rel="noopener">Sign up →</a></div>
        </div>
        """.replace("{signup_url}", SIGNUP_BASE.rstrip("/"))
        return _render(body, "Welcome")

    @bp.get("/cloud/sign-in")
    def signin_form():
        body = f"""
        <h1>Sign in to UMN Cloud</h1><p>Autentifică-te pentru a-ți accesa fișierele.</p>
        <form method="post" action="/cloud/sign-in"><input type="hidden" name="csrf" value="{html.escape(_csrf())}">
          <label>Username sau email</label><input name="identity" autocomplete="username" required>
          <label>Parolă</label><input type="password" name="password" autocomplete="current-password" required>
          <button type="submit">Sign in →</button>
        </form><p class="hint"><a href="/cloud/password/forgot">Ai uitat parola?</a> · <a href="/">Înapoi la Cloud</a> · <a href="{SIGNUP_BASE.rstrip("/")}/cloud/sign-up">Creează cont</a> · <a href="https://{NEXTCLOUD_HOST}/index.php/login">Deschide Nextcloud</a></p>
        """
        return _render(body, "Sign in")

    @bp.post("/cloud/sign-in")
    def signin():
        if not _check_csrf():
            abort(400)
        identity = str(request.form.get("identity", "")).strip()
        password = str(request.form.get("password", ""))
        ip_hash = hmac.new(_pepper(), str(request.remote_addr or "").encode(), hashlib.sha256).hexdigest()
        if len(password) > 256 or len(identity) > 256:
            return _render("<h1>Autentificare eșuată</h1><p>Datele introduse nu sunt valide.</p><a class='btn' href='/cloud/sign-in'>Încearcă din nou</a>"), 400
        with db() as conn:
            recent_attempts = conn.execute("SELECT COUNT(*) AS n FROM login_attempts WHERE ip_hash=? AND created_at>=?",
                                           (ip_hash, now() - 900)).fetchone()["n"]
            if int(recent_attempts) >= 10:
                return _render("<h1>Prea multe încercări</h1><p>Autentificarea este temporar limitată. Încearcă din nou peste 15 minute.</p>"), 429
            row = conn.execute(
                "SELECT * FROM accounts WHERE (username=? COLLATE NOCASE OR email=? COLLATE NOCASE) AND status='active'",
                (identity, identity),
            ).fetchone()
        # Perform a dummy PBKDF2 on unknown identities to reduce account-enumeration timing differences.
        salt = bytes(row["password_salt"]) if row else b"umn-cloud-dummy!"
        expected = bytes(row["password_hash"]) if row else _hash_password("dummy-password-not-valid", salt)
        supplied = _hash_password(password, salt)
        if not row or not hmac.compare_digest(expected, supplied):
            with db() as conn:
                conn.execute("INSERT INTO login_attempts(ip_hash,created_at) VALUES(?,?)", (ip_hash, now()))
                conn.execute("DELETE FROM login_attempts WHERE created_at<?", (now() - 86400,))
            return _render("<h1>Autentificare eșuată</h1><p>Datele introduse nu sunt corecte sau contul este suspendat.</p><a class='btn' href='/cloud/sign-in'>Încearcă din nou</a>"), 401
        session.clear()
        response = redirect("/", code=303)
        _set_cloud_session(response, row["user_id"])
        with db() as conn:
            conn.execute("UPDATE accounts SET last_login_at=? WHERE user_id=?", (now(), row["user_id"]))
            conn.execute("DELETE FROM login_attempts WHERE ip_hash=?", (ip_hash,))
            conn.execute("INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                         (row["user_id"], "login", "Password authentication", now()))
        return response

    @bp.get("/cloud/password/forgot")
    def password_forgot_form():
        csrf = html.escape(_csrf())
        body = f"""
        <h1>Recuperează accesul UMN</h1>
        <p>Introdu numele contului UMN sau adresa ta @mail.umn.internal. Verificăm contul înainte să trimitem un mesaj.</p>
        <form method="post" action="/cloud/password/forgot">
          <input type="hidden" name="csrf" value="{csrf}">
          <label>Cont UMN sau email</label>
          <input name="identity" autocomplete="username" required maxlength="256">
          <button type="submit">Verifică și trimite emailul →</button>
        </form>
        <p class="hint"><a href="/cloud/sign-in">Înapoi la autentificare</a></p>
        """
        return _render(body, "Recuperare parolă")

    @bp.post("/cloud/password/forgot")
    def password_forgot():
        if not _check_csrf():
            abort(400)
        identity = str(request.form.get("identity", "")).strip()
        if not identity or len(identity) > 256:
            return _render("<h1>Date invalide</h1><p>Introdu un username sau un email UMN valid.</p><a class='btn' href='/cloud/password/forgot'>Încearcă din nou</a>"), 400
        with db() as conn:
            row = conn.execute(
                "SELECT user_id,username,email FROM accounts WHERE (username=? COLLATE NOCASE OR email=? COLLATE NOCASE) AND status='active' AND email_verified_at IS NOT NULL LIMIT 1",
                (identity, identity),
            ).fetchone()
            if not row:
                return _render("<h1>Cont UMN inexistent</h1><p>Nu există un cont UMN activ și verificat cu acest username sau email. Verifică datele introduse.</p><a class='btn' href='/cloud/password/forgot'>Încearcă din nou</a>"), 404
            recent = conn.execute(
                "SELECT COUNT(*) AS n FROM password_reset_tokens WHERE user_id=? AND created_at>=?",
                (row["user_id"], now() - 900),
            ).fetchone()["n"]
            if int(recent) >= 3:
                return _render("<h1>Prea multe solicitări</h1><p>Ai solicitat deja mai multe mesaje de recuperare. Încearcă peste 15 minute.</p><a class='btn' href='/cloud/sign-in'>Autentificare</a>"), 429
            raw_token = secrets.token_urlsafe(32)
            token_hash = hmac.new(_pepper(), raw_token.encode("utf-8"), hashlib.sha256).digest()
            conn.execute("DELETE FROM password_reset_tokens WHERE expires_at<? OR used_at IS NOT NULL", (now(),))
            conn.execute(
                "INSERT INTO password_reset_tokens(token_hash,user_id,expires_at,created_at,request_ip_hash) VALUES(?,?,?,?,?)",
                (token_hash, row["user_id"], now() + 1800, now(),
                 hmac.new(_pepper(), str(request.remote_addr or "").encode(), hashlib.sha256).hexdigest()),
            )
            username, recipient = str(row["username"]), str(row["email"])
        reset_url = CLOUD_BASE.rstrip("/") + "/cloud/password/reset?token=" + quote(raw_token, safe="")
        subject = "UMN Cloud — resetarea parolei"
        plain = (
            f"Salut, {username}!\n\n"
            "Am primit o solicitare de resetare a parolei contului tău UMN Cloud.\n"
            f"Deschide acest link în următoarele 30 de minute:\n{reset_url}\n\n"
            "Linkul poate fi folosit o singură dată. Dacă nu ai solicitat resetarea, ignoră acest mesaj.\n\nUMN Cloud"
        )
        email_html = (
            '<div style="background:#071426;color:#edf5ff;padding:32px;font-family:Arial,sans-serif">'
            '<div style="max-width:620px;margin:auto;padding:30px;background:#102039;border:1px solid #315273;border-radius:20px">'
            '<div style="color:#55dccc;font-weight:900;letter-spacing:4px">UMN CLOUD</div>'
            '<h1>Resetează parola contului tău</h1>'
            '<p>Salut, ' + html.escape(username) + '!</p>'
            '<p>Linkul securizat este valabil 30 de minute și poate fi folosit o singură dată.</p>'
            '<p><a style="display:inline-block;padding:14px 20px;background:#55dccc;color:#071426;border-radius:10px;font-weight:bold;text-decoration:none" href="' + html.escape(reset_url, quote=True) + '">Resetează parola</a></p>'
            '<p style="color:#9bb0cc;font-size:12px">Dacă nu ai solicitat resetarea, ignoră acest email.</p>'
            '</div></div>'
        )
        try:
            accepted = send_email(recipient, subject, plain, email_html)
            if accepted is False:
                raise RuntimeError("UMN Mail did not accept the password-reset message.")
        except Exception:
            with db() as conn:
                conn.execute("DELETE FROM password_reset_tokens WHERE token_hash=?", (token_hash,))
            logging.getLogger(__name__).exception("UMN Cloud password-reset email was not accepted by UMN Mail for account %s.", username)
            return _render("<h1>Emailul nu a fost trimis</h1><p>UMN Mail nu a confirmat acceptarea mesajului. Nu am schimbat parola. Încearcă din nou mai târziu sau contactează administratorul UMN.</p><a class='btn' href='/cloud/password/forgot'>Reîncearcă</a>"), 502
        logging.getLogger(__name__).info("UMN Cloud password-reset email accepted by UMN Mail for account %s.", username)
        return _render("<h1>Email acceptat de UMN Mail</h1><p>Serverul UMN Mail a acceptat mesajul pentru livrare către adresa UMN asociată contului. Verifică Inbox și Spam. Linkul expiră în 30 de minute.</p><a class='btn' href='/cloud/sign-in'>Înapoi la autentificare</a>")

    @bp.route("/cloud/password/reset", methods=["GET", "POST"])
    def password_reset():
        raw_token = str(request.values.get("token", "")).strip()
        if len(raw_token) < 32 or len(raw_token) > 256:
            return _render("<h1>Link invalid</h1><p>Linkul de resetare nu este valid. Solicită unul nou.</p><a class='btn' href='/cloud/password/forgot'>Solicită resetare</a>"), 400
        token_hash = hmac.new(_pepper(), raw_token.encode("utf-8"), hashlib.sha256).digest()
        with db() as conn:
            token_row = conn.execute(
                "SELECT user_id FROM password_reset_tokens WHERE token_hash=? AND expires_at>? AND used_at IS NULL",
                (token_hash, now()),
            ).fetchone()
        if not token_row:
            return _render("<h1>Link expirat sau folosit</h1><p>Acest link nu mai poate fi utilizat. Solicită un link nou.</p><a class='btn' href='/cloud/password/forgot'>Solicită resetare</a>"), 410
        if request.method == "GET":
            csrf = html.escape(_csrf())
            body = f"""
            <h1>Alege o parolă nouă</h1>
            <p>Parola trebuie să aibă între 12 și 256 de caractere.</p>
            <form method="post" action="/cloud/password/reset">
              <input type="hidden" name="csrf" value="{csrf}">
              <input type="hidden" name="token" value="{html.escape(raw_token)}">
              <label>Parolă nouă</label><input type="password" name="password" autocomplete="new-password" minlength="12" maxlength="256" required>
              <label>Confirmă parola</label><input type="password" name="password_confirm" autocomplete="new-password" minlength="12" maxlength="256" required>
              <button type="submit">Salvează parola →</button>
            </form>
            """
            return _render(body, "Resetare parolă")
        if not _check_csrf():
            abort(400)
        password = str(request.form.get("password", ""))
        confirmation = str(request.form.get("password_confirm", ""))
        if len(password) < 12 or len(password) > 256 or "\0" in password or password != confirmation:
            return _render("<h1>Parolă invalidă</h1><p>Parolele trebuie să coincidă și să aibă între 12 și 256 de caractere.</p><a class='btn' href='/cloud/password/reset?token=" + quote(raw_token, safe="") + "'>Încearcă din nou</a>"), 400
        salt = secrets.token_bytes(16)
        password_hash = _hash_password(password, salt)
        with db() as conn:
            changed = conn.execute(
                "UPDATE accounts SET password_salt=?,password_hash=?,session_version=session_version+1 WHERE user_id=? AND status='active'",
                (salt, password_hash, token_row["user_id"]),
            ).rowcount
            if changed != 1:
                return _render("<h1>Cont indisponibil</h1><p>Contul nu mai este activ. Contactează administratorul UMN.</p>"), 404
            conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL", (now(), token_hash))
            conn.execute("DELETE FROM password_reset_tokens WHERE user_id=? AND token_hash<>?", (token_row["user_id"], token_hash))
            conn.execute(
                "INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                (token_row["user_id"], "password_reset", "Password reset via UMN Mail", now()),
            )
        return _render("<h1>Parola a fost schimbată</h1><p>Noua parolă este activă în întregul ecosistem UMN, inclusiv Nextcloud și WebDAV. Te poți autentifica acum.</p><a class='btn' href='https://cloud.umn.internal/index.php/login'>Deschide UMN Cloud</a>")

    @bp.post("/cloud/sign-out")
    def signout():
        if not _check_csrf():
            abort(400)
        session.clear()
        response = redirect("/", code=303)
        response.delete_cookie("umn_cloud_session", path="/", samesite="Lax")
        return response



    @bp.route("/cloud/webdav/", defaults={"webdav_path": ""}, methods=["OPTIONS", "PROPFIND", "GET", "HEAD", "PUT", "MKCOL", "DELETE", "MOVE", "COPY"])
    @bp.route("/cloud/webdav/<path:webdav_path>", methods=["OPTIONS", "PROPFIND", "GET", "HEAD", "PUT", "MKCOL", "DELETE", "MOVE", "COPY"])
    def webdav(webdav_path):
        user = _webdav_auth_user()
        if not user:
            return _webdav_error(401, "Authentication required.")
        method = request.method.upper()
        if method == "OPTIONS":
            response = Response(status=200)
            response.headers["DAV"] = "1, 2"
            response.headers["Allow"] = "OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, DELETE, MOVE, COPY"
            response.headers["MS-Author-Via"] = "DAV"
            return response
        try:
            relative = _safe_relative(unquote(webdav_path))
            target = _resolve_user_path(user, str(relative), allow_missing=method in {"PUT", "MKCOL"})
            if method == "PROPFIND":
                if not target.exists():
                    return Response(status=404)
                return _webdav_xml(user, relative, str(request.headers.get("Depth", "1")).strip())
            if method == "HEAD":
                return Response(status=200 if target.exists() else 404)
            if method == "GET":
                if not target.is_file():
                    return Response(status=404)
                content = _decrypt_file(user["user_id"], target.read_bytes())
                return Response(content, status=200,
                                content_type="application/octet-stream",
                                headers={"Content-Length": str(len(content)),
                                         "Content-Disposition": 'attachment; filename="' + target.name.replace('"', "") + '"' })
            if method == "PUT":
                if target == _user_root(user) or not target.parent.is_dir():
                    return Response(status=409)
                plaintext = request.get_data(cache=False)
                if len(plaintext) > MAX_FILE_BYTES:
                    return jsonify(ok=False, error="file_too_large", max_file_bytes=MAX_FILE_BYTES), 413
                encrypted = _encrypt_file(user["user_id"], plaintext)
                used, _ = _usage(user)
                previous = target.stat().st_size if target.is_file() else 0
                if used - previous + len(encrypted) > int(user["quota_bytes"]):
                    return jsonify(ok=False, error="quota_exceeded"), 413
                # The durable encrypted write is the WebDAV commit point.
                # Audit, Vault queueing and cache snapshot creation are secondary
                # services: none may turn a successfully saved file into HTTP 500.
                _durable_replace(target, encrypted, ".webdav-")
                try:
                    _audit(user["user_id"], "webdav_put", str(relative))
                except Exception:
                    current_app.logger.exception(
                        "UMN Cloud saved %s but could not append its WebDAV upload audit event.",
                        str(relative),
                    )
                try:
                    vault_sync_queued = bool(_queue_vault_sync())
                except Exception:
                    current_app.logger.exception(
                        "UMN Cloud saved %s but could not queue Admin-Vault synchronization.",
                        str(relative),
                    )
                    vault_sync_queued = False
                cache_job_id, cache_error = _cache_snapshot_start(user, str(relative), "file")
                return Response(status=204 if previous else 201, headers={
                    "X-UMN-Vault-Synced": "queued" if vault_sync_queued else "unavailable",
                    "X-UMN-Vault-Sync-Queued": "true" if vault_sync_queued else "false",
                    "X-UMN-Cache-Job-ID": cache_job_id or "",
                    "X-UMN-Cache-Status": "queued" if cache_job_id else (cache_error or "unavailable"),
                })
            if method == "MKCOL":
                if target.exists():
                    return Response(status=405)
                if not target.parent.is_dir():
                    return Response(status=409)
                target.mkdir()
                (target / ".umn-folder").write_text("UMN Cloud private folder marker\\n", encoding="utf-8")
                _audit(user["user_id"], "webdav_mkcol", str(relative))
                vault_sync_queued = _queue_vault_sync()
                cache_job_id, cache_error = _cache_snapshot_start(user, str(relative), "folder")
                return Response(status=201, headers={
                    "X-UMN-Vault-Synced": "queued" if vault_sync_queued else "unavailable",
                    "X-UMN-Vault-Sync-Queued": "true" if vault_sync_queued else "false",
                    "X-UMN-Cache-Job-ID": cache_job_id or "",
                    "X-UMN-Cache-Status": "queued" if cache_job_id else (cache_error or "unavailable"),
                })
            if method == "DELETE":
                if not target.exists() or target == _user_root(user):
                    return Response(status=404)
                trash_id = uuid.uuid4().hex
                trash_root = _user_root(user) / ".trash"
                stored = trash_root / trash_id
                original = str(target.relative_to(_user_root(user))).replace(os.sep, "/")
                try:
                    trash_root.mkdir(mode=0o700, exist_ok=True)
                    os.chmod(trash_root, 0o700)
                    # Move first, then commit restore metadata. If SQLite rejects
                    # the record, put the object back at its original path.
                    target.rename(stored)
                    try:
                        with db() as conn:
                            conn.execute(
                                "INSERT INTO trash(trash_id,user_id,original_path,stored_path,deleted_at) VALUES(?,?,?,?,?)",
                                (trash_id, user["user_id"], original, ".trash/" + trash_id, now()),
                            )
                    except (OSError, sqlite3.Error):
                        try:
                            stored.rename(target)
                        except OSError:
                            current_app.logger.exception("UMN Cloud could not roll back the physical WebDAV delete for %s.", original)
                        raise
                except (OSError, sqlite3.Error):
                    current_app.logger.exception("UMN Cloud WebDAV delete failed for %s.", original)
                    return Response(status=503, headers={"X-UMN-Delete-Status": "temporarily-unavailable"})
                # The file is already safely in Vault trash. Secondary metadata
                # and background sync must never turn a successful delete into
                # an HTTP 500 that leaves Nextcloud believing the object remains.
                try:
                    _cache_index_remove(user["user_id"], original)
                except Exception:
                    current_app.logger.exception("UMN Cloud could not prune cache-index entries after delete of %s.", original)
                try:
                    _audit(user["user_id"], "webdav_delete", original)
                except Exception:
                    current_app.logger.exception("UMN Cloud could not audit completed WebDAV delete of %s.", original)
                try:
                    vault_sync_queued = bool(_queue_vault_sync())
                except Exception:
                    current_app.logger.exception("UMN Cloud could not queue Vault sync after delete of %s.", original)
                    vault_sync_queued = False
                # DELETE is a Vault-trash operation, never a cache snapshot.
                return Response(status=204, headers={
                    "X-UMN-Vault-Synced": "queued" if vault_sync_queued else "unavailable",
                    "X-UMN-Vault-Sync-Queued": "true" if vault_sync_queued else "false",
                })
            if method in {"MOVE", "COPY"}:
                destination_header = request.headers.get("Destination", "")
                destination_url = urlsplit(destination_header)
                destination_path = unquote(destination_url.path)
                marker = "/cloud/webdav/"
                if marker not in destination_path:
                    return Response(status=400)
                dest_relative = _safe_relative(destination_path.split(marker, 1)[1])
                destination = _resolve_user_path(user, str(dest_relative), allow_missing=True)
                if destination == _user_root(user) or not destination.parent.is_dir():
                    return Response(status=409)
                if destination.exists() and request.headers.get("Overwrite", "T").upper() == "F":
                    return Response(status=412)
                was_directory = target.is_dir()
                if method == "MOVE":
                    target.rename(destination)
                elif target.is_file():
                    plain = _decrypt_file(user["user_id"], target.read_bytes())
                    encrypted = _encrypt_file(user["user_id"], plain)
                    used, _ = _usage(user)
                    previous = destination.stat().st_size if destination.is_file() else 0
                    if used - previous + len(encrypted) > int(user["quota_bytes"]):
                        return Response(status=507)
                    destination.write_bytes(encrypted)
                else:
                    return Response(status=501)
                _audit(user["user_id"], "webdav_" + method.lower(), str(relative) + " -> " + str(dest_relative))
                vault_sync_queued = _queue_vault_sync()
                cache_job_id, cache_error = _cache_snapshot_start(user, str(dest_relative), "folder" if was_directory else "file")
                return Response(status=201 if method == "COPY" else 204, headers={
                    "X-UMN-Vault-Synced": "queued" if vault_sync_queued else "unavailable",
                    "X-UMN-Vault-Sync-Queued": "true" if vault_sync_queued else "false",
                    "X-UMN-Cache-Job-ID": cache_job_id or "",
                    "X-UMN-Cache-Status": "queued" if cache_job_id else (cache_error or "unavailable"),
                })
            return Response(status=405)
        except FileNotFoundError:
            return Response(status=404)
        except ValueError:
            return Response(status=400)

    @bp.post("/cloud/api/cache/restore")
    def cache_restore_start():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        kind = str(payload.get("kind", ""))
        if kind not in {"file", "folder"}:
            return jsonify(ok=False, error="invalid_cache_object_type"), 400
        try:
            relative = str(_safe_relative(payload.get("path", "")))
            if relative == ".":
                return jsonify(ok=False, error="cannot_restore_root"), 400
            entry = _cache_object(user["user_id"], relative, kind)
            if not entry:
                return jsonify(ok=False, error="cache_metadata_not_found"), 404
            target = _resolve_user_path(user, relative, allow_missing=True)
            if entry.get("loaded") and target.exists():
                return jsonify(ok=True, already_loaded=True)
            job_id = uuid.uuid4().hex
            with CACHE_RESTORE_LOCK:
                CACHE_RESTORE_JOBS[job_id] = {
                    "job_id": job_id, "user_id": str(user["user_id"]), "status": "queued",
                    "stage": "Connecting to server...", "percent": 0, "transferred": 0,
                    "total": 0, "speed": 0, "eta": None, "updated_at": now(),
                }
            worker = threading.Thread(
                target=_cache_restore_worker,
                args=(job_id, dict(user), relative, kind, dict(entry)),
                daemon=True, name="umn-cloud-cache-" + job_id[:8],
            )
            worker.start()
            return jsonify(ok=True, job_id=job_id), 202
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.get("/cloud/internal/cache/latest")
    def cache_snapshot_latest_internal():
        supplied = str(request.headers.get("Authorization", ""))
        try:
            expected = CACHE_BRIDGE_TOKEN_PATH.read_text(encoding="utf-8").strip()
        except OSError:
            return jsonify(ok=False, error="cache_status_secret_unavailable"), 503
        if not expected or not hmac.compare_digest(supplied, "Bearer " + expected):
            return jsonify(ok=False, error="unauthorized"), 401
        username = str(request.args.get("username", "")).strip()
        if not username or len(username) > 128:
            return jsonify(ok=False, error="invalid_username"), 400
        with db() as conn:
            account = conn.execute(
                "SELECT user_id FROM accounts WHERE lower(username)=lower(?) AND lower(status)='active' LIMIT 1",
                (username,),
            ).fetchone()
        if not account:
            return jsonify(ok=False, error="account_not_found"), 404
        user_id = str(account["user_id"])
        with CACHE_RESTORE_LOCK:
            job_id = CACHE_SNAPSHOT_LATEST.get(user_id)
            latest_error = CACHE_SNAPSHOT_LATEST_ERRORS.get(user_id)
        if not job_id:
            if latest_error:
                return jsonify(ok=True, job={"status": "failed", "error": latest_error})
            return jsonify(ok=True, job={"status": "idle"})
        try:
            with requests.Session() as client:
                client.trust_env = False
                response = client.get(
                    "http://127.0.0.1:8765/snapshot/status",
                    params={"job_id": job_id},
                    headers={"Authorization": "Bearer " + expected},
                    timeout=(2, 5),
                )
            if response.status_code != 200:
                return jsonify(ok=False, error="cache_snapshot_status_unavailable"), 503
            return jsonify(ok=True, job=response.json().get("job", {}))
        except Exception:
            logging.getLogger(__name__).exception("Internal UMN Cloud cache status lookup failed.")
            return jsonify(ok=False, error="cache_snapshot_status_unavailable"), 503

    @bp.get("/cloud/api/cache/snapshot/status")
    def cache_snapshot_status():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        job_id = str(request.args.get("job_id", ""))
        with CACHE_RESTORE_LOCK:
            metadata = CACHE_SNAPSHOT_JOBS.get(job_id)
            if not metadata or metadata.get("user_id") != str(user["user_id"]):
                return jsonify(ok=False, error="snapshot_job_not_found"), 404
        try:
            token = CACHE_BRIDGE_TOKEN_PATH.read_text(encoding="utf-8").strip()
            with requests.Session() as client:
                client.trust_env = False
                response = client.get(
                    "http://127.0.0.1:8765/snapshot/status",
                    params={"job_id": job_id},
                    headers={"Authorization": "Bearer " + token},
                    timeout=(2, 5),
                )
            if response.status_code != 200:
                return jsonify(ok=False, error="cache_snapshot_status_unavailable"), 503
            payload = response.json()
            return jsonify(ok=True, job=payload.get("job", {}))
        except Exception:
            logging.getLogger(__name__).exception("UMN Cloud cache snapshot status lookup failed.")
            return jsonify(ok=False, error="cache_snapshot_status_unavailable"), 503

    @bp.post("/cloud/api/cache/cancel")
    def cache_restore_cancel():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        job_id = str(payload.get("job_id", ""))
        with CACHE_RESTORE_LOCK:
            job = CACHE_RESTORE_JOBS.get(job_id)
            if not job or job.get("user_id") != str(user["user_id"]):
                return jsonify(ok=False, error="restore_job_not_found"), 404
            if job.get("status") in {"complete", "failed", "cancelled"}:
                return jsonify(ok=True, status=job.get("status"))
            job["cancel_requested"] = True
        return jsonify(ok=True, status="cancelling"), 202

    @bp.get("/cloud/api/cache/status")
    def cache_restore_status():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        job_id = str(request.args.get("job_id", ""))
        with CACHE_RESTORE_LOCK:
            job = CACHE_RESTORE_JOBS.get(job_id)
            if not job or job.get("user_id") != str(user["user_id"]):
                return jsonify(ok=False, error="restore_job_not_found"), 404
            return jsonify(ok=True, job={k: v for k, v in job.items() if k != "user_id"})

    @bp.get("/cloud/api/list")
    def api_list():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        try:
            relative = request.args.get("path", "")
            folder = _resolve_user_path(user, relative)
            if not folder.is_dir():
                return jsonify(ok=False, error="not_a_folder"), 400
            entries = []
            indexed = [entry for entry in _read_cache_index().get("entries", [])
                       if str(entry.get("user_id")) == str(user["user_id"])]
            if indexed:
                parent = PurePosixPath(relative or ".").as_posix()
                known = set()
                for cached in indexed:
                    cached_path = PurePosixPath(str(cached.get("path", "")))
                    if (any(part.startswith(".") for part in cached_path.parts)
                            or cached_path.parent.as_posix() != parent
                            or cached.get("kind") not in {"file", "folder"}):
                        continue
                    name = cached_path.name
                    target = _resolve_user_path(user, str(cached_path), allow_missing=True)
                    loaded = bool(cached.get("loaded")) and target.exists()
                    entries.append({"name": name, "path": str(cached_path), "type": cached["kind"],
                                    "size": int(cached.get("size", 0) or 0),
                                    "modified": int(cached.get("modified", 0) or 0), "loaded": loaded})
                    known.add(name)
                for item in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold())):
                    if item.is_symlink() or item.name.startswith(".") or item.name in known:
                        continue
                    stat = item.stat()
                    entries.append({"name": item.name, "path": str(PurePosixPath(relative) / item.name).lstrip("./"),
                                    "type": "folder" if item.is_dir() else "file",
                                    "size": stat.st_size, "modified": int(stat.st_mtime), "loaded": True})
            else:
                for item in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold())):
                    if item.is_symlink() or item.name.startswith("."):
                        continue
                    stat = item.stat()
                    entries.append({"name": item.name, "path": str(PurePosixPath(relative) / item.name).lstrip("./"),
                                    "type": "folder" if item.is_dir() else "file",
                                    "size": stat.st_size, "modified": int(stat.st_mtime), "loaded": True})
            entries.sort(key=lambda item: (item["type"] != "folder", item["name"].casefold()))
            used, count = _usage(user)
            return jsonify(ok=True, path=relative, entries=entries, used=used, count=count,
                           quota=user["quota_bytes"], username=user["username"])
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.get("/cloud/download")
    def download():
        user = _current_user()
        if not user:
            abort(401)
        try:
            relative = str(_safe_relative(request.args.get("path", "")))
            cached = _cache_object(user["user_id"], relative, "file")
            if cached and not cached.get("loaded"):
                return jsonify(ok=False, error="file_unloaded", message="This file must be loaded from backup first."), 409
            path = _resolve_user_path(user, relative)
            if not path.is_file():
                abort(404)
            return send_file(io.BytesIO(_decrypt_file(user["user_id"], path.read_bytes())),
                             as_attachment=True, download_name=path.name, conditional=True)
        except ValueError:
            abort(400)

    @bp.post("/cloud/api/upload")
    def upload():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        file = request.files.get("file")
        if not file or not file.filename:
            return jsonify(ok=False, error="missing_file"), 400
        name = Path(file.filename.replace("\\", "/")).name
        if name in {"", ".", ".."} or name.startswith("."):
            return jsonify(ok=False, error="invalid_filename"), 400
        try:
            relative = _safe_relative(request.form.get("path", ""))
            folder = _resolve_user_path(user, str(relative), allow_missing=False)
            if not folder.is_dir():
                return jsonify(ok=False, error="not_a_folder"), 400
            destination_relative = str(relative / name)
            if _cache_object(user["user_id"], destination_relative, "file"):
                return jsonify(ok=False, error="file_exists"), 409
            target = _resolve_user_path(user, destination_relative, allow_missing=True)
            if target.exists():
                return jsonify(ok=False, error="file_exists"), 409
            plaintext = file.stream.read(MAX_FILE_BYTES + 1)
            size = len(plaintext)
            if size > MAX_FILE_BYTES:
                return jsonify(ok=False, error="file_too_large", max_file_bytes=MAX_FILE_BYTES), 413
            encrypted = _encrypt_file(user["user_id"], plaintext)
            stored_size = len(encrypted)
            used, _ = _usage(user)
            if used + stored_size > int(user["quota_bytes"]):
                return jsonify(ok=False, error="quota_or_file_limit_exceeded",
                               max_file_bytes=MAX_FILE_BYTES, quota=user["quota_bytes"], used=used), 413
            _durable_replace(target, encrypted, ".upload-")
            _audit(user["user_id"], "upload", str(relative / name))
            vault_sync_queued = _queue_vault_sync()
            cache_job_id, cache_error = _cache_snapshot_start(user, str(relative / name), "file")
            return jsonify(ok=True, name=name, size=size, vault_synced=False, vault_sync_queued=vault_sync_queued,
                           cache_job_id=cache_job_id, cache_error=cache_error)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/cloud/api/mkdir")
    def mkdir():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        name = str(payload.get("name", "")).strip()
        if not name or name in {".", ".."} or "/" in name or "\\" in name or name.startswith("."):
            return jsonify(ok=False, error="invalid_folder_name"), 400
        try:
            parent = _resolve_user_path(user, payload.get("path", ""))
            target = _resolve_user_path(user, str(_safe_relative(payload.get("path", "")) / name), allow_missing=True)
            if target.exists():
                return jsonify(ok=False, error="already_exists"), 409
            target.mkdir()
            (target / ".umn-folder").write_text("UMN Cloud private folder marker\\n", encoding="utf-8")
            relative = str(target.relative_to(_user_root(user))).replace(os.sep, "/")
            _audit(user["user_id"], "mkdir", relative)
            vault_sync_queued = _queue_vault_sync()
            cache_job_id, cache_error = _cache_snapshot_start(user, relative, "folder")
            return jsonify(ok=True, vault_synced=False, vault_sync_queued=vault_sync_queued, cache_job_id=cache_job_id, cache_error=cache_error)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/cloud/api/rename")
    def rename():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        name = str(payload.get("name", "")).strip()
        if not name or name in {".", ".."} or "/" in name or "\\" in name or name.startswith("."):
            return jsonify(ok=False, error="invalid_name"), 400
        try:
            relative = str(_safe_relative(payload.get("path", "")))
            if not _cache_is_loaded(user["user_id"], relative):
                return jsonify(ok=False, error="item_unloaded", message="Load this item before renaming it."), 409
            source = _resolve_user_path(user, relative)
            target = source.with_name(name)
            if target.exists():
                return jsonify(ok=False, error="already_exists"), 409
            old_relative = str(source.relative_to(_user_root(user))).replace(os.sep, "/")
            kind = "folder" if source.is_dir() else "file"
            source.rename(target)
            new_relative = str(target.relative_to(_user_root(user))).replace(os.sep, "/")
            _cache_index_remove(user["user_id"], old_relative)
            _audit(user["user_id"], "rename", str(source.name) + " -> " + name)
            vault_sync_queued = _queue_vault_sync()
            cache_job_id, cache_error = _cache_snapshot_start(user, new_relative, kind)
            return jsonify(ok=True, vault_synced=False, vault_sync_queued=vault_sync_queued, cache_job_id=cache_job_id, cache_error=cache_error)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/cloud/api/trash")
    def trash_file():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        try:
            relative = str(_safe_relative(payload.get("path", "")))
            if not _cache_is_loaded(user["user_id"], relative):
                return jsonify(ok=False, error="item_unloaded", message="Load this item before deleting it."), 409
            source = _resolve_user_path(user, relative)
            was_directory = source.is_dir()
            if source == _user_root(user):
                return jsonify(ok=False, error="cannot_delete_root"), 400
            trash_id = uuid.uuid4().hex
            trash_root = _user_root(user) / ".trash"
            trash_root.mkdir(exist_ok=True)
            stored = trash_root / trash_id
            relative = str(source.relative_to(_user_root(user))).replace(os.sep, "/")
            source.rename(stored)
            _cache_index_remove(user["user_id"], relative)
            with db() as conn:
                conn.execute("INSERT INTO trash(trash_id,user_id,original_path,stored_path,deleted_at) VALUES(?,?,?,?,?)",
                             (trash_id, user["user_id"], relative, ".trash/" + trash_id, now()))
            _audit(user["user_id"], "trash", relative)
            vault_sync_queued = _queue_vault_sync()
            cache_job_id, cache_error = _cache_snapshot_start(user, ".trash", "folder")
            return jsonify(ok=True, trash_id=trash_id, vault_synced=False, vault_sync_queued=vault_sync_queued, cache_job_id=cache_job_id, cache_error=cache_error)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.get("/cloud/api/trash")
    def list_trash():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        with db() as conn:
            rows = conn.execute("SELECT trash_id,original_path,deleted_at FROM trash WHERE user_id=? ORDER BY deleted_at DESC",
                                (user["user_id"],)).fetchall()
        return jsonify(ok=True, items=[dict(row) for row in rows])

    @bp.post("/cloud/api/restore")
    def restore_trash():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        with db() as conn:
            row = conn.execute("SELECT * FROM trash WHERE trash_id=? AND user_id=?",
                               (str(payload.get("trash_id", "")), user["user_id"])).fetchone()
            if not row:
                return jsonify(ok=False, error="trash_item_not_found"), 404
            try:
                source = _resolve_user_path(user, row["original_path"], allow_missing=True)
                if source.exists():
                    return jsonify(ok=False, error="restore_conflict"), 409
                stored = _resolve_user_path(user, row["stored_path"])
                restored_kind = "folder" if stored.is_dir() else "file"
                source.parent.mkdir(parents=True, exist_ok=True)
                stored.rename(source)
                conn.execute("DELETE FROM trash WHERE trash_id=?", (row["trash_id"],))
            except (ValueError, FileNotFoundError) as exc:
                return jsonify(ok=False, error=str(exc)), 400
        _audit(user["user_id"], "restore", row["original_path"])
        vault_sync_queued = _queue_vault_sync()
        cache_job_id, cache_error = _cache_snapshot_start(user, row["original_path"], restored_kind)
        return jsonify(ok=True, vault_synced=False, vault_sync_queued=vault_sync_queued, cache_job_id=cache_job_id, cache_error=cache_error)

    @bp.get("/cloud/api/history")
    def file_history():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        try:
            requested = str(_safe_relative(request.args.get("path", "")))
            if not _cache_is_loaded(user["user_id"], requested):
                return jsonify(ok=False, error="file_unloaded"), 409
            path = _resolve_user_path(user, requested)
            if not path.is_file():
                return jsonify(ok=False, error="history_requires_file"), 400
            relative = str(path.relative_to(DATA_ROOT)).replace(os.sep, "/")
            result = subprocess.run(
                ["git", "-C", str(DATA_ROOT), "log", "-n", "25", "--format=%H|%ct|%s", "--", relative],
                capture_output=True, text=True, timeout=20,
            )
            if result.returncode:
                return jsonify(ok=False, error="vault_history_unavailable"), 503
            items = []
            for line in result.stdout.splitlines():
                parts = line.split("|", 2)
                if len(parts) == 3 and re.fullmatch(r"[a-f0-9]{40,64}", parts[0]):
                    items.append({"commit": parts[0], "created_at": int(parts[1]), "message": parts[2][:200]})
            return jsonify(ok=True, path=request.args.get("path", ""), items=items)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/cloud/api/history/restore")
    def restore_file_history():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        commit = str(payload.get("commit", ""))
        if not re.fullmatch(r"[a-f0-9]{40,64}", commit):
            return jsonify(ok=False, error="invalid_history_commit"), 400
        try:
            path = _resolve_user_path(user, payload.get("path", ""))
            if not path.is_file():
                return jsonify(ok=False, error="history_requires_file"), 400
            relative = str(path.relative_to(DATA_ROOT)).replace(os.sep, "/")
            result = subprocess.run(
                ["git", "-C", str(DATA_ROOT), "show", commit + ":" + relative],
                capture_output=True, timeout=30,
            )
            if result.returncode:
                return jsonify(ok=False, error="history_version_not_found"), 404
            _decrypt_file(user["user_id"], result.stdout)
            temporary = path.with_name(path.name + ".restore-" + secrets.token_hex(6))
            temporary.write_bytes(result.stdout)
            os.chmod(temporary, 0o600)
            temporary.replace(path)
            _audit(user["user_id"], "history_restore", relative + " @ " + commit[:12])
            vault_sync_queued = _queue_vault_sync()
            cache_job_id, cache_error = _cache_snapshot_start(user, relative, "file")
            return jsonify(ok=True, vault_synced=False, vault_sync_queued=vault_sync_queued, cache_job_id=cache_job_id, cache_error=cache_error)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/cloud/api/share")
    def create_share():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        if not int(user.get("sharing_enabled", 1)):
            return jsonify(ok=False, error="sharing_disabled_by_admin"), 403
        payload = request.get_json(silent=True) or {}
        try:
            requested = str(_safe_relative(payload.get("path", "")))
            if not _cache_is_loaded(user["user_id"], requested):
                return jsonify(ok=False, error="item_unloaded"), 409
            path = _resolve_user_path(user, requested)
            if not path.is_file() and not path.is_dir():
                return jsonify(ok=False, error="share_target_not_found"), 404
            days = int(payload.get("days", 7))
            if days not in {1, 7, 30, 0}:
                return jsonify(ok=False, error="invalid_expiry"), 400
            token = secrets.token_urlsafe(32)
            share_id = uuid.uuid4().hex
            expiry = now() + days * 86400 if days else None
            relative = str(path.relative_to(_user_root(user))).replace(os.sep, "/")
            password = str(payload.get("password", "") or "")
            if len(password) > 256 or (password and len(password) < 8):
                return jsonify(ok=False, error="share_password_must_be_8_to_256_characters"), 400
            password_salt = os.urandom(16) if password else None
            password_hash = _hash_password(password, password_salt) if password else None
            with db() as conn:
                conn.execute("INSERT INTO shares(share_id,user_id,relative_path,token_hash,expires_at,password_salt,password_hash,created_at) VALUES(?,?,?,?,?,?,?,?)",
                             (share_id, user["user_id"], relative, _token_digest(token), expiry,
                              password_salt, password_hash, now()))
            _audit(user["user_id"], "share", relative + (" [password protected]" if password else ""))
            share_name = __import__("urllib.parse", fromlist=["quote"]).quote(path.name, safe="")
            share_base = os.environ.get("UMN_CLOUD_SHARE_BASE_URL", "https://share.cloud.umn.internal").rstrip("/")
            return jsonify(ok=True, url=share_base + "/share/" + share_name + "/" + token,
                           expires_at=expiry, password_protected=bool(password))
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.route("/cloud/share/<token>", methods=["GET", "POST"])
    @bp.route("/share/<share_name>/<token>", methods=["GET", "POST"])
    def shared_file(token, share_name=None):
        with db() as conn:
            row = conn.execute(
                "SELECT s.*,a.user_id AS owner_id FROM shares s JOIN accounts a ON a.user_id=s.user_id "
                "WHERE s.token_hash=? AND s.revoked_at IS NULL AND a.status='active'",
                (_token_digest(token),),
            ).fetchone()
        if not row or (row["expires_at"] is not None and int(row["expires_at"]) < now()):
            abort(404)
        if row["password_hash"] is not None:
            supplied = str(request.form.get("password", "")) if request.method == "POST" else ""
            if not supplied:
                body = """
                <h1>Protected shared file</h1>
                <p>This UMN Cloud link is password protected. Enter the password provided by the owner.</p>
                <form method="post">
                  <label>Share password</label>
                  <input name="password" type="password" autocomplete="current-password" maxlength="256" required>
                  <button type="submit">Unlock file →</button>
                </form>
                """
                return _render(body, "Password protected share")
            if not hmac.compare_digest(bytes(row["password_hash"]),
                                       _hash_password(supplied, bytes(row["password_salt"]))):
                return _render("<h1>Incorrect password</h1><p>The password does not match. Please try again.</p><a class='btn' href='javascript:history.back()'>Try again</a>",
                               "Password protected share"), 403
        owner = {"user_id": row["owner_id"]}
        try:
            # Public links outlive an Admin runner restart. Their file/folder
            # payload may therefore be staged out of the live tree while its
            # immutable GitHub Actions cache entry remains indexed. Restore it
            # on first public access, after validating the share password.
            path = _resolve_user_path(owner, row["relative_path"], allow_missing=True)
            if not path.exists() or not _cache_is_loaded(owner["user_id"], row["relative_path"]):
                entry = (_cache_object(owner["user_id"], row["relative_path"], "file")
                         or _cache_object(owner["user_id"], row["relative_path"], "folder"))
                if not entry:
                    abort(404)
                kind = str(entry.get("kind", ""))
                if kind not in {"file", "folder"}:
                    abort(404)
                job_id = uuid.uuid4().hex
                with CACHE_RESTORE_LOCK:
                    CACHE_RESTORE_JOBS[job_id] = {
                        "status": "running", "stage": "Restoring public share",
                        "percent": 0, "transferred": 0, "total": 0,
                        "speed": 0, "eta": None, "cancel_requested": False,
                    }
                    _cache_restore_worker(job_id, owner, row["relative_path"], kind, entry)
                    restore_result = dict(CACHE_RESTORE_JOBS.get(job_id, {}))
                    CACHE_RESTORE_JOBS.pop(job_id, None)
                if restore_result.get("status") != "complete":
                    current_app.logger.error(
                        "Public share cache restore failed for share %s: %s",
                        row["share_id"], restore_result.get("error", "unknown restore error"),
                    )
                    return Response(
                        "This shared item is temporarily unavailable while UMN Cloud restores it. Please retry shortly.",
                        status=503, headers={"Cache-Control": "no-store"},
                    )
                path = _resolve_user_path(owner, row["relative_path"])
            if path.is_file():
                response = send_file(io.BytesIO(_decrypt_file(owner["user_id"], path.read_bytes())),
                                     as_attachment=True, download_name=path.name, conditional=True)
                response.headers["Cache-Control"] = "private, no-store"
                return response
            if not path.is_dir():
                abort(404)
            archive = io.BytesIO()
            total_plaintext = 0
            try:
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                    for base, dirs, names in os.walk(path, followlinks=False):
                        dirs[:] = [d for d in dirs if not d.startswith(".") and not (Path(base) / d).is_symlink()]
                        for filename in names:
                            source = Path(base) / filename
                            if filename.startswith(".") or source.is_symlink():
                                continue
                            relative_name = source.relative_to(path).as_posix()
                            plaintext = _decrypt_file(owner["user_id"], source.read_bytes())
                            total_plaintext += len(plaintext)
                            if total_plaintext > MAX_SHARE_ARCHIVE_BYTES:
                                raise OverflowError("share_archive_too_large")
                            bundle.writestr(relative_name, plaintext)
                archive.seek(0)
                response = send_file(archive, mimetype="application/zip", as_attachment=True,
                                     download_name=path.name + ".zip", conditional=False)
                response.headers["Cache-Control"] = "private, no-store"
                response.call_on_close(archive.close)
                return response
            except OverflowError:
                archive.close()
                return Response("This folder is too large to share as a ZIP (256 MiB maximum).", status=413)
            except Exception:
                archive.close()
                raise
        except (ValueError, FileNotFoundError):
            abort(404)

    @bp.get("/cloud/api/shares")
    def list_shares():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        with db() as conn:
            rows = conn.execute("SELECT share_id,relative_path,expires_at,created_at,revoked_at FROM shares WHERE user_id=? ORDER BY created_at DESC",
                                (user["user_id"],)).fetchall()
        return jsonify(ok=True, items=[dict(row) for row in rows])

    @bp.post("/cloud/api/revoke-share")
    def revoke_share():
        user = _current_user()
        if not user:
            return jsonify(ok=False, error="authentication_required"), 401
        if not _check_csrf():
            return jsonify(ok=False, error="csrf_failed"), 400
        payload = request.get_json(silent=True) or {}
        with db() as conn:
            changed = conn.execute("UPDATE shares SET revoked_at=? WHERE share_id=? AND user_id=? AND revoked_at IS NULL",
                                   (now(), str(payload.get("share_id", "")), user["user_id"])).rowcount
        return jsonify(ok=bool(changed))

    def _file_manager(user):
        used, count = _usage(user)
        csrf = html.escape(_csrf())
        body = f"""
        <div class="top"><div><h1>My Cloud</h1><p>Welcome, <strong>{html.escape(user["username"])}</strong>. Your files are isolated from every other UMN account.</p></div>
        <form method="post" action="/cloud/sign-out"><input type="hidden" name="csrf" value="{csrf}"><button class="ghost">Sign out</button></form></div>
        <div class="grid"><div><p><strong id="usage">{used}</strong> bytes used · <span id="quota">{user["quota_bytes"]}</span> byte quota · <strong>{str(user.get("plan", "free")).upper()}</strong> plan</p></div><div><p><strong id="filecount">{count}</strong> files · 50 MiB max per file</p></div></div>
        <div class="bar"><button onclick="uploadFile()">Upload file</button><button class="ghost" onclick="newFolder()">New folder</button><button class="ghost" onclick="showTrash()">Recycle bin</button><button class="ghost" onclick="showShares()">Shared links</button></div>
        <p class="muted" id="location">/</p><div id="status" class="small muted" aria-live="polite"></div>
        <table class="filelist"><thead><tr><th>Name</th><th>Type</th><th>Size</th><th>Actions</th></tr></thead><tbody id="files"><tr><td colspan="4">Loading…</td></tr></tbody></table>
        <input id="fileInput" type="file" hidden onchange="sendUpload(this)">
        <div id="shareDialog" class="modal" hidden role="dialog" aria-modal="true" aria-labelledby="shareTitle">
          <div class="modal-card">
            <div class="top"><div><div class="brand">UMN CLOUD · SHARING</div><h2 id="shareTitle">Create shared link</h2></div><button class="ghost" type="button" onclick="closeShareDialog()">✕</button></div>
            <p class="muted" id="shareTarget"></p>
            <label for="shareExpiry">Link expires</label>
            <select id="shareExpiry"><option value="1">After 1 day</option><option value="7" selected>After 7 days</option><option value="30">After 30 days</option><option value="0">Never</option></select>
            <div class="check" style="margin-top:16px"><input id="sharePasswordToggle" type="checkbox" onchange="toggleSharePassword()"><label for="sharePasswordToggle">Protect this link with a password</label></div>
            <label for="sharePassword">Share password</label><input id="sharePassword" type="password" minlength="8" maxlength="256" placeholder="At least 8 characters" disabled>
            <div class="bar"><button type="button" onclick="createShare()">Create link and copy</button><button class="ghost" type="button" onclick="closeShareDialog()">Cancel</button></div>
          </div>
        </div>
        <div id="cacheDialog" class="modal" hidden role="dialog" aria-modal="true" aria-labelledby="cacheTitle">
          <div class="modal-card">
            <div class="brand">UMN CLOUD · ON-DEMAND RESTORE</div>
            <h2 id="cacheTitle">File or folder unloaded</h2>
            <p id="cacheDescription">This item is listed in your Cloud, but its encrypted content must be loaded from backup before it can be opened.</p>
            <p class="muted" id="cacheStage">Ready to connect.</p>
            <div class="progress-track"><div id="cacheProgress" class="progress-fill"></div></div>
            <div class="progress-meta"><span id="cachePercent">0%</span><span id="cacheBytes">0 MB / 0 MB</span></div>
            <p class="small muted" id="cacheSpeed">— MB/s · ETA —</p>
            <p class="danger small" id="cacheError" hidden></p>
            <div class="bar"><button id="cacheLoadButton" type="button" onclick="startCacheRestore()">LOAD</button><button class="ghost" type="button" onclick="closeCacheDialog()">CANCEL</button></div>
          </div>
        </div>
        <div id="snapshotDialog" class="modal" hidden role="dialog" aria-modal="true" aria-labelledby="snapshotTitle">
          <div class="modal-card">
            <div class="brand">UMN CLOUD · IMMUTABLE GITHUB CACHE</div>
            <h2 id="snapshotTitle">Saving your file</h2>
            <p class="muted" id="snapshotStage">Preparing encrypted file and cache snapshot…</p>
            <div class="progress-track"><div id="snapshotProgress" class="progress-fill"></div></div>
            <div class="progress-meta"><span id="snapshotPercent">0%</span><span id="snapshotCount">Preparing</span></div>
            <p class="small muted">Unique cache key for this object:</p>
            <code id="snapshotKey" class="cache-key">Generating key…</code>
            <p class="danger small" id="snapshotError" hidden></p>
            <div class="bar"><button id="snapshotClose" class="ghost" type="button" onclick="retrySnapshotStatus()" disabled>WAITING…</button></div>
          </div>
        </div>
        <script>
        const csrf = "{csrf}"; let currentPath = "";
        const fmt = n => Number(n).toLocaleString();
        async function api(url,opts={{}}){{const timeoutMs=Number(opts.timeoutMs||15000);delete opts.timeoutMs;const controller=new AbortController();const timeout=setTimeout(()=>controller.abort(),timeoutMs);try{{opts.headers=Object.assign({{"X-CSRF-Token":csrf}},opts.headers||{{}});opts.credentials="same-origin";opts.cache="no-store";opts.signal=controller.signal;const r=await fetch(url,opts);let d={{}};try{{d=await r.json()}}catch(e){{}}if(!r.ok||d.ok===false)throw new Error(d.error||("HTTP "+r.status+" from "+url));return d;}}catch(e){{if(e.name==="AbortError")throw new Error("Cloud API timeout after "+timeoutMs+" ms: "+url);throw e;}}finally{{clearTimeout(timeout);}}}}
        let snapshotPollTimer=null,snapshotJobId=null;
        function closeSnapshotDialog(){{if(snapshotPollTimer){{clearTimeout(snapshotPollTimer);snapshotPollTimer=null;}}document.getElementById("snapshotDialog").hidden=true;snapshotJobId=null;}}
        function retrySnapshotStatus(){{if(snapshotJobId){{document.getElementById("snapshotError").hidden=true;document.getElementById("snapshotClose").disabled=true;document.getElementById("snapshotClose").textContent="CHECKING…";pollSnapshot(snapshotJobId);}}else closeSnapshotDialog();}}
        function showUploadProgress(title){{snapshotJobId=null;document.getElementById("snapshotTitle").textContent=title||"Saving to UMN Cloud";document.getElementById("snapshotStage").textContent="Preparing secure upload…";document.getElementById("snapshotProgress").style.width="1%";document.getElementById("snapshotPercent").textContent="1%";document.getElementById("snapshotCount").textContent="Upload";document.getElementById("snapshotKey").textContent="A unique key will be generated after the encrypted object is committed.";document.getElementById("snapshotError").hidden=true;document.getElementById("snapshotClose").disabled=true;document.getElementById("snapshotClose").textContent="WORKING…";document.getElementById("snapshotDialog").hidden=false;}}
        function showSnapshotProgress(jobId,title){{snapshotJobId=jobId;document.getElementById("snapshotTitle").textContent=title||"Saving your file";document.getElementById("snapshotStage").textContent="The encrypted file is saved. Creating a unique immutable cache key…";document.getElementById("snapshotProgress").style.width="1%";document.getElementById("snapshotPercent").textContent="1%";document.getElementById("snapshotCount").textContent="Queued";document.getElementById("snapshotKey").textContent="Generating key…";document.getElementById("snapshotError").hidden=true;const close=document.getElementById("snapshotClose");close.disabled=true;close.textContent="WORKING…";document.getElementById("snapshotDialog").hidden=false;pollSnapshot(jobId);}}
        function showMutationCache(d,title){{if(d.cache_job_id){{showSnapshotProgress(d.cache_job_id,title);return;}}if(d.cache_error){{showUploadProgress(title);document.getElementById("snapshotStage").textContent="File mutation saved, but cache snapshot could not be queued.";document.getElementById("snapshotError").textContent=d.cache_error;document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="CLOSE";}}}}
        async function pollSnapshot(jobId){{try{{const d=await api("/cloud/api/cache/snapshot/status?job_id="+encodeURIComponent(jobId));const j=d.job||{{}};const percent=Math.max(0,Math.min(100,Number(j.percent||0)));document.getElementById("snapshotStage").textContent=j.stage||"Creating cache…";document.getElementById("snapshotProgress").style.width=percent+"%";document.getElementById("snapshotPercent").textContent=percent+"%";document.getElementById("snapshotCount").textContent=(j.completed!==undefined?j.completed+"/"+(j.total||"?"):"Working");if(j.key)document.getElementById("snapshotKey").textContent=j.key;if(j.status==="complete"){{document.getElementById("snapshotStage").textContent="Cache key saved; metadata index committed.";document.getElementById("snapshotProgress").style.width="100%";document.getElementById("snapshotPercent").textContent="100%";document.getElementById("snapshotCount").textContent=(j.files||0)+" files · "+(j.folders||0)+" folders";document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="DONE";status("File saved and its unique GitHub cache key verified.");snapshotPollTimer=setTimeout(closeSnapshotDialog,1800);return;}}if(j.status==="failed"){{document.getElementById("snapshotError").textContent=j.error||"Cache snapshot failed. The file remains saved in UMN Vault; retry after Admin cache service recovers.";document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="CLOSE";status("File saved to Vault, but its GitHub cache snapshot failed.");return;}}snapshotPollTimer=setTimeout(()=>pollSnapshot(jobId),700);}}catch(e){{document.getElementById("snapshotError").textContent=e.message;document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="RETRY STATUS";status("Cache progress is temporarily unavailable: "+e.message);}}}}
        function status(t){{document.getElementById("status").textContent=t;}}
        function esc(s){{return String(s).replace(/[&<>"']/g,c=>({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));}}
        async function load(path=currentPath){{currentPath=path;status("Loading files…");try{{const d=await api("/cloud/api/list?path="+encodeURIComponent(path));document.getElementById("location").textContent="/"+path;document.getElementById("usage").textContent=fmt(d.used);document.getElementById("quota").textContent=fmt(d.quota);document.getElementById("filecount").textContent=d.count;const rows=[];if(path)rows.push('<tr><td><a href="#" onclick="up();return false">↩ ..</a></td><td>Folder</td><td></td><td></td></tr>');for(const f of d.entries){{const actions=f.loaded===false?'':(f.type==="file"?'<button class="ghost" onclick="historyFile(\\''+esc(f.path)+'\\')">History</button> <button class="ghost" onclick="shareFile(\\''+esc(f.path)+'\\')">Share</button> ':'<button class="ghost" onclick="shareFile(\\''+esc(f.path)+'\\')">Share</button> ');rows.push('<tr><td>'+(f.type==="folder"?'📁 <a href="#" onclick="openFolder(\\''+esc(f.path)+'\\');return false">'+esc(f.name)+'</a>':'📄 <a href="#" onclick="downloadFile(\\''+esc(f.path)+'\\','+String(f.loaded!==false)+');return false">'+esc(f.name)+'</a>')+'</td><td>'+f.type+'</td><td>'+(f.loaded===false?'':fmt(f.size))+'</td><td>'+actions+(f.loaded===false?'':'<button class="ghost" onclick="renameItem(\\''+esc(f.path)+'\\')">Rename</button> <button class="ghost" onclick="trashItem(\\''+esc(f.path)+'\\')">Delete</button>')+'</td></tr>');}}document.getElementById("files").innerHTML=rows.join("")||'<tr><td colspan="4">This folder is empty.</td></tr>';status("Files loaded.");}}catch(e){{document.getElementById("files").innerHTML='<tr><td colspan="4" class="danger">Unable to load files: '+esc(e.message)+'</td></tr>';status("Cloud API error: "+e.message);}}}}
        let cacheTargetPath="",cacheTargetKind="file",cachePollTimer=null,cacheJobId=null;
        function promptCacheRestore(path,kind){{cacheTargetPath=path;cacheTargetKind=kind;document.getElementById("cacheTitle").textContent=kind==="folder"?"Folder unloaded":"File unloaded";document.getElementById("cacheDescription").textContent="This "+kind+" is listed in UMN Cloud, but its encrypted content must be loaded from backup before it can be opened. LOAD restores it and verifies its integrity.";document.getElementById("cacheStage").textContent="Ready to connect.";document.getElementById("cacheProgress").style.width="0%";document.getElementById("cachePercent").textContent="0%";document.getElementById("cacheBytes").textContent="0 MB / 0 MB";document.getElementById("cacheSpeed").textContent="— MB/s · ETA —";document.getElementById("cacheError").hidden=true;document.getElementById("cacheLoadButton").disabled=false;document.getElementById("cacheLoadButton").textContent="LOAD";document.getElementById("cacheDialog").hidden=false;}}
        function closeCacheDialog(){{if(cachePollTimer){{clearTimeout(cachePollTimer);cachePollTimer=null;}}if(cacheJobId){{const id=cacheJobId;cacheJobId=null;api("/cloud/api/cache/cancel",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{job_id:id}})}}).catch(()=>{{}});}}document.getElementById("cacheDialog").hidden=true;}}
        const mb=n=>(Number(n||0)/1048576).toFixed(2);
        const speedLabel=n=>Number(n||0)>=1048576?(Number(n)/1048576).toFixed(2)+" MB/s":Number(n||0)>=1024?(Number(n)/1024).toFixed(1)+" KB/s":Math.round(Number(n||0))+" B/s";
        async function startCacheRestore(){{const button=document.getElementById("cacheLoadButton");button.disabled=true;button.textContent="LOADING…";document.getElementById("cacheError").hidden=true;try{{const start=await api("/cloud/api/cache/restore",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{path:cacheTargetPath,kind:cacheTargetKind}})}});if(start.already_loaded){{closeCacheDialog();if(cacheTargetKind==="folder")await load(cacheTargetPath);else await load();return;}}cacheJobId=start.job_id;pollCacheRestore(start.job_id);}}catch(e){{document.getElementById("cacheError").textContent=e.message;document.getElementById("cacheError").hidden=false;button.disabled=false;button.textContent="RETRY";}}}}
        async function pollCacheRestore(jobId){{try{{const d=await api("/cloud/api/cache/status?job_id="+encodeURIComponent(jobId));const j=d.job;document.getElementById("cacheStage").textContent=j.stage||"Restoring…";document.getElementById("cacheProgress").style.width=(j.percent||0)+"%";document.getElementById("cachePercent").textContent=(j.percent||0)+"%";document.getElementById("cacheBytes").textContent=mb(j.transferred)+" MB / "+mb(j.total)+" MB";document.getElementById("cacheSpeed").textContent=speedLabel(j.speed)+" · ETA "+(j.eta===null||j.eta===undefined?"—":j.eta+"s");if(j.status==="complete"){{document.getElementById("cacheStage").textContent="Restore complete";cacheJobId=null;closeCacheDialog();status("Restored and verified "+cacheTargetPath);if(cacheTargetKind==="folder")await load(cacheTargetPath);else await load();return;}}if(j.status==="failed"||j.status==="cancelled"){{cacheJobId=null;document.getElementById("cacheError").textContent=j.error||"Restore failed. You can retry.";document.getElementById("cacheError").hidden=false;document.getElementById("cacheLoadButton").disabled=false;document.getElementById("cacheLoadButton").textContent="RETRY";return;}}cachePollTimer=setTimeout(()=>pollCacheRestore(jobId),500);}}catch(e){{document.getElementById("cacheError").textContent=e.message;document.getElementById("cacheError").hidden=false;document.getElementById("cacheLoadButton").disabled=false;document.getElementById("cacheLoadButton").textContent="RETRY";}}}}
        function openFolder(p){{load(p).catch(e=>status(e.message));}}function up(){{const a=currentPath.split("/");a.pop();load(a.join("/")).catch(e=>status(e.message));}}
        function uploadFile(){{document.getElementById("fileInput").click();}}
        async function sendUpload(input){{if(!input.files.length)return;const file=input.files[0],data=new FormData();data.append("file",file);data.append("path",currentPath);showUploadProgress("Saving "+file.name);try{{const d=await new Promise((resolve,reject)=>{{const xhr=new XMLHttpRequest();const started=performance.now();let lastAt=started,lastLoaded=0;xhr.open("POST","/cloud/api/upload");xhr.setRequestHeader("X-CSRF-Token",csrf);xhr.upload.onprogress=e=>{{if(e.lengthComputable){{const nowAt=performance.now(),deltaSeconds=Math.max(0.001,(nowAt-lastAt)/1000),instantRate=Math.max(0,e.loaded-lastLoaded)/deltaSeconds,averageRate=e.loaded/Math.max(0.001,(nowAt-started)/1000);lastAt=nowAt;lastLoaded=e.loaded;const pct=Math.max(1,Math.min(25,Math.round(e.loaded/e.total*25)));document.getElementById("snapshotProgress").style.width=pct+"%";document.getElementById("snapshotPercent").textContent=pct+"%";document.getElementById("snapshotStage").textContent="Transfer: "+mb(e.loaded)+" MB / "+mb(e.total)+" MB · "+speedLabel(instantRate)+" (avg "+speedLabel(averageRate)+")";}}}};xhr.upload.onload=()=>{{document.getElementById("snapshotProgress").style.width="28%";document.getElementById("snapshotPercent").textContent="28%";document.getElementById("snapshotStage").textContent="Transfer complete. Encrypting the file, checking quota and syncing Admin-Vault…";}};xhr.onload=()=>{{let value;try{{value=JSON.parse(xhr.responseText)}}catch(e){{reject(new Error("Server returned a non-JSON response (HTTP "+xhr.status+"). Check the Admin upload logs."));return;}}if(xhr.status<200||xhr.status>=300||!value.ok){{reject(new Error(value.error||("Upload failed (HTTP "+xhr.status+")")));return;}}resolve(value);}};xhr.onerror=()=>reject(new Error("Network error while uploading the file."));xhr.send(data);}});status("Uploaded "+d.name+(d.vault_sync_queued?"; Admin-Vault synchronization queued in background.":"; Vault sync queue unavailable."));if(d.cache_job_id)showSnapshotProgress(d.cache_job_id,"Creating a unique cache key for "+d.name);else{{document.getElementById("snapshotStage").textContent="File saved to Admin-Vault, but the live cache worker could not be reached.";document.getElementById("snapshotError").textContent=d.cache_error||"Cache bridge unavailable; the permanent Admin checkpoint will retry.";document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="CLOSE";}}await load();}}catch(e){{document.getElementById("snapshotStage").textContent="Upload did not complete.";document.getElementById("snapshotError").textContent=e.message;document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="CLOSE";status(e.message);}}input.value="";}}
        async function newFolder(){{const name=prompt("Folder name");if(!name)return;showUploadProgress("Creating folder "+name);document.getElementById("snapshotStage").textContent="Creating the folder and syncing Admin-Vault…";try{{const d=await api("/cloud/api/mkdir",{{method:"POST",timeoutMs:180000,headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{path:currentPath,name}})}});if(d.cache_job_id)showSnapshotProgress(d.cache_job_id,"Creating a unique cache key for folder "+name);else{{document.getElementById("snapshotStage").textContent="Folder saved to Admin-Vault, but the live cache worker could not be reached.";document.getElementById("snapshotError").textContent=d.cache_error||"Cache bridge unavailable; the permanent Admin checkpoint will retry.";document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="CLOSE";}}await load();}}catch(e){{document.getElementById("snapshotStage").textContent="Folder creation did not complete.";document.getElementById("snapshotError").textContent=e.message;document.getElementById("snapshotError").hidden=false;document.getElementById("snapshotClose").disabled=false;document.getElementById("snapshotClose").textContent="CLOSE";status(e.message);}}}}
        async function renameItem(path){{const name=prompt("New name",path.split("/").pop());if(!name)return;try{{const d=await api("/cloud/api/rename",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{path,name}})}});showMutationCache(d,"Creating new cache version for "+name);await load();}}catch(e){{status(e.message);}}}}
        async function trashItem(path){{if(!confirm("Move this item to the recycle bin?"))return;try{{const d=await api("/cloud/api/trash",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{path}})}});showMutationCache(d,"Updating cache after moving "+path+" to the recycle bin");await load();}}catch(e){{status(e.message);}}}}
        function downloadFile(path,loaded=true){{if(loaded===false){{status("file_unloaded: encrypted file metadata is available, but its payload has not been restored to this Admin runtime.");return;}}location.href="/cloud/download?path="+encodeURIComponent(path);}}
        async function historyFile(path){{try{{const d=await api("/cloud/api/history?path="+encodeURIComponent(path));const rows=d.items.map(x=>'<tr><td>'+new Date(x.created_at*1000).toLocaleString()+'</td><td>'+esc(x.message)+'</td><td><button class="ghost" onclick="restoreHistory(\\''+esc(path)+'\\',\\''+x.commit+'\\')">Restore</button></td></tr>');document.getElementById("files").innerHTML=rows.join("")||'<tr><td colspan="3">No stored versions for this file yet.</td></tr>';status("Version history: "+path);}}catch(e){{status(e.message);}}}}
        async function restoreHistory(path,commit){{if(!confirm("Restore this previous version? The current file will remain in Vault history."))return;try{{const d=await api("/cloud/api/history/restore",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{path,commit}})}});showMutationCache(d,"Creating a new cache version for restored history");await load();status("Previous version restored.");}}catch(e){{status(e.message);}}}}
        let shareTargetPath="";function shareFile(path){{shareTargetPath=path;document.getElementById("shareTarget").textContent="/"+path;document.getElementById("shareDialog").hidden=false;document.getElementById("sharePassword").value="";document.getElementById("sharePasswordToggle").checked=false;document.getElementById("sharePassword").disabled=true;}}function closeShareDialog(){{document.getElementById("shareDialog").hidden=true;shareTargetPath="";}}async function createShare(){{const days=Number(document.getElementById("shareExpiry").value);const password=document.getElementById("sharePasswordToggle").checked?document.getElementById("sharePassword").value:"";try{{const d=await api("/cloud/api/share",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{path:shareTargetPath,days,password}})}});try{{await navigator.clipboard.writeText(d.url);status((d.password_protected?"Password-protected ":"")+"share link copied: "+d.url);}}catch(copyError){{status("Share created: "+d.url);}}closeShareDialog();}}catch(e){{status(e.message);}}}}function toggleSharePassword(){{const enabled=document.getElementById("sharePasswordToggle").checked;const field=document.getElementById("sharePassword");field.disabled=!enabled;if(enabled)field.focus();}}
        async function showTrash(){{try{{const d=await api("/cloud/api/trash");const rows=d.items.map(x=>'<tr><td>'+esc(x.original_path)+'</td><td>Deleted</td><td>'+new Date(x.deleted_at*1000).toLocaleString()+'</td><td><button class="ghost" onclick="restoreItem(\\''+x.trash_id+'\\')">Restore</button></td></tr>');document.getElementById("files").innerHTML=rows.join("")||'<tr><td colspan="4">Recycle bin is empty.</td></tr>';status("Recycle bin");}}catch(e){{status(e.message);}}}}
        async function restoreItem(id){{try{{const d=await api("/cloud/api/restore",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{trash_id:id}})}});showMutationCache(d,"Creating a new cache version for restored content");await load();}}catch(e){{status(e.message);}}}}
        async function showShares(){{try{{const d=await api("/cloud/api/shares");const rows=d.items.map(x=>'<tr><td>'+esc(x.relative_path)+'</td><td>Shared</td><td>'+(x.expires_at?new Date(x.expires_at*1000).toLocaleString():"Never")+'</td><td><button class="ghost" onclick="revokeShare(\\''+x.share_id+'\\')">Revoke</button></td></tr>');document.getElementById("files").innerHTML=rows.join("")||'<tr><td colspan="4">No active share links.</td></tr>';status("Shared links");}}catch(e){{status(e.message);}}}}
        async function revokeShare(id){{try{{await api("/cloud/api/revoke-share",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{share_id:id}})}});await showShares();}}catch(e){{status(e.message);}}}}
        load();
        </script>
        """
        return _render(body, "My Cloud")

    @bp.get("/api/dashboard/cloud")
    def admin_cloud_stats():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if request.method != "GET":
            abort(405)
        with db() as conn:
            users = conn.execute("SELECT user_id,username,email,quota_bytes,plan,billing_owner,quota_source,status,sharing_enabled,created_at,last_login_at FROM accounts ORDER BY created_at DESC").fetchall()
            audits = conn.execute("SELECT action,detail,created_at FROM audit ORDER BY created_at DESC LIMIT 100").fetchall()
            shares = conn.execute("SELECT COUNT(*) AS n FROM shares WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>=?)", (now(),)).fetchone()["n"]
            share_rows = conn.execute("SELECT s.share_id,s.relative_path,s.expires_at,s.created_at,s.revoked_at,a.user_id,a.username,a.email FROM shares s JOIN accounts a ON a.user_id=s.user_id ORDER BY s.created_at DESC LIMIT 250").fetchall()
            trash_rows = conn.execute("SELECT t.trash_id,t.user_id,t.original_path,t.deleted_at,a.username FROM trash t JOIN accounts a ON a.user_id=t.user_id ORDER BY t.deleted_at DESC LIMIT 250").fetchall()
        items = []
        files = []
        total_used = total_quota = 0
        for row in users:
            user = _refresh_plan_entitlement(dict(row))
            used, count = _usage(user)
            total_used += used
            total_quota += int(user["quota_bytes"])
            user.update({"used_bytes": used, "file_count": count})
            items.append(user)
            root = _user_root(user)
            for base, dirs, names in os.walk(root, followlinks=False):
                dirs[:] = [d for d in dirs if not d.startswith(".") and not (Path(base) / d).is_symlink()]
                for filename in names:
                    path = Path(base) / filename
                    if filename.startswith(".") or path.is_symlink():
                        continue
                    try:
                        stat = path.stat()
                        files.append({"user_id": user["user_id"], "username": user["username"],
                                      "path": str(path.relative_to(root)).replace(os.sep, "/"),
                                      "size": stat.st_size, "modified": int(stat.st_mtime)})
                    except OSError:
                        continue
        sync_status = {}
        try:
            sync_status = json.loads((ROOT / "runtime" / "umn-cloud-vault-sync.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            sync_status = {"status": "not_initialized", "last_success_at": None}
        return jsonify(ok=True, users=items, files=files[:1000], shares=[dict(x) for x in share_rows],
                       trash_items=[dict(x) for x in trash_rows],
                       total_users=len(items), total_files=len(files), total_used=total_used,
                       total_quota=total_quota, active_shares=shares, vault_sync=sync_status,
                       recent_audit=[dict(x) for x in audits])

    @bp.post("/api/dashboard/cloud/quota")
    def admin_cloud_quota():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        user_id = str(payload.get("user_id", ""))
        try:
            quota = int(payload.get("quota_bytes", 0))
        except (TypeError, ValueError):
            quota = 0
        if quota < 0 or quota > MAX_REPOSITORY_QUOTA:
            return jsonify(ok=False, error="quota_out_of_range"), 400
        with db() as conn:
            allocated_elsewhere = int(conn.execute(
                "SELECT COALESCE(SUM(quota_bytes),0) AS n FROM accounts WHERE user_id<>?", (user_id,)
            ).fetchone()["n"])
            if allocated_elsewhere + quota > MAX_REPOSITORY_QUOTA:
                return jsonify(ok=False, error="total_quota_exceeds_repository_limit",
                               remaining_bytes=max(0, MAX_REPOSITORY_QUOTA - allocated_elsewhere)), 400
            changed = conn.execute("UPDATE accounts SET quota_bytes=?,quota_source='manual' WHERE user_id=?", (quota, user_id)).rowcount
        if changed:
            _audit(None, "admin_quota_change", user_id + ":" + str(quota))
        return jsonify(ok=bool(changed))

    @bp.post("/api/dashboard/cloud/plan")
    def admin_cloud_plan():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        user_id = str(payload.get("user_id", ""))
        billing_owner = str(payload.get("billing_owner", "")).strip()
        if not user_id or not billing_owner or len(billing_owner) > 128:
            return jsonify(ok=False, error="invalid_billing_owner"), 400
        plan = _subscription_plan_for_owner(billing_owner)
        if not plan:
            return jsonify(ok=False, error="active_subscription_not_found",
                           message="No active, unexpired Premium or MAX subscription matches this billing owner."), 409
        quota = PLAN_QUOTAS[plan]
        with db() as conn:
            allocated_elsewhere = int(conn.execute(
                "SELECT COALESCE(SUM(quota_bytes),0) AS n FROM accounts WHERE user_id<>?", (user_id,)
            ).fetchone()["n"])
            if allocated_elsewhere + quota > MAX_REPOSITORY_QUOTA:
                return jsonify(ok=False, error="total_quota_exceeds_repository_limit",
                               remaining_bytes=max(0, MAX_REPOSITORY_QUOTA - allocated_elsewhere)), 400
            changed = conn.execute(
                "UPDATE accounts SET billing_owner=?,plan=?,quota_bytes=?,quota_source='plan' WHERE user_id=?",
                (billing_owner, plan, quota, user_id),
            ).rowcount
        if changed:
            _audit(None, "admin_plan_sync", user_id + ":" + billing_owner + ":" + plan)
        return jsonify(ok=bool(changed), plan=plan, quota_bytes=quota)

    @bp.post("/api/dashboard/cloud/status")
    def admin_cloud_status():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        user_id = str(payload.get("user_id", ""))
        status = str(payload.get("status", ""))
        if status not in {"active", "suspended"}:
            return jsonify(ok=False, error="invalid_status"), 400
        with db() as conn:
            changed = conn.execute("UPDATE accounts SET status=?, session_version=session_version+1 WHERE user_id=?",
                                   (status, user_id)).rowcount
        if changed:
            _audit(None, "admin_account_status", user_id + ":" + status)
        return jsonify(ok=bool(changed))

    @bp.post("/api/dashboard/cloud/sharing")
    def admin_cloud_sharing():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        user_id = str(payload.get("user_id", ""))
        enabled = bool(payload.get("enabled"))
        with db() as conn:
            changed = conn.execute("UPDATE accounts SET sharing_enabled=? WHERE user_id=?",
                                   (1 if enabled else 0, user_id)).rowcount
            if changed and not enabled:
                conn.execute("UPDATE shares SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL",
                             (now(), user_id))
        if changed:
            _audit(None, "admin_sharing_permission", user_id + ":" + str(enabled).lower())
        return jsonify(ok=bool(changed))

    @bp.post("/api/dashboard/cloud/revoke-share")
    def admin_cloud_revoke_share():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        share_id = str(payload.get("share_id", ""))
        with db() as conn:
            changed = conn.execute("UPDATE shares SET revoked_at=? WHERE share_id=? AND revoked_at IS NULL",
                                   (now(), share_id)).rowcount
        if changed:
            _audit(None, "admin_revoke_share", share_id)
        return jsonify(ok=bool(changed))

    @bp.get("/api/dashboard/cloud/file-history")
    def admin_cloud_file_history():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        try:
            user_id = str(request.args.get("user_id", ""))
            user = {"user_id": user_id}
            path = _resolve_user_path(user, request.args.get("path", ""))
            if not path.is_file():
                return jsonify(ok=False, error="history_requires_file"), 400
            relative = str(path.relative_to(DATA_ROOT)).replace(os.sep, "/")
            result = subprocess.run(
                ["git", "-C", str(DATA_ROOT), "log", "-n", "25", "--format=%H|%ct|%s", "--", relative],
                capture_output=True, text=True, timeout=20,
            )
            if result.returncode:
                return jsonify(ok=False, error="vault_history_unavailable"), 503
            items = []
            for line in result.stdout.splitlines():
                parts = line.split("|", 2)
                if len(parts) == 3 and re.fullmatch(r"[a-f0-9]{40,64}", parts[0]):
                    items.append({"commit": parts[0], "created_at": int(parts[1]), "message": parts[2][:200]})
            return jsonify(ok=True, items=items)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/api/dashboard/cloud/file-history/restore")
    def admin_cloud_file_history_restore():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        user_id = str(payload.get("user_id", ""))
        commit = str(payload.get("commit", ""))
        if not re.fullmatch(r"[a-f0-9]{40,64}", commit):
            return jsonify(ok=False, error="invalid_history_commit"), 400
        try:
            user = {"user_id": user_id}
            path = _resolve_user_path(user, payload.get("path", ""))
            if not path.is_file():
                return jsonify(ok=False, error="history_requires_file"), 400
            relative = str(path.relative_to(DATA_ROOT)).replace(os.sep, "/")
            result = subprocess.run(
                ["git", "-C", str(DATA_ROOT), "show", commit + ":" + relative],
                capture_output=True, timeout=30,
            )
            if result.returncode:
                return jsonify(ok=False, error="history_version_not_found"), 404
            _decrypt_file(user_id, result.stdout)
            temporary = path.with_name(path.name + ".admin-restore-" + secrets.token_hex(6))
            temporary.write_bytes(result.stdout)
            os.chmod(temporary, 0o600)
            temporary.replace(path)
            _audit(None, "admin_history_restore", user_id + ":" + relative + " @ " + commit[:12])
            vault_sync_queued = _queue_vault_sync()
            return jsonify(ok=True, vault_synced=False, vault_sync_queued=vault_sync_queued)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/api/dashboard/cloud/file-trash")
    def admin_cloud_file_trash():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        user_id = str(payload.get("user_id", ""))
        try:
            with db() as conn:
                row = conn.execute("SELECT user_id,username FROM accounts WHERE user_id=?", (user_id,)).fetchone()
            if not row:
                return jsonify(ok=False, error="user_not_found"), 404
            user = dict(row)
            source = _resolve_user_path(user, payload.get("path", ""))
            if source == _user_root(user):
                return jsonify(ok=False, error="cannot_delete_root"), 400
            trash_id = uuid.uuid4().hex
            trash_root = _user_root(user) / ".trash"
            trash_root.mkdir(exist_ok=True)
            stored = trash_root / trash_id
            relative = str(source.relative_to(_user_root(user))).replace(os.sep, "/")
            source.rename(stored)
            with db() as conn:
                conn.execute("INSERT INTO trash(trash_id,user_id,original_path,stored_path,deleted_at) VALUES(?,?,?,?,?)",
                             (trash_id, user_id, relative, ".trash/" + trash_id, now()))
            _audit(None, "admin_file_trash", user_id + ":" + relative)
            vault_sync_queued = _queue_vault_sync()
            return jsonify(ok=True, trash_id=trash_id, vault_synced=False, vault_sync_queued=vault_sync_queued)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.post("/api/dashboard/cloud/file-restore")
    def admin_cloud_file_restore():
        if not current_app.config.get("UMN_DASHBOARD_AUTH_CHECK", lambda: False)():
            abort(403)
        if not current_app.config.get("UMN_DASHBOARD_CSRF_CHECK", lambda: False)():
            abort(400)
        payload = request.get_json(silent=True) or {}
        trash_id = str(payload.get("trash_id", ""))
        with db() as conn:
            row = conn.execute("SELECT * FROM trash WHERE trash_id=?", (trash_id,)).fetchone()
        if not row:
            return jsonify(ok=False, error="trash_item_not_found"), 404
        user = {"user_id": row["user_id"]}
        try:
            target = _resolve_user_path(user, row["original_path"], allow_missing=True)
            if target.exists():
                return jsonify(ok=False, error="restore_conflict"), 409
            stored = _resolve_user_path(user, row["stored_path"])
            target.parent.mkdir(parents=True, exist_ok=True)
            stored.rename(target)
            with db() as conn:
                conn.execute("DELETE FROM trash WHERE trash_id=?", (trash_id,))
            _audit(None, "admin_file_restore", row["user_id"] + ":" + row["original_path"])
            vault_sync_queued = _queue_vault_sync()
            return jsonify(ok=True, vault_synced=False, vault_sync_queued=vault_sync_queued)
        except (ValueError, FileNotFoundError) as exc:
            return jsonify(ok=False, error=str(exc)), 400

    @bp.before_app_request
    def _cloud_host_guard():
        endpoint = request.endpoint or ""
        if not endpoint.startswith("umn_cloud."):
            return None
        host = (request.host or "").split(":", 1)[0].lower().rstrip(".")
        if host in {CLOUD_HOST, SIGNUP_HOST, os.environ.get("UMN_CLOUD_SHARE_HOST", "share.cloud.umn.internal")} and not request.is_secure:
            return redirect("https://" + host + request.full_path, code=308)
        name = endpoint.split(".", 1)[1]
        if name in {"webdav", "cache_snapshot_latest_internal"} and request.remote_addr in {"127.0.0.1", "::1", os.environ.get("UMN_ADMIN_TAILSCALE_IP", "")}:
            return None
        if name in {"signup_form", "signup_start", "signup_verify", "signup_complete",
                    "signup_sync_nextcloud_legacy_redirect"}:
            if host != SIGNUP_HOST:
                abort(404)
        elif name == "shared_file":
            if host not in {CLOUD_HOST, NEXTCLOUD_HOST, os.environ.get("UMN_CLOUD_SHARE_HOST", "share.cloud.umn.internal")}:
                abort(404)
        elif name.startswith("admin_cloud_"):
            if host not in {"admin.umn.internal", "api.umn.internal"}:
                abort(404)
        else:
            if host != CLOUD_HOST:
                abort(404)
        return None

    app.register_blueprint(bp)
    app.register_blueprint(filestash_proxy_bp)
