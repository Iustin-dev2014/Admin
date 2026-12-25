"""Authenticated, owner-only account administration for UMN Cloud, NEXORA and Mail.

This module deliberately returns metadata only: password hashes, salts, encrypted mailbox
credentials, reset tokens and session secrets are never exposed to the Control Panel.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CLOUD_DB = Path(os.environ.get("UMN_CLOUD_DB_PATH", ROOT / "database" / "umn-cloud" / "umn-cloud.sqlite3"))
NEXORA_DB = Path(os.environ.get("UMN_NEXORA_DB_PATH", ROOT / "runtime" / "umn-cloud-data" / "nexora" / "nexora.sqlite3"))
MAILBOXES_FILE = Path(os.environ.get("UMN_MAILBOXES_PATH", ROOT / "database" / "mailboxes.json"))
CLOUD_MAX_ALLOCATION = 5 * 1024 * 1024 * 1024
CLOUD_PLAN_QUOTAS = {"free": 100 * 1024 * 1024, "premium": 500 * 1024 * 1024, "max": 1024 * 1024 * 1024}
_MAILBOX_LOCK = threading.RLock()


def _connect(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise RuntimeError("The service account database is not available yet.")
    connection = sqlite3.connect(str(path), timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=15000")
    return connection


def _mailbox_registry() -> dict[str, Any]:
    payload = json.loads(MAILBOXES_FILE.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("mailboxes"), dict):
        raise RuntimeError("The UMN Mailbox registry has an invalid schema.")
    return payload


def _save_mailbox_registry(payload: dict[str, Any]) -> None:
    MAILBOXES_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".umn-mailboxes-admin-", dir=str(MAILBOXES_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, MAILBOXES_FILE)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _mail_api():
    module = sys.modules.get("umn_api") or sys.modules.get("server.umn_api")
    if module is None:
        try:
            import umn_api as module
        except ImportError as exc:
            raise RuntimeError("The UMN Mail administration API is not loaded.") from exc
    return module


def _mail_account(api, account_id: str, allow_suspended: bool = False) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    registry = _mailbox_registry()
    entry = registry["mailboxes"].get(account_id)
    allowed_statuses = {"active", "suspended"} if allow_suspended else {"active"}
    if not isinstance(entry, dict) or str(entry.get("status") or "active") not in allowed_statuses:
        raise ValueError("An active UMN Mailbox account is required.")
    stalwart_id = str(entry.get("stalwart_id") or "")
    if not stalwart_id:
        raise RuntimeError("This mailbox has no verified Stalwart account identity.")
    result = api.stalwart_jmap("x:Account/get", {"ids": [stalwart_id]})
    items = result.get("list", []) if isinstance(result, dict) else []
    if len(items) != 1 or str(items[0].get("id") or "") != stalwart_id:
        raise RuntimeError("The mailbox could not be verified against Stalwart.")
    return registry, entry, items[0]


def _record_mail_admin_audit(registry: dict[str, Any], account_id: str, action: str, actor: str, detail: dict[str, Any]) -> None:
    records = registry.setdefault("admin_audit", [])
    if not isinstance(records, list):
        records = []
    records.append({
        "account_id": account_id, "action": action, "actor": str(actor)[:80],
        "created_at": int(time.time()), "detail": json.dumps(detail, ensure_ascii=False)[:400],
    })
    registry["admin_audit"] = records[-500:]


def _ensure_nexora_account_limits(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS account_limits(
        username TEXT PRIMARY KEY COLLATE NOCASE,
        cpu_limit REAL NOT NULL DEFAULT 0,
        memory_gib INTEGER NOT NULL DEFAULT 16,
        workspace_limit_mib INTEGER NOT NULL DEFAULT 10240,
        updated_at INTEGER NOT NULL DEFAULT 0,
        updated_by TEXT NOT NULL DEFAULT ''
    )""")


def list_accounts(service: str) -> dict[str, Any]:
    service = str(service or "").lower()
    if service == "cloud":
        with closing(_connect(CLOUD_DB)) as db:
            rows = db.execute("""
                SELECT a.user_id,a.username,a.email,a.quota_bytes,a.plan,a.billing_owner,
                       a.quota_source,a.status,a.created_at,a.last_login_at,a.session_version,
                       a.sharing_enabled,
                       (SELECT COUNT(*) FROM shares s WHERE s.user_id=a.user_id AND s.revoked_at IS NULL) AS active_shares,
                       (SELECT COUNT(*) FROM trash t WHERE t.user_id=a.user_id) AS trash_items
                FROM accounts a ORDER BY a.created_at DESC LIMIT 1000
            """).fetchall()
        return {"ok": True, "service": "cloud", "accounts": [dict(row) for row in rows],
                "actions": ["set_status", "set_plan", "set_quota", "set_billing_owner", "set_sharing", "revoke_sessions", "revoke_shares"]}

    if service == "nexora":
        with closing(_connect(NEXORA_DB)) as db:
            _ensure_nexora_account_limits(db)
            db.commit()
            rows = db.execute("""
                SELECT a.username,a.email,a.status,a.created_at,a.email_verified_at,
                       l.cpu_limit,l.memory_gib,l.workspace_limit_mib,l.updated_at AS limits_updated_at,
                       s.status AS sanction_status,s.reason AS sanction_reason,s.expires_at AS sanction_expires_at,
                       n.started_at AS session_started_at,n.deadline AS session_deadline,
                       n.budget_seconds AS session_budget_seconds,
                       o.status AS onboarding_status,o.attempts AS onboarding_attempts,
                       (SELECT COUNT(*) FROM jobs j WHERE j.username=a.username) AS job_count,
                       (SELECT COUNT(*) FROM jobs j WHERE j.username=a.username AND lower(j.state) IN ('queued','running','starting')) AS active_jobs
                FROM accounts a
                LEFT JOIN sanctions s ON s.username=a.username COLLATE NOCASE
                LEFT JOIN nexora_sessions n ON n.username=a.username COLLATE NOCASE
                LEFT JOIN onboarding_emails o ON o.username=a.username COLLATE NOCASE
                LEFT JOIN account_limits l ON l.username=a.username COLLATE NOCASE
                ORDER BY a.created_at DESC LIMIT 1000
            """).fetchall()
        return {"ok": True, "service": "nexora", "accounts": [dict(row) for row in rows],
                "actions": ["set_status", "set_sanction", "clear_sanction", "set_session_budget", "expire_session", "set_resource_limits"]}

    if service == "mail":
        payload = _mailbox_registry()
        accounts = []
        for account_id, item in payload["mailboxes"].items():
            if not isinstance(item, dict):
                continue
            accounts.append({
                "account_id": str(account_id), "email": str(item.get("email") or ""),
                "domain": str(item.get("domain") or ""), "localpart": str(item.get("localpart") or ""),
                "status": str(item.get("status") or "unknown"),
                "quota_bytes": int(item.get("quota_bytes") or 1073741824),
                "selected_email": str(item.get("selected_email") or item.get("email") or ""),
                "managed_aliases": item.get("managed_aliases") if isinstance(item.get("managed_aliases"), list) else [],
                "created_at": item.get("created_at"), "updated_at": item.get("updated_at"),
                "newsletter_subscribed": bool(item.get("newsletter_subscribed")),
                "newsletter_consent_version": str(item.get("newsletter_consent_version") or ""),
                "welcome_email_verified": bool(item.get("welcome_email_verified")),
                "welcome_email_sent": bool(item.get("welcome_email_sent")),
                "welcome_email_attempts": int(item.get("welcome_email_attempts") or 0),
                "instance_id": str(item.get("instance_id") or ""),
                "stalwart_id": str(item.get("stalwart_id") or ""),
            })
        accounts.sort(key=lambda item: (item["email"].lower(), item["account_id"]))
        return {"ok": True, "service": "mail", "accounts": accounts,
                "actions": ["set_status", "set_newsletter", "set_quota", "add_alias", "remove_alias"]}

    raise ValueError("Unknown account service. Use cloud, nexora or mail.")


def apply_account_action(service: str, account_id: str, action: str, payload: dict[str, Any], actor: str = "DASHBIRD Admin") -> dict[str, Any]:
    service = str(service or "").lower()
    account_id = str(account_id or "").strip()
    action = str(action or "").lower()
    if not account_id or len(account_id) > 160:
        raise ValueError("A valid account identifier is required.")
    now = int(time.time())

    if service == "cloud":
        with _connect(CLOUD_DB) as db:
            account = db.execute("SELECT user_id,username,quota_bytes,plan FROM accounts WHERE user_id=?", (account_id,)).fetchone()
            if not account:
                raise ValueError("UMN Cloud account not found.")
            if action == "set_status":
                status = str(payload.get("status") or "")
                if status not in {"active", "suspended"}:
                    raise ValueError("Cloud account status must be active or suspended.")
                db.execute("UPDATE accounts SET status=?,session_version=session_version+1 WHERE user_id=?", (status, account_id))
            elif action == "set_plan":
                plan = str(payload.get("plan") or "").lower()
                if plan not in CLOUD_PLAN_QUOTAS:
                    raise ValueError("Cloud plan must be free, premium or max.")
                quota = CLOUD_PLAN_QUOTAS[plan]
                allocated = int(db.execute("SELECT COALESCE(SUM(quota_bytes),0) FROM accounts WHERE user_id<>?", (account_id,)).fetchone()[0])
                if allocated + quota > CLOUD_MAX_ALLOCATION:
                    raise ValueError("The requested plan would exceed the 5 GiB repository allocation ceiling.")
                db.execute("UPDATE accounts SET plan=?,quota_bytes=?,quota_source='plan',session_version=session_version+1 WHERE user_id=?", (plan, quota, account_id))
            elif action == "set_quota":
                quota = int(payload.get("quota_bytes") or 0)
                if quota < 1024 * 1024 or quota > CLOUD_MAX_ALLOCATION:
                    raise ValueError("Cloud quota must be between 1 MiB and 5 GiB.")
                allocated = int(db.execute("SELECT COALESCE(SUM(quota_bytes),0) FROM accounts WHERE user_id<>?", (account_id,)).fetchone()[0])
                if allocated + quota > CLOUD_MAX_ALLOCATION:
                    raise ValueError("The requested quota would exceed the 5 GiB repository allocation ceiling.")
                db.execute("UPDATE accounts SET quota_bytes=?,quota_source='manual',session_version=session_version+1 WHERE user_id=?", (quota, account_id))
            elif action == "set_billing_owner":
                owner = str(payload.get("billing_owner") or "").strip()
                if not owner or len(owner) > 80:
                    raise ValueError("Billing owner must contain 1–80 characters.")
                db.execute("UPDATE accounts SET billing_owner=? WHERE user_id=?", (owner, account_id))
            elif action == "set_sharing":
                enabled = payload.get("enabled")
                if not isinstance(enabled, bool):
                    raise ValueError("Sharing enabled must be a boolean.")
                db.execute("UPDATE accounts SET sharing_enabled=? WHERE user_id=?", (int(enabled), account_id))
            elif action == "revoke_sessions":
                db.execute("UPDATE accounts SET session_version=session_version+1 WHERE user_id=?", (account_id,))
            elif action == "revoke_shares":
                db.execute("UPDATE shares SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL", (now, account_id))
            else:
                raise ValueError("Unsupported UMN Cloud account action.")
            db.execute("INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                       (account_id, "admin:" + action, json.dumps(payload, ensure_ascii=False)[:500], now))
            db.commit()
        return {"ok": True, "service": "cloud", "account_id": account_id, "action": action}

    if service == "nexora":
        with closing(_connect(NEXORA_DB)) as db:
            _ensure_nexora_account_limits(db)
            db.commit()
            account = db.execute("SELECT username FROM accounts WHERE username=? COLLATE NOCASE", (account_id,)).fetchone()
            if not account:
                raise ValueError("NEXORA account not found.")
            username = str(account["username"])
            if action == "set_status":
                status = str(payload.get("status") or "")
                if status not in {"active", "suspended"}:
                    raise ValueError("NEXORA account status must be active or suspended.")
                db.execute("UPDATE accounts SET status=? WHERE username=? COLLATE NOCASE", (status, username))
                if status == "suspended":
                    db.execute("UPDATE nexora_sessions SET deadline=? WHERE username=? COLLATE NOCASE", (now, username))
            elif action == "set_sanction":
                status = str(payload.get("status") or "")
                reason = str(payload.get("reason") or "").strip()[:500]
                expires_at = payload.get("expires_at")
                if status not in {"suspended", "banned"} or not reason:
                    raise ValueError("Choose suspended or banned and provide an audit reason.")
                expires = int(expires_at) if expires_at not in (None, "", 0, "0") else None
                if expires is not None and expires <= now:
                    raise ValueError("Sanction expiry must be in the future.")
                db.execute("""INSERT INTO sanctions(username,status,reason,created_at,expires_at,created_by)
                              VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET
                              status=excluded.status,reason=excluded.reason,created_at=excluded.created_at,
                              expires_at=excluded.expires_at,created_by=excluded.created_by""",
                           (username, status, reason, now, expires, str(actor)[:80]))
                db.execute("UPDATE nexora_sessions SET deadline=? WHERE username=? COLLATE NOCASE", (now, username))
            elif action == "clear_sanction":
                db.execute("DELETE FROM sanctions WHERE username=? COLLATE NOCASE", (username,))
            elif action == "set_session_budget":
                budget = int(payload.get("budget_seconds") or 0)
                if budget < 60 or budget > 86400:
                    raise ValueError("NEXORA session budget must be between 60 seconds and 24 hours.")
                row = db.execute("SELECT started_at FROM nexora_sessions WHERE username=? COLLATE NOCASE", (username,)).fetchone()
                started = int(row["started_at"]) if row else now
                db.execute("""INSERT INTO nexora_sessions(username,started_at,deadline,budget_seconds) VALUES(?,?,?,?)
                              ON CONFLICT(username) DO UPDATE SET budget_seconds=excluded.budget_seconds,
                              deadline=excluded.deadline""", (username, started, now + budget, budget))
            elif action == "expire_session":
                cursor = db.execute("UPDATE nexora_sessions SET deadline=? WHERE username=? COLLATE NOCASE", (now, username))
                if cursor.rowcount == 0:
                    raise ValueError("NEXORA account has no active session record.")
            elif action == "set_resource_limits":
                cpu = float(payload.get("cpu_limit") or 0)
                memory_gib = int(payload.get("memory_gib") or 0)
                workspace_mib = int(payload.get("workspace_limit_mib") or 0)
                if not math.isfinite(cpu) or cpu < 0.5 or cpu > 4:
                    raise ValueError("NEXORA per-account CPU limit must be between 0.5 and 4 vCPU.")
                if memory_gib < 2 or memory_gib > 16:
                    raise ValueError("NEXORA per-account memory limit must be between 2 and 16 GiB.")
                if workspace_mib < 256 or workspace_mib > 10240:
                    raise ValueError("NEXORA workspace limit must be between 256 MiB and 10 GiB.")
                db.execute("""INSERT INTO account_limits(username,cpu_limit,memory_gib,workspace_limit_mib,updated_at,updated_by)
                              VALUES(?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET
                              cpu_limit=excluded.cpu_limit,memory_gib=excluded.memory_gib,
                              workspace_limit_mib=excluded.workspace_limit_mib,
                              updated_at=excluded.updated_at,updated_by=excluded.updated_by""",
                           (username,cpu,memory_gib,workspace_mib,now,str(actor)[:80]))
            else:
                raise ValueError("Unsupported NEXORA account action.")
            db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",
                       (username, "admin:" + action, json.dumps(payload, ensure_ascii=False)[:500], now))
            db.commit()
        return {"ok": True, "service": "nexora", "account_id": username, "action": action}

    if service == "mail":
        if action == "set_status":
            status = str(payload.get("status") or "")
            if status not in {"active", "suspended"}:
                raise ValueError("Mail account status must be active or suspended.")
            api = _mail_api()
            with _MAILBOX_LOCK:
                registry, item, stalwart = _mail_account(api, account_id, allow_suspended=True)
                stalwart_id = str(item["stalwart_id"])
                original = item.get("admin_suspend_original_permissions")
                if status == "suspended":
                    if str(item.get("status") or "active") == "suspended":
                        return {"ok": True, "service": "mail", "account_id": account_id, "action": action, "status": "suspended"}
                    permissions = stalwart.get("permissions") if isinstance(stalwart.get("permissions"), dict) else {"@type":"Inherit"}
                    item["admin_suspend_original_permissions"] = permissions
                    if str(permissions.get("@type") or "Inherit") == "Inherit":
                        update = {"permissions": {
                            "@type": "Merge", "enabledPermissions": {},
                            "disabledPermissions": {"authenticate": True, "emailReceive": True, "emailSend": True},
                        }}
                    else:
                        update = {
                            "permissions/disabledPermissions/authenticate": True,
                            "permissions/disabledPermissions/emailReceive": True,
                            "permissions/disabledPermissions/emailSend": True,
                        }
                    result = api.stalwart_jmap("x:Account/set", {"update": {stalwart_id: update}})
                    if (result.get("notUpdated") or {}).get(stalwart_id):
                        raise RuntimeError("Stalwart rejected the mailbox suspension.")
                    item["status"] = "suspended"
                else:
                    if str(item.get("status") or "active") != "suspended":
                        return {"ok": True, "service": "mail", "account_id": account_id, "action": action, "status": "active"}
                    if not isinstance(original, dict):
                        raise ValueError("The original permission profile is unavailable; refusing to guess how to reactivate this mailbox.")
                    result = api.stalwart_jmap("x:Account/set", {"update": {stalwart_id: {"permissions": original}}})
                    if (result.get("notUpdated") or {}).get(stalwart_id):
                        raise RuntimeError("Stalwart rejected the mailbox reactivation.")
                    item.pop("admin_suspend_original_permissions", None)
                    item["status"] = "active"
                item["updated_at"] = now
                registry["updated_at"] = now
                _record_mail_admin_audit(registry, account_id, action, actor, {"status": status})
                _save_mailbox_registry(registry)
                try:
                    api.persist_paths([api.MAILBOXES_PATH], "DASHBIRD Admin: " + action + " for mailbox " + account_id)
                except Exception:
                    pass
            return {"ok": True, "service": "mail", "account_id": account_id, "action": action, "status": status}
        if action == "set_newsletter":
            enabled = payload.get("enabled")
            if enabled is not False:
                raise ValueError("An administrator may unsubscribe a mailbox, but newsletter opt-in must be confirmed by the mailbox owner.")
            with _MAILBOX_LOCK:
                registry = _mailbox_registry()
                item = registry["mailboxes"].get(account_id)
                if not isinstance(item, dict):
                    raise ValueError("UMN Mailbox account not found.")
                item["newsletter_subscribed"] = False
                item["newsletter_updated_at"] = now
                registry["updated_at"] = now
                _record_mail_admin_audit(registry, account_id, action, actor, payload)
                _save_mailbox_registry(registry)
            return {"ok": True, "service": "mail", "account_id": account_id, "action": action}
        api = _mail_api()
        with _MAILBOX_LOCK:
            registry, item, stalwart = _mail_account(api, account_id)
            stalwart_id = str(item["stalwart_id"])
            if action == "set_quota":
                quota = int(payload.get("quota_bytes") or 0)
                if quota < 1024 * 1024 or quota > CLOUD_MAX_ALLOCATION:
                    raise ValueError("Mail quota must be between 1 MiB and 5 GiB.")
                result = api.stalwart_jmap("x:Account/set", {"update": {stalwart_id: {"quotas/maxDiskQuota": quota}}})
                if (result.get("notUpdated") or {}).get(stalwart_id):
                    raise RuntimeError("Stalwart rejected the mailbox quota change.")
                item["quota_bytes"] = quota
            elif action == "add_alias":
                localpart = str(payload.get("localpart") or "").strip().lower()
                if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?", localpart)
                        or ".." in localpart or ".-" in localpart or "-." in localpart
                        or localpart in {"admin", "postmaster", "abuse", "root", "security", "hostmaster", "mailer-daemon"}):
                    raise ValueError("Choose a valid, non-reserved mailbox alias.")
                aliases = stalwart.get("aliases") if isinstance(stalwart.get("aliases"), dict) else {}
                if any(str(alias.get("name") or "").lower() == localpart for alias in aliases.values() if isinstance(alias, dict)):
                    raise ValueError("This mailbox alias already exists.")
                primary = str(item.get("localpart") or item.get("email", "").split("@", 1)[0])
                if localpart == primary:
                    raise ValueError("The primary mailbox address is already assigned.")
                numeric = [int(key) for key in aliases if str(key).isdigit()]
                index = str(max(numeric, default=-1) + 1)
                domain_id = api.find_stalwart_domain()
                result = api.stalwart_jmap("x:Account/set", {"update": {stalwart_id: {
                    "aliases/" + index: {"name": localpart, "domainId": domain_id}
                }}})
                if (result.get("notUpdated") or {}).get(stalwart_id):
                    raise RuntimeError("Stalwart rejected the mailbox alias.")
                try:
                    password = api.decrypt_mail_password(str(item.get("password_ciphertext") or ""))
                    api.verify_stalwart_mail_login(localpart + "@" + str(getattr(api, "MAIL_DOMAIN", "mail.umn.internal")), password)
                except Exception:
                    api.stalwart_jmap("x:Account/set", {"update": {stalwart_id: {"aliases/" + index: None}}})
                    raise
                managed = item.get("managed_aliases") if isinstance(item.get("managed_aliases"), list) else []
                managed.append({"localpart": localpart, "index": index})
                item["managed_aliases"] = managed
            elif action == "remove_alias":
                localpart = str(payload.get("localpart") or "").strip().lower()
                managed = item.get("managed_aliases") if isinstance(item.get("managed_aliases"), list) else []
                selected = next((entry for entry in managed if str(entry.get("localpart") or "").lower() == localpart), None)
                if not selected:
                    raise ValueError("This alias is not registered as a managed alias for the mailbox.")
                index = str(selected.get("index") or "")
                result = api.stalwart_jmap("x:Account/set", {"update": {stalwart_id: {"aliases/" + index: None}}})
                if (result.get("notUpdated") or {}).get(stalwart_id):
                    raise RuntimeError("Stalwart refused to remove the mailbox alias.")
                item["managed_aliases"] = [entry for entry in managed if entry is not selected]
                if str(item.get("selected_email") or "").lower() == localpart + "@" + str(getattr(api, "MAIL_DOMAIN", "mail.umn.internal")).lower():
                    item["selected_email"] = str(item.get("email") or "")
                    item.pop("selected_alias_index", None)
            else:
                raise ValueError("Unsupported UMN Mail account action.")
            item["updated_at"] = now
            registry["updated_at"] = now
            _record_mail_admin_audit(registry, account_id, action, actor, payload)
            _save_mailbox_registry(registry)
            try:
                api.persist_paths([api.MAILBOXES_PATH], "DASHBIRD Admin: " + action + " for mailbox " + account_id)
            except Exception:
                # The durable local registry and Stalwart change are already committed.
                # The Admin Vault sync worker will retry the snapshot.
                pass
        return {"ok": True, "service": "mail", "account_id": account_id, "action": action}

    raise ValueError("Unknown account service. Use cloud, nexora or mail.")
