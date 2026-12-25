"""Authenticated, owner-only account administration for UMN Cloud, NEXORA and Mail.

This module deliberately returns metadata only: password hashes, salts, encrypted mailbox
credentials, reset tokens and session secrets are never exposed to the Control Panel.
"""
from __future__ import annotations

import json
import os
import sqlite3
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
                "actions": ["set_status", "set_plan", "set_quota", "set_sharing", "revoke_sessions", "revoke_shares"]}

    if service == "nexora":
        with closing(_connect(NEXORA_DB)) as db:
            rows = db.execute("""
                SELECT a.username,a.email,a.status,a.created_at,a.email_verified_at,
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
                ORDER BY a.created_at DESC LIMIT 1000
            """).fetchall()
        return {"ok": True, "service": "nexora", "accounts": [dict(row) for row in rows],
                "actions": ["set_status", "set_sanction", "clear_sanction", "set_session_budget", "expire_session"]}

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
                "actions": ["set_newsletter"]}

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
        with _connect(NEXORA_DB) as db:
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
            else:
                raise ValueError("Unsupported NEXORA account action.")
            db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",
                       (username, "admin:" + action, json.dumps(payload, ensure_ascii=False)[:500], now))
            db.commit()
        return {"ok": True, "service": "nexora", "account_id": username, "action": action}

    if service == "mail":
        if action != "set_newsletter":
            raise ValueError("Mail account action is not available through the mailbox registry.")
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
            _save_mailbox_registry(registry)
        return {"ok": True, "service": "mail", "account_id": account_id, "action": action}

    raise ValueError("Unknown account service. Use cloud, nexora or mail.")
