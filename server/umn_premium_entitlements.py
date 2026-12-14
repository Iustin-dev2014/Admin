"""Safe synchronization of UMN Premium subscription metadata into Admin's Bank DB.

The Hosting Shop owns checkout UX; Admin's Bank DB is the authoritative entitlement
store consumed by the AI gateway. Only non-secret subscription metadata crosses here.
"""
import re
import sqlite3
import time
from pathlib import Path

PREMIUM_ALLOWANCE_TOKENS = 1_000_000
PREMIUM_ALLOWANCE_MESSAGES = 10_000
PREMIUM_ALLOWANCE_PROCESSING = 600_000
MAX_ALLOWANCE_TOKENS = 2_000_000
MAX_ALLOWANCE_MESSAGES = 100_000
MAX_ALLOWANCE_PROCESSING = 6_000_000
SUBSCRIPTION_ID_PATTERN = re.compile(r"UMN-(?:PREMIUM|MAX)-[A-Fa-f0-9]{20,64}")


def _integer(snapshot, key, *, minimum=0, maximum=9_000_000_000_000_000):
    value = snapshot.get(key)
    if isinstance(value, bool):
        raise ValueError("invalid_" + key)
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("invalid_" + key)
    if number < minimum or number > maximum:
        raise ValueError("invalid_" + key)
    return number


def sync_subscription_snapshot(db_path, owner, snapshot):
    """Idempotently mirror a verified runner subscription without overwriting AI usage."""
    owner = str(owner or "").strip()
    if not owner or len(owner) > 128:
        raise ValueError("invalid_owner")
    if not isinstance(snapshot, dict):
        raise ValueError("invalid_subscription")
    subscription_id = str(snapshot.get("subscription_id") or "").strip()
    if not SUBSCRIPTION_ID_PATTERN.fullmatch(subscription_id):
        raise ValueError("invalid_subscription_id")
    plan = str(snapshot.get("plan") or "").strip().lower()
    status = str(snapshot.get("status") or "").strip().upper()
    if plan not in {"monthly", "annual", "max_monthly", "max_annual"} or status not in {"ACTIVE", "PAST_DUE", "CANCELLED"}:
        raise ValueError("invalid_subscription_state")
    is_max = plan.startswith("max_")
    if is_max != subscription_id.startswith("UMN-MAX-"):
        raise ValueError("subscription_plan_id_mismatch")
    card_id = str(snapshot.get("card_id") or "").strip()
    if not card_id or len(card_id) > 128:
        raise ValueError("invalid_card_reference")
    amount_minor = _integer(snapshot, "amount_minor", minimum=1)
    started_at = _integer(snapshot, "started_at", minimum=1)
    period_start = _integer(snapshot, "period_start", minimum=1)
    period_end = _integer(snapshot, "period_end", minimum=1)
    next_charge_at = _integer(snapshot, "next_charge_at", minimum=1)
    quota_reset_at = _integer(snapshot, "quota_reset_at", minimum=0)
    created_at = _integer(snapshot, "created_at", minimum=1) if snapshot.get("created_at") else started_at
    updated_at = _integer(snapshot, "updated_at", minimum=1) if snapshot.get("updated_at") else int(time.time())
    if period_end <= period_start or next_charge_at <= 0:
        raise ValueError("invalid_subscription_period")
    allowances = (
        _integer(snapshot, "allowance_tokens", minimum=1),
        _integer(snapshot, "allowance_messages", minimum=1),
        _integer(snapshot, "allowance_processing", minimum=1),
    )
    expected_allowances = (
        (MAX_ALLOWANCE_TOKENS, MAX_ALLOWANCE_MESSAGES, MAX_ALLOWANCE_PROCESSING)
        if is_max else
        (PREMIUM_ALLOWANCE_TOKENS, PREMIUM_ALLOWANCE_MESSAGES, PREMIUM_ALLOWANCE_PROCESSING)
    )
    if allowances != expected_allowances:
        raise ValueError("invalid_subscription_allowance")
    carry = (
        _integer(snapshot, "carry_tokens"),
        _integer(snapshot, "carry_messages"),
        _integer(snapshot, "carry_processing"),
    )
    last_charge_reference = str(snapshot.get("last_charge_reference") or "")[:160]
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError("UMN Bank database is not initialized.")
    connection = sqlite3.connect(str(path), timeout=8)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("BEGIN IMMEDIATE")
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='subscriptions'"
        ).fetchone()
        if not exists:
            raise RuntimeError("UMN Bank subscriptions table is not initialized.")
        previous = connection.execute(
            "SELECT * FROM subscriptions WHERE subscription_id=?", (subscription_id,)
        ).fetchone()
        if previous and str(previous["owner"]) != owner:
            raise PermissionError("subscription_owner_mismatch")
        if previous:
            old_period_start = int(previous["period_start"] or 0)
            old_quota_reset = int(previous["quota_reset_at"] or 0)
            if period_start < old_period_start or quota_reset_at < old_quota_reset:
                raise ValueError("stale_subscription_snapshot")
            rolled = period_start > old_period_start or quota_reset_at > old_quota_reset
            if rolled:
                carry = (
                    max(0, int(previous["allowance_tokens"]) + int(previous["carry_tokens"]) - int(previous["used_tokens"])),
                    max(0, int(previous["allowance_messages"]) + int(previous["carry_messages"]) - int(previous["used_messages"])),
                    max(0, int(previous["allowance_processing"]) + int(previous["carry_processing"]) - int(previous["used_processing"])),
                )
                connection.execute(
                    """UPDATE subscriptions SET owner=?,plan=?,card_id=?,status=?,amount_minor=?,
                       started_at=?,period_start=?,period_end=?,next_charge_at=?,carry_tokens=?,
                       carry_messages=?,carry_processing=?,allowance_tokens=?,allowance_messages=?,
                       allowance_processing=?,used_tokens=0,used_messages=0,used_processing=0,
                       last_charge_reference=?,quota_reset_at=?,updated_at=?
                       WHERE subscription_id=?""",
                    (owner, plan, card_id, status, amount_minor, started_at, period_start, period_end,
                     next_charge_at, *carry, *allowances, last_charge_reference, quota_reset_at,
                     updated_at, subscription_id),
                )
            else:
                connection.execute(
                    """UPDATE subscriptions SET owner=?,plan=?,card_id=?,status=?,amount_minor=?,
                       started_at=?,period_start=?,period_end=?,next_charge_at=?,allowance_tokens=?,
                       allowance_messages=?,allowance_processing=?,last_charge_reference=?,
                       quota_reset_at=?,updated_at=? WHERE subscription_id=?""",
                    (owner, plan, card_id, status, amount_minor, started_at, period_start, period_end,
                     next_charge_at, *allowances, last_charge_reference, quota_reset_at,
                     updated_at, subscription_id),
                )
        else:
            connection.execute(
                """INSERT INTO subscriptions(
                   subscription_id,owner,plan,card_id,status,amount_minor,started_at,period_start,
                   period_end,next_charge_at,carry_tokens,carry_messages,carry_processing,
                   allowance_tokens,allowance_messages,allowance_processing,used_tokens,used_messages,
                   used_processing,last_charge_reference,billing_json,quota_reset_at,created_at,updated_at
                   ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (subscription_id, owner, plan, card_id, status, amount_minor, started_at, period_start,
                 period_end, next_charge_at, *carry, *allowances, 0, 0, 0, last_charge_reference,
                 "{}", quota_reset_at, created_at, updated_at),
            )
        row = connection.execute(
            """SELECT subscription_id,owner,plan,status,period_start,period_end,
               allowance_tokens,allowance_messages,allowance_processing,carry_tokens,
               carry_messages,carry_processing,used_tokens,used_messages,used_processing
               FROM subscriptions WHERE subscription_id=?""",
            (subscription_id,),
        ).fetchone()
        connection.commit()
        return dict(row)
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def revoke_subscription(db_path, owner, subscription_id):
    """Revoke an entitlement centrally while preserving its usage history."""
    owner = str(owner or "").strip()
    subscription_id = str(subscription_id or "").strip()
    if not owner or not SUBSCRIPTION_ID_PATTERN.fullmatch(subscription_id):
        raise ValueError("invalid_subscription_identity")
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError("UMN Bank database is not initialized.")
    connection = sqlite3.connect(str(path), timeout=8)
    try:
        cursor = connection.execute(
            """UPDATE subscriptions SET status='CANCELLED',cancel_requested_at=?,
               updated_at=? WHERE subscription_id=? AND owner=?""",
            (int(time.time()), int(time.time()), subscription_id, owner),
        )
        connection.commit()
        return cursor.rowcount == 1
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
