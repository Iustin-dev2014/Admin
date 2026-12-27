#!/usr/bin/env python3
"""Restore authoritative private Admin-Vault state before dependent services start."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import umn_api  # noqa: E402


def main() -> int:
    restored = umn_api.restore_admin_vault_snapshot()
    database = ROOT / "database" / "umn-cloud" / "umn-cloud.sqlite3"
    if not database.is_file():
        raise SystemExit("Admin-Vault did not restore the shared UMN identity database.")
    with sqlite3.connect(f"file:{database.resolve()}?mode=ro", uri=True, timeout=10) as connection:
        integrity = connection.execute("PRAGMA quick_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise SystemExit("Restored UMN identity database failed SQLite integrity validation.")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "accounts" not in tables:
            raise SystemExit("Restored UMN identity database has no accounts table.")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(accounts)")}
        required = {"user_id", "username", "email", "password_salt", "password_hash", "status", "email_verified_at"}
        if not required.issubset(columns):
            raise SystemExit("Restored UMN identity database is missing required account identity fields.")
        count = connection.execute(
            "SELECT COUNT(*) FROM accounts WHERE status='active' AND email_verified_at > 0"
        ).fetchone()[0]
    if count < 1:
        raise SystemExit(
            "Admin-Vault identity snapshot contains no active verified accounts; "
            "refusing to start Nextcloud with an empty user directory."
        )
    print(
        f"[Admin-Vault] Authoritative identity database restored and verified "
        f"({count} active verified accounts; changed={bool(restored)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
