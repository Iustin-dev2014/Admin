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


def validate_identity_database(database: Path) -> int:
    """Validate the shared identity schema; an empty accounts table is valid."""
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
            "SELECT COUNT(*) FROM accounts WHERE lower(trim(status))='active' AND COALESCE(CAST(email_verified_at AS INTEGER), 0) > 0"
        ).fetchone()[0]
    return int(count)


def main() -> int:
    restored = umn_api.restore_admin_vault_snapshot()
    database = ROOT / "database" / "umn-cloud" / "umn-cloud.sqlite3"
    count = validate_identity_database(database)
    if count < 1:
        raise SystemExit(
            "Admin-Vault restored no active verified UMN accounts; refusing to start Nextcloud "
            "with an empty identity directory because existing users would appear not to exist."
        )
    state = f"{count} active verified accounts"
    print(
        f"[Admin-Vault] Authoritative identity database restored and schema/integrity verified "
        f"({state}; changed={bool(restored)}). Empty user directories are valid."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
