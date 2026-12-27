Deploy the latest main revision to the UMN Admin Node.

Critical Nextcloud startup correction:
- An empty but valid UMN identity database is a supported state. Zero accounts and zero active verified accounts must never block Nextcloud or other independent services from starting.
- Restore and validate the authoritative identity database by SQLite integrity, accounts table and required schema only. Do not require any user row.
- The Nextcloud writable-audit probe must use a temporary probe identity only when an existing account is available; with zero accounts it must still complete its filesystem/database write check without inventing or inserting an account.
- Preserve all existing accounts and password hashes. Do not reset or synthesize users.
- Keep the Admin-Vault protection that refuses to overwrite a non-empty identity snapshot with an empty database. This protects real accounts while allowing a legitimately empty initial directory.
- Empty account state is informational, not a service startup failure. Optional welcome-email delivery is skipped when there are no verified accounts.

Deploy the latest tested source, not a stale workflow checkout. Run all standard recovery stages and final health checks. Do not hide, delete, rename, or filter services, containers, websites, or accounts.