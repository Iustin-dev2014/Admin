Deploy the validated latest main revision to the UMN Admin Node.

Required behavior:
- A structurally valid shared UMN identity SQLite database with zero active verified accounts is a valid empty state, not a fatal startup error.
- Restore validation must still require the database file, PRAGMA quick_check=ok, accounts table and all required identity columns.
- Nextcloud must start and expose signup/authentication normally with an empty user directory.
- NEXORA onboarding delivery must skip cleanly when there are zero verified accounts; it must not block NEXORA or any other service.
- Preserve the existing safety guard that prevents an empty live database from overwriting the last non-empty Admin-Vault identity snapshot.
- Preserve all existing users, records, services, containers and website inventory. Do not delete, truncate, hide or synthesize records.
- Run the full Admin startup workflow and report actual service health.