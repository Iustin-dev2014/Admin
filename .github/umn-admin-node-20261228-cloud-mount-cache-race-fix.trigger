Deploy the verified UMN Cloud root-mount login bootstrap and race-free cache snapshot handoff.

1. Register a late UserLoggedInEvent listener after files_external stores password::logincredentials.
2. Replace getLastLogin-based first-login detection with a persistent per-user bootstrap-complete marker; retry without failing valid logins when WebDAV is temporarily unavailable.
3. Refresh the active verified account scope from the shared UMN Identity SQLite database for every live snapshot; skip stale requests for deleted/disposable accounts.
4. Serialize live cache snapshots behind the shared Admin-Vault flock and increase the quiet window beyond the Vault debounce.
5. Treat a path removed during a concurrent mutation as a stale path, not a fatal whole-account cache failure.
6. Run UMN Cloud CI, PHP/Node syntax checks, cache tests, Nextcloud authenticated login and WebDAV mutation smoke tests.
7. Preserve mount ID 26, all Cloud user files, Admin-Vault history, account identities and every unrelated service.
