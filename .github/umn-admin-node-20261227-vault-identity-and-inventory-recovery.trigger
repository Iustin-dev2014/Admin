Deploy the latest validated Admin main revision to UMN Admin Node.

Critical recovery:
1. Restore the last verified non-empty UMN identity database from private Admin-Vault. The current snapshot database was found to be an older empty copy; its last verified non-empty database record was recovered from the Vault snapshot history. Preserve all other snapshot records, including current website hostname registry and Emergency Control site modes.
2. Admin-Vault synchronization must refuse to replace a non-empty identity database snapshot with an empty/corrupt local accounts database.
3. Restore all saved UMN hostnames from Admin-Vault before refreshing only the fixed Admin aliases to the current Tailscale IP. Do not overwrite or drop tenant/site hostnames.
4. Before Nextcloud starts, validate SQLite integrity and require the restored shared identity database to contain active verified UMN accounts. Verify Nextcloud PHP reads the same database and the shared UMN authentication backend is enabled.
5. The SQLite writable-audit probe must remain account-independent and roll back its test row.

DASHBIRD inventory and lifecycle:
- Show every valid systemd service, every valid Docker container, every canonical UMN hostname, every live Nginx server_name and every saved site-mode hostname. Do not filter, hide, delete, rename, or silently truncate inventory.
- Keep all protected/read-only services and containers excluded from FULL STOP, STOP SERVICES, FULL START, START SERVICES and multi-select.
- Offer individual MANUAL ONLY · MEGA WARNING · STOP and START actions for every active/inactive protected/read-only service/container, one target per operation, with exact confirmation. Preserve the existing recovery-before-stop rule.

Run all regression suites. Deploy and verify Nextcloud authentication, full Control Panel inventories, and manual protected START/STOP behavior. Do not stop or delete user workloads during verification. Keep the existing Admin control plane online while replacing the previous workflow.