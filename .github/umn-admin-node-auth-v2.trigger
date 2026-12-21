Restore normal 340-minute UMN Admin service window after successful full-step audit; keep Minecraft Hosting untouched.
Implement branded Nextcloud root, full write/share permissions, Premium/MAX entitlement normalization, and live per-object cache progress. Keep Minecraft Hosting untouched.
Deploy Nextcloud root mount with verified read/write/public-share permissions, branded login, share.cloud public links, live cache progress in Nextcloud and UMN Cloud, WebDAV quota propagation, and case-insensitive Premium/MAX entitlements. Keep Minecraft Hosting untouched.
Run Nextcloud OCC upgrade before all app-specific setup; verify root external storage, full sharing/write permissions, branded login, share.cloud public download, and in-Nextcloud cache progress.

Deploy the final Cloud performance and reliability fixes: background Admin-Vault sync, live upload throughput, Nextcloud native password recovery with synced UMN mailboxes, real cache progress and per-key logs in the always-on Admin service. Verify every critical step and keep Minecraft Hosting untouched.

Repair Nextcloud appdata: create and verify the writable appdata_<instanceid>/theming/global/images directory before applying the UMN logo. Then re-run the full Admin workflow and verify every critical step. Minecraft Hosting remains untouched.

Fix Nextcloud DAV 413: Nginx Admin/legacy Cloud ingress now accepts 64 MiB request bodies and streams uploads without request buffering; verify legacy.cloud HTTPS SNI. Re-run the full Admin workflow and complete the Nextcloud authentication smoke test. Keep Minecraft Hosting untouched.
Restart Admin using the exact restored application snapshot c5ba078d3fb04c724b0a986c28e5b52f971d3fec. No application-file changes. Preserve persistent data. Admin only; do not touch Minecraft Hosting. 2026-12-18T13:30Z
