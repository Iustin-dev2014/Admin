UMN Cloud deployment restart requested after Cloud API, share-link, TLS and regression-test changes.

Deploy corrected UMN Cloud build from current main.

Deploy the Nextcloud + Filestash frontends, encrypted UMN WebDAV bridge, and password-protected file/folder shares from current main.

Restart with the corrected host-network-safe Nextcloud and Filestash WebDAV wiring; deploy the latest tested Cloud build.

Final restart with all Cloud fixes, Nextcloud config persistence, backward-compatible shares and MAX entitlement matching.

Retry Admin deployment with the corrected Nextcloud Apache listener startup sequence.

Restart Admin after fixing root permissions for the persistent Nextcloud config directory. Preserve Minecraft Hosting data and Tailscale device identity.

Restart Admin after isolating optional Nextcloud and Filestash startup failures from core Admin/DASHBIRD health. Preserve all Minecraft Hosting data and Tailscale identity.

Restart Admin after correcting the UMN Cloud canonical HTTPS health check: root URL must return 308 and /cloud/ must return 200. Preserve all persistent state, Minecraft Hosting data and Tailscale identity.

Restart Admin after correcting UMN Cloud HTTPS health checks to target legacy.cloud.umn.internal (custom Cloud app); cloud.umn.internal remains the separate Nextcloud frontend. Preserve all persistent data and Minecraft Hosting.

Restart Admin with Actions-cache purge protection; preserve all existing cache namespaces and persistent Cloud/Vault data.

Restart Admin after integrating encrypted per-file and full-folder Actions cache snapshots and preserving all cache namespaces during Nuclear Purge.

Restart Admin to deploy the finalized empty-safe UMN Cloud per-object cache index and stale-version cleanup.

Restart Admin after moving Cloud cache seed to startup and retaining the final cache checkpoint.

Restart Admin after normalizing the Cloud cache action data_dir input and workflow bindings.

Restart Admin to deploy and validate lazy UMN Cloud per-file and full-folder cache restoration, live progress, cancellation, SHA-256 verification, and atomic recovery.

Restart Admin after fixing Cloud cache index serialization and hardening the live restore bridge.
Cloud HTTPS SNI health-check fix 9e18862939ee37bf8fd5142aa46afd352cf3404d
Restart Admin after preserving Nextcloud Set-Cookie headers and fixing protected config backup reads. Preserve all persistent state and Minecraft Hosting.
Restart Admin with Nextcloud pinned to 34-apache and compatible user_external installation; preserve persistent Cloud data and Minecraft Hosting.
Restart Admin after fixing protected Nextcloud config restore and ensuring Cloud cache dependency is installed before the always-run final cache checkpoint; preserve persistent Cloud data and Minecraft Hosting.
Restart Admin after creating the protected Nextcloud config directory before restoring the signed config snapshot; preserve persistent Cloud data and Minecraft Hosting.
Restart Admin with Nextcloud 35 code matching the persistent 35.0.4.3 database; avoid unsupported user_external on 35, preserve Cloud data and Minecraft Hosting.
Fix Nextcloud .ncdata marker and Filestash UID 1000 state ownership; preserve existing Cloud data and leave Minecraft Hosting untouched.
Fix Cloud cache verification: verify committed cache records via Actions cache API and defer payload restore/SHA-256 verification to the next run; never restore a cache in the same job that just uploaded it.
Implement exact owner-scoped versioned Cloud cache keys, full folder snapshots, one-save immutable behavior, safe stale-key pruning, 60-second live cache snapshots, lazy metadata-only listing with file_unloaded behavior, fix local Nextcloud upstream proxying, separate persistent Nextcloud data/config from image code, remove certificate datetime deprecations, and disable automatic Minecraft Hosting recovery.
Prevent Nextcloud first-install mode on restored PostgreSQL by validating the restored installed config.php and removing generated NEXTCLOUD_ADMIN_USER/PASSWORD from container startup; preserve existing database and data.
Remove PostgreSQL installer variables from restored Nextcloud container; rely only on the verified restored config.php credentials so Docker entrypoint cannot invoke maintenance:install against the existing database.
2026-12-16T17:15:00+02:00: Fix UMN Cloud proxy tests to mock Session.request and verify isolated upstream sessions; restart Admin and validate Cloud cache, Nextcloud, Filestash, and Mail startup.
2026-12-16T17:27:00+02:00: Fix shared HTTPS ingress bind conflict: Nginx must bind only to the Admin Tailscale IPv4, not 0.0.0.0:443, because runner outbound-proxy owns 127.0.0.2:443. Verify cloud.umn.internal/status.php and all SNI routes on port 443; restart Admin services.
