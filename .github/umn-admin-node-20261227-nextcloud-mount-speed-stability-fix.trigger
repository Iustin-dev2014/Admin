Deploy the latest tested main revision for the urgent UMN Cloud / Nextcloud availability and performance correction.

Critical fixes in this revision:
1. Nextcloud's UMN UserBackend.checkPassword must ONLY verify the shared UMN password and return the canonical UID. It must not initialize or query the filesystem before Nextcloud saves password::logincredentials for the root external DAV mount.
2. Run initializeFirstLogin only from the authenticated CacheProgressController request, after Nextcloud has established the login session. If the mount is temporarily unavailable, log a warning and defer; never reject a valid UMN password. Keep first-login state pending until bootstrap succeeds.
3. WebDAV PROPFIND must calculate encrypted file plaintext size from the file header/stat only; never read and AES-GCM-decrypt the entire file just to report getcontentlength.
4. Debounce Admin-Vault sync by 2 seconds so rapid uploads are committed together after the network transfer, without competing with each upload.
5. Debounce GitHub Actions cache snapshots by 1.5 seconds and coalesce additional mutations during an active account snapshot into at most one follow-up per user. Do not start a full account scan for every individual PUT.
6. Keep local encrypted file payloads resident for WebDAV; do not lazy-delete or hide local payloads.
7. Preserve the existing UMN Cloud root external mount, mount ID, all user data, account identities, Admin-Vault branch and cache metadata. Do not recreate or delete the root mount; reconcile its existing configuration to the current Admin Tailscale listener.
8. Run the authenticated Nextcloud smoke test with both email and username login, Files app root, WebDAV MKCOL/PUT/MOVE/GET, public share, and exact content verification. Confirm there is no "Storage with mount id 26 is not available" or "No login credentials saved" error.
9. Verify a representative 4 MiB WebDAV upload and record upload/PROPFIND/GET timings. Confirm listing no longer reads/decrypts every file payload.
10. Run UMN Cloud CI and final Admin regression tests. Keep all Admin control-plane services available and do not stop, hide or delete any service, container, website or user file.

Deploy the corrected UMN Nextcloud post-login storage listener. Keep Activity enabled during first-login initialization, verify password::logincredentials is saved before resolving the root WebDAV mount, set external_storage.auth_availability_delay to 60 seconds, and run the authenticated Nextcloud smoke test with both email and username login plus MKCOL, PUT, MOVE, GET, public share, file DELETE and folder DELETE. Preserve root mount ID 26, all user data and all services; do not recreate or delete the root mount.

URGENT FOLLOW-UP — deploy the latest tested main revision for the remaining UMN Cloud defects:
11. Complete the Nextcloud first-login sequence after password::logincredentials is stored: setupForUser, getUserFolder, copySkeleton, dispatch the standard first-login events, update last-login timestamp, then set filesystem_bootstrap_complete. Do not initialize the filesystem inside checkPassword.
12. Verify the authenticated Files landing page returns HTTP 200; investigate the exact "The root directory of the user's files is missing" exception if it does not.
13. Verify authenticated GET /index.php/apps/umn_auth/cache-progress/latest returns HTTP 200 with a JSON job payload after login and after a browser-session upload.
14. WebDAV DELETE must move the object into encrypted Vault trash, remove its old cache-index entry, queue Vault sync, and MUST NOT enqueue a GitHub cache snapshot or trigger the upload/cache-progress panel.
15. Confirm the progress JavaScript only monitors PUT, MKCOL, MOVE and COPY; DELETE must not be treated as an upload.
16. Preserve external root mount ID 26, its existing configuration, all accounts, all encrypted payloads, and Admin-Vault history. Do not recreate the mount or delete user data.
17. Deploy Nextcloud app version 1.1.2 and verify its updated cache-progress JavaScript is served.
