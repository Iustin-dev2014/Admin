Deploy the verified UMN Cloud / Nextcloud login, WebDAV performance and cache-queue corrections from main.

Verified code changes:
- Nextcloud UserBackend no longer initializes or accesses the user's filesystem inside checkPassword(); the root WebDAV mount is first accessed after Nextcloud has established the login credentials.
- WebDAV PROPFIND reads the plaintext size from the authenticated AES-GCM file header instead of loading and decrypting the entire file just to report its size.
- Cloud cache snapshots debounce and coalesce rapid mutations, including a debounced follow-up after an active snapshot worker finishes.

Required deployment checks:
1. Preserve the existing UMN Cloud root external mount ID/configuration and all user files. Do not delete the root mount or reset the shared identity database.
2. Confirm the authenticated Nextcloud browser login works by both UMN email and username, and the Files app shows no "Storage with mount id" / "Storage is temporarily not available" error.
3. Confirm Nextcloud DAV PROPFIND returns 207 and exercise MKCOL, PUT, MOVE, GET, public-share creation/download, and cleanup against the shared WebDAV storage.
4. Confirm the progress endpoint is account-scoped and cache jobs reach complete/failed rather than hanging indefinitely.
5. Capture WebDAV, Nextcloud, Vault sync and cache-bridge diagnostics. Verify encrypted file payloads remain on disk and survive Admin restart.
6. Run all Cloud, Admin shell, and NEXORA regression suites. Preserve unrelated Admin, NEXORA, AI, Mail, and Minecraft services/configuration.