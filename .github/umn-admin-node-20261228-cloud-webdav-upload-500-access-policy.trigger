Deploy and verify the UMN Cloud WebDAV upload HTTP 500 and Nextcloud access-policy repair.

Required:
1. Deploy current main, including the post-commit WebDAV PUT fix: after the encrypted file has been durably committed, audit logging, Admin-Vault queueing, and GitHub cache snapshot queueing must not turn the successful PUT into HTTP 500.
2. Do not delete, reset, rename, or invalidate any UMN Cloud files, folders, accounts, Vault objects, per-file cache entries, folder cache entries, or existing AI/runtime caches.
3. Enforce and verify in the live Nextcloud instance that files_accesscontrol is disabled. Capture occ app:list --enabled output and the exact Nextcloud startup error if enforcement cannot complete.
4. Verify the root external mount still points to the UMN Cloud WebDAV endpoint with password::logincredentials and remains writable.
5. Run authenticated Nextcloud WebDAV MKCOL, PUT, PROPFIND, GET, and DELETE smoke checks. For PUT, verify HTTP 201/204, decrypt/read back exact content, verify the cache-progress endpoint responds HTTP 200, and ensure the cache job reaches complete or a clear failed state.
6. Capture exact Admin WebDAV, Nextcloud, external-storage, PHP, cache bridge, and Admin-Vault logs for any remaining 403/500. Never label the upload fixed unless the live authenticated upload/readback test passes.
7. Preserve all unrelated services and current persistent caches.