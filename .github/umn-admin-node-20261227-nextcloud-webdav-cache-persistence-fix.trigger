Deploy the fully tested UMN Cloud / Nextcloud persistence correction from main.

Required changes in this revision:
1. Nextcloud cache-progress PHP controller must call the Admin API at the validated UMN_ADMIN_TAILSCALE_IP:8787 address. The Admin API binds to the Tailscale IPv4; do not use 127.0.0.1 for this request.
2. The umn-nextcloud container must receive UMN_ADMIN_TAILSCALE_IP in its environment.
3. Fix all three Nextcloud files_external:config invocations to the supported syntax:
   php occ files_external:config <mount_id> <key> <value>
   There must be no extra "set" argument.
4. Encrypted upload and WebDAV PUT must use fsync + atomic replace + parent-directory fsync before acknowledging success.
5. The Vault sync worker must receive UMN_CLOUD_DATA_DIR=str(DATA_ROOT), exactly matching the directory used by the upload handler.
6. Keep the progress UI honest: cache status outage must not claim Vault is unavailable; Vault sync runs independently and retries at the next checkpoint.

Do not delete, overwrite, reset, or migrate user data destructively. Preserve the existing shared identity DB, Nextcloud PostgreSQL config, WebDAV files, Admin-Vault branch and cache metadata.

Run the full Nextcloud auth/WebDAV smoke test. It must create a folder, PUT a file, MOVE it, GET and verify its contents, verify the shared storage mapping, and clean up its smoke data. Confirm the corrected progress endpoint is healthy for an authenticated Nextcloud user, and capture Admin-Vault sync logs/status. Run final regression suites and leave all Admin control-plane services healthy.