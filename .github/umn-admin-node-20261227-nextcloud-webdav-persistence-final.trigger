Deploy the latest main revision, including the Nextcloud progress and durable persistence fixes plus the critical WebDAV lazy-stage correction.

Critical:
- scripts/umn-cloud-cache-stage.py MUST NOT delete or remove local encrypted user file payloads.
- Keep every restored encrypted file available in runtime/umn-cloud-data/users so Nextcloud's WebDAV PROPFIND and GET can serve files after every Admin restart.
- Clear stale Git skip-worktree bits for indexed file paths; mark loaded=true only when the file is actually present.
- The previous lazy-stage behavior deleted file payloads while retaining folder markers and metadata, making the WebDAV layer return 404 for files. This is now disabled.
- Do not delete user files, directories, Vault blobs, cache entries, or account records.
- Run the full UMN Cloud CI and final Admin regression tests.
- During Nextcloud setup, verify files_external:config uses <mount_id> <key> <value> without "set".
- Confirm the Nextcloud cache-progress controller calls the Admin API through UMN_ADMIN_TAILSCALE_IP:8787 and the container receives that environment variable.
- Run the authenticated Nextcloud WebDAV smoke test: MKCOL, PUT, MOVE, GET and verify exact content against the canonical UMN Cloud storage.
- Flush the Vault sync and confirm Admin-Vault/cloud-files contains the restored data; retain all files locally for WebDAV.
- Leave DASHBIRD/Admin control-plane healthy. Do not filter or hide inventory entries.