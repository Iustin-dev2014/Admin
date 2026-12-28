Deploy only the latest main revision's UMN Cloud and Nextcloud fixes:
- Deploy the transactional WebDAV DELETE-to-Vault-trash fix. A successful move to trash must return HTTP 204 even if cache-index cleanup, audit logging, or background Vault sync has a transient error. Failed physical moves must roll back their trash metadata and return a controlled 503.
- Deploy the read-only Nextcloud cache-progress endpoint. It must not initialize user filesystems during polling and must return structured HTTP 200 JSON with a failed progress job when the optional cache bridge is unavailable, never HTTP 500/503 for progress-only failures.
- Deploy UMN Shared Identity app version 1.1.4 and the updated cache-progress JavaScript.
- Preserve all existing Cloud files, trash entries, cache snapshots, model caches, databases, mailboxes, accounts, workspaces, services and all unrelated settings. Do not clear or reset any cache namespace.
- Run the live Nextcloud browser-session upload, cache-progress polling and WebDAV DELETE smoke checks. Verify upload progress, then delete the probe file and confirm DELETE returns 204 and does not create a new cache key.
- Report success only after the Admin Node workflow and live smoke checks complete successfully.

FINAL FOLLOW-UP:
- Deploy commit 9e67d123c74fee7cb75a29fee090f86b8e4a42d7 and all later main commits.
- WebDAV DELETE must move the file into .trash first, commit restore metadata second, and move it back if metadata commit fails. Cache-index cleanup, audit logging and Vault queueing remain best-effort after a successful delete.
- Verify cache-progress endpoint returns HTTP 200 with a structured job and no HTTP 500/503 on cache-bridge errors.
- Live smoke must prove browser-session upload, successful cache progress, WebDAV DELETE HTTP 204, and unchanged cache job ID after deletion.
- The previous run has already saved the fresh llama.cpp/Qwen3 and Gemma caches successfully. Reuse those exact fresh cache keys; do not rebuild or clear them.


UPLOAD ACCESS-CONTROL AND 28% PROGRESS FIX:
- Deploy commits 97bb1802ae317ee83739a8438b36398ccab0af9a, c241af3d5cb759b5056f4f6edd9be3959c9d7ef3, f73a783adc480d3a38c29396266a5323316f4ef9 and 4a76d517511e7b4b7a10aa12c7ba8eafc8b57669.
- Disable Nextcloud files_accesscontrol because UMN Cloud has no configured MIME/path upload-deny policy; verify it is absent from enabled apps.
- Deploy UMN Auth app version 1.1.5 to bust cached JavaScript.
- The upload progress UI must show a terminal error with the actual HTTP status for failed PUT/MOVE requests; never remain frozen at 28%.
- Run the live Nextcloud external-storage smoke test, including 4 MiB PUT/GET integrity, MKCOL, MOVE, DELETE cleanup, and cache-progress endpoint verification.
- Keep the existing permanent llama.cpp and model caches unchanged.


DIAGNOSTIC RESTART:
- Previous deployment run 52278822648 marked "Install and start Nextcloud with the shared UMN identity database and UMN WebDAV files" as failed. Cancel that run cleanly, preserve the newly saved permanent AI caches, and expose its job logs for diagnosis.
- Re-run Admin Node from this exact main revision after cancellation. Do not clear any cache namespace again.
