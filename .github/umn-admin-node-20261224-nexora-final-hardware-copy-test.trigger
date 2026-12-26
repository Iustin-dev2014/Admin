Deploy the latest main revision to Admin Node after successful Critical Control, Personal Runner and NEXORA CI verification.

Required checks:
- Apply the 10-minute DASHBIRD Critical Control re-authentication window.
- Apply operator-only site modes: backend health or service restarts must never auto-enable HTTP 503/444; only an explicit operator maintenance/closed selection may gate a site.
- Deploy the Personal Runner 15-second confirmed-offline lifecycle with visible Deleting (8-second display window), Tailnet device removal, Deleted (10-second display window), then removal from the panel.
- Deploy the Personal Runner workflow repository lookup and stale-log clearing fix.
- Deploy the refreshed Setup Wizard checkbox cards and the new per-service account administration endpoints/UI for UMN Cloud, NEXORA and UMN Mail.
- Deploy per-account NEXORA CPU/RAM/workspace limits and ensure the spawner reads them from the same NEXORA identity database.
- Preserve all user data, workspaces, database contents, model caches, and service state unless an explicit operator action says otherwise.

CACHE RESET + ORCHESTRATION — 2027-01:
- Every reusable runner/service cache key and BuildKit scope must use cache-<service>-2027-01.
- Before the first restore, delete all previous reusable runner/service Actions cache entries once. Never restore, read, migrate, copy or fall back to an older key or dated prefix.
- AI memory uses only branch cache-ai-memory-2027-01 and archive cache-ai-memory-2027-01.tar.zst; retire older AI-memory branches without importing their contents.
- Keep per-account Cloud file/folder object snapshots isolated because they are user data, not reusable build caches.
- No restore-keys prefixes. Save each service cache only after its build, runtime and integrity checks succeed.
- Restore the explicit Cancel Previous coordinator: it cancels older Admin Node workflow runs, then waits for their Admin jobs to exit before starting the replacement. Keep cancel-in-progress: false; no other workflow automatically cancels another.

Run the full Admin Node regression and service health checks. Report exact cache restore, compile-skip, NEXORA, Cloud, Mail, Personal Runner, site-mode and Critical Control evidence. Do not claim deployment success until the workflow and live checks finish successfully.

Latest verified changes to deploy:
- DASHBIRD Critical Control CI #239 is green. Deploy the site-mode recovery fix and the Full Stop / Full Start website-policy dialogs.
- Full Stop must apply exactly the selected 503, 444 or SKIP policy to every managed website except admin.umn.internal.
- Full Start must apply exactly the selected START ALL SITES ONLINE or SKIP policy to every managed website except admin.umn.internal, without allowing individual application health failures to veto the explicit ONLINE override.
- UMN Mail installation diagnostics must be retained as the umn-mail-install-diagnostics artifact whenever installation fails. Preserve the full install log so the exact failing command and response are available.
- Deploy the Personal Runner repository token permission validation and detailed GitHub API write errors. A workflow write is successful only after GitHub returns 200/201 and the saved file can be read back.
- Use only fresh 2027-01 reusable cache keys: cache-ai-llamacpp-qwen3-2027-01, cache-ai-gemma-2027-01, cache-mtx3060-models-2027-01, cache-nexora-python-2027-01, cache-nexora-buildkit-2027-01, cache-nexora-apt-2027-01 and cache-admin-python-2027-01. AI memory uses only branch cache-ai-memory-2027-01. No old cache namespace is read or migrated.
- Verify the live Admin Node result, Mail installation step and artifact, site-mode map update, and repository wizard permission behavior before reporting success.

Final deployment revision: edfe0df97cf6e359c777d7b293bdeebc4ad96057 (plus the preceding Mail/site-mode fix d23b0049d76617e4256229928d39281a7dc8e6c3).
- Apply the Mail site-mode decoupling: Nginx public site gates come only from explicit site_modes, never from offline service targets.
- Verify Bulwark Full according to the persisted operator mode: HTTP 200 for online, the intended HTTP 503 for maintenance, or an intentionally empty HTTPS response for Nginx 444. Local Bulwark readiness and Stalwart JMAP/TLS checks remain mandatory.
- Apply the Personal Runner GitHub App granted-permission check, detailed GitHub API errors, and post-write GET/read-back verification.
- DASHBIRD Critical Control CI #241, #242 and Personal Runner Admin CI #59 must remain green.
- Verify the v3 llama.cpp runtime cache is restored and the compiled llama-server is reused; CMake/C++ must be skipped when the cached binary exists.
- Do not alter user data, model files, Cloud objects, workspaces or service databases during the cache namespace reset.

URGENT llama.cpp cached-runtime repair (commit 693952ddb9b3ad5010bb85384de6702ceb025de0):
- Install the concrete libopenblas-dev provider package on cache hits, not the virtual libopenblas0 package name.
- Run ldconfig and require ldconfig -p to show libopenblas.so.0 before launching llama-server.
- Keep the cached llama-server binary; do not rebuild CMake/C++ and do not purge any cache.
- Verify ldd has no "not found" entries and llama-server --version succeeds before starting Qwen3/Gemma services.
- Preserve the systemd-run LD_LIBRARY_PATH propagation and verify Qwen3 health.




DECEMBER 26 FOLLOW-UP — Nextcloud progress and MTX 3060 startup:
- Deploy the Nextcloud cache-progress controller using OCP Http Client IClientService; it must not directly depend on PHP curl_* functions inside the Nextcloud container.
- Keep the progress endpoint authenticated, no-store, bounded to 7 seconds, and return a structured 503 plus a server-side Nextcloud log entry for upstream or controller errors instead of an uncaught HTTP 500.
- Deploy the NEXORA startup retry for transient Tailscale SSH docker inspect timeouts: a single timeout is inconclusive, retry within the existing 150-second JupyterLab startup window, preserve the container, and continue the actual TCP/HTTP readiness checks.
- Do not change MTX 2080 selection or runtime behavior.
- CI evidence before deployment: UMN Cloud CI #731 SUCCESS; UMN NEXORA CI #1222 SUCCESS; NEXORA Runner and Accelerator Regression #5 SUCCESS.
- Preserve all Cloud files, Vault snapshots, NEXORA workspaces, model caches, mailboxes and existing service accounts.
