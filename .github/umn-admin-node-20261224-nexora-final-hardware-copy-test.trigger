Deploy the latest main revision to Admin Node after successful Critical Control, Personal Runner and NEXORA CI verification.

Required checks:
- Apply the 10-minute DASHBIRD Critical Control re-authentication window.
- Apply operator-only site modes: backend health or service restarts must never auto-enable HTTP 503/444; only an explicit operator maintenance/closed selection may gate a site.
- Deploy the Personal Runner 15-second confirmed-offline lifecycle with visible Deleting (8-second display window), Tailnet device removal, Deleted (10-second display window), then removal from the panel.
- Deploy the Personal Runner workflow repository lookup and stale-log clearing fix.
- Deploy the refreshed Setup Wizard checkbox cards and the new per-service account administration endpoints/UI for UMN Cloud, NEXORA and UMN Mail.
- Deploy per-account NEXORA CPU/RAM/workspace limits and ensure the spawner reads them from the same NEXORA identity database.
- Preserve all user data, workspaces, database contents, model caches, and service state unless an explicit operator action says otherwise.

CACHE RESET REQUIREMENTS — 2027-01:
- Every reusable runner/service cache key and BuildKit scope must use cache-<service>-2027-01.
- Delete all prior reusable runner/service Actions cache entries once before the first restore in the new Admin run. Do not retain, restore, read, migrate, copy, or fall back to any previous key or dated prefix.
- Start llama.cpp/Qwen3, Gemma, MTX 3060, NEXORA APT/Python/BuildKit, Admin Python and AI memory from the clean 2027-01 namespace.
- AI memory uses only branch cache-ai-memory-2027-01 and archive cache-ai-memory-2027-01.tar.zst. Retire the prior AI-memory branches; do not import their contents.
- Keep per-account Cloud file/folder object snapshots isolated; they are user data, not reusable runner/service build caches.
- After the one-time reset, all future restores and saves must use only exact 2027-01 keys. No restore-keys prefixes are permitted.
- Verify every cache restore starts as a miss after reset, and every new cache is saved only after its owning build/runtime health checks pass.
- No workflow may automatically cancel another workflow. Admin Node waits for earlier Admin Node runs to finish.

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
- Do not purge any existing caches, and do not alter user data, model files, Cloud objects, workspaces or service databases.

URGENT llama.cpp cached-runtime repair (commit 693952ddb9b3ad5010bb85384de6702ceb025de0):
- Install the concrete libopenblas-dev provider package on cache hits, not the virtual libopenblas0 package name.
- Run ldconfig and require ldconfig -p to show libopenblas.so.0 before launching llama-server.
- Keep the cached llama-server binary; do not rebuild CMake/C++ and do not purge any cache.
- Verify ldd has no "not found" entries and llama-server --version succeeds before starting Qwen3/Gemma services.
- Preserve the systemd-run LD_LIBRARY_PATH propagation and verify Qwen3 health.


PERMANENT CACHE POLICY — 2027-01:
- Every reusable runner/service cache and BuildKit scope uses cache-<service>-2027-01.
- Delete all prior reusable runner/service Actions cache entries once before the first restore. Never restore, read, migrate, copy, or fall back to an older key.
- AI memory uses only branch cache-ai-memory-2027-01 with archive cache-ai-memory-2027-01.tar.zst; prior AI-memory branches are retired without importing their contents.
- Keep per-account Cloud file/folder object snapshots isolated because they are user data, not reusable runner/service build caches.
- All cache restore steps have no restore-keys fallback.
- Save llama.cpp, Gemma and MTX 3060 caches only after their full runtime and integrity checks succeed.
- No workflow may automatically cancel another workflow; Admin Node waits for earlier Admin Node runs.
