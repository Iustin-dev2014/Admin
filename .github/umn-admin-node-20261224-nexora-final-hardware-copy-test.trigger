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
- Replace legacy runtime cache names with the stable cache-product-2026 format. Restore/save llama.cpp+Qwen3 as cache-ai-llamacpp-qwen3-2027, Gemma as cache-ai-gemma-2027, MTX 3060 as cache-mtx3060-models-2027, NEXORA Python as cache-nexora-python-2027, NEXORA BuildKit mounts as cache-nexora-buildkit-2027, NEXORA APT as cache-nexora-apt-2027, and Admin pip as cache-admin-python-2027. Persist mutable AI memory on the permanent cache-ai-memory-2027 Git branch; never use run IDs in its storage name. Do not restore legacy dated cache keys.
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


PERMANENT CACHE POLICY — 2027:
- Every reusable runner/service cache uses exactly cache-(product-or-service)-2027. No dates, months, days, OS/architecture suffixes, hashes, run IDs, attempt IDs or version suffixes in the new key.
- New immutable Actions cache keys: cache-nexora-apt-2027, cache-admin-python-2027, cache-ai-llamacpp-qwen3-2027, cache-ai-gemma-2027, cache-ai-memory-2027, cache-mtx3060-models-2027, cache-nexora-python-2027, cache-nexora-buildkit-2027. BuildKit GHA scope: cache-nexora-image-2027.
- AI memory is persisted on branch cache-ai-memory-2027 with archive cache-ai-memory-2027.tar.zst. Migrate the latest snapshot from legacy branch/cache key cache-ai-memory-2026 before marking migration complete. Preserve both branches and all old cache entries.
- First restore uses matching 2026 keys and older permanent dated prefixes only as read-only migration fallbacks. All writes go exclusively to 2027 keys. Never delete or purge legacy cache entries.
- MTX 3060 restores the 12 GiB model/engine cache from cache-mtx3060-models-2026 and older verified snapshots, validates both SHA-256 manifests, and saves to cache-mtx3060-models-2027 only after full verification.
- llama.cpp/Qwen3 may restore cache-ai-llamacpp-qwen3-2026 as a build continuation, but cache-ai-llamacpp-qwen3-2027 is saved only after compilation, ldd, llama-server --version, Qwen3 health and inference checks all succeed. The save step must not use always(); cancelled or failed builds must never be saved.
- Gemma is saved only after its model SHA-256 and live inference probe succeed. MTX 3060 is saved only after model and engine SHA-256 verification.
- No workflow may automatically cancel another workflow. Admin Node waits for earlier Admin Node runs to finish; NEXORA CI uses non-cancelling unique run concurrency.
- Never delete, purge, prune or clear persistent cache directories or GitHub Actions cache entries. Never delete existing llama.cpp source/build files, Qwen/Gemma models, MTX 3060 weights or engine files, or partial model downloads. Replace a model only after the replacement passes its pinned SHA-256 check.
- The UMN Cloud per-file/folder vault object cache remains content-addressed and isolated per account/path. Its object identifiers are not runner/service build-cache keys; preserve the IDs, all historical objects and metadata, and never collapse or delete those user-data snapshots.
- Run scripts/test_umn_admin_workflow_shell.py, server/tests/test_umn_vgpu.py, server/tests/test_umn_nexora_spawner.py, bash -n for .github/scripts/umn-ai-memory-cache.sh and vgpu-driver/prepare-vgpu-generative-models.sh, plus the complete Admin Node regression suite.
- Confirm every new 2027 key restores or saves successfully, llama.cpp reuses a complete binary or finishes compiling before saving, MTX 3060 files pass SHA-256, and no workflow cancellation or cache deletion occurs.
