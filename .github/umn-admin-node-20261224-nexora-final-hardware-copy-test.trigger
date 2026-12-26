Deploy the latest main revision to Admin Node after successful Critical Control, Personal Runner and NEXORA CI verification.

Required checks:
- Apply the 10-minute DASHBIRD Critical Control re-authentication window.
- Apply operator-only site modes: backend health or service restarts must never auto-enable HTTP 503/444; only an explicit operator maintenance/closed selection may gate a site.
- Deploy the Personal Runner 15-second confirmed-offline lifecycle with visible Deleting (8-second display window), Tailnet device removal, Deleted (10-second display window), then removal from the panel.
- Deploy the Personal Runner workflow repository lookup and stale-log clearing fix.
- Deploy the refreshed Setup Wizard checkbox cards and the new per-service account administration endpoints/UI for UMN Cloud, NEXORA and UMN Mail.
- Deploy per-account NEXORA CPU/RAM/workspace limits and ensure the spawner reads them from the same NEXORA identity database.
- Preserve all user data, workspaces, database contents, model caches, and service state unless an explicit operator action says otherwise.

AI cache requirements:
- Restore the stable cache-ai-llamacpp-qwen3-2026 and cache-ai-gemma-2026 entries.
- Confirm the compiled llama-server binary is reused and that CMake/C++ compilation is skipped.
- Never delete or purge any GitHub Actions cache entry during this deployment.

Run the full Admin Node regression and service health checks. Report exact cache restore, compile-skip, NEXORA, Cloud, Mail, Personal Runner, site-mode and Critical Control evidence. Do not claim deployment success until the workflow and live checks finish successfully.

Latest verified changes to deploy:
- DASHBIRD Critical Control CI #239 is green. Deploy the site-mode recovery fix and the Full Stop / Full Start website-policy dialogs.
- Full Stop must apply exactly the selected 503, 444 or SKIP policy to every managed website except admin.umn.internal.
- Full Start must apply exactly the selected START ALL SITES ONLINE or SKIP policy to every managed website except admin.umn.internal, without allowing individual application health failures to veto the explicit ONLINE override.
- UMN Mail installation diagnostics must be retained as the umn-mail-install-diagnostics artifact whenever installation fails. Preserve the full install log so the exact failing command and response are available.
- Deploy the Personal Runner repository token permission validation and detailed GitHub API write errors. A workflow write is successful only after GitHub returns 200/201 and the saved file can be read back.
- Replace legacy runtime cache names with the stable cache-product-2026 format. Restore/save llama.cpp+Qwen3 as cache-ai-llamacpp-qwen3-2026, Gemma as cache-ai-gemma-2026, MTX 3060 as cache-mtx3060-models-2026, NEXORA Python as cache-nexora-python-2026, NEXORA BuildKit mounts as cache-nexora-buildkit-2026, NEXORA APT as cache-nexora-apt-2026, and Admin pip as cache-admin-python-2026. Persist mutable AI memory on the permanent cache-ai-memory-2026 Git branch; never use run IDs in its storage name. Do not restore legacy dated cache keys.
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


PERMANENT CACHE POLICY (main revision after 2026-12-25):
- Every reusable runner/service cache key must have exactly the format cache-(product-or-service)-2026, with no day, month, date, runner OS/architecture, hash, version suffix, run ID or attempt ID.
- Use only these stable keys: cache-nexora-apt-2026, cache-admin-python-2026, cache-ai-llamacpp-qwen3-2026, cache-ai-gemma-2026, cache-mtx3060-models-2026, cache-nexora-python-2026, cache-nexora-buildkit-2026. The BuildKit GHA scope is cache-nexora-image-2026.
- AI memory is updated through the permanent cache-ai-memory-2026 Git branch and cache-ai-memory-2026.tar.zst; preserve branch history and restore/save at both checkpoint boundaries.
- Never delete, purge, prune or clear persistent cache directories or GitHub Actions cache entries. Never delete existing llama.cpp source/build files, Qwen/Gemma models, MTX 3060 model weights, engine files, or partial model downloads. Replace a model file only after its replacement passes the pinned SHA-256 check.
- On GPU build fallback, use the separate .umn-llama.cpp/build-cpu-fallback directory; do not erase the existing build cache.
- Old dated Actions cache keys are no longer restored. Leave them untouched; do not delete them.
- GitHub Actions cache entries are immutable. A save conflict for an already existing stable key is expected; the restored cache must remain in use. Mutable AI memory updates must go to the dedicated Git branch.
- The UMN Cloud per-file/folder vault cache remains content-addressed and versioned because it is persistent user data with per-account/path isolation, not a runner build cache. Preserve all historical Cloud objects and metadata; do not collapse these keys or delete them.
- Run scripts/test_umn_admin_workflow_shell.py, server/tests/test_umn_vgpu.py, server/tests/test_umn_nexora_spawner.py, bash -n for .github/scripts/umn-ai-memory-cache.sh and vgpu-driver/prepare-vgpu-generative-models.sh, plus the complete Admin Node regression suite.
- Confirm each new stable key is restored or saved, llama.cpp reuses the cached binary without CMake/C++ compilation, MTX 3060 files pass SHA-256, and no cache deletion command runs.


FINAL CACHE MIGRATION CORRECTION:
- Use the stable cache-product-2026 names as the only new write keys.
- On the first run only, each stable Actions cache key may restore its matching old dated key through restore-keys, then save the restored payload under the new stable key. Never delete the old cache entry. Once the stable key exists, it wins and the old restore prefix is not used.
- AI memory must be migrated before the permanent cache-ai-memory-2026 branch is created: check whether the branch exists; only if it does not, restore the latest legacy AI-memory snapshot using the old final/checkpoint restore prefixes, then seed the permanent branch. Every later run restores only from the branch. Do not seed an empty branch before this migration.
- MTX 3060 migration must restore the old 12 GiB model/engine cache to the new cache-mtx3060-models-2026 key without redownloading if checksums are valid.
- Migrate the old NEXORA BuildKit GHA scope as read-only fallback while writing to cache-nexora-image-2026.
- Verify that the Admin workflow YAML contains exactly one workflow document and parses successfully. Run the Admin cache policy regression script and the NEXORA CI cache policy step before reporting success.
- Preserve all old cache entries; no deletion, purge or cleanup command is permitted for persistent cache paths.


AI MEMORY MIGRATION SAFETY:
- The cache-ai-memory-2026 branch may already exist from an interrupted deployment. Do not treat branch existence alone as proof that legacy memory was migrated.
- The branch is considered migrated only when cache-ai-memory-2026.migrated-v2 exists in that branch.
- If the marker is absent, first restore the branch snapshot, then restore the latest legacy AI-memory cache via the one-time restore-only migration step, then save the merged result to the branch. The save helper must commit cache-ai-memory-2026.migrated-v2 alongside the archive.
- Future runs skip the legacy restore only after the marker is present.
- Verify that the first successful save creates both cache-ai-memory-2026.tar.zst and cache-ai-memory-2026.migrated.


AI MEMORY FINAL SAFETY CHECK:
- The branch previously received a snapshot before legacy cache migration was confirmed. Ignore the older cache-ai-memory-2026.migrated marker.
- Migration is complete only when cache-ai-memory-2026.migrated-v2 exists. Restore the legacy AI-memory cache once more when that marker is absent, then write the v2 marker with the latest archive.


AI MEMORY MARKER RULE:
- The helper may save archives on every checkpoint, but it may write cache-ai-memory-2026.migrated-v2 only when UMN_AI_MEMORY_MIGRATION_CONFIRMED=true was exported by the explicit post-restore confirmation step.
- A branch snapshot created by a run that skipped legacy restore must never be marked as migrated.
