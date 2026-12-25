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
- Restore the saved permanent llama.cpp runtime/Qwen3 cache key (ai-runtime-v3) and Gemma cache.
- Confirm the compiled llama-server binary is reused and that CMake/C++ compilation is skipped.
- Never delete or purge any GitHub Actions cache entry during this deployment.

Run the full Admin Node regression and service health checks. Report exact cache restore, compile-skip, NEXORA, Cloud, Mail, Personal Runner, site-mode and Critical Control evidence. Do not claim deployment success until the workflow and live checks finish successfully.