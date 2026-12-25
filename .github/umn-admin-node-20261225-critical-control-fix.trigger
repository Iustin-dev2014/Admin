Requested Admin Node restart after DASHBIRD Critical Control fixes committed on main.

Deploy the latest main branch, including:
- Reuse the existing five-minute Critical Control elevation on page refresh; only request the Admin password after the server-side elevation expires.
- Keep the dedicated Control Panel and its state/cancel endpoints available throughout Full Stop and Stop Services.
- Add cooperative cancellation for bulk and individual service/container lifecycle operations; preserve snapshots and reconcile the Nginx maintenance map on cancellation.
- Queue individual service/container start/stop actions in the background so the page remains responsive.
- Treat successful systemd oneshot units such as phpsessionclean.service as completed when systemd reports Result=success, even when ActiveState returns to inactive.
- Apply the new live inventory filtering, operation-log export and cancellation controls.

Run the complete Admin, Cloud, NEXORA, DASHBIRD and critical-control regression suites. Specifically test five-minute auth persistence across refresh, phpsessionclean oneshot success, cancellation, asynchronous individual actions, Full Stop recovery, and NEXORA/other application host HTTP 503 responses with a valid HTTP response rather than ERR_INVALID_RESPONSE.

Do not delete, purge, expire manually, or replace any GitHub Actions cache. Preserve all model caches, llama.cpp build cache, workspaces, databases, user files and recovery snapshots. Do not remove any user data. Keep Admin API, Nginx, Tailscale, private DNS and the dedicated Control Panel operational even when application services are stopped.
