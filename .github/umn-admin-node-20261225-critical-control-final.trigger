Final Admin Node deployment — use the latest main commit containing all DASHBIRD Critical Control changes.

Deploy and verify:
- Five-minute Admin Critical Control elevation persists across refresh; prompt only when server-side elevation expires.
- Individual systemd and Docker start/stop requests run in background; lifecycle jobs expose a real cancel action and stop between safe steps. Cancellation reconciles actual service/container state and the Nginx maintenance map.
- Bulk service, selection, Full Stop and Full Start operations preserve recovery snapshots and keep the Control Panel, Admin API, Nginx, Tailscale and private DNS reachable.
- Successful systemd oneshot units such as phpsessionclean.service are considered complete when systemd reports Result=success and ExecMainStatus=0, even when ActiveState becomes inactive.
- START SERVICES restores the saved application service/container stack. Verify it is disabled during Full Stop while FULL START remains available.
- Verify global live inventory filtering, pause/resume polling, full JSON diagnostics export, expanded host telemetry and expanded systemd dependency/security/resource properties.
- Install the improved Nginx maintenance response: stopped application hosts must return a valid HTTP 503 HTML page with a link to https://admin.umn.internal/control-panel, not an invalid browser response.
- Run the full Admin, Cloud, NEXORA, DASHBIRD and Critical Control regression tests, including the new tests in server/tests/test_umn_critical_control.py. Verify Nginx configuration with nginx -t and confirm the Control Panel remains available during Full Stop.

Cache requirements:
- Restore and reuse the just-saved llama.cpp binary/source/Qwen3 model, Gemma model, MTX 3060 models/engine and NEXORA BuildKit/package caches.
- Confirm llama.cpp cache reuse skips CMake/C++ compilation.
- Do not delete, purge, expire manually, or replace any existing GitHub Actions cache key. Preserve all model files, workspaces, databases, snapshots and user data.
- Keep the Admin Node services online after all regression checks pass.
