Deploy the validated latest main revision to the UMN Admin Node.

This run includes the protected/read-only manual STOP correction and runtime import fix. The Admin control plane must continue starting even if the optional local llama.cpp build reports a fallback failure. Tailscale, private DNS, DASHBIRD API, HTTPS ingress, and full online recovery must still execute. The final regression stage installs its @actions/cache test dependency before running Node tests.

Verify:
- DASHBIRD health and private dashboard return healthy responses.
- All systemd services, Docker containers and website hostnames remain visible.
- Every active row marked protected OR read-only offers MANUAL ONLY STOP with the full mega-warning.
- A protected stop requires exact confirmation and queues Admin Node recovery before the stop command.
- FULL STOP, STOP SERVICES and multi-select never stop protected/read-only entries.
- No inventory records are hidden, deleted, renamed, or filtered.