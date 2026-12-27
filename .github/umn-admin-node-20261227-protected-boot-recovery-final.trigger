Deploy the newest validated main commit, including the corrected boot recovery policy.

Critical requirements:
- Do not automatically start any protected/read-only systemd service or Docker container during this workflow. The manual-only mega-warning rule applies to boot recovery too.
- Auto-start only non-protected, manageable services/containers. Keep stopped protected/read-only targets in offline_targets and report them as MANUAL ONLY.
- Never clear last_full_stop_snapshot or service_only_snapshot during boot recovery; preserve lifecycle recovery state.
- If Docker is stopped, keep the Control Panel state API available, return systemd/site inventory with container_error, and show an explicit Docker-unavailable row. Do not falsely display "no containers discovered."
- Preserve all hostnames from the current file, Git history, tenant website registry and Admin-Vault. Keep site inventory available even if Nginx is unavailable.
- Restore Admin-Vault identity DB before Nextcloud. Require at least one active verified account; do not start Nextcloud or sync an empty/inactive identity DB as healthy.
- Protected/read-only START and STOP remain individual manual actions only, one target at a time, with exact mega-warning confirmation. FULL START, START SERVICES, FULL STOP, STOP SERVICES and multi-select must never operate on protected/read-only targets.
- Do not delete, hide, rename, or truncate inventory entries. Report exact live service/container/site counts and the list of protected targets intentionally left for manual action.