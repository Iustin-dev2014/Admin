Deploy the verified DASHBIRD Critical Control and Personal Runner repository-management release to the UMN Admin Node.

Includes:
- View Logs module loading without a top-level server package dependency.
- Multi-repository Personal Runner discovery/configuration, repository identity/workflow installation, repository-aware dispatch/stop/log retrieval, and one-use encrypted Tailscale key publication using the approved tag:umn-instance.
- Full Stop Continue Anyway behavior with an existing recovery snapshot.
- Full Start non-blocking runner/Minecraft workflow dispatch, stale snapshot pruning, and live-state site-gate reconciliation.
- Admin virtual host protected from all 503/444 lockdown paths and included in the site inventory.
- Recovered site maintenance modes cleared when systemd/Docker backends are live, regardless of optional GitHub health-test outcomes.
- Nextcloud identity/WebDAV smoke failures recorded as warnings when the service and public HTTP health checks remain healthy.

Run the complete Admin Node deployment and post-start diagnostics. Keep DASHBIRD Admin, Nginx, Tailscale, private DNS, and the recovery control plane protected.
