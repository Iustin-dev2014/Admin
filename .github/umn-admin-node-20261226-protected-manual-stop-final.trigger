Deploy the latest validated DASHBIRD Critical Control runtime to the UMN Admin Node.

Required release contents:
- Resolve Python imports from both the repository root and the server module directory; ensure package-qualified "server.*" imports work when Admin API starts as a script.
- Every active service/container marked protected OR read-only must expose an individual manual STOP action with the full mega-warning and exact confirmation.
- The backend must resolve unknown read-only targets against the complete live inventory, allow all protected/read-only targets individually, and serialize lifecycle actions so only one component can be stopped at a time.
- Every manually confirmed protected/read-only stop must queue fresh Admin Node recovery before issuing the stop command.
- FULL STOP, STOP SERVICES, and multi-select must continue to exclude all protected/read-only components.
- Preserve the complete inventory: do not hide, delete, rename, or filter services, containers, websites, or other inventory entries.

Run the full Admin, Cloud, NEXORA and DASHBIRD regression suites before final handoff. Deploy this latest main commit, then verify the Control Panel can list all inventory entries and show MANUAL ONLY · MEGA WARNING · STOP for every active protected/read-only service and container. Do not stop or delete any user workload as part of verification.