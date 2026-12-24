Deploy and validate the latest Admin main fixes:
1. Keep MTX 3060 on the prebuilt stable-diffusion runtime only; no source checkout, C++ compilation, CXX object build, or build-sd-engine invocation. Install and register the companion shared libraries, validate sd-cli before starting the four parallel model transfers, and preserve verified model weights when repairing only the engine cache.
2. Start Nextcloud independently of NEXORA and Mail failures; verify its shared UMN identity SQLite database from PHP, then run passkey/WebAuthn and browser login diagnostics.
3. Run the NEXORA public HTTPS health check independently so a failed NEXORA startup is reported, not silently skipped.
4. Provision and verify both Admin mailbox and Bulwark Admin Console credentials after Mail starts.
5. Always run the full Admin/Cloud/NEXORA regression suites after independent service startup, capture complete test output, and upload the regression log.
6. Preserve all existing Cloud, Mail, Nextcloud, and NEXORA user data.
Latest follow-up: the Admin Mail regression test now loads the workflow fixture explicitly; install the prebuilt engine's minimal libgomp runtime dependency. Run the full Admin/Cloud/NEXORA CI again against the final main commit.
Final follow-up: repair the immutable-cache jq filter, pass UMN_GH_APP_ID into the Mail credential smoke, preserve Admin API write access to SQLite WAL/SHM sidecars created by Nextcloud (umask 0002 + runner ACL), run live WebAuthn challenge/finish-guard probes, and use the updated vGPU cache and regression tests.