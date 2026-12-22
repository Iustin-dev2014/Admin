NEXORA SPAWN PROGRESS NOW EXPOSES READY/FAILED FLAGS. Final Pages/auth/JSON regression tests run in the JupyterHub venv where Tornado and JupyterHub are installed; system pytest excludes that module to avoid false dependency failures.

NEXORA Personal Runner SSH probe now derives HOME and XDG_CONFIG_HOME/XDG_CACHE_HOME from the systemd service account, and applies that environment to subprocess.run and streamed subprocess.Popen. Preserve the 2.5 GiB physical host reserve; do not weaken capacity admission.
