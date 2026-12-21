# DASHBIRD Update Center package format

DASHBIRD updates are uploaded as ZIP files. The archive is validated in memory and is never extracted using bulk extraction.

## Required archive layout

    dashbird-update.zip
    ├── dashbird-update.json
    └── payload/
        ├── server/umn_api.py
        └── server/umn_ai.py

The manifest is JSON:

    {
      "format": "UMN-DASHBIRD-UPDATE",
      "schema_version": 1,
      "version": "2.3.0",
      "title": "AI gateway improvements",
      "summary": "Improves GPU worker routing and diagnostics.",
      "improvements": [
        "Fixes the worker tool-call scheduler event shape.",
        "Adds clearer GPU verification diagnostics."
      ],
      "restart_services": ["admin_api"],
      "files": {
        "server/umn_api.py": {
          "sha256": "SHA256_OF_EXACT_FILE_BYTES",
          "size": 12345
        },
        "server/umn_ai.py": {
          "sha256": "SHA256_OF_EXACT_FILE_BYTES",
          "size": 23456
        }
      }
    }

Versions use semantic syntax such as 2.3.0, v2.3.0, or 2.3.0-beta.1; each version number is unique in the update history. The restart_services list must exactly match the services derived by the server from the listed repository paths. A package cannot request an arbitrary command or service.

## Supported paths and restart policy

- server/*.py: restart only the Admin API process. The API re-executes itself after the response has been sent.
- coredns/Corefile, config/Corefile, config/coredns/Corefile, database/hosts.umn.internal: restart only the umn-coredns container.
- systemd/umn-llama.service: restart umn-llama.service.
- systemd/umn-llama-gemma.service: restart umn-llama-gemma.service.
- systemd/postgresql.service: restart postgresql.service.
- systemd/stalwart.service: restart stalwart.service.
- scripts/umn-ai-performance.py: restart the Qwen and Gemma llama services.
- Other accepted scripts/*.py and scripts/*.sh, systemd/*.service, config/*, and database/ai-capabilities.json files do not trigger a restart unless an explicit path mapping above applies.

The updater currently accepts Python, shell, JSON, TOML, YAML, service-unit, and selected CoreDNS configuration files. Python is compiled, shell files are checked with bash -n, JSON/TOML/YAML are parsed, and service units are checked for required sections. ZIP paths, symlinks, duplicate names, declared sizes, archive limits, and SHA-256 values are validated before any file is written.

## Build a package

From the repository root:

    python scripts/build-dashbird-update.py \
      --version 2.3.0 \
      --title "AI gateway improvements" \
      --summary "Improves GPU worker routing and diagnostics." \
      --improvement "Fixes the worker tool-call scheduler event shape." \
      --improvement "Adds clearer GPU verification diagnostics." \
      --file server/umn_api.py \
      --file server/umn_ai.py \
      --output dashbird-update.zip

Upload dashbird-update.zip in DASHBIRD → Update DASHBIRD. The ZIP itself supplies the version, title, summary, improvements, file list, and restart targets.

## Transaction and rollback

Before installation, DASHBIRD creates a backup ZIP containing the exact previous bytes and an existence manifest for every affected file. It applies the verified payload atomically, then commits only the affected files, update history, and backup archive to Iustin-dev2014/Admin/main. The update overlay reads server-side job state, so a browser refresh does not reset progress. Successful apply and downgrade operations are held for at least 10 seconds.

Downgrade restores the exact pre-install files from the selected release backup. It refuses to overwrite a file if a newer change modified it after the selected update; downgrade newer conflicting updates first. A failed apply/downgrade attempts to restore the previous files and history.

The updater does not execute package-supplied shell commands. Restart targets are a fixed allowlist. Admin API restart is performed by re-executing the running Python process; other supported services are restarted individually.
