#!/usr/bin/env python3
"""Generate the private Filestash configuration for the UMN Cloud WebDAV bridge."""
from __future__ import annotations

import json
import os
from pathlib import Path

HOST = os.environ.get("UMN_CLOUD_FILESTASH_HOST", "files.cloud.umn.internal").strip().lower()
WEBDAV_URL = os.environ.get(
    "UMN_CLOUD_WEBDAV_INTERNAL_URL",
    "http://127.0.0.1:8787/cloud/webdav/",
).strip()
STATE_DIR = Path(os.environ.get(
    "UMN_CLOUD_FILESTASH_STATE_DIR",
    "runtime/umn-filestash/state",
)).resolve()


def main() -> None:
    if HOST != "files.cloud.umn.internal":
        raise SystemExit("Unexpected Filestash hostname; refusing to write configuration.")
    from urllib.parse import urlsplit
    parsed_webdav = urlsplit(WEBDAV_URL)
    if parsed_webdav.scheme != "http" or parsed_webdav.port != 8787 or parsed_webdav.path != "/cloud/webdav/":
        raise SystemExit("Unexpected UMN Cloud WebDAV upstream URL.")
    if parsed_webdav.hostname not in {"127.0.0.1", "localhost"}:
        import ipaddress
        try:
            if ipaddress.ip_address(parsed_webdav.hostname) not in ipaddress.ip_network("100.64.0.0/10"):
                raise SystemExit("UMN Cloud WebDAV upstream must use the private Tailscale IPv4 range.")
        except ValueError as exc:
            raise SystemExit("Invalid private UMN Cloud WebDAV upstream host.") from exc
    mapping = {
        "umn-cloud": {
            "type": "webdav",
            "url": WEBDAV_URL,
            "username": "{{ .user }}",
            "password": "{{ .password }}",
        }
    }
    config = {
        "general": {
            "name": "UMN Cloud Files",
            "host": HOST,
            "force_ssl": True,
        },
        "connections": [{"type": "webdav", "label": "umn-cloud"}],
        "middleware": {
            "identity_provider": {
                "type": "passthrough",
                "params": json.dumps({"strategy": "username_and_password"}, separators=(",", ":")),
            },
            "attribute_mapping": {
                "related_backend": "umn-cloud",
                "params": json.dumps(mapping, separators=(",", ":")),
            },
        },
    }
    target = STATE_DIR / "config" / "config.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(target)
    print(f"UMN Filestash config generated for {HOST}; credentials remain user-supplied and are never stored.")


if __name__ == "__main__":
    main()
