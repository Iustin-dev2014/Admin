#!/usr/bin/env python3
"""Build and atomically publish the UMN NEXORA wheel in the private PEP 503 index."""
from __future__ import annotations

import hashlib
import html
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "nexora" / "python-sdk"
DEST = Path(os.environ.get("UMN_NEXORA_PYPI_ROOT", "/var/lib/umn-pypi"))
PACKAGES = DEST / "packages"
INDEX = DEST / "simple" / "nexora" / "index.html"


def main() -> int:
    metadata = tomllib.loads((PROJECT / "pyproject.toml").read_text(encoding="utf-8"))
    project = str(metadata["project"]["name"]).lower().replace("_", "-")
    version = str(metadata["project"]["version"])
    if project != "nexora" or not version:
        raise SystemExit("Unexpected NEXORA package metadata; refusing to publish.")
    PACKAGES.mkdir(parents=True, exist_ok=True)
    INDEX.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="umn-nexora-wheel-") as tmp:
        subprocess.run(
            [sys.executable, "-m", "pip", "wheel", "--disable-pip-version-check",
             "--no-deps", "--wheel-dir", tmp, str(PROJECT)],
            check=True,
        )
        wheels = sorted(Path(tmp).glob("nexora-*.whl"))
        if len(wheels) != 1:
            raise RuntimeError(f"Expected exactly one NEXORA wheel, found {len(wheels)}.")
        wheel = wheels[0]
        if not wheel.name.lower().startswith(f"{project}-{version.lower().replace('-', '_')}-"):
            raise RuntimeError(f"Wheel filename does not match package version {version}: {wheel.name}")
        target = PACKAGES / wheel.name
        staged = PACKAGES / (wheel.name + ".tmp")
        shutil.copyfile(wheel, staged)
        os.chmod(staged, 0o644)
        os.replace(staged, target)

    entries = []
    for wheel in sorted(PACKAGES.glob("nexora-*.whl")):
        if wheel.is_symlink() or not wheel.is_file():
            continue
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        href = "https://pypi.api.umn.internal/packages/" + quote(wheel.name)
        entries.append(f'<a href="{html.escape(href, quote=True)}#sha256={digest}">{html.escape(wheel.name)}</a>')
    if not entries:
        raise RuntimeError("The NEXORA wheel index would be empty.")
    page = "<!doctype html><html><head><meta charset=\"utf-8\"><title>UMN NEXORA Python index</title></head><body>\n" + "\n".join(entries) + "\n</body></html>\n"
    temporary = INDEX.with_suffix(".html.tmp")
    temporary.write_text(page, encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, INDEX)
    print(f"[UMN PyPI] Published {wheel.name}; index contains {len(entries)} immutable wheel(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
