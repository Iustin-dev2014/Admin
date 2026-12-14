#!/usr/bin/env python3
"""Build a real DASHBIRD update ZIP from repository files.

Example:
  python scripts/build-dashbird-update.py --version 2.3.0 --title "AI improvements" \
    --summary "Improves AI routing." --improvement "Fixes GPU worker routing." \
    --file server/umn_ai.py
"""
import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))
from umn_dashbird_updates import FORMAT, MARKER, _safe_repo_path, _validate_source, services_for_files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--summary", required=True)
    parser.add_argument("--improvement", action="append", required=True)
    parser.add_argument("--file", action="append", required=True)
    parser.add_argument("--output", default="dashbird-update.zip")
    args = parser.parse_args()
    files = {}
    for item in args.file:
        path = _safe_repo_path(item)
        source = (ROOT / path).resolve()
        if not source.is_file() or ROOT not in source.parents:
            raise SystemExit("Update source file not found inside repository: " + path)
        data = source.read_bytes()
        _validate_source(path, data)
        if path in files:
            raise SystemExit("Duplicate update file: " + path)
        files[path] = data
    services = services_for_files(files)
    manifest = {
        "format": FORMAT,
        "schema_version": 1,
        "version": args.version,
        "title": args.title,
        "summary": args.summary,
        "improvements": args.improvement,
        "restart_services": services,
        "files": {
            path: {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
            for path, data in files.items()
        },
    }
    output = Path(args.output).resolve()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.writestr(MARKER, json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
        for path, data in files.items():
            archive.writestr("payload/" + path, data)
    print("Created:", output)
    print("Version:", args.version)
    print("Files:", len(files))
    print("Restart services:", ", ".join(services) if services else "none")
    print("SHA-256:", hashlib.sha256(output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
