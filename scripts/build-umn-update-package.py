#!/usr/bin/env python3
"""Build the unsigned upload ZIP accepted by DASHBIRD > Updates.

The Admin node adds the signed manifest after validating this package.
"""
import argparse
import io
import py_compile
import zipfile
from pathlib import Path

MARKER = ".umn-update-package"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", default="app.py", help="Updated Hosting dashboard app.py")
    parser.add_argument("--output", default="umn-v2-update.zip", help="Output ZIP path")
    args = parser.parse_args()
    source = Path(args.app).resolve()
    output = Path(args.output).resolve()
    if not source.is_file():
        raise SystemExit(f"Application source not found: {source}")
    content = source.read_bytes()
    if not content or len(content) > 8 * 1024 * 1024:
        raise SystemExit("app.py must be non-empty and no larger than 8 MiB.")
    # Compile without writing a __pycache__ file beside the supplied source.
    compile(content.decode("utf-8"), "app.py", "exec")
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.writestr(MARKER, b"UMN-V2-UPDATE\n")
        archive.writestr("payload/app.py", content)
    print(f"Created {output} ({output.stat().st_size} bytes)")
    print("Upload this ZIP in DASHBIRD > Updates and enter the matching version/title/description.")


if __name__ == "__main__":
    main()
