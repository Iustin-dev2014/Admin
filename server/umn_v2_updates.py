#!/usr/bin/env python3
"""UMN V-2.0 signed Hosting release package validation and signing."""
import hashlib
import io
import json
import os
import re
import stat
import zipfile
from pathlib import PurePosixPath

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

MARKER = ".umn-update-package"
MARKER_CONTENT = b"UMN-V2-UPDATE\n"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_FILES = 4000
MAX_UNPACKED_BYTES = 512 * 1024 * 1024
MAX_APP_BYTES = 8 * 1024 * 1024
VERSION_RE = re.compile(r"^(?:(alpha|beta)_)?v(\d+)\.(\d+)(?:\.(\d+))?$")
REQUIRED_APP_MARKERS = (
    b"def umn_update_check",
    b"def umn_update_download",
    b"def umn_update_install",
    b"UPDATE_STATE_PATH",
    b"def health()",
)


def version_tuple(value):
    match = VERSION_RE.fullmatch(str(value or ""))
    if not match:
        raise ValueError("Version must use vMAJOR.MINOR[.PATCH], optionally prefixed with beta_ or alpha_.")
    channel, major, minor, patch = match.groups()
    channel_rank = {"alpha": 0, "beta": 1, None: 2}[channel]
    return (int(major), int(minor), int(patch or 0), channel_rank)


def _private_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not raw:
        raise RuntimeError("UMN release signing key is not configured.")
    key = serialization.load_pem_private_key(raw.encode(), password=None)
    if not hasattr(key, "key_size") or key.key_size < 2048:
        raise RuntimeError("UMN release signing key is too weak.")
    return key


def public_key_pem():
    return _private_key().public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _canonical_manifest(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign_manifest(manifest):
    return _private_key().sign(
        _canonical_manifest(manifest), padding.PKCS1v15(), hashes.SHA256()
    ).hex()


def verify_manifest(manifest, signature, public_pem):
    public = serialization.load_pem_public_key(public_pem.encode("ascii"))
    public.verify(bytes.fromhex(signature), _canonical_manifest(manifest),
                  padding.PKCS1v15(), hashes.SHA256())
    return True


def inspect_upload(data):
    if not isinstance(data, bytes) or not data or len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Upload is empty or exceeds 128 MiB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid ZIP archive.") from exc
    entries = archive.infolist()
    if len(entries) > MAX_FILES:
        raise ValueError("Archive contains too many entries.")
    names = set()
    payload = {}
    total = 0
    for entry in entries:
        name = entry.filename
        path = PurePosixPath(name)
        mode = (entry.external_attr >> 16) & 0xFFFF
        if (not name or path.is_absolute() or "\\" in name
                or any(part in ("", ".", "..") for part in path.parts)
                or re.match(r"^[A-Za-z]:", name)
                or stat.S_ISLNK(mode)):
            raise ValueError("Archive contains an unsafe path or symlink.")
        if name in names:
            raise ValueError("Archive contains duplicate paths.")
        names.add(name)
        if entry.is_dir():
            continue
        total += entry.file_size
        if total > MAX_UNPACKED_BYTES:
            raise ValueError("Unpacked archive exceeds 512 MiB.")
        content = archive.read(entry)
        if len(content) != entry.file_size:
            raise ValueError("Archive entry size mismatch.")
        payload[name] = content
    if set(payload) != {MARKER, "payload/app.py"}:
        raise ValueError("Upload must contain exactly the UMN marker and payload/app.py.")
    if payload[MARKER] != MARKER_CONTENT:
        raise ValueError("UMN update marker is missing or invalid.")
    app_source = payload["payload/app.py"]
    if not app_source or len(app_source) > MAX_APP_BYTES:
        raise ValueError("Updated app.py must be non-empty and no larger than 8 MiB.")
    source_text = app_source.decode("utf-8")
    compile(source_text, "app.py", "exec")
    # Syntax validity alone does not prove that the signed payload starts the
    # supervised Flask listener. Require the exact UMN runtime entrypoint.
    if not re.search(rb"if\s+__name__\s*==\s*['\"]__main__['\"]\s*:", app_source):
        raise ValueError("Updated app.py is missing its __main__ dashboard startup entrypoint.")
    run_call = re.search(rb"app\.run\s*\((.*?)\)", app_source, re.S)
    if not run_call:
        raise ValueError("Updated app.py does not start the Flask dashboard with app.run().")
    run_args = run_call.group(1)
    if (not re.search(rb"host\s*=\s*['\"]127\.0\.0\.1['\"]", run_args)
            or not re.search(rb"port\s*=\s*8080\b", run_args)):
        raise ValueError("Updated app.py must bind its dashboard to 127.0.0.1:8080 for UMN supervision.")
    # A syntactically valid Flask module is not necessarily a runnable
    # dashboard. Require the actual UMN entrypoint and its loopback listener,
    # which the supervisor probes on 127.0.0.1:8080.
    if not re.search(rb"if\\s+__name__\\s*==\\s*['\\\"]__main__['\\\"]\\s*:", app_source):
        raise ValueError("Updated app.py is missing its __main__ dashboard startup entrypoint.")
    run_call = re.search(rb"app\\.run\\s*\\((.*?)\\)", app_source, re.S)
    if not run_call:
        raise ValueError("Updated app.py does not start the Flask dashboard with app.run().")
    run_args = run_call.group(1)
    if (not re.search(rb"host\\s*=\\s*['\\\"]127\\.0\\.0\\.1['\\\"]", run_args)
            or not re.search(rb"port\\s*=\\s*8080\\b", run_args)):
        raise ValueError("Updated app.py must bind its dashboard to 127.0.0.1:8080 for UMN supervision.")
    if any(marker not in app_source for marker in REQUIRED_APP_MARKERS):
        raise ValueError("Updated app.py must preserve the V-2.0 update agent and health endpoint.")
    return {"payload/app.py": app_source}


def build_release(data, version, title, description, current_version):
    version = str(version or "").strip()
    title = str(title or "").strip()
    description = str(description or "").strip()
    if version_tuple(version) <= version_tuple(current_version):
        raise ValueError("New release version must be greater than current version.")
    if not title or len(title) > 100 or len(description) > 2000:
        raise ValueError("Release title and description are required and must fit the limits.")
    payload = inspect_upload(data)
    manifest = {
        "schema_version": 1,
        "version": version,
        "title": title,
        "description": description,
        "files": {"payload/app.py": hashlib.sha256(payload["payload/app.py"]).hexdigest()},
    }
    signature = sign_manifest(manifest)
    envelope = json.dumps({"manifest": manifest, "signature": signature},
                          sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED,
                         compresslevel=6) as archive:
        archive.writestr(MARKER, MARKER_CONTENT)
        archive.writestr("manifest.json", envelope)
        archive.writestr("payload/app.py", payload["payload/app.py"])
    signed_package = output.getvalue()
    if len(signed_package) > MAX_ARCHIVE_BYTES:
        raise ValueError("Signed release exceeds 128 MiB.")
    return manifest, signature, signed_package
