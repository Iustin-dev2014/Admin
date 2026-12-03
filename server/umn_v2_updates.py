#!/usr/bin/env python3
"""UMN V-2.0 release package primitives.

Packages are ZIP files containing .umn-update-package, manifest.json and payload/.
The manifest is signed with the configured UMN RSA signing key and records SHA-256
for every payload file. Extraction rejects traversal, symlinks and oversized files.
"""
import hashlib
import io
import json
import os
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

MARKER = ".umn-update-package"
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_FILES = 4000
MAX_UNPACKED_BYTES = 512 * 1024 * 1024
VERSION_RE = re.compile(r"^beta_v(\d+)\.(\d+)(?:\.(\d+))?$")


def version_tuple(value):
    match = VERSION_RE.fullmatch(str(value or ""))
    if not match:
        raise ValueError("Version must use beta_vMAJOR.MINOR[.PATCH].")
    return tuple(int(part or 0) for part in match.groups())


def _private_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not raw:
        raise RuntimeError("UMN release signing key is not configured.")
    key = serialization.load_pem_private_key(raw.encode(), password=None)
    if not hasattr(key, "key_size") or key.key_size < 2048:
        raise RuntimeError("UMN release signing key is too weak.")
    return key


def sign_manifest(manifest):
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    signature = _private_key().sign(canonical, padding.PKCS1v15(), hashes.SHA256())
    return signature.hex()


def verify_manifest(manifest, signature, public_key_pem):
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    key = serialization.load_pem_public_key(public_key_pem)
    key.verify(bytes.fromhex(signature), canonical, padding.PKCS1v15(), hashes.SHA256())
    return True


def inspect_archive(data):
    if not isinstance(data, bytes) or not data or len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive is empty or exceeds 128 MiB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid ZIP archive.") from exc
    entries = archive.infolist()
    if len(entries) > MAX_FILES:
        raise ValueError("Archive contains too many files.")
    names = set()
    total = 0
    payload = {}
    for entry in entries:
        name = entry.filename
        path = PurePosixPath(name)
        mode = (entry.external_attr >> 16) & 0xFFFF
        if (not name or path.is_absolute() or "\\\\" in name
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
    if MARKER not in payload or payload[MARKER] != b"UMN-V2-UPDATE\n":
        raise ValueError("Missing UMN update marker.")
    if "manifest.json" not in payload:
        raise ValueError("Missing signed manifest.json.")
    try:
        envelope = json.loads(payload["manifest.json"])
        manifest = envelope["manifest"]
        signature = envelope["signature"]
    except Exception as exc:
        raise ValueError("Malformed manifest envelope.") from exc
    version = str(manifest.get("version", ""))
    version_tuple(version)
    if not isinstance(manifest.get("title"), str) or not manifest["title"].strip():
        raise ValueError("Manifest title is required.")
    if not isinstance(manifest.get("description"), str):
        raise ValueError("Manifest description is required.")
    hashes_map = manifest.get("files")
    if not isinstance(hashes_map, dict) or not hashes_map:
        raise ValueError("Manifest file hashes are required.")
    actual_files = {name: hashlib.sha256(content).hexdigest()
                    for name, content in payload.items()
                    if name.startswith("payload/")}
    if not actual_files or actual_files != hashes_map:
        raise ValueError("Payload SHA-256 inventory does not match manifest.")
    return manifest, signature, payload


def build_release(data, current_version):
    manifest, signature, payload = inspect_archive(data)
    if version_tuple(manifest["version"]) <= version_tuple(current_version):
        raise ValueError("New release version must be greater than current version.")
    # Verify signature against the public half of the same configured key.
    public = _private_key().public_key()
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    public.verify(bytes.fromhex(signature), canonical, padding.PKCS1v15(), hashes.SHA256())
    return manifest, signature, payload
