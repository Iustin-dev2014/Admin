#!/usr/bin/env python3
"""UMN V-2.0 signed release packages."""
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


def canonical_manifest(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign_manifest(manifest):
    return _private_key().sign(canonical_manifest(manifest), padding.PKCS1v15(), hashes.SHA256()).hex()


def public_key_pem():
    return _private_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def _read_zip(data):
    if not isinstance(data, bytes) or not data or len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("Archive is empty or exceeds 128 MiB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid ZIP archive.") from exc
    entries = archive.infolist()
    if len(entries) > MAX_FILES:
        raise ValueError("Archive contains too many files.")
    payload = {}
    total = 0
    for entry in entries:
        name = entry.filename
        path = PurePosixPath(name)
        mode = (entry.external_attr >> 16) & 0xFFFF
        if (not name or path.is_absolute() or "\\\\" in name
                or any(part in ("", ".", "..") for part in path.parts)
                or re.match(r"^[A-Za-z]:", name) or stat.S_ISLNK(mode)):
            raise ValueError("Archive contains an unsafe path or symlink.")
        if name in payload:
            raise ValueError("Archive contains duplicate paths.")
        if entry.is_dir():
            continue
        total += entry.file_size
        if total > MAX_UNPACKED_BYTES:
            raise ValueError("Unpacked archive exceeds 512 MiB.")
        content = archive.read(entry)
        if len(content) != entry.file_size:
            raise ValueError("Archive entry size mismatch.")
        payload[name] = content
    return payload


def build_release(data, version, title, description, current_version):
    version_tuple(version)
    if version_tuple(version) <= version_tuple(current_version):
        raise ValueError("New release version must be greater than current version.")
    if not isinstance(title, str) or not title.strip() or len(title) > 100:
        raise ValueError("Release title is required and must be at most 100 characters.")
    if not isinstance(description, str) or len(description) > 2000:
        raise ValueError("Release description must be at most 2000 characters.")
    source = _read_zip(data)
    if source.get(MARKER) != b"UMN-V2-UPDATE\n":
        raise ValueError("ZIP must contain .umn-update-package with exact UMN marker.")
    files = {name: content for name, content in source.items() if name.startswith("payload/")}
    if not files:
        raise ValueError("ZIP must contain at least one file under payload/.")
    manifest = {
        "schema_version": 1,
        "version": version,
        "title": title.strip(),
        "description": description.strip(),
        "files": {name: hashlib.sha256(content).hexdigest() for name, content in sorted(files.items())},
    }
    signature = sign_manifest(manifest)
    envelope = json.dumps({"manifest": manifest, "signature": signature}, sort_keys=True, separators=(",", ":")).encode()
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        archive.writestr(MARKER, b"UMN-V2-UPDATE\n")
        archive.writestr("manifest.json", envelope)
        for name, content in sorted(files.items()):
            archive.writestr(name, content)
    return manifest, signature, output.getvalue()


def verify_release(data, trusted_public_key_pem):
    payload = _read_zip(data)
    if payload.get(MARKER) != b"UMN-V2-UPDATE\n" or "manifest.json" not in payload:
        raise ValueError("Invalid UMN release package.")
    envelope = json.loads(payload["manifest.json"])
    manifest, signature = envelope["manifest"], envelope["signature"]
    key = serialization.load_pem_public_key(trusted_public_key_pem.encode())
    key.verify(bytes.fromhex(signature), canonical_manifest(manifest), padding.PKCS1v15(), hashes.SHA256())
    version_tuple(manifest["version"])
    actual = {name: hashlib.sha256(content).hexdigest() for name, content in payload.items() if name.startswith("payload/")}
    if actual != manifest.get("files") or not actual:
        raise ValueError("Payload SHA-256 inventory does not match signed manifest.")
    return manifest, payload
