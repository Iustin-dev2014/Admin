#!/usr/bin/env python3
"""Safe, transactional DASHBIRD self-update package handling."""
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import threading
import time
import zipfile
from pathlib import Path, PurePosixPath

FORMAT = "UMN-DASHBIRD-UPDATE"
MARKER = "dashbird-update.json"
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_FILES = 500
MAX_UNPACKED = 256 * 1024 * 1024
VERSION_RE = re.compile(r"^v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
ROOTS = ("server/", "scripts/", "systemd/", "config/", "coredns/")
EXACT_PATHS = {"database/ai-capabilities.json", "database/hosts.umn.internal", "config/Corefile", "config/coredns/Corefile", "coredns/Corefile"}
SERVICE_IDS = {"admin_api", "umn-llama", "umn-llama-gemma", "umn-coredns", "postgresql", "stalwart"}


def _safe_repo_path(value):
    name = str(value or "")
    path = PurePosixPath(name)
    if (not name or name.startswith("/") or "\\" in name
            or re.match(r"^[A-Za-z]:", name)
            or any(part in ("", ".", "..") for part in name.split("/"))
            or not (name in EXACT_PATHS or name.startswith(ROOTS))):
        raise ValueError("Unsafe or unsupported repository path: " + name[:120])
    suffix = path.suffix.lower()
    if suffix not in {".py", ".sh", ".service", ".conf", ".json", ".toml", ".yaml", ".yml"} and name not in {"config/Corefile", "config/coredns/Corefile", "coredns/Corefile", "database/hosts.umn.internal"}:
        raise ValueError("Unsupported update file type: " + name)
    if name.startswith("systemd/") and name not in {
        "systemd/umn-llama.service", "systemd/umn-llama-gemma.service",
        "systemd/postgresql.service", "systemd/stalwart.service",
    }:
        raise ValueError("Only explicitly supported UMN service unit files can be updated.")
    if name.startswith("server/") and suffix != ".py":
        raise ValueError("Only Python source files can be updated under server/.")
    if name.startswith("scripts/") and suffix not in {".py", ".sh"}:
        raise ValueError("Only Python and shell scripts can be updated under scripts/.")
    return name


def services_for_files(paths):
    services = set()
    for name in paths:
        if name.startswith("server/"):
            services.add("admin_api")
        elif name == "systemd/umn-llama.service":
            services.add("umn-llama")
        elif name in {"config/Corefile", "config/coredns/Corefile", "coredns/Corefile", "database/hosts.umn.internal"}:
            services.add("umn-coredns")
        elif name == "scripts/umn-ai-performance.py":
            services.update({"umn-llama", "umn-llama-gemma"})
        elif name == "systemd/umn-llama-gemma.service":
            services.add("umn-llama-gemma")
        elif name == "systemd/postgresql.service":
            services.add("postgresql")
        elif name == "systemd/stalwart.service":
            services.add("stalwart")
    return sorted(services)


def _validate_source(path, content):
    suffix = Path(path).suffix.lower()
    if suffix == ".py":
        compile(content.decode("utf-8"), path, "exec")
    elif suffix == ".json":
        json.loads(content.decode("utf-8"))
    elif suffix == ".sh":
        result = subprocess.run(
            ["bash", "-n"], input=content, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=10, check=False,
        )
        if result.returncode:
            raise ValueError("Shell syntax error in " + path + ": " +
                             result.stderr.decode("utf-8", "replace")[:400])
    elif suffix == ".yaml" or suffix == ".yml":
        try:
            import yaml
            yaml.safe_load(content.decode("utf-8"))
        except ImportError:
            raise ValueError("YAML validation requires PyYAML; do not install unverified YAML in the live updater.")
    elif suffix == ".toml":
        import tomllib
        tomllib.loads(content.decode("utf-8"))
    elif suffix == ".service":
        text = content.decode("utf-8")
        if not text.strip() or not re.search(r"(?m)^\[Unit\]\s*$", text) or not re.search(r"(?m)^\[Service\]\s*$", text):
            raise ValueError("Invalid systemd unit structure: " + path)


def _unwrap_delivery_archive(raw):
    """Accept the documented outer delivery ZIP as well as the installer ZIP."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as outer:
            entries = outer.infolist()
            names = [entry.filename for entry in entries if not entry.is_dir()]
            if MARKER in names:
                return raw
            nested = [
                entry for entry in entries
                if not entry.is_dir() and entry.filename.endswith("-UPLOAD.zip")
            ]
            if (len(nested) != 1
                    or set(names) != {"README-INSTALL.txt", nested[0].filename}
                    or len(names) != 2
                    or any(entry.is_dir() for entry in entries)):
                return raw
            if nested[0].file_size > MAX_ARCHIVE:
                raise ValueError("Nested DASHBIRD installer ZIP exceeds 128 MiB.")
            inner = outer.read(nested[0])
    except zipfile.BadZipFile:
        return raw
    try:
        with zipfile.ZipFile(io.BytesIO(inner), "r") as installer:
            if MARKER not in installer.namelist():
                raise ValueError("Delivery ZIP does not contain a DASHBIRD installer manifest.")
    except zipfile.BadZipFile as exc:
        raise ValueError("Delivery ZIP contains an invalid nested installer ZIP.") from exc
    return inner


def inspect_package(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_ARCHIVE:
        raise ValueError("ZIP is empty or exceeds 128 MiB.")
    raw = _unwrap_delivery_archive(raw)
    if len(raw) > MAX_ARCHIVE:
        raise ValueError("Installer ZIP exceeds 128 MiB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc:
        raise ValueError("The uploaded file is not a valid ZIP archive.") from exc
    entries = archive.infolist()
    if len(entries) > MAX_FILES + 1:
        raise ValueError("ZIP contains too many entries.")
    names = set()
    content_by_name = {}
    total = 0
    for entry in entries:
        name = entry.filename
        path = PurePosixPath(name)
        mode = (entry.external_attr >> 16) & 0xFFFF
        if (not name or name.startswith("/") or "\\" in name
                or re.match(r"^[A-Za-z]:", name)
                or any(part in ("", ".", "..") for part in name.split("/"))
                or stat.S_ISLNK(mode)):
            raise ValueError("ZIP contains an unsafe path or symbolic link.")
        if name in names:
            raise ValueError("ZIP contains duplicate paths.")
        names.add(name)
        if entry.is_dir():
            continue
        total += entry.file_size
        if total > MAX_UNPACKED:
            raise ValueError("Unpacked ZIP exceeds 256 MiB.")
        data = archive.read(entry)
        if len(data) != entry.file_size:
            raise ValueError("ZIP entry size mismatch.")
        content_by_name[name] = data
    if MARKER not in content_by_name:
        raise ValueError("Missing dashbird-update.json manifest.")
    try:
        manifest = json.loads(content_by_name.pop(MARKER).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Update manifest is not valid UTF-8 JSON.") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT or manifest.get("schema_version") != 1:
        raise ValueError("Unsupported DASHBIRD update package format.")
    version = str(manifest.get("version") or "").strip()
    if not VERSION_RE.fullmatch(version):
        raise ValueError("Update version is invalid.")
    title = str(manifest.get("title") or "").strip()
    summary = str(manifest.get("summary") or "").strip()
    improvements = manifest.get("improvements")
    declared = manifest.get("files")
    if not title or len(title) > 120 or not summary or len(summary) > 2000:
        raise ValueError("Update title and summary are required and must fit the limits.")
    if not isinstance(improvements, list) or not improvements or len(improvements) > 30:
        raise ValueError("Manifest must contain 1–30 improvement notes.")
    improvements = [str(x).strip()[:300] for x in improvements]
    if any(not x for x in improvements):
        raise ValueError("Improvement notes cannot be empty.")
    if not isinstance(declared, dict) or not declared or len(declared) > MAX_FILES:
        raise ValueError("Manifest must list at least one update file.")
    expected_archive_names = {MARKER}
    files = {}
    for raw_path, meta in declared.items():
        path = _safe_repo_path(raw_path)
        if not isinstance(meta, dict):
            raise ValueError("File metadata must be an object: " + path)
        archive_name = "payload/" + path
        expected_archive_names.add(archive_name)
        data = content_by_name.get(archive_name)
        if data is None:
            raise ValueError("ZIP is missing payload/" + path)
        digest = hashlib.sha256(data).hexdigest()
        if digest != str(meta.get("sha256") or "").lower():
            raise ValueError("SHA-256 mismatch for " + path)
        if int(meta.get("size", -1)) != len(data):
            raise ValueError("File size mismatch for " + path)
        _validate_source(path, data)
        files[path] = data
    if set(content_by_name) | {MARKER} != expected_archive_names:
        raise ValueError("ZIP contains undeclared payload files.")
    derived_services = services_for_files(files)
    declared_services = manifest.get("restart_services", derived_services)
    if not isinstance(declared_services, list) or sorted(set(declared_services)) != derived_services:
        raise ValueError("restart_services does not match the services affected by the included files.")
    return {
        "manifest": {
            "format": FORMAT, "schema_version": 1, "version": version,
            "title": title, "summary": summary, "improvements": improvements,
            "files": {p: {"sha256": hashlib.sha256(v).hexdigest(), "size": len(v)} for p, v in files.items()},
            "restart_services": derived_services,
        },
        "files": files,
        "archive_sha256": hashlib.sha256(raw).hexdigest(),
        "archive_size": len(raw),
    }


def safe_extract_to_bytes(raw):
    return inspect_package(raw)
