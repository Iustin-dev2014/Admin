#!/usr/bin/env python3
"""Encrypted, signed, latest-snapshot PostgreSQL backup for UMN Mail.

The snapshot is published to the dedicated mail-backups branch as a single
orphan commit. The branch contains only the latest complete backup; the
main Admin source branch and its history are never rewritten.
"""
import argparse
import base64
import hashlib
import io
import tarfile
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

import jwt
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BRANCH = "mail-backups"
PREFIX = "mail-backup/"
AAD = b"UMN-MAIL-POSTGRES-BACKUP-v1"
CONFIG_PATH = Path(os.environ.get("STALWART_CONFIG_PATH", "runtime/stalwart-config.json"))
MAIL_CA_KEY_PATH = Path("runtime/umn-mail-ca.key")
MAIL_CA_CERT_PATH = Path("runtime/umn-mail-ca.crt")
MANAGED_CA_MARKER = Path("runtime/.umn-mail-ca-managed")
BULWARK_DATA_PATH = Path("/var/lib/umn-bulwark")
BULWARK_ENV_PATH = Path("/etc/umn-bulwark.env")
BULWARK_ADMIN_PASSWORD_PATH = Path("/var/lib/umn-bulwark-admin-password")
MAX_PAYLOAD_BYTES = 90 * 1024 * 1024


def log(message):
    print(f"[UMN Mail Backup] {message}", flush=True)


def run(args, *, env=None, stdout=subprocess.PIPE, check=True):
    command = [str(x) for x in args]
    sudo_executable = None
    if command and command[0] == "sudo":
        # Some self-hosted runner images execute the job as root and do not
        # install sudo. In that case run the requested system command directly.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            command.pop(0)
        else:
            # Resolve through PATH rather than assuming /usr/bin or /bin.
            sudo_executable = shutil.which("sudo")
            if not sudo_executable:
                raise RuntimeError(
                    "The restore needs elevated filesystem access, but this runner "
                    "is not root and no executable sudo was found on PATH. "
                    "Install/configure sudo for the runner; no existing mail data was deleted."
                )
            command[0] = sudo_executable
    try:
        result = subprocess.run(
            command,
            stdout=stdout,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
    except PermissionError as exc:
        if sudo_executable and command and command[0] == sudo_executable:
            raise RuntimeError(
                f"Cannot execute sudo at {sudo_executable}: {exc}. "
                "The restore has not intentionally modified existing Bulwark or mail data."
            ) from exc
        raise
    if check and result.returncode:
        detail = (result.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(f"Command failed ({result.returncode}): {args[0]}: {detail[-1600:]}")
    return result


def private_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not raw:
        raise RuntimeError("UMN_GH_APP_PRIVATE_KEY is not available.")
    raw = raw.replace("\\r\\n", "\n").replace("\\n", "\n")
    key = serialization.load_pem_private_key(raw.encode("utf-8"), password=None)
    if not hasattr(key, "key_size") or key.key_size < 2048:
        raise RuntimeError("The configured UMN signing key is not a supported RSA key.")
    return key


def git_environment():
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        raise RuntimeError("GITHUB_TOKEN is not available.")
    auth = base64.b64encode(("x-access-token:" + token).encode()).decode()
    env = os.environ.copy()
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = "AUTHORIZATION: basic " + auth
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env




def vault_installation_token():
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    raw_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not app_id.isdigit() or not raw_key:
        raise RuntimeError("Admin-Vault mirror requires the configured UMN GitHub App credentials.")
    raw_key = raw_key.replace("\\r\\n", "\\n").replace("\\n", "\n")
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": int(app_id)},
                         raw_key, algorithm="RS256")
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + app_jwt,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    installation = requests.get(
        "https://api.github.com/repos/Iustin-dev2014/Admin-Vault/installation",
        headers=headers, timeout=20,
    )
    if installation.status_code != 200:
        raise RuntimeError(f"GitHub App cannot access Admin-Vault (HTTP {installation.status_code}).")
    installation_id = int(installation.json().get("id", 0))
    if not installation_id:
        raise RuntimeError("Admin-Vault GitHub App installation ID is missing.")
    response = requests.post(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        headers=headers,
        json={"repositories": ["Admin-Vault"], "permissions": {"contents": "write"}},
        timeout=20,
    )
    if response.status_code not in (200, 201):
        raise RuntimeError(f"Could not create an Admin-Vault backup token (HTTP {response.status_code}).")
    data = response.json()
    if data.get("permissions", {}).get("contents") not in ("write", "admin"):
        raise RuntimeError("Admin-Vault token does not have contents:write.")
    token = str(data.get("token", ""))
    if not token:
        raise RuntimeError("GitHub App returned an empty Admin-Vault token.")
    print("::add-mask::" + token)
    return token


def mirror_encrypted_snapshot_to_vault(workdir, env):
    """Mirror the encrypted snapshot using the Vault repository's SHA-256 object format.

    Admin and Admin-Vault intentionally use different Git object formats.
    Never push the SHA-1 Admin backup worktree directly to the SHA-256 Vault.
    """
    token = vault_installation_token()
    vault_env = env.copy()
    auth = base64.b64encode(("x-access-token:" + token).encode("utf-8")).decode("ascii")
    vault_env["GIT_CONFIG_COUNT"] = "1"
    vault_env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    vault_env["GIT_CONFIG_VALUE_0"] = "AUTHORIZATION: basic " + auth

    remote_url = "https://github.com/Iustin-dev2014/Admin-Vault.git"
    with tempfile.TemporaryDirectory(prefix="umn-mail-vault-mirror-") as temp:
        vault_workdir = Path(temp) / "repo"
        run(["git", "init", "--quiet", "--object-format=sha256", str(vault_workdir)], env=vault_env)
        run(["git", "-C", str(vault_workdir), "config", "user.name", "UMN Mail Backup Bot"], env=vault_env)
        run(["git", "-C", str(vault_workdir), "config", "user.email",
             "41898282+github-actions[bot]@users.noreply.github.com"], env=vault_env)

        source = Path(workdir) / PREFIX
        target = vault_workdir / PREFIX
        if not source.is_dir():
            raise RuntimeError("Encrypted UMN Mail backup bundle is missing before the Vault mirror.")
        target.mkdir(parents=True, exist_ok=True)
        for item in source.iterdir():
            if not item.is_file() or item.is_symlink():
                raise RuntimeError("Encrypted UMN Mail backup bundle contains an unexpected entry.")
            shutil.copy2(item, target / item.name)

        run(["git", "-C", str(vault_workdir), "add", "--all"], env=vault_env)
        run(["git", "-C", str(vault_workdir), "commit", "-m",
             "UMN Mail: encrypted signed PostgreSQL snapshot"], env=vault_env)
        run(["git", "-C", str(vault_workdir), "remote", "add", "origin", remote_url], env=vault_env)

        push_args = ["git", "-C", str(vault_workdir), "push", "--force",
                     "origin", f"HEAD:refs/heads/{BRANCH}"]
        last_error = None
        for attempt in range(1, 4):
            pushed = run(push_args, env=vault_env, check=False)
            if pushed.returncode == 0:
                log("Mirrored the encrypted, signed PostgreSQL snapshot to private Admin-Vault/mail-backups using Git SHA-256.")
                return
            last_error = (pushed.stderr or b"").decode("utf-8", "replace").strip()
            log(f"Admin-Vault SHA-256 mirror attempt {attempt}/3 failed.")
            if attempt < 3:
                time.sleep(5)
        raise RuntimeError("Unable to mirror the encrypted mail snapshot to Admin-Vault: "
                           + (last_error or "unknown Git error")[-1200:])

def repository():
    value = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
        raise RuntimeError("GITHUB_REPOSITORY is missing or invalid.")
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def signature_input(manifest_bytes, wrapped_key, encrypted_payload):
    return manifest_bytes + b"\n" + wrapped_key + b"\n" + encrypted_payload


def remote_snapshot(workdir):
    env = git_environment()
    repo_url = "https://github.com/" + repository() + ".git"
    run(["git", "init", "-q", str(workdir)], env=env)
    run(["git", "-C", str(workdir), "remote", "add", "origin", repo_url], env=env)
    listing = run(["git", "-C", str(workdir), "ls-remote", "--heads", "origin", f"refs/heads/{BRANCH}"], env=env, check=False)
    if listing.returncode:
        detail = (listing.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError("Unable to inspect the private mail-backups branch: " + detail[-1200:])
    if not listing.stdout.strip():
        return False
    fetched = run(["git", "-C", str(workdir), "fetch", "--depth=1", "origin", f"refs/heads/{BRANCH}"], env=env, check=False)
    if fetched.returncode:
        detail = (fetched.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError("Unable to fetch the latest private mail backup: " + detail[-1200:])
    return True


def extract_git_file(workdir, name, destination, env):
    with destination.open("wb") as output:
        result = run(["git", "-C", str(workdir), "show", f"FETCH_HEAD:{PREFIX}{name}"], env=env, stdout=output, check=False)
    if result.returncode:
        detail = (result.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(f"Mail backup is incomplete (missing {name}): {detail[-500:]}")


def verify_and_decrypt(manifest_path, payload_path, wrapped_path, signature_path, key):
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    canonical_manifest = canonical(manifest)
    if canonical_manifest != manifest_bytes:
        raise RuntimeError("Backup manifest is not canonical; refusing restore.")
    payload = payload_path.read_bytes()
    wrapped = wrapped_path.read_bytes()
    signature = signature_path.read_bytes()
    if manifest.get("format") not in {"UMN-MAIL-POSTGRES-BACKUP-v1", "UMN-MAIL-POSTGRES-BACKUP-v2"}:
        raise RuntimeError("Unsupported UMN Mail backup format.")
    if hashlib.sha256(payload).hexdigest() != manifest.get("payload_sha256"):
        raise RuntimeError("Encrypted database snapshot hash mismatch.")
    if hashlib.sha256(wrapped).hexdigest() != manifest.get("wrapped_key_sha256"):
        raise RuntimeError("Encrypted database key hash mismatch.")
    key.public_key().verify(
        signature,
        signature_input(canonical_manifest, wrapped, payload),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    data_key = key.decrypt(
        wrapped,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=AAD),
    )
    if len(data_key) != 32 or len(payload) < 13:
        raise RuntimeError("Backup encryption envelope is malformed.")
    dump = AESGCM(data_key).decrypt(payload[:12], payload[12:], AAD)
    return manifest, dump


def restore():
    database_url = os.environ.get("STALWART_DATABASE_URL", "").strip()
    if not database_url:
        raise RuntimeError("STALWART_DATABASE_URL is not available.")
    key = private_key()
    with tempfile.TemporaryDirectory(prefix="umn-mail-restore-") as temp:
        root = Path(temp)
        workdir = root / "repo"
        workdir.mkdir()
        env = git_environment()
        if not remote_snapshot(workdir):
            log("No previous snapshot exists yet; the newly provisioned PostgreSQL database is empty.")
            return
        manifest_path = root / "manifest.json"
        payload_path = root / "payload.enc"
        wrapped_path = root / "key.enc"
        signature_path = root / "signature.bin"
        extract_git_file(workdir, "manifest.json", manifest_path, env)
        extract_git_file(workdir, "payload.enc", payload_path, env)
        extract_git_file(workdir, "key.enc", wrapped_path, env)
        extract_git_file(workdir, "signature.bin", signature_path, env)
        manifest, dump = verify_and_decrypt(manifest_path, payload_path, wrapped_path, signature_path, key)
        config_bytes = None
        if manifest.get("format") == "UMN-MAIL-POSTGRES-BACKUP-v2":
            try:
                with tarfile.open(fileobj=io.BytesIO(dump), mode="r:gz") as archive:
                    allowed = {"database.dump", "stalwart-config.json", "umn-mail-ca.key", "umn-mail-ca.crt", "umn-mail-ca-managed", "bulwark-data.tar.gz", "bulwark-env", "bulwark-admin-password"}
                    members = {item.name: item for item in archive.getmembers() if item.isfile()}
                    if set(members) - allowed or "database.dump" not in members:
                        raise RuntimeError("Backup archive contains unexpected or missing files.")
                    db_file = archive.extractfile(members["database.dump"])
                    if db_file is None:
                        raise RuntimeError("Backup archive database dump is unreadable.")
                    dump = db_file.read()
                    if "stalwart-config.json" in members:
                        cfg_file = archive.extractfile(members["stalwart-config.json"])
                        config_bytes = cfg_file.read() if cfg_file else None
                    ca_key_bytes = None
                    ca_cert_bytes = None
                    if "umn-mail-ca.key" in members:
                        ca_key_file = archive.extractfile(members["umn-mail-ca.key"])
                        ca_key_bytes = ca_key_file.read() if ca_key_file else None
                    if "umn-mail-ca.crt" in members:
                        ca_cert_file = archive.extractfile(members["umn-mail-ca.crt"])
                        ca_cert_bytes = ca_cert_file.read() if ca_cert_file else None
                    managed_marker_bytes = None
                    if "umn-mail-ca-managed" in members:
                        marker_file = archive.extractfile(members["umn-mail-ca-managed"])
                        managed_marker_bytes = marker_file.read() if marker_file else None
                    bulwark_data_bytes = None
                    if "bulwark-data.tar.gz" in members:
                        item = archive.extractfile(members["bulwark-data.tar.gz"])
                        bulwark_data_bytes = item.read() if item else None
                    bulwark_env_bytes = None
                    if "bulwark-env" in members:
                        item = archive.extractfile(members["bulwark-env"])
                        bulwark_env_bytes = item.read() if item else None
                    bulwark_admin_password_bytes = None
                    if "bulwark-admin-password" in members:
                        item = archive.extractfile(members["bulwark-admin-password"])
                        bulwark_admin_password_bytes = item.read() if item else None
            except (tarfile.TarError, OSError) as exc:
                raise RuntimeError("Encrypted backup archive is corrupt.") from exc
            if bool(manifest.get("config_present")) != (config_bytes is not None):
                raise RuntimeError("Stalwart configuration presence does not match the signed manifest.")
            if config_bytes is not None and hashlib.sha256(config_bytes).hexdigest() != manifest.get("config_sha256"):
                raise RuntimeError("Stalwart config.json hash does not match the signed manifest.")
            if config_bytes is None and manifest.get("config_sha256"):
                raise RuntimeError("Backup manifest references a missing Stalwart config.json.")
            ca_mode = manifest.get("mail_ca_mode")
            if ca_mode is None:
                # Compatibility with older v2 snapshots, which stored only a private
                # key/certificate pair and the boolean mail_ca_present field.
                ca_mode = "private" if manifest.get("mail_ca_present") else "none"
            if ca_mode not in {"none", "private", "managed"}:
                raise RuntimeError("UMN Mail CA mode is unsupported.")
            if ca_mode == "private":
                if ca_key_bytes is None or ca_cert_bytes is None or managed_marker_bytes is not None:
                    raise RuntimeError("Private UMN Mail CA files do not match the signed manifest.")
                if hashlib.sha256(ca_key_bytes).hexdigest() != manifest.get("mail_ca_key_sha256"):
                    raise RuntimeError("UMN Mail CA private-key hash mismatch.")
                if hashlib.sha256(ca_cert_bytes).hexdigest() != manifest.get("mail_ca_cert_sha256"):
                    raise RuntimeError("UMN Mail CA certificate hash mismatch.")
            elif ca_mode == "managed":
                if ca_key_bytes is not None or ca_cert_bytes is None or managed_marker_bytes != b"managed-root-ca-v1\n":
                    raise RuntimeError("Managed UMN Root CA files do not match the signed manifest.")
                if hashlib.sha256(ca_cert_bytes).hexdigest() != manifest.get("mail_ca_cert_sha256"):
                    raise RuntimeError("Managed UMN Root CA certificate hash mismatch.")
            elif ca_key_bytes is not None or ca_cert_bytes is not None or managed_marker_bytes is not None:
                raise RuntimeError("Unexpected UMN Mail CA files in a no-CA snapshot.")
            optional_backup_parts = (
                ("bulwark_present", bulwark_data_bytes, "bulwark_sha256"),
                ("bulwark_env_present", bulwark_env_bytes, "bulwark_env_sha256"),
                ("bulwark_admin_password_present", bulwark_admin_password_bytes, "bulwark_admin_password_sha256"),
            )
            for present_key, data_bytes, hash_key in optional_backup_parts:
                expected_present = bool(manifest.get(present_key, False))
                if expected_present != (data_bytes is not None):
                    raise RuntimeError(f"Bulwark backup presence does not match the signed manifest ({present_key}).")
                if data_bytes is not None and hashlib.sha256(data_bytes).hexdigest() != manifest.get(hash_key):
                    raise RuntimeError(f"Bulwark backup integrity check failed ({hash_key}).")
        else:
            ca_key_bytes = None
            ca_cert_bytes = None
            managed_marker_bytes = None
            ca_mode = "none"
        dump_path = root / "stalwart.dump"
        dump_path.write_bytes(dump)
        run(["pg_restore", "--list", str(dump_path)])
        run(["pg_restore", "--clean", "--if-exists", "--no-owner", "--no-acl", "--exit-on-error", "--single-transaction", "--dbname", database_url, str(dump_path)])
        if config_bytes is not None:
            CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
            temporary = CONFIG_PATH.with_suffix(CONFIG_PATH.suffix + ".restore")
            temporary.write_bytes(config_bytes)
            os.chmod(temporary, 0o600)
            temporary.replace(CONFIG_PATH)
        MAIL_CA_KEY_PATH.unlink(missing_ok=True)
        MAIL_CA_CERT_PATH.unlink(missing_ok=True)
        MANAGED_CA_MARKER.unlink(missing_ok=True)
        if ca_mode == "private":
            MAIL_CA_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
            MAIL_CA_KEY_PATH.write_bytes(ca_key_bytes)
            os.chmod(MAIL_CA_KEY_PATH, 0o600)
            MAIL_CA_CERT_PATH.write_bytes(ca_cert_bytes)
            os.chmod(MAIL_CA_CERT_PATH, 0o644)
        elif ca_mode == "managed":
            MAIL_CA_CERT_PATH.parent.mkdir(parents=True, exist_ok=True)
            MAIL_CA_CERT_PATH.write_bytes(ca_cert_bytes)
            os.chmod(MAIL_CA_CERT_PATH, 0o644)
            MANAGED_CA_MARKER.write_bytes(managed_marker_bytes)
            os.chmod(MANAGED_CA_MARKER, 0o600)
        # Restore Bulwark only when the persistent local state is absent or empty.
        # A newer local installation always wins over an older remote snapshot.
        if manifest.get("format") == "UMN-MAIL-POSTGRES-BACKUP-v2":
            if bulwark_data_bytes is not None:
                local_state = run(["sudo", "find", str(BULWARK_DATA_PATH), "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"], check=False)
                if local_state.returncode != 0 or not local_state.stdout.strip():
                    stage = root / "bulwark-stage"
                    stage.mkdir()
                    try:
                        with tarfile.open(fileobj=io.BytesIO(bulwark_data_bytes), mode="r:gz") as app_archive:
                            for member in app_archive.getmembers():
                                relative = PurePosixPath(member.name)
                                if member.isdir() and member.name in {".", "./"}:
                                    continue
                                if relative.is_absolute() or ".." in relative.parts or not relative.parts:
                                    raise RuntimeError("Bulwark backup contains an unsafe path.")
                                if not (member.isdir() or member.isfile()):
                                    raise RuntimeError("Bulwark backup contains a link or unsupported file type.")
                                target = stage.joinpath(*relative.parts)
                                if member.isdir():
                                    target.mkdir(parents=True, exist_ok=True)
                                else:
                                    target.parent.mkdir(parents=True, exist_ok=True)
                                    source = app_archive.extractfile(member)
                                    if source is None:
                                        raise RuntimeError("Bulwark backup contains an unreadable file.")
                                    target.write_bytes(source.read())
                    except (tarfile.TarError, OSError) as exc:
                        raise RuntimeError("Encrypted Bulwark application backup is corrupt.") from exc
                    run(["sudo", "install", "-d", "-o", "1001", "-g", "1001", "-m", "0750", str(BULWARK_DATA_PATH)])
                    run(["sudo", "cp", "-a", str(stage) + "/.", str(BULWARK_DATA_PATH) + "/"])
                    run(["sudo", "chown", "-R", "1001:1001", str(BULWARK_DATA_PATH)])
                    log("Restored Bulwark Full application data from the verified encrypted snapshot.")
                else:
                    log("Kept existing local Bulwark Full data; it takes precedence over the remote snapshot.")
            if bulwark_env_bytes is not None and run(["sudo", "test", "-s", str(BULWARK_ENV_PATH)], check=False).returncode:
                temp_env = root / "bulwark-env.restore"
                temp_env.write_bytes(bulwark_env_bytes)
                os.chmod(temp_env, 0o600)
                run(["sudo", "install", "-d", "-m", "0750", "/etc"])
                run(["sudo", "install", "-m", "0600", str(temp_env), str(BULWARK_ENV_PATH)])
                log("Restored the encrypted-snapshot Bulwark runtime environment.")
            if bulwark_admin_password_bytes is not None and run(["sudo", "test", "-s", str(BULWARK_ADMIN_PASSWORD_PATH)], check=False).returncode:
                temp_password = root / "bulwark-admin-password.restore"
                temp_password.write_bytes(bulwark_admin_password_bytes)
                os.chmod(temp_password, 0o600)
                run(["sudo", "install", "-m", "0600", str(temp_password), str(BULWARK_ADMIN_PASSWORD_PATH)])
                run(["sudo", "chown", f"{os.getuid()}:{os.getgid()}", str(BULWARK_ADMIN_PASSWORD_PATH)])
                log("Restored the protected Bulwark Admin Console credential.")
        log("Restored and verified the signed PostgreSQL snapshot, Stalwart configuration, " + ca_mode + " mail CA state and optional Bulwark Full state from " + str(manifest.get("created_at", "unknown time")) + ".")


def backup():
    database_url = os.environ.get("STALWART_DATABASE_URL", "").strip()
    if not database_url:
        raise RuntimeError("STALWART_DATABASE_URL is not available.")
    key = private_key()
    with tempfile.TemporaryDirectory(prefix="umn-mail-backup-") as temp:
        root = Path(temp)
        dump_path = root / "stalwart.dump"
        run([
            "pg_dump", "--format=custom", "--compress=9", "--no-owner", "--no-acl",
            "--dbname", database_url, "--file", str(dump_path),
        ])
        run(["pg_restore", "--list", str(dump_path)])
        database_dump = dump_path.read_bytes()
        config_bytes = CONFIG_PATH.read_bytes() if CONFIG_PATH.is_file() else None
        ca_key_bytes = MAIL_CA_KEY_PATH.read_bytes() if MAIL_CA_KEY_PATH.is_file() else None
        ca_cert_bytes = MAIL_CA_CERT_PATH.read_bytes() if MAIL_CA_CERT_PATH.is_file() else None
        managed_ca = MANAGED_CA_MARKER.is_file()
        bulwark_data_bytes = None
        if run(["sudo", "test", "-d", str(BULWARK_DATA_PATH)], check=False).returncode == 0:
            with tempfile.NamedTemporaryFile(prefix="umn-bulwark-backup-", suffix=".tar.gz", delete=False) as app_file:
                bulwark_archive_path = Path(app_file.name)
            try:
                run(["sudo", "tar", "--numeric-owner", "-czf", str(bulwark_archive_path),
                     "-C", str(BULWARK_DATA_PATH), "."])
                bulwark_data_bytes = bulwark_archive_path.read_bytes()
            finally:
                bulwark_archive_path.unlink(missing_ok=True)
        bulwark_env_bytes = None
        if run(["sudo", "test", "-s", str(BULWARK_ENV_PATH)], check=False).returncode == 0:
            bulwark_env_bytes = run(["sudo", "cat", str(BULWARK_ENV_PATH)]).stdout
        bulwark_admin_password_bytes = None
        if run(["sudo", "test", "-s", str(BULWARK_ADMIN_PASSWORD_PATH)], check=False).returncode == 0:
            bulwark_admin_password_bytes = run(["sudo", "cat", str(BULWARK_ADMIN_PASSWORD_PATH)]).stdout
        if managed_ca:
            if ca_key_bytes is not None or ca_cert_bytes is None:
                raise RuntimeError("Managed UMN Root CA snapshot must contain its public certificate and no local private CA key.")
            ca_mode = "managed"
            marker_bytes = MANAGED_CA_MARKER.read_bytes()
            if marker_bytes != b"managed-root-ca-v1\n":
                raise RuntimeError("Managed UMN Root CA marker is invalid; refusing to publish a backup.")
        elif ca_key_bytes is not None and ca_cert_bytes is not None:
            ca_mode = "private"
            marker_bytes = None
        elif ca_key_bytes is None and ca_cert_bytes is None:
            ca_mode = "none"
            marker_bytes = None
        else:
            raise RuntimeError("UMN Mail CA key/certificate pair is incomplete; refusing to publish a partial snapshot.")
        archive_buffer = io.BytesIO()
        with tarfile.open(fileobj=archive_buffer, mode="w:gz") as archive:
            database_info = tarfile.TarInfo("database.dump")
            database_info.size = len(database_dump)
            database_info.mode = 0o600
            archive.addfile(database_info, io.BytesIO(database_dump))
            if config_bytes is not None:
                config_info = tarfile.TarInfo("stalwart-config.json")
                config_info.size = len(config_bytes)
                config_info.mode = 0o600
                archive.addfile(config_info, io.BytesIO(config_bytes))
            if ca_key_bytes is not None:
                ca_key_info = tarfile.TarInfo("umn-mail-ca.key")
                ca_key_info.size = len(ca_key_bytes)
                ca_key_info.mode = 0o600
                archive.addfile(ca_key_info, io.BytesIO(ca_key_bytes))
            if ca_cert_bytes is not None:
                ca_cert_info = tarfile.TarInfo("umn-mail-ca.crt")
                ca_cert_info.size = len(ca_cert_bytes)
                ca_cert_info.mode = 0o644
                archive.addfile(ca_cert_info, io.BytesIO(ca_cert_bytes))
            if managed_ca:
                marker_info = tarfile.TarInfo("umn-mail-ca-managed")
                marker_info.size = len(marker_bytes)
                marker_info.mode = 0o600
                archive.addfile(marker_info, io.BytesIO(marker_bytes))
            if bulwark_data_bytes is not None:
                info = tarfile.TarInfo("bulwark-data.tar.gz")
                info.size = len(bulwark_data_bytes)
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(bulwark_data_bytes))
            if bulwark_env_bytes is not None:
                info = tarfile.TarInfo("bulwark-env")
                info.size = len(bulwark_env_bytes)
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(bulwark_env_bytes))
            if bulwark_admin_password_bytes is not None:
                info = tarfile.TarInfo("bulwark-admin-password")
                info.size = len(bulwark_admin_password_bytes)
                info.mode = 0o600
                archive.addfile(info, io.BytesIO(bulwark_admin_password_bytes))
        dump = archive_buffer.getvalue()
        if len(dump) > MAX_PAYLOAD_BYTES:
            raise RuntimeError(
                f"Compressed PostgreSQL, Stalwart and Bulwark archive is {len(dump)} bytes; GitHub's single-object limit requires this Git backup target to stay below {MAX_PAYLOAD_BYTES} bytes. The previous valid snapshot was left untouched."
            )
        data_key = os.urandom(32)
        nonce = os.urandom(12)
        encrypted_payload = nonce + AESGCM(data_key).encrypt(nonce, dump, AAD)
        wrapped_key = key.public_key().encrypt(
            data_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=AAD),
        )
        manifest = {
            "format": "UMN-MAIL-POSTGRES-BACKUP-v2",
            "config_present": config_bytes is not None,
            "config_sha256": hashlib.sha256(config_bytes).hexdigest() if config_bytes is not None else None,
            "mail_ca_present": ca_key_bytes is not None and ca_cert_bytes is not None,
            "mail_ca_mode": ca_mode,
            "mail_ca_key_sha256": hashlib.sha256(ca_key_bytes).hexdigest() if ca_key_bytes is not None else None,
            "mail_ca_cert_sha256": hashlib.sha256(ca_cert_bytes).hexdigest() if ca_cert_bytes is not None else None,
            "bulwark_present": bulwark_data_bytes is not None,
            "bulwark_sha256": hashlib.sha256(bulwark_data_bytes).hexdigest() if bulwark_data_bytes is not None else None,
            "bulwark_env_present": bulwark_env_bytes is not None,
            "bulwark_env_sha256": hashlib.sha256(bulwark_env_bytes).hexdigest() if bulwark_env_bytes is not None else None,
            "bulwark_admin_password_present": bulwark_admin_password_bytes is not None,
            "bulwark_admin_password_sha256": hashlib.sha256(bulwark_admin_password_bytes).hexdigest() if bulwark_admin_password_bytes is not None else None,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "database": "stalwart",
            "pg_dump_format": "custom",
            "encryption": "AES-256-GCM",
            "key_wrap": "RSA-OAEP-SHA256",
            "signature": "RSA-PSS-SHA256",
            "payload_bytes": len(encrypted_payload),
            "payload_sha256": hashlib.sha256(encrypted_payload).hexdigest(),
            "wrapped_key_sha256": hashlib.sha256(wrapped_key).hexdigest(),
        }
        manifest_bytes = canonical(manifest)
        signature = key.sign(
            signature_input(manifest_bytes, wrapped_key, encrypted_payload),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        bundle = root / "bundle"
        bundle.mkdir()
        (bundle / "manifest.json").write_bytes(manifest_bytes)
        (bundle / "payload.enc").write_bytes(encrypted_payload)
        (bundle / "key.enc").write_bytes(wrapped_key)
        (bundle / "signature.bin").write_bytes(signature)

        workdir = root / "repo"
        env = git_environment()
        repo_url = "https://github.com/" + repository() + ".git"
        run(["git", "init", "-q", str(workdir)], env=env)
        run(["git", "-C", str(workdir), "config", "user.name", "UMN Mail Backup Bot"], env=env)
        run(["git", "-C", str(workdir), "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], env=env)
        run(["git", "-C", str(workdir), "remote", "add", "origin", repo_url], env=env)
        target = workdir / PREFIX
        target.mkdir(parents=True)
        for item in bundle.iterdir():
            shutil.copy2(item, target / item.name)
        run(["git", "-C", str(workdir), "add", "--all"], env=env)
        run(["git", "-C", str(workdir), "commit", "-m", "UMN Mail: encrypted signed PostgreSQL snapshot"], env=env)
        push_args = ["git", "-C", str(workdir), "push", "--force", "origin", f"HEAD:refs/heads/{BRANCH}"]
        last_push_error = None
        for attempt in range(1, 4):
            pushed = run(push_args, env=env, check=False)
            if pushed.returncode == 0:
                last_push_error = None
                break
            last_push_error = (pushed.stderr or b"").decode("utf-8", "replace").strip()
            log(f"Private snapshot upload attempt {attempt}/3 failed; retrying shortly.")
            if attempt < 3:
                time.sleep(5)
        if last_push_error is not None:
            raise RuntimeError("Unable to publish the encrypted snapshot after three attempts: " + last_push_error[-1200:])
        log(
            f"Published encrypted and signed PostgreSQL snapshot ({len(encrypted_payload)} bytes) "
            f"to private branch {BRANCH}; the branch contains only the latest snapshot."
        )
        mirror_encrypted_snapshot_to_vault(workdir, env)


def self_test():
    key = private_key()
    sample = b"UMN Mail backup cryptographic self-test"
    data_key = os.urandom(32)
    nonce = os.urandom(12)
    payload = nonce + AESGCM(data_key).encrypt(nonce, sample, AAD)
    wrapped = key.public_key().encrypt(
        data_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=AAD),
    )
    manifest = {
        "format": "UMN-MAIL-POSTGRES-BACKUP-v2",
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "wrapped_key_sha256": hashlib.sha256(wrapped).hexdigest(),
    }
    manifest_bytes = canonical(manifest)
    signature = key.sign(
        signature_input(manifest_bytes, wrapped, payload),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    with tempfile.TemporaryDirectory(prefix="umn-mail-crypto-test-") as temp:
        root = Path(temp)
        manifest_path = root / "manifest.json"
        payload_path = root / "payload.enc"
        wrapped_path = root / "key.enc"
        signature_path = root / "signature.bin"
        manifest_path.write_bytes(manifest_bytes)
        payload_path.write_bytes(payload)
        wrapped_path.write_bytes(wrapped)
        signature_path.write_bytes(signature)
        _, recovered = verify_and_decrypt(manifest_path, payload_path, wrapped_path, signature_path, key)
        if recovered != sample:
            raise RuntimeError("Backup cryptographic round-trip returned different plaintext.")
    log("RSA-OAEP key wrapping, AES-256-GCM encryption, SHA-256 integrity and RSA-PSS signature verification passed.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("restore", "backup", "self-test"))
    args = parser.parse_args()
    try:
        if args.action == "restore":
            restore()
        elif args.action == "backup":
            backup()
        else:
            self_test()
    except Exception as exc:
        log("ERROR: " + str(exc))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
