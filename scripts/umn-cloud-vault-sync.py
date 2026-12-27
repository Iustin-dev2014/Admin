#!/usr/bin/env python3
"""Synchronize the Nextcloud data directory with the private Admin-Vault cloud-files branch.

Only Nextcloud user data is committed. Generated previews, temporary upload chunks,
logs and updater files stay local and can be regenerated.
"""
import argparse
import fcntl
import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import jwt
import requests

VAULT_REPOSITORY = "Iustin-dev2014/Admin-Vault"
VAULT_BRANCH = "cloud-files"
DATA_DIR = Path(os.environ.get("UMN_CLOUD_DATA_DIR", "/var/lib/umn-cloud-data"))
MAX_FILE_BYTES = 51 * 1024 * 1024
MAX_TOTAL_BYTES = 900 * 1024 * 1024
GIT_AUTHOR = "UMN Cloud Backup Bot"
GIT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
GITIGNORE = """# Nextcloud-generated data that can be recreated
/appdata_*/
/updater*/
/nextcloud.log
/.htaccess
/*/uploads/
/*/cache/
"""
STATUS_PATH = Path(os.environ.get("UMN_CLOUD_SYNC_STATUS_PATH", "runtime/umn-cloud-vault-sync.json"))


def write_status(status, **extra):
    STATUS_PATH.parent.mkdir(parents=True, exist_ok=True)
    previous = {}
    try:
        previous = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    payload = {
        "status": status,
        "updated_at": int(time.time()),
        "last_success_at": previous.get("last_success_at"),
        "last_error": None,
    }
    if status in {"restored", "synced"}:
        payload["last_success_at"] = payload["updated_at"]
    if status == "failed":
        payload["last_error"] = str(extra.pop("error", "unknown error"))[:500]
    payload.update(extra)
    temporary = STATUS_PATH.with_suffix(STATUS_PATH.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(STATUS_PATH)


def log(message):
    print(f"[UMN Cloud Vault] {message}", flush=True)


def run(args, *, env=None, check=True, stdout=subprocess.PIPE):
    result = subprocess.run(
        [str(x) for x in args],
        stdout=stdout,
        stderr=subprocess.PIPE,
        env=env,
        check=False,
    )
    if check and result.returncode:
        detail = (result.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError(f"Command failed ({args[0]}): {detail[-1400:]}")
    return result


def app_private_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    if not raw:
        raise RuntimeError("UMN_GH_APP_PRIVATE_KEY is unavailable.")
    raw = raw.replace("\\r\\n", "\n").replace("\\n", "\n")
    return raw


def vault_token():
    app_id = str(os.environ.get("UMN_GH_APP_ID", "")).strip()
    raw_key = app_private_key()
    if not app_id.isdigit():
        raise RuntimeError("UMN_GH_APP_ID is missing or invalid.")
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": app_id},
                         raw_key, algorithm="RS256")
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": "Bearer " + app_jwt,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    installation = requests.get(
        f"https://api.github.com/repos/{VAULT_REPOSITORY}/installation",
        headers=headers, timeout=20,
    )
    if installation.status_code != 200:
        raise RuntimeError(f"Admin-Vault GitHub App access failed (HTTP {installation.status_code}).")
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
        raise RuntimeError(f"Could not create an Admin-Vault contents token (HTTP {response.status_code}).")
    data = response.json()
    if data.get("permissions", {}).get("contents") not in ("write", "admin"):
        raise RuntimeError("Admin-Vault token lacks contents:write.")
    token = str(data.get("token", ""))
    if not token:
        raise RuntimeError("GitHub returned an empty Admin-Vault token.")
    print("::add-mask::" + token, flush=True)
    return token


def git_environment(token):
    import base64
    env = os.environ.copy()
    auth = base64.b64encode(("x-access-token:" + token).encode("utf-8")).decode("ascii")
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = "AUTHORIZATION: basic " + auth
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def configure_repository(env):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not (DATA_DIR / ".git").is_dir():
        run(["git", "init", "--quiet", "--object-format=sha256", str(DATA_DIR)], env=env)
    run(["git", "-C", DATA_DIR, "config", "user.name", GIT_AUTHOR], env=env)
    run(["git", "-C", DATA_DIR, "config", "user.email", GIT_EMAIL], env=env)
    run(["git", "-C", DATA_DIR, "config", "core.filemode", "false"], env=env)
    run(["git", "-C", DATA_DIR, "remote", "remove", "origin"], env=env, check=False)
    run(["git", "-C", DATA_DIR, "remote", "add", "origin",
         f"https://github.com/{VAULT_REPOSITORY}.git"], env=env)
    gitignore = DATA_DIR / ".gitignore"
    if not gitignore.exists():
        gitignore.write_text(GITIGNORE, encoding="utf-8")
    marker = DATA_DIR / ".ocdata"
    if not marker.exists():
        marker.write_text("# Nextcloud data directory marker\n", encoding="utf-8")


def remove_untracked_bootstrap_markers(env):
    for marker_name in (".gitignore", ".ocdata"):
        marker_path = DATA_DIR / marker_name
        if marker_path.exists():
            tracked = run(["git", "-C", DATA_DIR, "ls-files", "--error-unmatch", marker_name],
                          env=env, check=False)
            if tracked.returncode != 0:
                marker_path.unlink()


def branch_exists(env):
    result = run(["git", "-C", DATA_DIR, "ls-remote", "--heads", "origin",
                  f"refs/heads/{VAULT_BRANCH}"], env=env, check=False)
    if result.returncode:
        detail = (result.stderr or b"").decode("utf-8", "replace").strip()
        raise RuntimeError("Unable to inspect Admin-Vault cloud-files branch: " + detail[-1000:])
    return bool((result.stdout or b"").strip())


def restore():
    token = vault_token()
    env = git_environment(token)
    configure_repository(env)
    if branch_exists(env):
        # configure_repository creates local bootstrap markers before the remote
        # branch is known. Remove only those untracked bootstrap copies so Git
        # can safely check out their tracked versions from Admin-Vault.
        remove_untracked_bootstrap_markers(env)
        # Fetch the complete branch history: Cloud exposes per-file version
        # history and restore, so a shallow checkout would silently hide old versions.
        run(["git", "-C", DATA_DIR, "fetch", "origin",
             f"refs/heads/{VAULT_BRANCH}"], env=env)
        run(["git", "-C", DATA_DIR, "checkout", "-B", VAULT_BRANCH, "FETCH_HEAD"], env=env)
        log("Restored user files, versions and recycle-bin data from private Admin-Vault.")
    else:
        run(["git", "-C", DATA_DIR, "checkout", "-B", VAULT_BRANCH], env=env)
        run(["git", "-C", DATA_DIR, "add", "--all"], env=env)
        run(["git", "-C", DATA_DIR, "commit", "-m", "Initialize UMN Cloud user storage"], env=env)
        run(["git", "-C", DATA_DIR, "push", "-u", "origin", f"HEAD:refs/heads/{VAULT_BRANCH}"], env=env)
        log("Created the isolated Admin-Vault cloud-files branch; no existing Vault data was changed.")
    marker = DATA_DIR / ".ocdata"
    if not marker.exists():
        marker.write_text("# Nextcloud data directory marker\n", encoding="utf-8")
    log(f"Cloud data directory is ready at {DATA_DIR}.")
    write_status("restored", branch=VAULT_BRANCH)


def validate_limits():
    total = 0
    for root, dirs, files in os.walk(DATA_DIR):
        relative_root = Path(root).relative_to(DATA_DIR)
        dirs[:] = [
            d for d in dirs
            if d not in {".git"} and not d.startswith("appdata_")
            and not (relative_root == Path("nexora") and d == "workspaces")
        ]
        for name in files:
            path = Path(root) / name
            if path == DATA_DIR / ".gitignore" or path == DATA_DIR / ".ocdata":
                continue
            if any(part == "uploads" or part == "cache" for part in path.relative_to(DATA_DIR).parts):
                continue
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                raise RuntimeError(f"File exceeds the UMN Cloud beta limit of 50 MiB: {path.relative_to(DATA_DIR)}")
            total += size
            if total > MAX_TOTAL_BYTES:
                raise RuntimeError("UMN Cloud data exceeds the 900 MiB beta repository safety limit.")
    return total


def stage_vault_changes(env):
    # NEXORA runner workspaces are a separate runtime volume, not UMN Cloud
    # user files. Exclude them before Git scans the tree: files can be owned by
    # isolated runner UIDs and must never block or enter the Cloud Vault sync.
    run([
        "git", "-C", DATA_DIR, "add", "--all", "--", ".",
        ":(exclude)nexora/workspaces",
        ":(exclude)nexora/workspaces/**",
    ], env=env)


def sync():
    token = vault_token()
    env = git_environment(token)
    configure_repository(env)
    if not (DATA_DIR / ".git" / "HEAD").is_file():
        raise RuntimeError("Cloud storage repository was not initialized; run restore first.")
    # Lazy-staged cache objects are marked skip-worktree. Keep their Vault blobs
    # intact while absent, then re-enable tracking as soon as a user restores them.
    skipped = run(["git", "-C", DATA_DIR, "ls-files", "-t", "-z"], env=env).stdout or b""
    for record in skipped.split(b"\\0"):
        if not record.startswith(b"S "):
            continue
        relative = record[2:].decode("utf-8", "surrogateescape")
        if (DATA_DIR / relative).is_file():
            run(["git", "-C", DATA_DIR, "update-index", "--no-skip-worktree", "--", relative], env=env)
    total = validate_limits()
    stage_vault_changes(env)
    changed = run(["git", "-C", DATA_DIR, "diff", "--cached", "--quiet"], env=env, check=False)
    if changed.returncode == 0:
        log("No file changes to synchronize.")
        write_status("synced", branch=VAULT_BRANCH, bytes=total)
        return
    if changed.returncode != 1:
        raise RuntimeError("Could not inspect staged Cloud data changes.")
    run(["git", "-C", DATA_DIR, "commit", "-m",
         f"UMN Cloud: synchronize user files ({total} bytes)"], env=env)
    pushed = run(["git", "-C", DATA_DIR, "push", "origin",
                  f"HEAD:refs/heads/{VAULT_BRANCH}"], env=env, check=False)
    if pushed.returncode:
        # A concurrent Admin run may have advanced the branch. Rebase once and retry.
        run(["git", "-C", DATA_DIR, "fetch", "origin", VAULT_BRANCH], env=env)
        run(["git", "-C", DATA_DIR, "rebase", f"origin/{VAULT_BRANCH}"], env=env)
        run(["git", "-C", DATA_DIR, "push", "origin",
             f"HEAD:refs/heads/{VAULT_BRANCH}"], env=env)
    log(f"Synchronized {total} bytes of UMN Cloud user data to Admin-Vault/{VAULT_BRANCH}.")
    write_status("synced", branch=VAULT_BRANCH, bytes=total)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("restore", "sync"))
    args = parser.parse_args()
    lock_path = DATA_DIR.parent / ".umn-cloud-vault-sync.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with lock_path.open("a+") as lock_file:
            while True:
                try:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if os.environ.get("UMN_CLOUD_VAULT_SYNC_WAIT") != "1":
                        log("Another Admin-Vault operation is already active; this overlapping checkpoint is coalesced.")
                        return 0
                    log("Waiting for the active Admin-Vault sync to finish before the final persistence checkpoint.")
                    time.sleep(2)
            try:
                if args.action == "restore":
                    restore()
                else:
                    sync()
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    except Exception as exc:
        log("ERROR: " + str(exc))
        try:
            write_status("failed", error=type(exc).__name__ + ": " + str(exc))
        except Exception:
            pass
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
