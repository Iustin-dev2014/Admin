#!/usr/bin/env python3
"""Safe, Stalwart-aware Bulwark Full update controller for the UMN Admin Node."""
from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPOSITORY_API = "https://api.github.com/repos/bulwarkmail/webmail/releases?per_page=100"
IMAGE_REPOSITORY = "ghcr.io/bulwarkmail/webmail"
DATA_DIR = Path("/var/lib/umn-bulwark")
ENV_FILE = Path("/etc/umn-bulwark.env")
MAIL_CA_FILE = Path("/etc/umn/umn-mail-ca.crt")
BACKUP_DIR = Path("/var/backups/umn-bulwark")
STATUS_FILE = DATA_DIR / "update-status.json"
LOCK_FILE = Path("/run/lock/umn-bulwark-update.lock")
BOOTSTRAP_VERSION = "1.22.2"
STALWART_MINIMUM = (1, 0, 3)
BULWARK_BREAKING_VERSION = (1, 23, 0)


def version_tuple(value: str) -> tuple[int, int, int] | None:
    match = re.search(r"(?<!\d)(\d+)\.(\d+)\.(\d+)", str(value or ""))
    return tuple(int(part) for part in match.groups()) if match else None


def command(args: list[str], *, check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout, check=False,
    )
    if check and result.returncode:
        raise RuntimeError((result.stdout or "")[-5000:] or f"Command failed: {args[0]}")
    return result


def privileged(args: list[str], *, check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    if os.geteuid() == 0:
        return command(args, check=check, timeout=timeout)
    return command(["sudo", "-n", *args], check=check, timeout=timeout)


def detect_stalwart_version() -> str | None:
    candidates: list[str] = []
    for name in ("stalwart", "stalwart-mail", "stalwartd"):
        path = shutil.which(name)
        if path and path not in candidates:
            candidates.append(path)
    unit = privileged(["systemctl", "show", "-p", "ExecStart", "--value", "stalwart"], check=False)
    match = re.search(r"(?:^|[ {])path=([^ ;}]+)", unit.stdout or "")
    if match and match.group(1) not in candidates:
        candidates.insert(0, match.group(1))
    for binary in candidates:
        probe = privileged([binary, "--version"], check=False, timeout=15)
        version = version_tuple(probe.stdout or "")
        if version:
            return ".".join(str(x) for x in version)
    journal = privileged(["journalctl", "-u", "stalwart", "--no-pager", "-n", "120"], check=False)
    version = version_tuple(journal.stdout or "")
    return ".".join(str(x) for x in version) if version else None


def github_releases() -> list[dict]:
    request = urllib.request.Request(
        REPOSITORY_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "UMN-Bulwark-Update-Controller/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        payload = json.loads(response.read().decode("utf-8"))
    if not isinstance(payload, list):
        raise RuntimeError("Bulwark release API returned an unexpected response.")
    releases = []
    for item in payload:
        if not isinstance(item, dict) or item.get("draft") or item.get("prerelease"):
            continue
        tag = str(item.get("tag_name", "")).lstrip("v")
        parsed = version_tuple(tag)
        if parsed:
            releases.append({"version": ".".join(map(str, parsed)), "tuple": parsed, "tag": tag})
    if not releases:
        raise RuntimeError("No stable Bulwark release tags were returned by GitHub.")
    return sorted(releases, key=lambda item: item["tuple"], reverse=True)


def installed_version() -> tuple[str, str]:
    probe = privileged(
        ["docker", "inspect", "--format", "{{.Config.Image}}", "umn-bulwark"],
        check=False, timeout=15,
    )
    image = (probe.stdout or "").strip()
    if probe.returncode == 0 and image:
        tag = image.rsplit(":", 1)[-1]
        parsed = version_tuple(tag)
        if parsed:
            return ".".join(map(str, parsed)), image
    return BOOTSTRAP_VERSION, image or "container-not-present"


def build_status() -> dict:
    current, image = installed_version()
    stalwart = detect_stalwart_version()
    latest = None
    latest_compatible = BOOTSTRAP_VERSION
    blocked_reason = ""
    api_error = ""
    try:
        releases = github_releases()
        latest = releases[0]["version"]
        if stalwart is None:
            candidates = [item for item in releases if item["tuple"] < BULWARK_BREAKING_VERSION]
            blocked_reason = (
                "Versiunea Stalwart nu a putut fi verificată. Actualizările peste Bulwark 1.22.x "
                "rămân blocate în siguranță până când Stalwart 1.0.3+ este confirmat."
            )
        elif version_tuple(stalwart) < STALWART_MINIMUM:
            candidates = [item for item in releases if item["tuple"] < BULWARK_BREAKING_VERSION]
            blocked_reason = (
                f"Stalwart {stalwart} este sub 1.0.3. Bulwark 1.23.0+ nu este compatibil; "
                "rămânem pe ultima versiune sigură 1.22.x."
            )
        else:
            candidates = releases
        if candidates:
            latest_compatible = candidates[0]["version"]
    except Exception as exc:
        api_error = str(exc)[:500]
        blocked_reason = "Nu s-a putut verifica în siguranță catalogul oficial Bulwark; versiunea instalată este păstrată."
    current_tuple = version_tuple(current) or (0, 0, 0)
    target_tuple = version_tuple(latest_compatible) or current_tuple
    result = {
        "ok": True,
        "installed_version": current,
        "installed_image": image,
        "stalwart_version": stalwart or "unknown",
        "latest_upstream_version": latest,
        "latest_compatible_version": latest_compatible,
        "update_available": target_tuple > current_tuple,
        "blocked_reason": blocked_reason,
        "catalog_error": api_error,
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "backup_directory": str(BACKUP_DIR),
        "message": "",
    }
    if result["update_available"]:
        result["message"] = f"Bulwark {latest_compatible} este compatibil și poate fi instalat."
    elif blocked_reason:
        result["message"] = blocked_reason
    else:
        result["message"] = f"Bulwark {current} este deja la zi pentru Stalwart {stalwart or 'necunoscut'}."
    return result


def save_status(state: dict) -> None:
    if os.geteuid() == 0:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        temporary = STATUS_FILE.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o640)
        os.replace(temporary, STATUS_FILE)


def backup_data() -> Path:
    if DATA_DIR.is_symlink() or not DATA_DIR.is_dir():
        raise RuntimeError("Bulwark data directory is missing or is a symlink; refusing an update.")
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    total_bytes = sum(path.stat().st_size for path in DATA_DIR.rglob("*") if path.is_file() and not path.is_symlink())
    free_bytes = shutil.disk_usage(BACKUP_DIR).free
    if free_bytes < max(512 * 1024 * 1024, int(total_bytes * 1.35)):
        raise RuntimeError("Insufficient free disk space for a verified Bulwark data backup; update was not started.")
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive = BACKUP_DIR / f"bulwark-data-{stamp}.tar.gz"
    command(["tar", "--numeric-owner", "--acls", "--xattrs", "-czpf", str(archive), "-C", str(DATA_DIR), "."], timeout=900)
    if not archive.is_file() or archive.stat().st_size < 128:
        raise RuntimeError("Bulwark backup archive was not created correctly.")
    command(["tar", "-tzf", str(archive)], timeout=120)
    return archive


def admin_ip() -> str:
    extra = privileged(
        ["docker", "inspect", "--format", "{{json .HostConfig.ExtraHosts}}", "umn-bulwark"],
        check=False, timeout=15,
    )
    for entry in re.findall(r"mail\.umn\.internal:([0-9.]+)", extra.stdout or ""):
        return entry
    tailscale = privileged(["tailscale", "ip", "-4"], check=False, timeout=10)
    address = (tailscale.stdout or "").strip().splitlines()
    if address and re.fullmatch(r"[0-9.]+", address[0]):
        return address[0]
    raise RuntimeError("Admin Tailscale IP could not be determined; refusing to recreate Bulwark with a guessed host mapping.")


def wait_ready(timeout_seconds: int = 150) -> None:
    deadline = time.monotonic() + timeout_seconds
    last = "no response"
    while time.monotonic() < deadline:
        probe = command(
            ["curl", "--noproxy", "*", "--silent", "--show-error", "--max-time", "5",
             "-o", "/tmp/umn-bulwark-ready.json", "-w", "%{http_code}", "http://127.0.0.1:3000/api/ready"],
            check=False, timeout=10,
        )
        code = (probe.stdout or "").strip()
        if probe.returncode == 0 and code == "200":
            return
        last = f"curl exit={probe.returncode}, HTTP={code}"
        time.sleep(3)
    logs = privileged(["docker", "logs", "--tail", "80", "umn-bulwark"], check=False, timeout=20)
    raise RuntimeError(f"Bulwark did not pass /api/ready after the update ({last}).\n{(logs.stdout or '')[-5000:]}")


def restore_backup(archive: Path, stamp: str) -> None:
    staging = DATA_DIR.parent / f".umn-bulwark-restore-{stamp}"
    failed = DATA_DIR.parent / f"umn-bulwark-failed-data-{stamp}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(mode=0o750)
    command(["tar", "--numeric-owner", "--acls", "--xattrs", "-xzpf", str(archive), "-C", str(staging)], timeout=900)
    if DATA_DIR.exists():
        os.replace(DATA_DIR, failed)
    os.replace(staging, DATA_DIR)


def update() -> dict:
    if os.geteuid() != 0:
        raise RuntimeError("Bulwark updates must run through the root-owned update controller.")
    state = build_status()
    if not state["update_available"]:
        save_status(state)
        return state
    if not ENV_FILE.is_file() or ENV_FILE.is_symlink():
        raise RuntimeError("Persistent Bulwark environment file is missing or unsafe.")
    if not MAIL_CA_FILE.is_file() or MAIL_CA_FILE.is_symlink():
        raise RuntimeError("UMN Mail CA certificate is missing or unsafe.")
    old_container = privileged(["docker", "inspect", "umn-bulwark"], check=False, timeout=20)
    if old_container.returncode:
        raise RuntimeError("The active Bulwark container is missing; a version update cannot be performed safely.")
    target = state["latest_compatible_version"]
    image = f"{IMAGE_REPOSITORY}:{target}"
    privileged(["docker", "pull", image], timeout=900)
    archive = backup_data()
    ip = admin_ip()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rollback_name = f"umn-bulwark-rollback-{stamp}"
    new_started = False
    old_renamed = False
    old_stopped = False
    try:
        privileged(["docker", "stop", "--time", "30", "umn-bulwark"], timeout=60)
        old_stopped = True
        privileged(["docker", "rename", "umn-bulwark", rollback_name], timeout=30)
        old_renamed = True
        privileged([
            "docker", "run", "--detach", "--name", "umn-bulwark",
            "--restart", "unless-stopped", "--network", "host",
            "--add-host", f"mail.umn.internal:{ip}",
            "--env-file", str(ENV_FILE),
            "--volume", f"{DATA_DIR}:/app/data",
            "--volume", f"{MAIL_CA_FILE}:/etc/umn/umn-mail-ca.crt:ro",
            image,
        ], timeout=120)
        new_started = True
        wait_ready()
        # The previous container is no longer needed once the new image passes
        # readiness. Its data backup remains available for manual recovery.
        privileged(["docker", "rm", "-f", rollback_name], check=False, timeout=60)
        state.update({
            "ok": True,
            "installed_version": target,
            "installed_image": image,
            "update_available": False,
            "last_update_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "backup_file": str(archive),
            "message": f"Bulwark updated successfully to {target}; /api/ready passed and the previous container was retained until verification.",
        })
        save_status(state)
        return state
    except Exception as exc:
        rollback_errors = []
        data_restored = True
        if new_started:
            privileged(["docker", "rm", "-f", "umn-bulwark"], check=False, timeout=60)
            try:
                restore_backup(archive, stamp)
            except Exception as restore_exc:
                data_restored = False
                rollback_errors.append(f"data restore: {restore_exc}")
        if old_renamed:
            if data_restored:
                try:
                    privileged(["docker", "rename", rollback_name, "umn-bulwark"], timeout=30)
                    privileged(["docker", "start", "umn-bulwark"], timeout=60)
                    wait_ready(timeout_seconds=90)
                except Exception as rollback_exc:
                    rollback_errors.append(f"container rollback: {rollback_exc}")
            else:
                rollback_errors.append("The previous container remains stopped because the Bulwark data restore did not verify; the backup archive was preserved.")
        elif old_stopped:
            try:
                privileged(["docker", "start", "umn-bulwark"], timeout=60)
                wait_ready(timeout_seconds=90)
            except Exception as rollback_exc:
                rollback_errors.append(f"restart previous container: {rollback_exc}")
        rollback_ok = not rollback_errors and (old_stopped or old_renamed)
        if rollback_errors:
            rollback_message = "Bulwark update failed and rollback needs attention: " + "; ".join(rollback_errors)
        elif not old_stopped:
            rollback_message = "Update aborted before the active container was stopped; the existing Bulwark instance was left untouched."
        elif new_started:
            rollback_message = "Bulwark update failed; the previous container and verified data backup were restored."
        else:
            rollback_message = "Update aborted before the new image touched data; the previous container was restarted."
        state.update({
            "ok": False,
            "rolled_back": rollback_ok,
            "backup_file": str(archive),
            "error": str(exc)[:1000],
            "rollback_errors": rollback_errors,
            "message": rollback_message,
        })
        save_status(state)
        raise RuntimeError(json.dumps(state, ensure_ascii=False))


def main() -> int:
    action = sys.argv[1] if len(sys.argv) > 1 else "check"
    if action not in {"check", "status", "update", "auto"}:
        raise SystemExit("usage: umn-bulwark-update.py check|status|update|auto")
    try:
        if action in {"check", "status"}:
            state = build_status()
            save_status(state)
        else:
            LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
            with LOCK_FILE.open("w", encoding="utf-8") as lock_handle:
                try:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise RuntimeError("Another Bulwark update is already running; no second update was started.") from exc
                if action == "auto":
                    state = build_status()
                    if not state["update_available"]:
                        save_status(state)
                    else:
                        state = update()
                else:
                    state = update()
        print(json.dumps(state, ensure_ascii=False))
        return 0
    except Exception as exc:
        error = {"ok": False, "error": str(exc)[:1500], "message": "Bulwark update controller failed closed; the active container was not intentionally replaced."}
        if os.geteuid() == 0:
            try:
                save_status(error)
            except Exception:
                pass
        print(json.dumps(error, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
