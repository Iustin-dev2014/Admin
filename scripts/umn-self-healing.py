#!/usr/bin/env python3
"""UMN Self-Healing prototype: bounded, allow-listed recovery for Admin API/CoreDNS.

Default mode is observe-only. --apply permits only:
  * starting the existing umn-coredns container (never creating/replacing it)
  * relaunching the Admin API only when its recorded PID is confirmed dead

It never touches PostgreSQL, Stalwart, mailbox data, credentials, Tailscale identity,
GitHub state, DNS records, or user/server data.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

WINDOW_SECONDS = 900
MAX_ACTIONS_PER_WINDOW = 2
HEALTH_TIMEOUT = 4


def log(path, event, **fields):
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {"time": int(time.time()), "component": "umn-self-healing", "event": event, **fields}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    print("[UMN Self-Healing] " + json.dumps(record, sort_keys=True), flush=True)


def read_state(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def process_status(pid_file):
    # Unknown is deliberately different from dead: a missing or malformed PID
    # file must never authorize launching a second copy of a service.
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        if pid <= 1:
            return "unknown", None
    except (OSError, ValueError):
        return "unknown", None
    try:
        os.kill(pid, 0)
        return "alive", pid
    except ProcessLookupError:
        return "dead", pid
    except PermissionError:
        return "alive", pid


def http_healthy(url):
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "UMN-Self-Healing/0.1"})
        with urllib.request.urlopen(request, timeout=HEALTH_TIMEOUT) as response:
            return response.status == 200
    except (OSError, urllib.error.URLError, TimeoutError):
        return False


def docker_state(container):
    try:
        result = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            text=True, capture_output=True, timeout=8, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    if result.returncode:
        return "missing"
    return "running" if result.stdout.strip().lower() == "true" else "stopped"


def permitted_action(state, key):
    now = int(time.time())
    history = [int(x) for x in state.get(key, []) if now - int(x) < WINDOW_SECONDS]
    if len(history) >= MAX_ACTIONS_PER_WINDOW:
        return False, history
    return True, history


def record_action(state, key, history):
    history.append(int(time.time()))
    state[key] = history


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--admin-host", default=os.environ.get("UMN_ADMIN_TAILSCALE_IP", ""))
    parser.add_argument("--admin-port", type=int, default=8787)
    parser.add_argument("--apply", action="store_true", help="execute the two narrowly allow-listed recoveries")
    parser.add_argument("--once", action="store_true", help="perform one health/recovery pass and exit")
    args = parser.parse_args()

    root = Path(args.repo_root).resolve()
    runtime = root / "runtime"
    logs = root / "logs"
    state_path = runtime / "umn-self-healing-state.json"
    audit_path = logs / "umn-self-healing.log"
    state = read_state(state_path)
    failures = []

    api_url = f"http://{args.admin_host}:{args.admin_port}/health" if args.admin_host else ""
    api_ok = bool(api_url and http_healthy(api_url))
    api_process, api_pid = process_status(runtime / "umn-api.pid")
    if not api_ok:
        log(audit_path, "health_failed", target="admin-api", process_state=api_process)
        if args.apply and api_process == "dead" and args.admin_host:
            allowed, history = permitted_action(state, "admin_api_relaunches")
            if allowed:
                command = [sys.executable, "server/umn_api.py", "--host", args.admin_host, "--port", str(args.admin_port)]
                output = (logs / "umn-api.log").open("a", encoding="utf-8")
                try:
                    child = subprocess.Popen(command, cwd=root, env=os.environ.copy(),
                                             stdin=subprocess.DEVNULL, stdout=output,
                                             stderr=subprocess.STDOUT, start_new_session=True)
                    output.close()
                    temporary = runtime / "umn-api.pid.tmp"
                    temporary.write_text(str(child.pid) + "\n", encoding="ascii")
                    os.chmod(temporary, 0o600)
                    os.replace(temporary, runtime / "umn-api.pid")
                    record_action(state, "admin_api_relaunches", history)
                    write_state(state_path, state)
                    log(audit_path, "action_executed", action="relaunch_admin_api", pid=child.pid)
                    for _ in range(15):
                        if http_healthy(api_url):
                            api_ok = True
                            log(audit_path, "recovery_verified", target="admin-api")
                            break
                        time.sleep(1)
                except OSError as exc:
                    log(audit_path, "action_failed", action="relaunch_admin_api", error=type(exc).__name__)
            else:
                log(audit_path, "circuit_open", target="admin-api", reason="relaunch_limit")
        if not api_ok:
            failures.append("admin-api")
    else:
        log(audit_path, "health_ok", target="admin-api", pid=api_pid)

    dns_state = docker_state("umn-coredns")
    if dns_state != "running":
        log(audit_path, "health_failed", target="coredns", state=dns_state)
        if args.apply and dns_state == "stopped":
            allowed, history = permitted_action(state, "coredns_starts")
            if allowed:
                result = subprocess.run(["docker", "start", "umn-coredns"],
                                        text=True, capture_output=True, timeout=20, check=False)
                if result.returncode == 0 and docker_state("umn-coredns") == "running":
                    record_action(state, "coredns_starts", history)
                    write_state(state_path, state)
                    log(audit_path, "recovery_verified", target="coredns", action="start_existing_container")
                    dns_state = "running"
                else:
                    log(audit_path, "action_failed", action="start_existing_coredns",
                        returncode=result.returncode)
            else:
                log(audit_path, "circuit_open", target="coredns", reason="start_limit")
        if dns_state != "running":
            failures.append("coredns")
    else:
        log(audit_path, "health_ok", target="coredns")

    bridge_pid_file = runtime / "umn-state-github-bridge.pid"
    bridge_ready = runtime / "umn-state-github-bridge.ready"
    bridge_process, _ = process_status(bridge_pid_file)
    bridge_alive = bridge_process == "alive"
    if not bridge_ready.is_file() or not bridge_alive:
        log(audit_path, "health_failed", target="state-bridge",
            ready=bridge_ready.is_file(), process_alive=bridge_alive,
            remediation="manual_review_required")
        failures.append("state-bridge")

    # Mail and database health remain governed by their existing safety gates.
    # This controller must never restart Stalwart after a failed signed backup.
    write_state(state_path, state)
    if failures:
        log(audit_path, "degraded", failed_targets=failures, apply=args.apply)
        return 2
    log(audit_path, "healthy", apply=args.apply)
    return 0


if __name__ == "__main__":
    sys.exit(main())
