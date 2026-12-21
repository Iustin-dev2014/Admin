"""Lifecycle management for isolated NEXORA Pages Wake-on-Request containers."""
from __future__ import annotations

import base64
import json
import re
import shlex
import socket
import threading
import time

_LOCKS: dict[str, threading.RLock] = {}
_LOCKS_GUARD = threading.Lock()


def _run(sp, runner, argv, timeout=180, check=True):
    command = " ".join(shlex.quote(str(part)) for part in argv)
    return sp.host(runner, command, timeout=timeout, check=check)


def validate_command(value) -> list[str]:
    if isinstance(value, str):
        if len(value) > 512:
            raise ValueError("command must be at most 512 characters")
        argv = shlex.split(value)
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        argv = value
    else:
        raise ValueError("command must be a command string or a list of arguments")
    if not argv or len(argv) > 32 or any(not item or len(item) > 256 or "\x00" in item for item in argv):
        raise ValueError("command must contain 1–32 non-empty arguments of at most 256 characters")
    return argv


def start_page(username: str, slug: str, command_json: str):
    """Start a dedicated gVisor container and wait for its HTTP port to become ready."""
    from server import umn_nexora_spawner as sp
    from server.umn_nexora_features import connect, set_pages_endpoint, _ensure

    _ensure()
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(slug.casefold(), threading.RLock())
    with lock:
        with connect() as db:
            existing = db.execute(
                "SELECT * FROM nexora_page_runtime WHERE subdomain=? COLLATE NOCASE", (slug,)
            ).fetchone()
        if existing:
            runner = {"id": existing["runner_id"], "kind": existing["runner_kind"], "ip": existing["runner_ip"]}
            state = _run(sp, runner, ["docker", "inspect", "-f", "{{.State.Running}}", existing["container_id"]],
                               timeout=15, check=False)
            if state.returncode == 0 and state.stdout.decode().strip().lower() == "true":
                with connect() as db:
                    db.execute("UPDATE nexora_page_runtime SET last_accessed=? WHERE subdomain=? COLLATE NOCASE",
                               (int(time.time()), slug))
                return existing["runner_ip"], int(existing["host_port"])
            stop_page(slug)

        argv = validate_command(json.loads(command_json))
        runner = sp.select_runner()
        sp.ensure_runtime(runner)
        sp.ensure_workspace_swap(runner)
        sp.ensure_image(runner)
        if sp.capacity(runner) < 0:
            raise RuntimeError(runner.get("capacity_error", "No eligible NEXORA runner is available."))

        job = sp.safe("page-" + username + "-" + slug, 48)
        container_name = "umn-nexora-" + sp.safe(job, 52)
        network_name = bridge = subnet = container_ip = None
        firewall_enabled = False
        try:
            # Recover cleanly if a previous interrupted start left an orphan with the deterministic name.
            _run(sp, runner, ["docker", "rm", "-f", container_name], timeout=30, check=False)
            network_name, bridge, subnet, container_ip = sp.network(runner, job)
            sp.firewall(runner, job, bridge, subnet, container_ip, True, True)
            firewall_enabled = True
            bind = "127.0.0.1" if runner["kind"] == "admin" else runner["ip"]
            memory = runner.get("memory_limit", sp.DEFAULT_MEMORY)
            swap = f"{int(memory[:-1]) + 10}g"
            ca = base64.b64encode(sp.ROOT_CA_PATH.read_bytes()).decode() if sp.ROOT_CA_PATH.is_file() else ""
            args = [
                "docker", "run", "-d", "--name", container_name,
                "--label", "umn.nexora.managed=true", "--label", "umn.nexora.page=" + slug,
                "--label", "umn.nexora.user=" + username, "--runtime=runsc",
                "--network", network_name, "--ip", container_ip, "--publish", f"{bind}::8080",
                "--cpus", str(runner.get("cpu_limit", sp.DEFAULT_CPUS)),
                "--memory", memory, "--memory-swap", swap, "--pids-limit", "128",
                "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "--user", "1000:1000",
                "--tmpfs", "/workspace:rw,nosuid,nodev,size=10g,uid=1000,gid=1000",
                "--tmpfs", "/home/nexora:rw,nosuid,nodev,size=512m,uid=1000,gid=1000",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m,uid=1000,gid=1000",
                "-e", "HOME=/home/nexora", "-e", "NEXORA_WORKSPACE=/workspace", "-e", "PORT=8080", "-e", "HOST=0.0.0.0",
                "-e", "JUPYTER_RUNTIME_DIR=/tmp/jupyter/runtime", "-e", "JUPYTER_DATA_DIR=/tmp/jupyter/data", "-e", "JUPYTER_CONFIG_DIR=/tmp/jupyter/config",
                "-e", "PIP_CERT=/tmp/umn-ca-bundle.crt", "-e", "SSL_CERT_FILE=/tmp/umn-ca-bundle.crt", "-e", "REQUESTS_CA_BUNDLE=/tmp/umn-ca-bundle.crt",
                "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1", "-e", "PIP_NO_INPUT=1",
                "-e", "HTTP_PROXY=http://" + sp.ADMIN_IP + ":" + str(sp.PROXY_PORT),
                "-e", "HTTPS_PROXY=http://" + sp.ADMIN_IP + ":" + str(sp.PROXY_PORT),
                "-e", "PIP_INDEX_URL=https://pypi.api.umn.internal/simple",
                "-e", "UMN_ROOT_CA_B64=" + ca,
                "--entrypoint", "/usr/local/bin/nexora-entrypoint", sp.IMAGE, "/bin/sleep", "infinity",
            ]
            cid = _run(sp, runner, args, timeout=180).stdout.decode().strip()[:64]
            if not re.fullmatch(r"[a-f0-9]{12,64}", cid):
                raise RuntimeError("Docker returned an invalid published-page container ID.")
            sp.restore(runner, cid, username, root_mode=False)
            _run(sp, runner, ["docker", "exec", "-d", "--workdir", "/workspace", cid, *argv], timeout=30)
            mapping = _run(sp, runner, ["docker", "port", cid, "8080/tcp"], timeout=20).stdout.decode().strip().splitlines()
            if not mapping or ":" not in mapping[0]:
                raise RuntimeError("Docker did not publish the page HTTP port.")
            _, port_text = mapping[0].rsplit(":", 1)
            port = int(port_text)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection((bind, port), timeout=2):
                        break
                except OSError:
                    time.sleep(1)
            else:
                raise RuntimeError("The configured command did not open HTTP port 8080 within 90 seconds.")

            with connect() as db:
                db.execute(
                    "INSERT OR REPLACE INTO nexora_page_runtime "
                    "(subdomain,username,runner_id,runner_kind,runner_ip,container_id,network_name,bridge,subnet,container_ip,host_port,last_accessed) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (slug, username, runner["id"], runner["kind"], runner["ip"], cid,
                     network_name, bridge, subnet, container_ip, port, int(time.time())),
                )
            set_pages_endpoint(username, bind, port, subdomain=slug)
            return bind, port
        except Exception:
            try:
                _run(sp, runner, ["docker", "rm", "-f", container_name], timeout=30, check=False)
            except Exception:
                pass
            if network_name:
                try:
                    _run(sp, runner, ["docker", "network", "rm", network_name], timeout=30, check=False)
                except Exception:
                    pass
            if firewall_enabled:
                try:
                    sp.firewall(runner, job, bridge, subnet, container_ip, False)
                except Exception:
                    pass
            raise


def stop_page(slug: str) -> bool:
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(slug.casefold(), threading.RLock())
    with lock:
        return _stop_page_locked(slug)


def _stop_page_locked(slug: str) -> bool:
    from server import umn_nexora_spawner as sp
    from server.umn_nexora_features import connect, _ensure

    _ensure()
    with connect() as db:
        row = db.execute("SELECT * FROM nexora_page_runtime WHERE subdomain=? COLLATE NOCASE", (slug,)).fetchone()
    if not row:
        return False
    runner = {"id": row["runner_id"], "kind": row["runner_kind"], "ip": row["runner_ip"]}
    # Persist changes from the isolated page container before removing its tmpfs workspace.
    state = _run(sp, runner, ["docker", "inspect", "-f", "{{.State.Running}}", row["container_id"]], timeout=15, check=False)
    if state.returncode == 0 and state.stdout.decode().strip().lower() == "true":
        sp.snapshot(runner, row["container_id"], row["username"])
    elif state.returncode != 0 and "no such" not in state.stderr.decode(errors="replace").lower():
        raise RuntimeError("Cannot reach the published-page runner; preserving its runtime record and workspace.")
    _run(sp, runner, ["docker", "rm", "-f", row["container_id"]], timeout=45, check=False)
    _run(sp, runner, ["docker", "network", "rm", row["network_name"]], timeout=30, check=False)
    try:
        job = sp.safe("page-" + row["username"] + "-" + slug, 48)
        sp.firewall(runner, job, row["bridge"], row["subnet"], row["container_ip"], False)
    except Exception:
        pass
    with connect() as db:
        db.execute("DELETE FROM nexora_page_runtime WHERE subdomain=? COLLATE NOCASE", (slug,))
        db.execute("UPDATE nexora_pages SET active=0,port=0,updated_at=? WHERE subdomain=? COLLATE NOCASE",
                   (int(time.time()), slug))
    return True


async def reap_idle_pages():
    import asyncio
    from server.umn_nexora_features import connect, _ensure

    _ensure()
    while True:
        try:
            cutoff = int(time.time()) - 1800
            with connect() as db:
                stale = [row[0] for row in db.execute(
                    "SELECT subdomain FROM nexora_page_runtime WHERE last_accessed<?", (cutoff,)
                )]
            for slug in stale:
                await asyncio.to_thread(stop_page, slug)
        except Exception:
            pass
        await asyncio.sleep(60)


def stop_user_pages(username: str) -> int:
    """Checkpoint and stop all dedicated Pages containers before a notebook resumes."""
    from server.umn_nexora_features import connect, _ensure
    _ensure()
    with connect() as db:
        slugs = [row[0] for row in db.execute("SELECT subdomain FROM nexora_page_runtime WHERE username=? COLLATE NOCASE", (username,))]
    stopped = 0
    for slug in slugs:
        if stop_page(slug):
            stopped += 1
    return stopped
