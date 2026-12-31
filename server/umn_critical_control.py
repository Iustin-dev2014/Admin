"""DASHBIRD emergency control plane: separately re-authenticated service inventory and lifecycle."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import os
import re
import subprocess
import tempfile
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

LOGGER = logging.getLogger("umn-critical-control")
PROTECTED_UNITS = {
    "nginx.service", "umn-nginx.service", "tailscaled.service", "umn-tailscale.service", "docker.service", "containerd.service",
    "ssh.service", "sshd.service", "systemd-resolved.service", "systemd-networkd.service",
    "dbus.service", "cron.service", "umn-coredns.service", "umn-admin-api.service", "umn-admin-node.service",
}
PROTECTED_CONTAINERS = {"umn-coredns", "umn-tailscale", "tailscale", "umn-admin-api", "umn-admin-node", "dashbird-admin"}
SERVICE_PREFIXES = ("umn-",)
MANAGED_CONTAINER_PREFIXES = ("umn-", "nextcloud", "stalwart", "redis", "postgres", "mariadb", "mysql", "minio", "rabbitmq", "jupyter", "nexora", "vgpu", "pypi", "ollama", "llama", "bulwark", "php", "apache", "memcached")
EXTRA_SERVICE_PATTERNS = ("postgresql", "postgresql@", "stalwart", "bulwark", "redis", "jupyterhub", "jupyter", "nexora", "nextcloud", "vgpu", "pypi", "minio", "ollama", "llama", "rabbitmq", "mariadb", "mysql", "memcached", "php", "apache2")
UNIT_RE = re.compile(r"^[A-Za-z0-9_.@:-]{1,160}\.service$")
CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
HOSTS_BY_SERVICE = {
    "umn-cloud": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal"),
    "umn-nextcloud": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal"),
    "nextcloud": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal"),
    "postgresql": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal", "nexora.umn.internal"),
    "postgres": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal", "nexora.umn.internal"),
    "umn-postgres": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal", "nexora.umn.internal"),
    "umn-redis": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal", "nexora.umn.internal"),
    "umn-minio": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal"),
    "umn-rabbitmq": ("nexora.umn.internal",),
    "stalwart": ("mail.umn.internal",),
    "umn-bulwark": ("mail.umn.internal",),
    "umn-mail": ("mail.umn.internal",),
    "umn-nexora": ("nexora.umn.internal",),
    "umn-vgpu": ("vgpu.umn.internal",),
    "umn-pypi": ("pypi.api.umn.internal",),
    "umn-nexora-pypi": ("pypi.api.umn.internal",),
    "nexora": ("nexora.umn.internal",),
    "jupyterhub": ("nexora.umn.internal",),
    "jupyter": ("nexora.umn.internal",),
    "bulwark": ("mail.umn.internal",),
    "vgpu": ("vgpu.umn.internal",),
    "pypi": ("pypi.api.umn.internal",),
    "redis": ("cloud.umn.internal", "legacy.cloud.umn.internal", "share.cloud.umn.internal", "nexora.umn.internal"),
    "mariadb": ("cloud.umn.internal",),
    "mysql": ("cloud.umn.internal",),
    "memcached": ("cloud.umn.internal",),
    "php": ("cloud.umn.internal",),
    "apache2": ("cloud.umn.internal",),
    "rabbitmq": ("nexora.umn.internal",),
    "minio": ("cloud.umn.internal",),
}
STATE_PATH = Path(os.environ.get("UMN_CRITICAL_CONTROL_STATE", str(Path(__file__).resolve().parents[1] / "database" / "critical-control-state.json")))
NGINX_MAP_PATH = "/etc/nginx/umn/critical-control.map"
UMN_HOSTS_FILE = Path(__file__).resolve().parents[1] / "database" / "hosts.umn.internal"
UMN_WEBSITE_SITES_FILE = Path(__file__).resolve().parents[1] / "database" / "website-sites.json"
_LOCK = threading.RLock()
_SINGLE_ACTION_LOCK = threading.Lock()
_CANCEL_EVENT = threading.Event()
_GLOBAL_OPERATION_QUEUE: list[str] = []
_GLOBAL_OPERATION_SITE_POLICIES: list[str] = []
_GLOBAL_QUEUE_ACTIVE = False

class OperationCancelled(RuntimeError):
    """Raised between lifecycle steps after the operator requests cancellation."""


def _check_cancelled() -> None:
    if _CANCEL_EVENT.is_set():
        raise OperationCancelled("Cancellation requested. The current operation stopped between safe lifecycle steps.")


_JOB: dict[str, Any] = {"id": "", "action": "", "state": "idle", "progress": 0, "completed": 0, "total": 0, "message": "Ready.", "steps": [], "updated_at": 0}
_AUTH_FAILURES: dict[str, list[float]] = {}


def _run(args: list[str], timeout: int = 25) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)


def _sudo(args: list[str], timeout: int = 25) -> subprocess.CompletedProcess[str]:
    return _run(["sudo", "-n", *args], timeout=timeout)


PROTECTED_CONFIRMATION = "I UNDERSTAND THE CONTROL PLANE WILL BE INTERRUPTED"
PROTECTED_START_CONFIRMATION = "I UNDERSTAND THIS PROTECTED COMPONENT WILL BE STARTED"
RECOVERY_CRITICAL_UNITS = {
    "nginx.service", "umn-nginx.service", "tailscaled.service", "umn-tailscale.service",
    "docker.service", "containerd.service", "ssh.service", "sshd.service",
    "systemd-resolved.service", "systemd-networkd.service", "dbus.service",
    "umn-coredns.service", "umn-admin-api.service", "umn-admin-node.service",
}
RECOVERY_CRITICAL_CONTAINERS = {
    "umn-coredns", "umn-tailscale", "tailscale", "umn-admin-api", "umn-admin-node", "dashbird-admin",
}


def _is_protected_unit(unit: str) -> bool:
    return unit in PROTECTED_UNITS or unit.startswith(("umn-admin", "tailscaled"))


def _is_protected_container(name: str) -> bool:
    return name in PROTECTED_CONTAINERS or name.startswith("umn-admin")


def _is_recovery_critical_target(kind: str, name: str) -> bool:
    return (kind == "service" and name in RECOVERY_CRITICAL_UNITS) or (
        kind == "container" and name in RECOVERY_CRITICAL_CONTAINERS
    )


def _dispatch_admin_node_recovery(reason: str) -> dict[str, Any]:
    """Queue a fresh Admin Node workflow before a protected control-plane stop."""
    # This module is loaded from the sibling server directory by umn_api.py.
    # Import it as a top-level sibling so workflow recovery also works when the
    # Admin API was launched as a script (where the parent "server" package is
    # not importable from sys.path).
    if __package__:
        from . import umn_personal_runner_admin as runner_admin
    else:
        import umn_personal_runner_admin as runner_admin
    repository = "Iustin-dev2014/Admin"
    token = runner_admin.github_app_token(repository, {"actions": "write"})
    response = runner_admin.requests.post(
        "https://api.github.com/repos/" + repository +
        "/actions/workflows/umn-admin-node.yml/dispatches",
        headers=runner_admin._github_headers(token), json={"ref": "main"}, timeout=20,
    )
    if response.status_code != 204:
        raise RuntimeError("Admin Node recovery workflow dispatch failed (HTTP " +
                           str(response.status_code) + "): " + str(response.text or "")[-300:])
    return {"accepted": True, "reason": reason[:180], "workflow": "umn-admin-node.yml"}


def _state_file() -> dict[str, Any]:
    try:
        value = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(value: dict[str, Any]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".critical-control-", dir=str(STATE_PATH.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, STATE_PATH)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _is_managed_unit(unit: str) -> bool:
    if not UNIT_RE.fullmatch(unit) or unit in PROTECTED_UNITS:
        return False
    if unit.startswith("umn-admin") or unit.startswith("tailscaled"):
        return False
    base = unit[:-8]
    # systemd lists template definitions such as apache2@.service alongside
    # concrete instances. "systemctl show apache2@.service" is invalid:
    # only query an instantiated unit (apache2@site.service), never the bare
    # template. This prevents one template from failing the whole inventory.
    if "@" in base and not base.split("@", 1)[1]:
        return False
    return base.startswith(SERVICE_PREFIXES) or any(base == p or base.startswith(p) for p in EXTRA_SERVICE_PATTERNS)


def _is_managed_container(name: str) -> bool:
    # Expose every real Docker container to the owner, not only containers whose
    # names happen to match a historic UMN prefix. Recovery-critical containers
    # remain explicitly protected from stop/start operations and are never killable
    # through the root Task Manager. Process command lines are also sanitized before
    # they are returned to the authenticated Control Panel.
    return bool(CONTAINER_RE.fullmatch(name)) and name not in PROTECTED_CONTAINERS and not name.startswith("umn-admin")


def _bulk_lifecycle_eligible(kind: str, item: dict[str, Any] | None) -> bool:
    """Only explicitly manageable, non-protected live inventory may enter bulk actions."""
    if not isinstance(item, dict) or item.get("protected") or not item.get("manageable", False):
        return False
    name = str(item.get("name") or "")
    if kind == "service":
        return bool(item.get("available")) and _is_managed_unit(name)
    if kind == "container":
        return _is_managed_container(name)
    return False


def _host_metrics() -> dict[str, Any]:
    memory: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, raw = line.split(":", 1)
            value = raw.strip().split()[0]
            if value.isdigit():
                memory[key] = int(value) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        load_average = [round(float(value), 2) for value in os.getloadavg()]
    except (OSError, AttributeError):
        load_average = []
    try:
        uptime_seconds = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        uptime_seconds = 0.0
    try:
        disk = shutil.disk_usage("/")
        disk_data = {"total_bytes": disk.total, "used_bytes": disk.used, "free_bytes": disk.free}
    except OSError:
        disk_data = {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0}
    total_memory = memory.get("MemTotal", 0)
    available_memory = memory.get("MemAvailable", memory.get("MemFree", 0))
    swap_total = memory.get("SwapTotal", 0)
    swap_free = memory.get("SwapFree", 0)
    try:
        process_count = sum(1 for entry in Path("/proc").iterdir() if entry.name.isdigit())
    except OSError:
        process_count = 0
    try:
        fs = os.statvfs("/")
        inode_total, inode_free = int(fs.f_files), int(fs.f_ffree)
    except OSError:
        inode_total, inode_free = 0, 0
    cpu_model = ""
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith(("model name", "hardware")) and ":" in line:
                cpu_model = line.split(":", 1)[1].strip()
                if cpu_model:
                    break
    except OSError:
        pass
    os_release: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                os_release[key] = value.strip().strip('"')
    except OSError:
        pass
    return {
        "hostname": os.uname().nodename if hasattr(os, "uname") else os.environ.get("HOSTNAME", "Admin Node"),
        "kernel": os.uname().release if hasattr(os, "uname") else "",
        "architecture": os.uname().machine if hasattr(os, "uname") else "",
        "os_name": os_release.get("PRETTY_NAME", os_release.get("NAME", "Unknown OS")),
        "os_version": os_release.get("VERSION_ID", ""),
        "cpu_model": cpu_model,
        "cpu_count": os.cpu_count() or 0,
        "process_count": process_count,
        "load_average": load_average,
        "uptime_seconds": int(uptime_seconds),
        "memory_total_bytes": total_memory,
        "memory_used_bytes": max(0, total_memory - available_memory),
        "memory_available_bytes": available_memory,
        "memory_cached_bytes": memory.get("Cached", 0) + memory.get("SReclaimable", 0),
        "memory_buffers_bytes": memory.get("Buffers", 0),
        "memory_dirty_bytes": memory.get("Dirty", 0),
        "swap_cached_bytes": memory.get("SwapCached", 0),
        "swap_total_bytes": swap_total,
        "swap_used_bytes": max(0, swap_total - swap_free),
        "swap_free_bytes": swap_free,
        "disk": {**disk_data, "inodes_total": inode_total, "inodes_free": inode_free, "inodes_used": max(0, inode_total - inode_free)},
    }


def _unit_inventory() -> list[dict[str, Any]]:
    result = _sudo(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager"], timeout=20)
    if result.returncode:
        raise RuntimeError("systemd inventory unavailable: " + (result.stderr or result.stdout)[-500:])
    # Inventory is intentionally broader than lifecycle permissions: every installed
    # and currently loaded systemd service must be visible to the owner. Protected
    # infrastructure units remain visible but are marked non-manageable below.
    units_set: set[str] = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if fields and UNIT_RE.fullmatch(fields[0]):
            base = fields[0][:-8]
            if not ("@" in base and not base.split("@", 1)[1]):
                units_set.add(fields[0])
    loaded = _sudo(["systemctl", "list-units", "--all", "--type=service", "--no-legend", "--no-pager"], timeout=25)
    if loaded.returncode == 0:
        for line in loaded.stdout.splitlines():
            fields = line.split()
            if fields and UNIT_RE.fullmatch(fields[0]):
                base = fields[0][:-8]
                if not ("@" in base and not base.split("@", 1)[1]):
                    units_set.add(fields[0])
    units = sorted(units_set)
    if not units:
        return []
    properties = [
        "Id", "LoadState", "ActiveState", "SubState", "MainPID", "MemoryCurrent",
        "CPUUsageNSec", "Description", "UnitFileState", "FragmentPath", "NRestarts",
        "ExecMainStartTimestamp", "Result", "TasksCurrent", "TasksMax", "MemoryMax",
        "CPUQuotaPerSecUSec", "ExecStart", "ExecStop", "ExecReload", "User", "Group",
        "WorkingDirectory", "Type", "Restart", "KillMode", "ActiveEnterTimestamp",
        "InactiveEnterTimestamp", "ExecMainStatus", "ControlPID", "InvocationID",
        "Slice", "TimeoutStartUSec", "TimeoutStopUSec",
        "CPUWeight", "IOWeight", "MemoryPeak", "MemorySwapMax", "TasksAccounting",
        "CPUAccounting", "MemoryAccounting", "IOAccounting", "ConditionResult", "AssertResult",
        "UnitFilePreset", "RestartUSec", "StartLimitBurst", "StartLimitIntervalUSec",
        "OOMPolicy", "Delegate", "PrivateTmp", "ProtectSystem", "ProtectHome",
        "NoNewPrivileges", "IPAddressAllow", "IPAddressDeny", "RestrictAddressFamilies",
        "SystemCallFilter", "ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths",
        "After", "Before", "Requires", "Wants", "Conflicts", "PartOf", "BindsTo",
        "TriggeredBy", "Triggers",
    ]
    command = ["systemctl", "show", "--no-pager"]
    for prop in properties:
        command.extend(["-p", prop])
    detail = _sudo([*command, *units], timeout=75)
    if detail.returncode:
        raise RuntimeError("systemd detail inventory unavailable: " + (detail.stderr or detail.stdout)[-500:])
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in detail.stdout.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key == "Id" and current.get("Id"):
            blocks.append(current)
            current = {}
        current[key] = value
    if current:
        blocks.append(current)
    by_unit = {item.get("Id", ""): item for item in blocks}
    found = []
    for unit in units:
        values = by_unit.get(unit, {})
        active = values.get("ActiveState", "unknown")
        found.append({
            "id": unit, "type": "service", "name": unit,
            "manageable": _is_managed_unit(unit),
            "protected": unit in PROTECTED_UNITS or unit.startswith("umn-admin") or unit.startswith("tailscaled"),
            "state": active.upper(), "substate": values.get("SubState", "unknown"),
            "pid": int(values.get("MainPID", "0") or 0),
            "memory_bytes": int(values.get("MemoryCurrent", "0") or 0) if values.get("MemoryCurrent", "").isdigit() else 0,
            "cpu_time_ns": int(values.get("CPUUsageNSec", "0") or 0) if values.get("CPUUsageNSec", "").isdigit() else 0,
            "description": values.get("Description", unit),
            "enabled": values.get("UnitFileState", "unknown"),
            "load_state": values.get("LoadState", "unknown"),
            "fragment_path": values.get("FragmentPath", ""),
            "restarts": int(values.get("NRestarts", "0") or 0) if values.get("NRestarts", "").isdigit() else 0,
            "started_at": values.get("ExecMainStartTimestamp", ""),
            "result": values.get("Result", ""),
            "tasks_current": values.get("TasksCurrent", ""),
            "tasks_max": values.get("TasksMax", ""),
            "memory_max": values.get("MemoryMax", ""),
            "cpu_quota": values.get("CPUQuotaPerSecUSec", ""),
            "exec_start": values.get("ExecStart", "")[:3000],
            "exec_stop": values.get("ExecStop", "")[:2000],
            "exec_reload": values.get("ExecReload", "")[:1200],
            "user": values.get("User", ""),
            "group": values.get("Group", ""),
            "working_directory": values.get("WorkingDirectory", ""),
            "service_type": values.get("Type", ""),
            "restart_policy": values.get("Restart", ""),
            "kill_mode": values.get("KillMode", ""),
            "active_since": values.get("ActiveEnterTimestamp", ""),
            "inactive_since": values.get("InactiveEnterTimestamp", ""),
            "exec_main_status": values.get("ExecMainStatus", ""),
            "control_pid": int(values.get("ControlPID", "0") or 0) if values.get("ControlPID", "").isdigit() else 0,
            "invocation_id": values.get("InvocationID", ""),
            "slice": values.get("Slice", ""),
            "timeout_start": values.get("TimeoutStartUSec", ""),
            "timeout_stop": values.get("TimeoutStopUSec", ""),
            "cpu_weight": values.get("CPUWeight", ""),
            "io_weight": values.get("IOWeight", ""),
            "memory_peak": values.get("MemoryPeak", ""),
            "memory_swap_max": values.get("MemorySwapMax", ""),
            "tasks_accounting": values.get("TasksAccounting", ""),
            "cpu_accounting": values.get("CPUAccounting", ""),
            "memory_accounting": values.get("MemoryAccounting", ""),
            "io_accounting": values.get("IOAccounting", ""),
            "condition_result": values.get("ConditionResult", ""),
            "assert_result": values.get("AssertResult", ""),
            "unit_file_preset": values.get("UnitFilePreset", ""),
            "restart_interval": values.get("RestartUSec", ""),
            "start_limit_burst": values.get("StartLimitBurst", ""),
            "start_limit_interval": values.get("StartLimitIntervalUSec", ""),
            "oom_policy": values.get("OOMPolicy", ""),
            "delegate": values.get("Delegate", ""),
            "private_tmp": values.get("PrivateTmp", ""),
            "protect_system": values.get("ProtectSystem", ""),
            "protect_home": values.get("ProtectHome", ""),
            "no_new_privileges": values.get("NoNewPrivileges", ""),
            "ip_address_allow": values.get("IPAddressAllow", ""),
            "ip_address_deny": values.get("IPAddressDeny", ""),
            "restrict_address_families": values.get("RestrictAddressFamilies", ""),
            "system_call_filter": values.get("SystemCallFilter", ""),
            "read_write_paths": values.get("ReadWritePaths", ""),
            "read_only_paths": values.get("ReadOnlyPaths", ""),
            "inaccessible_paths": values.get("InaccessiblePaths", ""),
            "after": values.get("After", ""),
            "before": values.get("Before", ""),
            "requires": values.get("Requires", ""),
            "wants": values.get("Wants", ""),
            "conflicts": values.get("Conflicts", ""),
            "part_of": values.get("PartOf", ""),
            "binds_to": values.get("BindsTo", ""),
            "triggered_by": values.get("TriggeredBy", ""),
            "triggers": values.get("Triggers", ""),
            "available": unit in by_unit,
        })
    return found


def _container_inventory() -> list[dict[str, Any]]:
    result = _sudo(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}\t{{.Ports}}"], timeout=20)
    if result.returncode:
        if "docker" in (result.stderr + result.stdout).lower():
            raise RuntimeError("Docker inventory unavailable: " + (result.stderr or result.stdout)[-500:])
        return []
    found = []
    for line in result.stdout.splitlines():
        parts = line.split("\t", 5)
        if len(parts) < 4:
            continue
        short_id, name, state, status = parts[:4]
        image = parts[4] if len(parts) > 4 else ""
        ports = parts[5] if len(parts) > 5 else ""
        if not CONTAINER_RE.fullmatch(name):
            continue
        manageable = _is_managed_container(name)
        found.append({"id": name, "type": "container", "name": name, "container_id": short_id, "state": state.upper(), "status": status, "image": image, "ports": ports, "available": True, "manageable": manageable, "protected": not manageable})
    if found:
        inspected = _sudo(["docker", "inspect", *[item["name"] for item in found]], timeout=30)
        if inspected.returncode == 0:
            try:
                details = json.loads(inspected.stdout)
                by_name = {str(item.get("Name") or "").lstrip("/"): item for item in details if isinstance(item, dict)}
                for item in found:
                    detail = by_name.get(item["name"], {})
                    state_data = detail.get("State") or {}
                    host_config = detail.get("HostConfig") or {}
                    network_data = detail.get("NetworkSettings") or {}
                    item.update({
                        "created": str(detail.get("Created") or ""),
                        "restart_policy": str((host_config.get("RestartPolicy") or {}).get("Name") or "no"),
                        "health": str(((state_data.get("Health") or {}).get("Status")) or "not-configured"),
                        "exit_code": state_data.get("ExitCode"),
                        "started_at": str(state_data.get("StartedAt") or ""),
                        "finished_at": str(state_data.get("FinishedAt") or ""),
                        "network_ip": str(network_data.get("IPAddress") or ""),
                        "networks": sorted((network_data.get("Networks") or {}).keys()),
                        "network_mode": str(host_config.get("NetworkMode") or ""),
                        "memory_limit_bytes": int(host_config.get("Memory") or 0),
                        "nano_cpus": int(host_config.get("NanoCpus") or 0),
                        "pids_limit": int(host_config.get("PidsLimit") or 0),
                        "privileged": bool(host_config.get("Privileged")),
                        "read_only_rootfs": bool(host_config.get("ReadonlyRootfs")),
                        "cap_drop": list(host_config.get("CapDrop") or []),
                        "security_options": list(host_config.get("SecurityOpt") or []),
                        "command": " ".join(str(x) for x in (detail.get("Config") or {}).get("Cmd") or [])[:1600],
                        "entrypoint": " ".join(str(x) for x in (detail.get("Config") or {}).get("Entrypoint") or [])[:1200],
                        "labels": dict((detail.get("Config") or {}).get("Labels") or {}),
                        "port_bindings": network_data.get("Ports") or {},
                        "oom_killed": bool(state_data.get("OOMKilled")),
                        "health_log": list(((state_data.get("Health") or {}).get("Log") or [])[-5:]),
                        "mounts": [{"source": str(m.get("Source") or ""), "destination": str(m.get("Destination") or ""), "rw": bool(m.get("RW"))} for m in (detail.get("Mounts") or [])],
                    })
            except (TypeError, ValueError):
                LOGGER.exception("Could not decode detailed Docker inventory.")
    return found


_RUNNER_CACHE_LOCK = threading.RLock()
_RUNNER_CACHE: dict[str, Any] = {"expires": 0.0, "peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}


def _cached_runner_inventory(
    personal_runner_peers: Callable[[dict[str, Any]], list[dict[str, Any]]],
    tailscale_peer_snapshot: Callable[[], dict[str, Any]],
    active_personal_runner_runs: Callable[[], list[dict[str, Any]]],
) -> dict[str, Any]:
    now = time.time()
    with _RUNNER_CACHE_LOCK:
        if now >= float(_RUNNER_CACHE.get("expires") or 0):
            try:
                peers = personal_runner_peers(tailscale_peer_snapshot())
                runner_error = ""
            except Exception as exc:
                peers = []
                runner_error = type(exc).__name__ + ": " + str(exc)[:180]
            try:
                workflows = active_personal_runner_runs()
                workflow_error = ""
            except Exception as exc:
                workflows = []
                workflow_error = type(exc).__name__ + ": " + str(exc)[:180]
            _RUNNER_CACHE.update({
                "expires": now + 3.0, "peers": peers, "workflows": workflows,
                "runner_error": runner_error, "workflow_error": workflow_error,
            })
        return {
            "peers": copy.deepcopy(_RUNNER_CACHE["peers"]),
            "workflows": copy.deepcopy(_RUNNER_CACHE["workflows"]),
            "runner_error": _RUNNER_CACHE["runner_error"],
            "workflow_error": _RUNNER_CACHE["workflow_error"],
        }


def _reconcile_service_container_gate_set(offline_targets: set[str], services: list[dict[str, Any]], containers: list[dict[str, Any]]) -> set[str]:
    """Remove stale 503 gates for live targets; retain gates for stopped/failed targets."""
    reconciled = set(offline_targets)
    for item in services:
        name = str(item.get("name") or "")
        if not name:
            continue
        if str(item.get("state") or "").upper() == "ACTIVE":
            reconciled.discard(name)
        else:
            reconciled.add(name)
    observed_services = {str(item.get("name") or "") for item in services}
    observed_containers = {str(item.get("name") or "") for item in containers}
    for item in containers:
        name = str(item.get("name") or "")
        if not name:
            continue
        if str(item.get("state") or "").upper() == "RUNNING":
            reconciled.discard(name)
        else:
            reconciled.add(name)
    # Remove gates for deleted containers/units; stale names must not pin sites at 503.
    for target in tuple(reconciled):
        if target.endswith(".service"):
            if target not in observed_services:
                reconciled.discard(target)
        elif _is_managed_container(target) and target not in observed_containers:
            reconciled.discard(target)
    return reconciled


def _service_hosts(offline: set[str]) -> set[str]:
    hosts: set[str] = set()
    for item in offline:
        key = item.removesuffix(".service")
        hosts.update(HOSTS_BY_SERVICE.get(key, ()))
        if key.startswith("postgresql@"):
            hosts.update(HOSTS_BY_SERVICE["postgresql"])
        for service_name, service_hosts in HOSTS_BY_SERVICE.items():
            if key.startswith(service_name + "-") or key.startswith(service_name + "@"):
                hosts.update(service_hosts)
        for prefix in ("redis", "php", "rabbitmq"):
            if key.startswith(prefix):
                hosts.update(HOSTS_BY_SERVICE[prefix])
    return hosts


def _clear_recovered_site_maintenance(offline_targets: set[str]) -> None:
    """Keep operator-selected site modes until the operator explicitly changes them."""
    return None


def _write_maintenance_map(offline: set[str]) -> None:
    state = _state_file()
    modes = state.get("site_modes") if isinstance(state.get("site_modes"), dict) else {}
    # Backend health and service stop state are telemetry, not operator intent.
    # Only an explicit per-host selection may produce HTTP 503 or Nginx 444.
    all_hosts = {str(host) for host in modes} | {"admin.umn.internal"}
    lines = []
    for host in sorted(all_hosts):
        explicit_mode = str(modes.get(host) or "")
        if host == "admin.umn.internal":
            mode = "online"
        elif explicit_mode in {"closed", "maintenance"}:
            mode = explicit_mode
        else:
            mode = "online"
        lines.append('"' + host + '" "' + mode + '";\n')
    body = "".join(lines)
    fd, temporary = tempfile.mkstemp(prefix="umn-critical-map-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        installed = _sudo(["install", "-D", "-m", "0644", temporary, NGINX_MAP_PATH], timeout=15)
        if installed.returncode:
            raise RuntimeError("Could not install the Nginx maintenance map: " + (installed.stderr or installed.stdout)[-500:])
        checked = _sudo(["nginx", "-t"], timeout=20)
        if checked.returncode:
            raise RuntimeError("Nginx rejected the maintenance map: " + (checked.stderr or checked.stdout)[-900:])
        # The maintenance map is a durable config file. When Nginx is stopped
        # (for example after a service stop or during host recovery), there is
        # no running worker to reload; the new map will be read on its next start.
        # Only issue reload when systemd confirms that Nginx is active.
        active = _sudo(["systemctl", "is-active", "--quiet", "nginx"], timeout=10)
        if active.returncode == 0:
            reloaded = _sudo(["systemctl", "reload", "nginx"], timeout=20)
            if reloaded.returncode:
                raise RuntimeError("Nginx could not reload the maintenance map: " + (reloaded.stderr or reloaded.stdout)[-900:])
        else:
            LOGGER.info("Nginx is not active; maintenance map was installed and will be applied on the next Nginx start.")
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _record_job(**updates: Any) -> None:
    with _LOCK:
        _JOB.update(updates)
        _JOB["updated_at"] = int(time.time())
        snapshot = dict(_JOB)
        snapshot["steps"] = list(_JOB.get("steps", []))
    state = _state_file()
    state["job"] = snapshot
    _save_state(state)


def _step(message: str, ok: bool = True) -> None:
    with _LOCK:
        steps = list(_JOB.get("steps", []))
        steps.append({"at": int(time.time()), "message": message, "ok": bool(ok)})
        _JOB["steps"] = steps[-200:]
        _JOB["completed"] = int(_JOB.get("completed", 0)) + 1
        total = max(1, int(_JOB.get("total", 1)))
        _JOB["progress"] = min(99, int(_JOB["completed"] * 100 / total))
        _JOB["message"] = message
    _record_job()


def _wait_for_target_state(kind: str, name: str, action: str, timeout: int = 60) -> str:
    if action not in {"start", "stop"} or kind not in {"service", "container"}:
        raise ValueError("Invalid target-state verification request.")
    deadline = time.monotonic() + timeout
    last = "unknown"
    while time.monotonic() < deadline:
        _check_cancelled()
        if kind == "service":
            result = _sudo(["systemctl", "show", "--property=ActiveState", "--value", name], timeout=10)
            if result.returncode:
                raise RuntimeError("Could not verify systemd state for " + name + ": " + (result.stderr or result.stdout)[-220:])
            last = (result.stdout or "").strip().lower() or "unknown"
            done = last == "active" if action == "start" else last in {"inactive", "failed"}
            # systemd oneshot units run, exit successfully, then return to
            # inactive. A successful phpsessionclean invocation is complete.
            if action == "start" and last == "inactive":
                details = _sudo(["systemctl", "show", "--no-pager", name,
                                 "--property=Type", "--property=Result", "--property=ExecMainStatus"], timeout=10)
                if details.returncode == 0:
                    properties = {}
                    for line in (details.stdout or "").splitlines():
                        if "=" in line:
                            key, value = line.split("=", 1)
                            properties[key] = value.strip().lower()
                    if properties.get("Type") == "oneshot" and properties.get("Result") == "success" and properties.get("ExecMainStatus", "0") in {"", "0"}:
                        return "completed (oneshot)"
        else:
            result = _sudo(["docker", "inspect", "--format", "{{.State.Running}}", name], timeout=10)
            if result.returncode:
                raise RuntimeError("Could not verify Docker state for " + name + ": " + (result.stderr or result.stdout)[-220:])
            last = (result.stdout or "").strip().lower() or "unknown"
            done = last == "true" if action == "start" else last == "false"
        if done:
            return last
        time.sleep(1)
    raise TimeoutError(name + " did not reach the requested " + action.upper() + " state; last observed state=" + last)

def _wait_for_tailscale_ip_online(ip: str, tailscale_snapshot: Callable[[], dict[str, Any]], timeout: int = 180) -> None:
    if not ip:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _check_cancelled()
        peers = (tailscale_snapshot() or {}).get("Peer") or {}
        for peer in peers.values():
            if ip in (peer.get("TailscaleIPs") or []) and peer.get("Online") is True:
                return
        time.sleep(2)
    raise TimeoutError("Minecraft Hosting Tailscale device " + ip + " did not become online after its start request.")

def _wait_for_tailscale_ip_offline(ip: str, tailscale_snapshot: Callable[[], dict[str, Any]], timeout: int = 90) -> None:
    if not ip:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _check_cancelled()
        peers = (tailscale_snapshot() or {}).get("Peer") or {}
        found = None
        for peer in peers.values():
            if ip in (peer.get("TailscaleIPs") or []):
                found = peer
                break
        if found is None or found.get("Online") is not True:
            return
        time.sleep(2)
    raise TimeoutError("Minecraft Hosting Tailscale device " + ip + " remained online after its workflow stop request.")

def _wait_for_personal_runner_peer_offline(run_id: str, tailscale_snapshot: Callable[[], dict[str, Any]], peer_parser: Callable[[dict[str, Any]], list[dict[str, Any]]], timeout: int = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _check_cancelled()
        peers = peer_parser(tailscale_snapshot())
        peer = next((item for item in peers if str(item.get("run_id") or "") == str(run_id)), None)
        if peer is None or peer.get("online") is not True:
            return
        time.sleep(2)
    raise TimeoutError("Personal Runner Tailscale device " + str(run_id) + " remained online after its workflow stop request.")

def _wait_for_personal_runner_stopped(run_id: str, active_runs: Callable[[], list[dict[str, Any]]], timeout: int = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _check_cancelled()
        active = {str(item.get("run_id") or "") for item in active_runs()}
        if run_id not in active:
            return
        time.sleep(2)
    raise TimeoutError("Personal Runner workflow " + run_id + " did not reach a completed state within " + str(timeout) + " seconds.")


def _wait_for_personal_runner_count(expected: int, active_runs: Callable[[], list[dict[str, Any]]], timeout: int = 120) -> None:
    if expected <= 0:
        return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        _check_cancelled()
        if len(active_runs()) >= expected:
            return
        time.sleep(2)
    raise TimeoutError("Personal Runner fleet did not restore the expected " + str(expected) + " active workflows within " + str(timeout) + " seconds.")


def _job_snapshot() -> dict[str, Any]:
    with _LOCK:
        return {**_JOB, "steps": list(_JOB.get("steps", []))}


def _recent_heartbeat(value: Any) -> bool:
    if isinstance(value, (int, float)):
        return 0 <= time.time() - float(value) <= 300
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return 0 <= (datetime.now(timezone.utc) - stamp.astimezone(timezone.utc)).total_seconds() <= 300
    except (TypeError, ValueError):
        return False


def _elevated(session: Any) -> bool:
    try:
        return int(session.get("umn_critical_control_until", 0)) >= int(time.time())
    except (TypeError, ValueError):
        return False


def _auth_failure_key(request: Any) -> str:
    return str(getattr(request, "remote_addr", "") or "unknown")[:80]


def restore_critical_control_maintenance_map() -> set[str]:
    """Rebuild the Nginx 503 host map from the latest restored Admin Vault state."""
    state = _state_file()
    offline = set(state.get("offline_targets") or [])
    _write_maintenance_map(offline)
    return set()


def register_critical_control_routes(
    app: Any,
    dashboard_authenticated: Callable[[], bool],
    dashboard_csrf_ok: Callable[..., bool],
    dashboard_password: str,
    load_registry: Callable[[], dict[str, Any]],
    cancel_active_hosting_workflows: Callable[[dict[str, Any]], list[dict[str, Any]]],
    dispatch_instance_start: Callable[[dict[str, Any]], dict[str, Any]],
    personal_runner_peers: Callable[[dict[str, Any]], list[dict[str, Any]]],
    tailscale_peer_snapshot: Callable[[], dict[str, Any]],
    stop_personal_runner: Callable[..., dict[str, Any]],
    start_personal_runner: Callable[..., dict[str, Any]],
    active_personal_runner_runs: Callable[[], list[dict[str, Any]]],
    sync_admin_vault_snapshot: Callable[[], Any],
) -> None:
    from flask import Response, abort, g, jsonify, redirect, request, session

    @app.before_request
    def critical_control_full_stop_lockdown():
        # Keep the entire Admin virtual host, including its data APIs, online
        # as the recovery plane. Only other application sites are gated.
        request_host = str(request.host or "").split(":", 1)[0].lower().rstrip(".")
        if request_host == "admin.umn.internal":
            return None
        state = _state_file()
        if not state.get("full_stop_active"):
            return None
        path = str(request.path or "")
        allowed = {
            "/control-panel", "/dashboard", "/dashboard/login", "/dashboard/logout",
            "/dashboard/recovery", "/dashboard/recovery/sign-in",
        }
        if path in allowed or path.startswith("/control-panel/") or path.startswith("/dashboard/critical-control/"):
            return None
        if path.startswith("/dashboard/") or path.startswith("/api/dashboard/"):
            return Response("503 SERVICE UNAVAILABLE", status=503, content_type="text/plain; charset=utf-8")
        return None

    @app.before_request
    def critical_control_serialize_single_actions():
        if request.method != "POST" or request.path not in {
            "/dashboard/critical-control/service",
            "/dashboard/critical-control/runner",
            "/dashboard/critical-control/minecraft",
        }:
            return None
        with _LOCK:
            if _JOB.get("state") == "running":
                return jsonify(ok=False, error="A global lifecycle operation is already running."), 409
        if not _SINGLE_ACTION_LOCK.acquire(blocking=False):
            return jsonify(ok=False, error="Another individual lifecycle action is already running."), 409
        g.umn_critical_control_action_lock = True
        return None

    @app.teardown_request
    def critical_control_release_single_action(exc: Any):
        if getattr(g, "umn_critical_control_action_lock", False):
            g.umn_critical_control_action_lock = False
            _SINGLE_ACTION_LOCK.release()

    persisted_state = _state_file()
    persisted_job = persisted_state.get("job") or {}
    if persisted_job.get("state") == "running":
        with _LOCK:
            _JOB.update(persisted_job)
            if persisted_state.get("full_stop_active") or persisted_state.get("service_only_snapshot"):
                _JOB["state"] = "interrupted"
                _JOB["message"] = "A recovery snapshot was restored from Admin Vault. Review the live inventory, then use START SERVICES or FULL START to resume safely."
            else:
                _JOB["state"] = "completed"
                _JOB["progress"] = 100
                _JOB["message"] = "The previous operation ended before a recovery snapshot was needed. Live inventory is ready."
            _JOB["updated_at"] = int(time.time())

    def persist_control_state() -> None:
        try:
            sync_admin_vault_snapshot()
        except Exception as exc:
            raise RuntimeError("Admin Vault could not persist the emergency recovery state: " + str(exc)[:240]) from exc

    def reconcile_service_container_gates(targets: list[dict[str, str]]) -> None:
        """Align maintenance gates with observed live state after a cancelled operation."""
        current = inventory()
        services = {item["name"]: item for item in current.get("services", [])}
        containers = {item["name"]: item for item in current.get("containers", [])}
        state = _state_file()
        offline = set(state.get("offline_targets") or [])
        for target in targets:
            name, kind = target["name"], target["type"]
            item = services.get(name) if kind == "service" else containers.get(name)
            if not item:
                offline.add(name)
                continue
            online = item.get("state") == ("ACTIVE" if kind == "service" else "RUNNING")
            if online:
                offline.discard(name)
            else:
                offline.add(name)
        state["offline_targets"] = sorted(offline)
        _save_state(state)
        persist_control_state()
        _write_maintenance_map(offline)

    def require_control() -> None:
        if not dashboard_authenticated():
            abort(401)
        if not _elevated(session):
            abort(403, description="Fresh Admin password confirmation required.")

    @app.get("/control-panel")
    def critical_control_page():
        if not dashboard_authenticated():
            return redirect("/dashboard", code=303)
        csrf = session.setdefault("umn_dashboard_csrf", os.urandom(24).hex())
        template_path = Path(__file__).resolve().parent / "templates" / "control_panel.html"
        try:
            page = template_path.read_text(encoding="utf-8")
        except OSError:
            app.logger.exception("Dedicated DASHBIRD control-panel template is unavailable.")
            return Response("503 SERVICE UNAVAILABLE", status=503, content_type="text/plain; charset=utf-8")
        response = Response(page.replace("__CSRF__", json.dumps(csrf)), content_type="text/html; charset=utf-8")
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        response.headers["Vary"] = "Cookie"
        return response

    def site_inventory() -> list[dict[str, Any]]:
        result = _sudo(["nginx", "-T"], timeout=25)
        nginx_output = result.stdout if result.returncode == 0 else ""
        if result.returncode:
            LOGGER.warning("Nginx configuration is unavailable; continuing website inventory from durable registries: %s",
                           (result.stderr or result.stdout)[-400:])
        hosts: set[str] = set()
        registry_modes: dict[str, str] = {}
        # The repository's CoreDNS hosts file is the canonical UMN hostname
        # registry. Nginx -T is only a runtime supplement: it may temporarily
        # expose just the Admin vhost while application vhosts are stopped or
        # being rebuilt, which must not erase them from the operator's list.
        try:
            for raw_line in UMN_HOSTS_FILE.read_text(encoding="utf-8").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                fields = line.split()
                if len(fields) < 2:
                    continue
                for candidate in fields[1:]:
                    host = candidate.strip().lower().rstrip(".")
                    if (
                        (host.endswith(".umn.internal") or host.endswith(".pages.umn.internal"))
                        and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,250}", host)
                    ):
                        hosts.add(host)
        except OSError as exc:
            LOGGER.warning("Canonical UMN hostname registry is unavailable at %s: %s", UMN_HOSTS_FILE, exc)
        for match in re.finditer(r"(?m)^\s*server_name\s+([^;]+);", nginx_output):
            for host in match.group(1).split():
                host = host.strip().lower().rstrip(".")
                if host.startswith("*.") or not (
                    host.endswith(".umn.internal") or host.endswith(".pages.umn.internal")
                ):
                    continue
                if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,250}", host):
                    hosts.add(host)
        # Tenant registry is a separate durable source. Keep every valid
        # hostname visible even if draft/deleted, runner-offline or absent in Nginx.
        try:
            website_data = json.loads(UMN_WEBSITE_SITES_FILE.read_text(encoding="utf-8"))
            website_rows = website_data.get("sites", {}) if isinstance(website_data, dict) else {}
            ordered_rows = sorted(
                (row for row in website_rows.values() if isinstance(row, dict)),
                key=lambda row: int(row.get("updated_at") or row.get("created_at") or 0),
            ) if isinstance(website_rows, dict) else []
            for website in ordered_rows:
                host = str(website.get("hostname") or "").strip().lower().rstrip(".")
                if not (
                    (host.endswith(".umn.internal") or host.endswith(".pages.umn.internal"))
                    and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,250}", host)
                ):
                    continue
                hosts.add(host)
                status = str(website.get("status") or "").strip().lower()
                if status == "deleted":
                    registry_modes[host] = "closed"
                elif status in {"draft", "suspended", "disabled"}:
                    registry_modes[host] = "maintenance"
                elif status == "published":
                    registry_modes[host] = "online"
        except (OSError, ValueError, TypeError) as exc:
            LOGGER.warning("Durable tenant website registry could not be read: %s", exc)
        hosts.add("admin.umn.internal")
        state = _state_file()
        explicit = state.get("site_modes") if isinstance(state.get("site_modes"), dict) else {}
        # The signed Admin-Vault control-state snapshot is also a durable site
        # registry. Include every valid saved hostname even if a workflow has
        # temporarily rebuilt DNS/Nginx and the live files are incomplete.
        for candidate in explicit:
            host = str(candidate).strip().lower().rstrip(".")
            if (
                (host.endswith(".umn.internal") or host.endswith(".pages.umn.internal"))
                and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,250}", host)
            ):
                hosts.add(host)
        return [
            {
                "host": host,
                "mode": "online" if host == "admin.umn.internal" else str(explicit.get(host) or registry_modes.get(host) or "online"),
                "service_gate": False,
                "explicit": host in explicit,
                "protected": host == "admin.umn.internal",
            }
            for host in sorted(hosts)
        ]

    def inventory() -> dict[str, Any]:
        services = _unit_inventory()
        try:
            containers = _container_inventory()
            container_error = ""
        except Exception as exc:
            containers = []
            container_error = type(exc).__name__ + ": " + str(exc)[:180]
            LOGGER.warning("Docker inventory unavailable; systemd and website inventories remain available: %s", container_error)
        try:
            sites = site_inventory()
            site_error = ""
        except Exception as exc:
            sites = []
            site_error = type(exc).__name__ + ": " + str(exc)[:180]
        runner_data = _cached_runner_inventory(personal_runner_peers, tailscale_peer_snapshot, active_personal_runner_runs)
        peers = runner_data["peers"]
        runner_workflows = runner_data["workflows"]
        runner_error = runner_data["runner_error"]
        workflow_error = runner_data["workflow_error"]
        try:
            runner_lifecycle = load_personal_runner_admin_module().personal_runner_lifecycle()
        except Exception as exc:
            runner_lifecycle = []
            runner_error = (runner_error + " | " if runner_error else "") + "Lifecycle: " + type(exc).__name__
        try:
            pc_instances = load_pc_portal_module().admin_inventory()
            pc_error = ""
        except Exception as exc:
            pc_instances = []
            pc_error = type(exc).__name__ + ": " + str(exc)[:180]
            LOGGER.warning("Windows PC portal inventory unavailable: %s", pc_error)
        try:
            registry = load_registry()
            instances = []
            for instance_id, item in (registry.get("instances") or {}).items():
                if not isinstance(item, dict) or item.get("revoked") or item.get("unregistered"):
                    continue
                observed_online = bool(item.get("online") is True or _recent_heartbeat(item.get("last_seen")))
                observed_status = str(item.get("minecraft_status") or item.get("status") or "unknown")
                run_id = str(item.get("run_id") or "")
                instances.append({
                    "id": str(instance_id), "repository": str(item.get("repository") or ""),
                    "online": observed_online,
                    "lifecycle_active": observed_online or (observed_status.lower() == "starting" and bool(run_id)),
                    "status": observed_status, "run_id": run_id,
                    "last_seen": str(item.get("last_seen") or ""), "tailscale_ip": str(item.get("tailscale_ip") or ""), "ref": str(item.get("ref") or "refs/heads/main"),
                    "java_version": str(item.get("java_version") or "21"),
                })
            registry_error = ""
        except Exception as exc:
            instances = []
            registry_error = type(exc).__name__ + ": " + str(exc)[:180]
        state = _state_file()
        offline_targets = set(state.get("offline_targets") or [])
        # Keep observed process/device state separate from the requested 503 gate.
        # A failed stop must never be displayed as OFFLINE merely because it was requested.
        for service in services:
            service["maintenance_gate"] = service["name"] in offline_targets
        for container in containers:
            container["maintenance_gate"] = container["name"] in offline_targets
        for instance in instances:
            instance["maintenance_gate"] = "minecraft:" + instance["id"] in offline_targets
        for peer in peers:
            peer["maintenance_gate"] = "runner:" + str(peer.get("run_id") or "") in offline_targets
        admin_node = {"hostname": "", "ip": "", "device_id": "", "online": False,
                      "status": "offline", "run_id": str(os.environ.get("GITHUB_RUN_ID") or ""),
                      "repository": "Iustin-dev2014/Admin"}
        try:
            self_info = (tailscale_peer_snapshot().get("Self") or {})
            self_ips = [str(value) for value in (self_info.get("TailscaleIPs") or [])]
            admin_node.update({
                "hostname": str(self_info.get("HostName") or ""),
                "ip": next((value for value in self_ips if value.startswith("100.")), ""),
                "device_id": str(self_info.get("ID") or ""),
                "online": bool(self_info and self_info.get("Online") is not False),
                "status": "online" if self_info and self_info.get("Online") is not False else "starting",
            })
        except Exception as exc:
            admin_node["error"] = type(exc).__name__ + ": " + str(exc)[:160]
            admin_node["status"] = "starting" if admin_node["run_id"] else "offline"
        return {
            "ok": True, "host": _host_metrics(), "admin_node": admin_node, "services": services, "containers": containers, "container_error": container_error,
            "personal_runners": peers, "personal_runner_workflows": runner_workflows,
            "personal_runner_lifecycle": runner_lifecycle, "minecraft_instances": instances,
            "windows_pcs": pc_instances, "pc_error": pc_error,
            "sites": sites, "site_error": site_error,
            "runner_error": runner_error, "runner_workflow_error": workflow_error, "registry_error": registry_error,
            "offline_targets": sorted(state.get("offline_targets") or []),
            "queued_operations": list(_GLOBAL_OPERATION_QUEUE),
            "can_full_start": bool(state.get("last_full_stop_snapshot")),
            "can_start_services": bool(state.get("service_only_snapshot")) or any(x.get("available") and x.get("state") != "ACTIVE" and _is_managed_unit(x.get("name", "")) for x in services) or any(x.get("state") != "RUNNING" and _is_managed_container(x.get("name", "")) for x in containers),
            "can_stop_services": not bool(state.get("service_only_snapshot")) and (any(x.get("state") == "ACTIVE" and _is_managed_unit(x.get("name", "")) for x in services) or any(x.get("state") == "RUNNING" and _is_managed_container(x.get("name", "")) for x in containers)),
            "full_stop_active": bool(state.get("full_stop_active")),
            "job": _job_snapshot(),
            "protected": {"admin_dashboard": "EXCLUDED FROM GLOBAL STOP · MANUAL MEGA WARNING ONLY", "nginx": "EXCLUDED FROM GLOBAL STOP · HTTPS / REVERSE PROXY", "tailscale": "EXCLUDED FROM GLOBAL STOP · PRIVATE ACCESS / SSH", "docker": "EXCLUDED FROM GLOBAL STOP · CONTAINER RUNTIME", "coredns": "EXCLUDED FROM GLOBAL STOP · PRIVATE DNS", "manual_stop_policy": "INDIVIDUAL STOP ONLY · DETAILED WARNING + EXACT CONFIRMATION", "critical_recovery": "CRITICAL COMPONENT STOP DISPATCHES A REPLACEMENT ADMIN NODE WORKFLOW"},
        }

    def resolve_task_manager_target(kind: str, identifier: str) -> str | None:
        """Return a verified Tailscale IP, or None for the current Admin Node."""
        if kind == "admin":
            current_run = str(os.environ.get("GITHUB_RUN_ID") or "")
            if not current_run or identifier != current_run:
                raise ValueError("The requested process list is not the active Admin Node session.")
            return None
        snapshot = tailscale_peer_snapshot()
        if kind == "personal":
            peer = next((item for item in personal_runner_peers(snapshot)
                         if str(item.get("run_id") or "") == identifier and item.get("online")), None)
            if not peer:
                raise RuntimeError("Personal Runner is not online in the verified Tailscale inventory.")
            return str(peer["ip"])
        if kind == "minecraft":
            registry = load_registry()
            item = (registry.get("instances") or {}).get(identifier)
            if not isinstance(item, dict) or item.get("revoked") or item.get("unregistered"):
                raise ValueError("Minecraft Hosting instance is not registered.")
            if str(item.get("repository") or "").lower() != "iustin-dev2014/minecraft-hosting":
                raise ValueError("Minecraft instance repository identity is not approved.")
            address = str(item.get("tailscale_ip") or "")
            peer = next((value for value in (snapshot.get("Peer") or {}).values()
                         if isinstance(value, dict)
                         and address in [str(ip) for ip in (value.get("TailscaleIPs") or [])]
                         and value.get("Online") is True
                         and "tag:umn-instance" in (value.get("Tags") or [])), None)
            if not address or not peer:
                raise RuntimeError("Minecraft Hosting device is not online in the verified Tailscale inventory.")
            return address
        raise ValueError("Unknown task manager device type.")

    def read_process_inventory(kind: str, identifier: str) -> list[dict[str, Any]]:
        address = resolve_task_manager_target(kind, identifier)
        command = ["ps", "-eo", "pid,ppid,user,comm,pcpu,pmem,rss,stat,etime,args", "--sort=-pcpu"]
        result = _sudo(command, timeout=15) if address is None else _run(
            ["tailscale", "ssh", "root@" + address, *command], timeout=25
        )
        if result.returncode:
            raise RuntimeError("Root process inventory failed: " + (result.stderr or result.stdout)[-240:])
        processes = []
        for line in (result.stdout or "").splitlines()[1:]:
            fields = line.strip().split(None, 9)
            if len(fields) < 10:
                continue
            try:
                pid, ppid = int(fields[0]), int(fields[1])
                if pid <= 0:
                    continue
                command_line = fields[9][:1200]
                command_line = re.sub(r"(?i)(tskey-[A-Za-z0-9_-]+|github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9_]+)", "[REDACTED]", command_line)
                command_line = re.sub(r"(?i)(--token[= ]+)\S+", r"\1[REDACTED]", command_line)
                command_line = re.sub(r"(?i)(authorization:\s*bearer\s+)\S+", r"\1[REDACTED]", command_line)
                processes.append({
                    "pid": pid, "ppid": ppid, "user": fields[2], "name": fields[3],
                    "cpu_percent": fields[4], "memory_percent": fields[5],
                    "rss_kib": fields[6], "state": fields[7], "elapsed": fields[8],
                    "command": command_line,
                })
            except (TypeError, ValueError):
                continue
        return processes

    @app.get("/dashboard/critical-control/task-manager")
    def critical_control_task_manager():
        require_control()
        kind = str(request.args.get("kind") or "")
        identifier = str(request.args.get("id") or "")
        if kind not in {"admin", "personal", "minecraft"} or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", identifier):
            return jsonify(ok=False, error="Invalid task manager target."), 400
        try:
            address = resolve_task_manager_target(kind, identifier)
            processes = read_process_inventory(kind, identifier)
            return jsonify(ok=True, kind=kind, id=identifier, ip=address or "local Admin Node",
                            process_count=len(processes), processes=processes)
        except Exception as exc:
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    @app.post("/dashboard/critical-control/task-manager/kill")
    def critical_control_task_manager_kill():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        kind = str(payload.get("kind") or "")
        identifier = str(payload.get("id") or "")
        raw_pid = payload.get("pid")
        if kind not in {"admin", "personal", "minecraft"} or not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", identifier):
            return jsonify(ok=False, error="Invalid task manager target."), 400
        if isinstance(raw_pid, bool) or not str(raw_pid).isdigit() or int(raw_pid) <= 1:
            return jsonify(ok=False, error="Select a valid process ID greater than 1."), 400
        pid = int(raw_pid)
        try:
            address = resolve_task_manager_target(kind, identifier)
            current = next((item for item in read_process_inventory(kind, identifier) if item["pid"] == pid), None)
            if not current:
                return jsonify(ok=False, error="The selected process no longer exists; refresh the Task Manager."), 409
            protected_names = {"systemd", "systemd-journald", "systemd-udevd", "systemd-networkd",
                               "systemd-resolved", "sshd", "tailscaled", "dockerd", "containerd", "nginx",
                               "coredns", "dbus-daemon", "polkitd", "cron"}
            if (current["name"] in protected_names or current["name"].startswith("umn-admin")
                    or "umn_api.py" in current["command"] or "critical_control" in current["command"]):
                return jsonify(ok=False, error="This process is protected because it provides remote recovery or network access."), 403
            command = ["kill", "-TERM", "--", str(pid)]
            result = _sudo(command, timeout=10) if address is None else _run(
                ["tailscale", "ssh", "root@" + address, *command], timeout=15
            )
            if result.returncode:
                raise RuntimeError("SIGTERM failed: " + (result.stderr or result.stdout)[-220:])
            return jsonify(ok=True, pid=pid, signal="SIGTERM", message="SIGTERM sent to " + current["name"] + " (PID " + str(pid) + ").")
        except Exception as exc:
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    @app.post("/dashboard/critical-control/site")
    def critical_control_site():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        host = str(payload.get("host") or "").strip().lower().rstrip(".")
        mode = str(payload.get("mode") or "")
        if mode not in {"online", "maintenance", "closed"}:
            return jsonify(ok=False, error="Site mode must be online, maintenance or closed."), 400
        try:
            known = {item["host"] for item in site_inventory()}
        except Exception as exc:
            return jsonify(ok=False, error="Could not verify the live Nginx site inventory: " + str(exc)[:180]), 503
        if host not in known:
            return jsonify(ok=False, error="This hostname is not an eligible managed site."), 404
        if host == "admin.umn.internal" and mode != "online":
            return jsonify(ok=False, error="DASHBIRD Admin is a protected recovery site and can only remain ONLINE."), 403
        state = _state_file()
        previous = dict(state.get("site_modes") or {})
        modes = dict(previous)
        # Persist an explicit ONLINE override before inventory reloads state.
        # Removing the key here allowed later bootstrap to infer 503 from an offline backend.
        modes[host] = mode
        state["site_modes"] = modes
        _save_state(state)
        offline = set(state.get("offline_targets") or [])
        if mode == "online":
            try:
                current = inventory()
                offline = _reconcile_service_container_gate_set(
                    offline, current.get("services", []), current.get("containers", [])
                )
                _clear_recovered_site_maintenance(offline)
                state = _state_file()
                state["offline_targets"] = sorted(offline)
                state["site_modes"] = dict(state.get("site_modes") or {})
            except Exception:
                LOGGER.exception("Live site recovery reconciliation failed for %s; preserving backend gates.", host)
        _save_state(state)
        try:
            sync_admin_vault_snapshot()
            _write_maintenance_map(offline)
        except Exception as exc:
            state["site_modes"] = previous
            _save_state(state)
            try:
                _write_maintenance_map(set(state.get("offline_targets") or []))
            except Exception:
                LOGGER.exception("Could not roll back site mode after Nginx map failure.")
            return jsonify(ok=False, error="Could not persist the requested site mode: " + str(exc)[:200]), 502
        modes = dict(state.get("site_modes") or {})
        effective = "online" if host == "admin.umn.internal" else str(modes.get(host) or "online")
        return jsonify(ok=True, host=host, mode=effective, requested_mode=mode,
                       service_gate=host in _service_hosts(offline))

    @app.post("/dashboard/critical-control/reauth")
    def critical_control_reauth():
        if not dashboard_authenticated():
            abort(401)
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        key = _auth_failure_key(request)
        now = time.time()
        recent = [stamp for stamp in _AUTH_FAILURES.get(key, []) if now - stamp < 900]
        _AUTH_FAILURES[key] = recent
        if len(recent) >= 5:
            return jsonify(ok=False, error="Too many failed confirmations. Try again in 15 minutes."), 429
        supplied = payload.get("password", "")
        import hmac
        if not isinstance(supplied, str) or not dashboard_password or not hmac.compare_digest(supplied, dashboard_password):
            recent.append(now)
            _AUTH_FAILURES[key] = recent
            return jsonify(ok=False, error="Incorrect Admin DASHBIRD password. The recovery password is not accepted here."), 401
        _AUTH_FAILURES.pop(key, None)
        session["umn_critical_control_until"] = int(now) + 600
        session["umn_critical_control_nonce"] = os.urandom(24).hex()
        return jsonify(ok=True, expires_in=600, message="Critical Control access confirmed.")

    @app.get("/dashboard/critical-control/lockdown-status")
    def critical_control_lockdown_status():
        if not dashboard_authenticated():
            abort(401)
        state = _state_file()
        return jsonify(ok=True, full_stop_active=bool(state.get("full_stop_active")))

    @app.get("/dashboard/critical-control/state")
    def critical_control_state():
        require_control()
        try:
            return jsonify(inventory())
        except Exception as exc:
            app.logger.exception("Critical Control inventory failed.")
            return jsonify(ok=False, error="Inventory failed: " + type(exc).__name__ + ": " + str(exc)[:240]), 503

    def load_service_admin_module():
        try:
            from . import umn_service_admin as service_admin
            return service_admin
        except (ImportError, ValueError):
            try:
                import umn_service_admin as service_admin
                return service_admin
            except ImportError:
                import importlib.util
                module_path = Path(__file__).resolve().with_name("umn_service_admin.py")
                spec = importlib.util.spec_from_file_location("_umn_service_admin_runtime", module_path)
                if spec is None or spec.loader is None:
                    raise RuntimeError("Service account administration module could not be located.")
                service_admin = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(service_admin)
                return service_admin

    @app.get("/dashboard/critical-control/service-admin/<service>/accounts")
    def critical_control_service_accounts(service):
        require_control()
        try:
            return jsonify(load_service_admin_module().list_accounts(service))
        except Exception as exc:
            app.logger.exception("Service account inventory failed for %s.", service)
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 503

    @app.post("/dashboard/critical-control/service-admin/<service>/action")
    def critical_control_service_account_action(service):
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        account_id = str(payload.get("account_id") or "")
        action = str(payload.get("action") or "")
        values = payload.get("values") if isinstance(payload.get("values"), dict) else {}
        try:
            result = load_service_admin_module().apply_account_action(
                service, account_id, action, values,
                actor=str(session.get("username") or "DASHBIRD Admin"),
            )
            try:
                sync_admin_vault_snapshot()
            except Exception:
                LOGGER.exception("Service account action committed but Admin Vault sync needs retry.")
            return jsonify(ok=True, result=result)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        except Exception as exc:
            app.logger.exception("Service account action failed for %s/%s.", service, account_id)
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    def load_personal_runner_admin_module():
        try:
            from . import umn_personal_runner_admin as runner_admin
            return runner_admin
        except (ImportError, ValueError):
            try:
                import umn_personal_runner_admin as runner_admin
                return runner_admin
            except ImportError:
                import importlib.util
                module_path = Path(__file__).with_name("umn_personal_runner_admin.py")
                spec = importlib.util.spec_from_file_location("_umn_personal_runner_admin_runtime", module_path)
                if spec is None or spec.loader is None:
                    raise RuntimeError("Personal Runner admin module could not be located beside the Admin API.")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module

    def load_pc_portal_module():
        try:
            from . import umn_pc_portal as pc_portal
            return pc_portal
        except (ImportError, ValueError):
            try:
                import umn_pc_portal as pc_portal
                return pc_portal
            except ImportError:
                import importlib.util
                module_path = Path(__file__).with_name("umn_pc_portal.py")
                spec = importlib.util.spec_from_file_location("_umn_pc_portal_runtime", module_path)
                if spec is None or spec.loader is None:
                    raise RuntimeError("Windows PC portal module could not be located beside the Admin API.")
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module

    @app.get("/dashboard/critical-control/runner-repositories")
    def critical_control_runner_repositories():
        require_control()
        try:
            return jsonify(load_personal_runner_admin_module().list_personal_runner_repositories())
        except Exception as exc:
            app.logger.exception("Personal Runner repository discovery failed.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    @app.post("/dashboard/critical-control/runner-repositories/configure")
    def critical_control_runner_repository_configure():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        try:
            result = load_personal_runner_admin_module().configure_personal_runner_repository(
                str(payload.get("repository") or ""), str(payload.get("name") or ""),
                consent=payload.get("consent") is True,
            )
            return jsonify(ok=True, result=result)
        except Exception as exc:
            app.logger.exception("Personal Runner repository configuration failed.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    @app.post("/dashboard/critical-control/runner-repositories/remove")
    def critical_control_runner_repository_remove():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        try:
            result = load_personal_runner_admin_module().remove_personal_runner_repository(
                str(payload.get("repository") or ""), delete_repository=payload.get("delete_repository") is True,
            )
            return jsonify(ok=True, result=result)
        except Exception as exc:
            app.logger.exception("Personal Runner repository removal failed.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    def nexora_internal_auth_ok() -> bool:
        raw_key = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").replace("\\r\\n", "\n").replace("\\n", "\n")
        if not raw_key and os.environ.get("UMN_GH_APP_PRIVATE_KEY_B64"):
            try:
                import base64
                raw_key = base64.b64decode(os.environ["UMN_GH_APP_PRIVATE_KEY_B64"]).decode("utf-8")
            except Exception:
                return False
        timestamp = str(request.headers.get("X-UMN-Timestamp") or "")
        supplied = str(request.headers.get("X-UMN-Signature") or "")
        if not raw_key or not timestamp.isdigit() or abs(int(time.time()) - int(timestamp)) > 60:
            return False
        body = request.get_data(cache=True)
        canonical = "\\n".join((
            timestamp, request.method.upper(), request.path,
            hashlib.sha256(body).hexdigest(),
        ))
        secret = hashlib.sha256(raw_key.encode("utf-8")).digest()
        expected = hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, supplied)

    @app.route("/dashboard/critical-control/internal/nexora/personal-runners", methods=["GET", "POST"])
    def critical_control_nexora_personal_runners():
        # This machine-to-machine endpoint is restricted to NEXORA by a
        # short-lived HMAC signed with the Admin GitHub App private key.
        if not nexora_internal_auth_ok():
            abort(403)
        runner_admin = load_personal_runner_admin_module()
        try:
            repository_items = runner_admin.list_personal_runner_repositories().get("repositories") or []
            repositories = [
                {
                    "repository": str(item.get("repository") or ""),
                    "name": str(item.get("name") or item.get("repository") or ""),
                    "configured": bool(item.get("configured")),
                    "workflow_managed": bool(item.get("workflow_managed")),
                    "workflow_present": bool(item.get("workflow_present")),
                }
                for item in repository_items
                if item.get("configured") and item.get("workflow_managed") and item.get("workflow_present")
            ]
            if request.method == "POST":
                payload = request.get_json(silent=True) or {}
                require_avx512 = payload.get("require_avx512") is True
                require_amx = payload.get("require_amx") is True
                retries = int(payload.get("avx512_retries_remaining") or 0)
                if retries < 0 or retries > 10:
                    return jsonify(ok=False, error="AVX-512 retry budget must be between 0 and 10."), 400
                if not repositories:
                    raise RuntimeError("DASHBIRD found no configured Personal Runner repository with a verified UMN workflow.")
                active = runner_admin.active_personal_runner_runs()
                active_counts: dict[str, int] = {}
                for run in active:
                    repository = str(run.get("repository") or "").lower()
                    active_counts[repository] = active_counts.get(repository, 0) + 1
                primary = "iustin-dev2014/admin-runners"
                selected = sorted(
                    repositories,
                    key=lambda item: (
                        active_counts.get(str(item["repository"]).lower(), 0),
                        str(item["repository"]).lower() != primary,
                        str(item["repository"]).lower(),
                    ),
                )[0]
                dispatch = runner_admin.start_personal_runner(
                    require_avx512=require_avx512,
                    avx512_retries_remaining=retries,
                    require_amx=require_amx,
                    repository=selected["repository"],
                )
                return jsonify(ok=True, repository=selected["repository"], dispatch=dispatch), 202

            active_runs = runner_admin.active_personal_runner_runs()
            run_by_id = {str(item.get("run_id") or ""): item for item in active_runs}
            snapshot = runner_admin.tailscale_peer_snapshot()
            peers = runner_admin.personal_runner_peers(snapshot)
            runners = []
            seen: set[str] = set()
            for peer in peers:
                run_id = str(peer.get("run_id") or "")
                run = run_by_id.get(run_id) or {}
                repository = str(run.get("repository") or "")
                if not repository:
                    try:
                        repository = runner_admin.find_personal_runner_repository(run_id)
                    except Exception:
                        continue
                runners.append({
                    "run_id": run_id, "repository": repository,
                    "hostname": str(peer.get("hostname") or ""),
                    "ip": str(peer.get("ip") or ""),
                    "online": peer.get("online") is True,
                    "status": str(run.get("status") or ("online" if peer.get("online") else "offline")),
                    "created_at": str(run.get("created_at") or ""),
                })
                seen.add(run_id)
            for run_id, run in run_by_id.items():
                if run_id in seen:
                    continue
                runners.append({
                    "run_id": run_id, "repository": str(run.get("repository") or ""),
                    "hostname": "", "ip": "", "online": False,
                    "status": str(run.get("status") or "unknown"),
                    "created_at": str(run.get("created_at") or ""),
                })
            return jsonify(ok=True, source="DASHBIRD Control Panel", repositories=repositories,
                           runners=runners, online_count=sum(1 for item in runners if item["online"]))
        except Exception as exc:
            app.logger.exception("NEXORA could not obtain the authoritative Personal Runner inventory from DASHBIRD.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    @app.get("/dashboard/critical-control/device-logs")
    def critical_control_device_logs():
        require_control()
        kind = str(request.args.get("kind") or "")
        run_id = str(request.args.get("run_id") or "")
        if not re.fullmatch(r"\d{6,20}", run_id):
            return jsonify(ok=False, error="Invalid workflow run ID."), 400
        if kind == "personal":
            try:
                runner_admin = load_personal_runner_admin_module()
                requested_repository = str(request.args.get("repository") or "").strip()
                if requested_repository:
                    allowed_repositories = runner_admin.configured_personal_runner_repositories()
                    if requested_repository.lower() not in {item.lower() for item in allowed_repositories}:
                        return jsonify(ok=False, error="The selected Personal Runner repository is not configured in DASHBIRD."), 403
                    repository = requested_repository
                else:
                    repository = runner_admin.find_personal_runner_repository(run_id)
            except Exception as exc:
                return jsonify(ok=False, error="Personal Runner repository lookup failed: " + str(exc)[:180]), 404
            expected_paths = {".github/workflows/umn-personal-runner.yml"}
        elif kind == "admin":
            current_run = str(os.environ.get("GITHUB_RUN_ID") or "")
            if not current_run or run_id != current_run:
                return jsonify(ok=False, error="The requested run is not the active Admin Node session."), 403
            repository = "Iustin-dev2014/Admin"
            expected_paths = {".github/workflows/umn-admin-node.yml"}
        elif kind == "minecraft":
            repository = "Iustin-dev2014/Minecraft-Hosting"
            try:
                registry = load_registry()
                owned = any(
                    isinstance(item, dict)
                    and str(item.get("run_id") or "") == run_id
                    and str(item.get("repository") or "").lower() == repository.lower()
                    and not item.get("revoked") and not item.get("unregistered")
                    for item in (registry.get("instances") or {}).values()
                )
            except Exception:
                owned = False
            if not owned:
                return jsonify(ok=False, error="The workflow run is not attached to a registered Minecraft Hosting instance."), 403
            expected_paths = {".github/workflows/hosting-dispatch.yml", ".github/workflows/hosting-V1.19-umn.yml"}
        else:
            return jsonify(ok=False, error="Unknown device workflow type."), 400
        try:
            runner_admin = load_personal_runner_admin_module()
            data = runner_admin.fetch_github_run_logs(
                repository, run_id,
                ".github/workflows/umn-personal-runner.yml" if kind == "personal" else None,
            )
            if data.get("path") not in expected_paths:
                return jsonify(ok=False, error="The selected run does not belong to the approved UMN device workflow."), 403
            return jsonify(data)
        except Exception as exc:
            app.logger.exception("Could not retrieve GitHub device workflow logs.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    def run_selection_action(action: str, targets: list[dict[str, str]]) -> None:
        try:
            _record_job(state="running", action=action, progress=0, completed=0, total=max(1, len(targets)), message="Preparing selected lifecycle operations…", steps=[])
            state = _state_file()
            offline = set(state.get("offline_targets") or [])
            if action == "stop":
                offline.update(item["name"] for item in targets)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                persist_control_state()
                _write_maintenance_map(offline)
            for item in targets:
                _check_cancelled()
                name = item["name"]
                kind = item["type"]
                try:
                    command = ["systemctl", action, name] if kind == "service" else ["docker", "stop", "--time", "10", name] if action == "stop" else ["docker", "start", name]
                    result = _sudo(command, timeout=90 if kind == "service" else 45)
                    if result.returncode:
                        raise RuntimeError((result.stderr or result.stdout)[-360:])
                    _wait_for_target_state(kind, name, action, timeout=90)
                    if action == "start":
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                    _step(("Service" if kind == "service" else "Container") + " " + ("OFFLINE" if action == "stop" else "ONLINE") + ": " + name)
                except Exception as exc:
                    if isinstance(exc, OperationCancelled):
                        raise
                    _step(kind.title() + " " + action + " failed: " + name + " · " + str(exc)[:220], False)
            if action == "start":
                try:
                    _write_maintenance_map(offline)
                    state["offline_targets"] = sorted(offline)
                    _save_state(state)
                    persist_control_state()
                except Exception as exc:
                    if isinstance(exc, OperationCancelled):
                        raise
                    offline.update(item["name"] for item in targets)
                    state["offline_targets"] = sorted(offline)
                    _save_state(state)
                    try:
                        _write_maintenance_map(offline)
                    except Exception:
                        LOGGER.exception("Could not retain the 503 maintenance map after selected service start.")
                    _step("Nginx maintenance gate could not be cleared; selected targets remain marked OFFLINE: " + str(exc)[:180], False)
            _record_job(state="completed", progress=100, completed=len(targets), total=max(1, len(targets)), message=("Selected services and containers are OFFLINE." if action == "stop" else "Selected offline services and containers are ONLINE.") + " Per-target details remain in the event list.")
        except OperationCancelled as exc:
            try:
                reconcile_service_container_gates(targets)
            except Exception:
                LOGGER.exception("Could not reconcile live target gates after selected-operation cancellation.")
                try:
                    _write_maintenance_map(set(_state_file().get("offline_targets") or []))
                except Exception:
                    LOGGER.exception("Could not refresh the maintenance map after selected-operation cancellation.")
            _record_job(state="cancelled", message=str(exc), progress=int(_job_snapshot().get("progress") or 0))
            _CANCEL_EVENT.clear()
        except Exception as exc:
            if isinstance(exc, OperationCancelled):
                raise
            LOGGER.exception("DASHBIRD selected service operation failed.")
            _record_job(state="failed", message=type(exc).__name__ + ": " + str(exc)[:350])
            _CANCEL_EVENT.clear()

    @app.post("/dashboard/critical-control/cancel")
    def critical_control_cancel():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        with _LOCK:
            if _JOB.get("state") != "running":
                return jsonify(ok=False, error="There is no lifecycle operation running to cancel."), 409
            _CANCEL_EVENT.set()
            _JOB["message"] = "Cancellation requested. Finishing the current safe step…"
            _JOB["updated_at"] = int(time.time())
        return jsonify(ok=True, accepted=True, message="Cancellation requested; the active step will finish or reach its bounded timeout before the job stops.")


    @app.post("/dashboard/critical-control/selection")
    def critical_control_selection():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        action = str(payload.get("action") or "")
        raw_targets = payload.get("targets")
        if action not in {"start", "stop"} or not isinstance(raw_targets, list) or not 1 <= len(raw_targets) <= 250:
            return jsonify(ok=False, error="Choose between 1 and 250 valid service/container targets."), 400
        if _state_file().get("full_stop_active") and payload.get("override_full_stop") is not True:
            return jsonify(ok=False, error="FULL STOP mode is active. Continue Anyway will run this explicitly selected service/container action without clearing the Full Stop recovery snapshot.", override_available=True), 409
        try:
            current = inventory()
            service_states = {x["name"]: x for x in current["services"]}
            container_states = {x["name"]: x for x in current["containers"]}
            targets: list[dict[str, str]] = []
            seen: set[tuple[str, str]] = set()
            for raw in raw_targets:
                if not isinstance(raw, dict):
                    return jsonify(ok=False, error="A selected target has an invalid shape."), 400
                kind = str(raw.get("type") or "")
                name = str(raw.get("name") or "")
                identity = (kind, name)
                if identity in seen:
                    continue
                seen.add(identity)
                if kind == "service":
                    item = service_states.get(name)
                    if not item or not _bulk_lifecycle_eligible("service", item):
                        return jsonify(ok=False, error="A selected systemd service is not managed or is not present in the live inventory: " + name), 403
                    online = item.get("state") == "ACTIVE"
                elif kind == "container":
                    item = container_states.get(name)
                    if not item or not _bulk_lifecycle_eligible("container", item):
                        return jsonify(ok=False, error="A selected Docker container is not managed or is not present in the live inventory: " + name), 403
                    online = item.get("state") == "RUNNING"
                else:
                    return jsonify(ok=False, error="Only managed systemd services and Docker containers can be selected here."), 400
                if action == "stop" and not online:
                    return jsonify(ok=False, error="Selected target is already OFFLINE: " + name), 409
                if action == "start" and online:
                    return jsonify(ok=False, error="Selected target is already ONLINE: " + name), 409
                targets.append({"type": kind, "name": name})
            if not targets:
                return jsonify(ok=False, error="No valid targets were selected."), 400
        except Exception as exc:
            app.logger.exception("Could not validate selected Emergency Control targets.")
            return jsonify(ok=False, error="Live inventory validation failed: " + str(exc)[:220]), 503
        with _LOCK:
            if _JOB.get("state") == "running" or _SINGLE_ACTION_LOCK.locked():
                return jsonify(ok=False, error="Another lifecycle operation is already running."), 409
            _CANCEL_EVENT.clear()
            _JOB.update(state="running", action="selected-" + action, progress=0, completed=0, total=len(targets), message="Selected lifecycle operation queued…", steps=[])
            thread = threading.Thread(target=run_selection_action, args=(action, targets), name="umn-critical-selected-" + action, daemon=True)
            thread.start()
        return jsonify(ok=True, accepted=True, action=action, target_count=len(targets))

    def run_single_service_action(target_type: str, name: str, action: str, manual_only: bool = False) -> None:
        state = _state_file()
        offline = set(state.get("offline_targets") or [])
        previous = set(offline)
        target_key = name
        try:
            _record_job(state="running", action="single-" + action, progress=0, completed=0, total=1,
                        message=("Stopping " if action == "stop" else "Starting ") + name + "…", steps=[])
            # Gate the host before either transition: a stopped target must return
            # a deliberate maintenance response while it is starting or stopping.
            offline.add(target_key)
            state["offline_targets"] = sorted(offline)
            _save_state(state)
            try:
                persist_control_state()
                _write_maintenance_map(offline)
            except Exception:
                state["offline_targets"] = sorted(previous)
                _save_state(state)
                raise
            _check_cancelled()
            critical_target = action == "stop" and (_is_recovery_critical_target(target_type, name) or manual_only)
            # Dispatch recovery before stopping any read-only/protected target.
            # This is essential for network, Docker and control-plane components:
            # stopping them first could destroy the only route to GitHub.
            if critical_target:
                recovery = _dispatch_admin_node_recovery(
                    "Manual protected stop requested for " + target_type + " " + name
                )
                _step("Fresh Admin Node recovery workflow dispatched before stopping " + name + ".")
            command = ["systemctl", action, name] if target_type == "service" else ["docker", action, name]
            result = _sudo(command, timeout=90 if target_type == "service" else 45)
            if result.returncode:
                raise RuntimeError((result.stderr or result.stdout)[-500:])
            _wait_for_target_state(target_type, name, action, timeout=90)
            if action == "start":
                offline.discard(target_key)
            else:
                offline.add(target_key)
            state["offline_targets"] = sorted(offline)
            _save_state(state)
            try:
                persist_control_state()
                _write_maintenance_map(offline)
            except Exception as exc:
                offline.add(target_key)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                try:
                    persist_control_state()
                    _write_maintenance_map(offline)
                except Exception:
                    LOGGER.exception("Could not restore the OFFLINE maintenance gate after failed state persistence.")
                raise RuntimeError("The target changed state, but its maintenance gate could not be safely cleared: " + str(exc)[:240]) from exc
            _step(("Service" if target_type == "service" else "Container") + " " +
                  ("OFFLINE: " if action == "stop" else "ONLINE: ") + name)
            _record_job(state="completed", progress=100, completed=1, total=1,
                        message=name + " is " + ("OFFLINE." if action == "stop" else "ONLINE."))
        except OperationCancelled as exc:
            try:
                if target_type == "service":
                    observed = _sudo(["systemctl", "show", "--property=ActiveState", "--value", name], timeout=10)
                    online = observed.returncode == 0 and (observed.stdout or "").strip().lower() == "active"
                else:
                    observed = _sudo(["docker", "inspect", "--format", "{{.State.Running}}", name], timeout=10)
                    online = observed.returncode == 0 and (observed.stdout or "").strip().lower() == "true"
                reconciled = set(_state_file().get("offline_targets") or [])
                if online:
                    reconciled.discard(target_key)
                else:
                    reconciled.add(target_key)
                state["offline_targets"] = sorted(reconciled)
                _save_state(state)
                persist_control_state()
                _write_maintenance_map(reconciled)
            except Exception:
                LOGGER.exception("Could not reconcile the live target and maintenance map after individual-operation cancellation.")
            _record_job(state="cancelled", message=str(exc), progress=int(_job_snapshot().get("progress") or 0))
            _CANCEL_EVENT.clear()
        except Exception as exc:
            try:
                if action == "stop":
                    if target_type == "service":
                        observed = _sudo(["systemctl", "show", "--property=ActiveState", "--value", name], timeout=10)
                        online = observed.returncode == 0 and (observed.stdout or "").strip().lower() == "active"
                    else:
                        observed = _sudo(["docker", "inspect", "--format", "{{.State.Running}}", name], timeout=10)
                        online = observed.returncode == 0 and (observed.stdout or "").strip().lower() == "true"
                    reconciled = set(previous) if online else set(previous) | {target_key}
                else:
                    # A failed START keeps the maintenance gate until a later
                    # verified start succeeds; never expose an unverified target.
                    reconciled = set(_state_file().get("offline_targets") or []) | {target_key}
                state["offline_targets"] = sorted(reconciled)
                _save_state(state)
                persist_control_state()
                _write_maintenance_map(reconciled)
            except Exception:
                LOGGER.exception("Could not reconcile maintenance state after failed individual lifecycle operation.")
            _record_job(state="failed", message=type(exc).__name__ + ": " + str(exc)[:350])
            _CANCEL_EVENT.clear()

    @app.post("/dashboard/critical-control/service")
    def critical_control_service():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        target_type = str(payload.get("type") or "")
        name = str(payload.get("name") or "")
        action = str(payload.get("action") or "")
        if action not in {"start", "stop"} or target_type not in {"service", "container"}:
            return jsonify(ok=False, error="Invalid lifecycle action."), 400
        try:
            rows = _unit_inventory() if target_type == "service" else _container_inventory()
            item = next((row for row in rows if row.get("name") == name), None)
        except Exception as exc:
            return jsonify(ok=False, error="Could not verify the live target inventory: " + str(exc)[:180]), 503
        if item is None:
            return jsonify(ok=False, error="This exact target is not present in the complete live inventory."), 404
        live_state = str(item.get("state") or "").upper()
        online_state = live_state == ("ACTIVE" if target_type == "service" else "RUNNING")
        if action == "stop" and not online_state:
            return jsonify(ok=False, error="Only an ONLINE/ACTIVE inventory target can be stopped."), 409
        if action == "start" and online_state:
            return jsonify(ok=False, error="This target is already ONLINE/ACTIVE."), 409

        explicit_protected = (
            target_type == "service" and _is_protected_unit(name)
        ) or (
            target_type == "container" and _is_protected_container(name)
        )
        managed_target = (
            target_type == "service" and _is_managed_unit(name)
        ) or (
            target_type == "container" and _is_managed_container(name)
        )
        read_only_target = bool(item.get("protected") or not item.get("manageable", False))
        protected_target = explicit_protected or read_only_target
        if not protected_target and not managed_target:
            return jsonify(ok=False, error="This target is not eligible for lifecycle control."), 403

        if protected_target:
            required_confirmation = (
                PROTECTED_CONFIRMATION if action == "stop" else PROTECTED_START_CONFIRMATION
            )
            if payload.get("protected_confirmation") != required_confirmation:
                if action == "stop":
                    warning = (
                        "MEGA WARNING — STOP. This one protected/read-only component will be stopped. "
                        "Depending on its role, DASHBIRD, private DNS, HTTPS routing, SSH/Tailscale, "
                        "Docker workloads or recovery commands may become unavailable. A fresh Admin "
                        "Node workflow is dispatched before the stop; recovery is asynchronous. "
                        "This target is excluded from FULL STOP, STOP SERVICES and multi-select."
                    )
                else:
                    warning = (
                        "MEGA WARNING — START. This one protected/read-only component will be started "
                        "with systemd or Docker. It may reclaim ports, change network/DNS/HTTPS routing, "
                        "activate dependent workloads, or expose its configured endpoints. Other "
                        "protected components will not be touched. This target is excluded from FULL "
                        "START, START SERVICES and multi-select; only this individual action is allowed."
                    )
                return jsonify(
                    ok=False,
                    error="Protected/read-only components require the exact manual mega-warning confirmation.",
                    protected_confirmation_required=True,
                    action=action,
                    warning=warning,
                ), 428
        if _state_file().get("full_stop_active") and payload.get("override_full_stop") is not True:
            return jsonify(ok=False, error="FULL STOP mode is active. Continue Anyway will run this explicitly selected service/container action without clearing the Full Stop recovery snapshot.", override_available=True), 409
        if protected_target and action == "stop":
            if payload.get("protected_confirmation") != PROTECTED_CONFIRMATION:
                return jsonify(
                    ok=False,
                    error="Protected components require the exact manual mega-warning confirmation. Global stop actions can never stop them.",
                    protected_confirmation_required=True,
                    warning=(
                        "Stopping this protected component can interrupt DASHBIRD, private DNS, "
                        "HTTPS access, SSH/Tailscale connectivity, Docker workloads, or the ability "
                        "to issue recovery commands. A fresh Admin Node workflow will be dispatched "
                        "before the stop. Access may be interrupted until the replacement Admin Node "
                        "finishes startup and verifies the control plane."
                    ),
                ), 428
        with _LOCK:
            if _JOB.get("state") == "running":
                return jsonify(ok=False, error="Another lifecycle operation is already running."), 409
            _CANCEL_EVENT.clear()
            _JOB.update(state="running", action="single-" + action, progress=0, completed=0, total=1,
                        message="Individual lifecycle operation queued…", steps=[])
            thread = threading.Thread(target=run_single_service_action, args=(target_type, name, action, protected_target),
                                      name="umn-critical-single-" + action, daemon=True)
            thread.start()
        return jsonify(ok=True, accepted=True, action=action, type=target_type, name=name)

    @app.post("/dashboard/critical-control/runner")
    def critical_control_runner():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        action = str(payload.get("action") or "")
        run_id = str(payload.get("run_id") or "")
        if action not in {"start", "stop"} or (action == "stop" and not re.fullmatch(r"\d{6,20}", run_id)):
            return jsonify(ok=False, error="Invalid Personal Runner action or run ID."), 400
        if action == "start" and not run_id and payload.get("pc_mode") is True:
            try:
                from umn_pc_admin_dispatch import start_pc_from_admin
                result = start_pc_from_admin(
                    str(payload.get("repository") or ""),
                    int(payload.get("memory_gib") or 8),
                    int(payload.get("vcpu") or 2),
                )
                return jsonify(ok=True, action=action, mode="windows-pc", result=result), 202
            except Exception as exc:
                app.logger.exception("Critical Control Windows PC start failed.")
                return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502
        if action == "start" and not run_id:
            try:
                require_avx512 = payload.get("require_avx512") is True
                require_amx = payload.get("require_amx") is True
                raw_retries = payload.get("avx512_retries_remaining", 0)
                if isinstance(raw_retries, bool):
                    raise ValueError("AVX-512 retry budget must be an integer from 0 to 10.")
                retries = int(raw_retries)
                if retries < 0 or retries > 10:
                    raise ValueError("AVX-512 retry budget must be between 0 and 10.")
                repository = str(payload.get("repository") or "Iustin-dev2014/Admin-Runners")
                result = start_personal_runner(
                    require_avx512=require_avx512,
                    avx512_retries_remaining=retries,
                    require_amx=require_amx,
                    repository=repository,
                )
                return jsonify(ok=True, action=action, result=result)
            except Exception as exc:
                app.logger.exception("Critical Control Personal Runner start failed.")
                return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502
        state = _state_file()
        previous = set(state.get("offline_targets") or [])
        offline = set(previous)
        target = "runner:" + run_id
        try:
            if action == "stop":
                snapshot = {"Peer": {}}
                try:
                    snapshot = tailscale_peer_snapshot()
                except Exception:
                    pass
                peer = next((item for item in personal_runner_peers(snapshot) if item["run_id"] == run_id), None)
                active_runs = active_personal_runner_runs()
                active = {str(item.get("run_id") or "") for item in active_runs}
                repository = next((str(item.get("repository") or "") for item in active_runs
                                   if str(item.get("run_id") or "") == run_id), "")
                if not repository:
                    try:
                        repository = load_personal_runner_admin_module().find_personal_runner_repository(run_id)
                    except Exception:
                        repository = "Iustin-dev2014/Admin-Runners"
                if peer is None and run_id not in active:
                    return jsonify(ok=False, error="Personal Runner is not present in the verified workflow or Tailscale inventory."), 404
                if peer and peer.get("online") and peer.get("ip") and run_id not in active:
                    poweroff = _run(["tailscale", "ssh", "root@" + str(peer["ip"]), "systemctl", "poweroff"], timeout=15)
                    if poweroff.returncode:
                        raise RuntimeError("Could not power off the orphaned Personal Runner device: " + (poweroff.stderr or poweroff.stdout)[-220:])
                offline.add(target)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                try:
                    persist_control_state()
                except Exception:
                    state["offline_targets"] = sorted(previous)
                    _save_state(state)
                    raise
                result = stop_personal_runner(run_id, snapshot, repository=repository)
                _wait_for_personal_runner_stopped(run_id, active_personal_runner_runs)
                _wait_for_personal_runner_peer_offline(run_id, tailscale_peer_snapshot, personal_runner_peers)
            else:
                result = start_personal_runner()
                offline.discard(target)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                try:
                    persist_control_state()
                except Exception:
                    offline.add(target)
                    state["offline_targets"] = sorted(offline)
                    _save_state(state)
                    raise
            return jsonify(ok=True, action=action, result=result)
        except Exception as exc:
            app.logger.exception("Critical Control Personal Runner action failed.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    @app.post("/dashboard/critical-control/minecraft")
    def critical_control_minecraft():
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        action = str(payload.get("action") or "")
        instance_id = str(payload.get("instance_id") or "")
        if action not in {"start", "stop"} or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", instance_id) or ".." in instance_id:
            return jsonify(ok=False, error="Invalid Minecraft Hosting action or instance ID."), 400
        try:
            item = (load_registry().get("instances") or {}).get(instance_id)
            if not isinstance(item, dict) or item.get("revoked") or item.get("unregistered"):
                return jsonify(ok=False, error="Minecraft Hosting instance is not eligible for lifecycle control."), 404
            state = _state_file()
            previous = set(state.get("offline_targets") or [])
            offline = set(previous)
            target = "minecraft:" + instance_id
            if action == "stop":
                offline.add(target)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                try:
                    persist_control_state()
                except Exception:
                    state["offline_targets"] = sorted(previous)
                    _save_state(state)
                    raise
                result = cancel_active_hosting_workflows(item)
                _wait_for_tailscale_ip_offline(str(item.get("tailscale_ip") or ""), tailscale_peer_snapshot)
            else:
                result = dispatch_instance_start(item)
                _wait_for_tailscale_ip_online(str(item.get("tailscale_ip") or ""), tailscale_peer_snapshot)
                offline.discard(target)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                try:
                    persist_control_state()
                except Exception:
                    offline.add(target)
                    state["offline_targets"] = sorted(offline)
                    _save_state(state)
                    raise
            return jsonify(ok=True, action=action, instance_id=instance_id, result=result)
        except Exception as exc:
            app.logger.exception("Critical Control Minecraft Hosting action failed.")
            return jsonify(ok=False, error=type(exc).__name__ + ": " + str(exc)[:240]), 502

    def run_services_action(action: str) -> None:
        try:
            _record_job(state="running", action=action, progress=0, completed=0, total=1, message="Inspecting application service inventory…", steps=[])
            before = inventory()
            service_items = {str(x.get("name") or ""): x for x in before["services"]}
            container_items = {str(x.get("name") or ""): x for x in before["containers"]}
            eligible_service_names = {
                name for name, item in service_items.items() if _bulk_lifecycle_eligible("service", item)
            }
            eligible_container_names = {
                name for name, item in container_items.items() if _bulk_lifecycle_eligible("container", item)
            }
            state = _state_file()
            if action == "stop-services":
                previous = state.get("service_only_snapshot") or {}
                previous_offline = set(state.get("offline_targets") or [])
                services = sorted(
                    (set(str(name) for name in (previous.get("services") or [])) & eligible_service_names)
                    | {name for name in eligible_service_names if service_items[name].get("state") == "ACTIVE"}
                )
                containers = sorted(
                    (set(str(name) for name in (previous.get("containers") or [])) & eligible_container_names)
                    | {name for name in eligible_container_names if container_items[name].get("state") == "RUNNING"}
                )
                state["service_only_snapshot"] = {"services": services, "containers": containers, "created_at": int(time.time())}
                offline = {
                    target for target in (set(state.get("offline_targets") or []) | set(services) | set(containers))
                    if not (target.endswith(".service") and _is_protected_unit(target))
                    and not _is_protected_container(target)
                }
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                try:
                    persist_control_state()
                    _write_maintenance_map(offline)
                except Exception:
                    if previous:
                        state["service_only_snapshot"] = previous
                    else:
                        state.pop("service_only_snapshot", None)
                    state["offline_targets"] = sorted(previous_offline)
                    _save_state(state)
                    try:
                        persist_control_state()
                    except Exception:
                        LOGGER.exception("Could not persist the rollback of STOP SERVICES preflight.")
                    raise
                _record_job(total=max(1, len(services) + len(containers)), message="Stopping all UMN application services and containers…")
                for name in containers:
                    _check_cancelled()
                    result = _sudo(["docker", "stop", "--time", "10", name], timeout=30)
                    if result.returncode:
                        _step("Container stop failed: " + name + " · " + (result.stderr or result.stdout)[-180:], False)
                    else:
                        _step("Container OFFLINE: " + name)
                for name in services:
                    _check_cancelled()
                    result = _sudo(["systemctl", "stop", name], timeout=45)
                    if result.returncode:
                        _step("Service stop failed: " + name + " · " + (result.stderr or result.stdout)[-180:], False)
                    else:
                        _step("Service OFFLINE: " + name)
            else:
                snapshot = state.get("service_only_snapshot") or {}
                if not snapshot:
                    services = [name for name in sorted(eligible_service_names) if service_items[name].get("available") and service_items[name].get("state") != "ACTIVE"]
                    containers = [name for name in sorted(eligible_container_names) if container_items[name].get("state") != "RUNNING"]
                    snapshot = {"services": services, "containers": containers, "created_at": int(time.time())}
                    state["service_only_snapshot"] = snapshot
                # Older Full Stop snapshots may contain components that
                # were later marked protected/read-only. Never replay those
                # entries through the bulk FULL START path.
                services = [str(name) for name in (snapshot.get("services") or []) if str(name) in eligible_service_names]
                containers = [str(name) for name in (snapshot.get("containers") or []) if str(name) in eligible_container_names]
                offline = set(state.get("offline_targets") or [])
                offline.update(services)
                offline.update(containers)
                state["offline_targets"] = sorted(offline)
                _save_state(state)
                persist_control_state()
                _write_maintenance_map(offline)
                _record_job(total=max(1, len(services) + len(containers)), message="Starting OFFLINE UMN application services and containers…")
                for name in sorted(services, key=lambda x: (0 if "postgres" in x else 1, x)):
                    _check_cancelled()
                    result = _sudo(["systemctl", "start", name], timeout=60)
                    if result.returncode:
                        _step("Service start failed: " + name + " · " + (result.stderr or result.stdout)[-180:], False)
                    else:
                        try:
                            _wait_for_target_state("service", name, "start", timeout=30)
                        except Exception as verify_error:
                            _step("Service start verification failed: " + name + " · " + str(verify_error)[:180], False)
                            continue
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Service ONLINE: " + name)
                for name in containers:
                    _check_cancelled()
                    result = _sudo(["docker", "start", name], timeout=45)
                    if result.returncode:
                        _step("Container start failed: " + name + " · " + (result.stderr or result.stdout)[-180:], False)
                    else:
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Container ONLINE: " + name)
                try:
                    # Reconcile against observed systemd/Docker state, not just the
                    # list that needed a start command. This clears stale 503 gates
                    # for services that were already running before START SERVICES.
                    observed = inventory()
                    offline = _reconcile_service_container_gate_set(
                        offline, observed.get("services", []), observed.get("containers", [])
                    )
                    # START SERVICES means recovered sites should leave 503 mode.
                    # Keep 503 only where a mapped backend is still actually offline.
                    _clear_recovered_site_maintenance(offline)
                    state = _state_file()
                    state["offline_targets"] = sorted(offline)
                    _save_state(state)
                    persist_control_state()
                    _write_maintenance_map(offline)
                    _step("Maintenance gates reconciled against live service/container state.")
                except Exception as exc:
                    if isinstance(exc, OperationCancelled):
                        raise
                    _step("Live maintenance-gate reconciliation failed; remaining OFFLINE state preserved: " + str(exc)[:180], False)
                job = _job_snapshot()
                if not any(not item.get("ok") for item in job.get("steps", [])):
                    state.pop("service_only_snapshot", None)
                    _save_state(state)
                    try:
                        persist_control_state()
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        state["service_only_snapshot"] = snapshot
                        offline.update(services)
                        offline.update(containers)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        try:
                            _write_maintenance_map(offline)
                        except Exception:
                            LOGGER.exception("Could not restore the service-only maintenance gate after Vault persistence failed.")
                        try:
                            persist_control_state()
                        except Exception:
                            LOGGER.exception("Could not persist the service-only snapshot rollback.")
                        _step("Admin Vault persistence failed; service snapshot and OFFLINE state were restored: " + str(exc)[:130], False)
            _record_job(state="completed", progress=100, completed=int(_job_snapshot().get("total") or 1), message=("All UMN application services are OFFLINE." if action == "stop-services" else "Saved UMN application services are ONLINE.") + " Per-target details remain in the event list.")
        except OperationCancelled as exc:
            try:
                snapshot = _state_file().get("service_only_snapshot") or {}
                targets = ([{"type": "service", "name": name} for name in snapshot.get("services") or []] +
                           [{"type": "container", "name": name} for name in snapshot.get("containers") or []])
                reconcile_service_container_gates(targets)
            except Exception:
                LOGGER.exception("Could not reconcile live target gates after service-operation cancellation.")
                try:
                    _write_maintenance_map(set(_state_file().get("offline_targets") or []))
                except Exception:
                    LOGGER.exception("Could not refresh the maintenance map after service-operation cancellation.")
            _record_job(state="cancelled", message=str(exc), progress=int(_job_snapshot().get("progress") or 0))
            _CANCEL_EVENT.clear()
        except Exception as exc:
            if isinstance(exc, OperationCancelled):
                raise
            LOGGER.exception("DASHBIRD %s operation failed.", action)
            _record_job(state="failed", message=type(exc).__name__ + ": " + str(exc)[:350])
            _CANCEL_EVENT.clear()

    def launch_services_action(action: str):
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        accepted = enqueue_global_operation(action)
        return jsonify(ok=True, accepted=True, queued=accepted["queued"], queue_position=accepted["position"],
                       action=action, message="START SERVICES queued." if accepted["queued"] else "START SERVICES started."), 202

    @app.post("/dashboard/critical-control/stop-services")
    def critical_control_stop_services():
        return launch_services_action("stop-services")

    @app.post("/dashboard/critical-control/start-services")
    def critical_control_start_services():
        return launch_services_action("start-services")

    def run_full_action(action: str, site_policy: str = "skip") -> None:
        try:
            _record_job(state="running", action=action, progress=0, completed=0, total=1, message="Collecting a verified pre-operation snapshot…", steps=[])
            before = inventory()
            service_items = {str(x.get("name") or ""): x for x in before["services"]}
            container_items = {str(x.get("name") or ""): x for x in before["containers"]}
            eligible_service_names = {
                name for name, item in service_items.items() if _bulk_lifecycle_eligible("service", item)
            }
            eligible_container_names = {
                name for name, item in container_items.items() if _bulk_lifecycle_eligible("container", item)
            }
            active_services = [name for name in sorted(eligible_service_names) if service_items[name].get("state") == "ACTIVE"]
            active_containers = [name for name in sorted(eligible_container_names) if container_items[name].get("state") == "RUNNING"]
            online_runners = [x for x in before["personal_runners"] if x.get("online")]
            active_runner_workflows = before.get("personal_runner_workflows") or []
            active_instances = [x for x in before["minecraft_instances"] if x.get("lifecycle_active", x.get("online"))]
            state = _state_file()
            if action == "full-start" and not state.get("last_full_stop_snapshot"):
                raise RuntimeError("There is no saved Full Stop snapshot to restore.")
            if action == "full-stop":
                if site_policy in {"maintenance", "closed"}:
                    site_modes = dict(state.get("site_modes") or {})
                    for site in before.get("sites") or []:
                        host = str(site.get("host") or "").strip().lower()
                        if host and host != "admin.umn.internal":
                            site_modes[host] = site_policy
                    state["site_modes"] = site_modes
                previous_snapshot = state.get("last_full_stop_snapshot") or {}
                # Legacy snapshots may contain protected targets from an older
                # unsafe FULL STOP. Never replay those entries.
                previous_snapshot = {
                    **previous_snapshot,
                    "services": [str(name) for name in (previous_snapshot.get("services") or []) if str(name) in eligible_service_names],
                    "containers": [str(name) for name in (previous_snapshot.get("containers") or []) if str(name) in eligible_container_names],
                }
                runner_run_ids = sorted({
                    str(item.get("run_id") or "")
                    for item in [*active_runner_workflows, *online_runners]
                    if re.fullmatch(r"\d{6,20}", str(item.get("run_id") or ""))
                } | {str(value) for value in (previous_snapshot.get("personal_runner_runs") or []) if re.fullmatch(r"\d{6,20}", str(value))}, key=int)
                prior_instances = {str(item.get("id")): item for item in (previous_snapshot.get("minecraft_instances") or []) if isinstance(item, dict) and item.get("id")}
                prior_instances.update({str(item.get("id")): item for item in active_instances if item.get("id")})
                service_snapshot = state.get("service_only_snapshot") or {}
                service_snapshot = {
                    **service_snapshot,
                    "services": [str(name) for name in (service_snapshot.get("services") or []) if str(name) in eligible_service_names],
                    "containers": [str(name) for name in (service_snapshot.get("containers") or []) if str(name) in eligible_container_names],
                }
                runner_repositories = dict(previous_snapshot.get("personal_runner_repositories") or {})
                runner_repositories.update({
                    str(item.get("run_id") or ""): str(item.get("repository") or "Iustin-dev2014/Admin-Runners")
                    for item in active_runner_workflows if item.get("run_id")
                })
                snapshot = {
                    "services": sorted(set(active_services) | set(previous_snapshot.get("services") or []) | set(service_snapshot.get("services") or [])),
                    "containers": sorted(set(active_containers) | set(previous_snapshot.get("containers") or []) | set(service_snapshot.get("containers") or [])),
                    "personal_runner_count": len(runner_run_ids),
                    "minecraft_instances": list(prior_instances.values()),
                    "personal_runner_runs": runner_run_ids,
                    "personal_runner_repositories": runner_repositories,
                    "created_at": int(previous_snapshot.get("created_at") or time.time()),
                    "updated_at": int(time.time()),
                }
                active_services = list(snapshot["services"])
                active_containers = list(snapshot["containers"])
                active_instances = list(snapshot["minecraft_instances"])
                previous_offline = set(state.get("offline_targets") or [])
                state["last_full_stop_snapshot"] = snapshot
                state["full_stop_active"] = True
                all_targets = {
                    target for target in previous_offline
                    if not (target.endswith(".service") and _is_protected_unit(target))
                    and not _is_protected_container(target)
                }
                all_targets.update(snapshot["services"] + snapshot["containers"])
                all_targets.update("minecraft:" + str(item["id"]) for item in active_instances)
                all_targets.update("runner:" + run_id for run_id in runner_run_ids)
                state["offline_targets"] = sorted(all_targets)
                _save_state(state)
                try:
                    persist_control_state()
                    _write_maintenance_map(all_targets)
                except Exception:
                    state.pop("last_full_stop_snapshot", None)
                    state["full_stop_active"] = False
                    state["offline_targets"] = sorted(previous_offline)
                    _save_state(state)
                    try:
                        persist_control_state()
                    except Exception:
                        LOGGER.exception("Could not persist Full Stop preflight rollback.")
                    raise
                total = len(active_instances) + len(runner_run_ids) + len(active_containers) + len(active_services)
                _record_job(total=max(total, 1), message="Stopping every active Minecraft instance, Personal Runner workflow/device, container and application service…")
                for instance in active_instances:
                    _check_cancelled()
                    try:
                        cancel_active_hosting_workflows({"repository": instance["repository"], "run_id": instance["run_id"], "ref": instance.get("ref") or "refs/heads/main"})
                        _wait_for_tailscale_ip_offline(str(instance.get("tailscale_ip") or ""), tailscale_peer_snapshot)
                        _step("Minecraft Hosting workflow and Tailscale device OFFLINE: " + instance["id"])
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Minecraft Hosting stop failed for " + instance["id"] + ": " + str(exc)[:180], False)
                peer_snapshot = None
                try:
                    peer_snapshot = tailscale_peer_snapshot()
                except Exception:
                    peer_snapshot = {"Peer": {}}
                peer_by_run = {str(item.get("run_id") or ""): item for item in online_runners}
                active_runner_ids = {str(item.get("run_id") or "") for item in active_runner_workflows}
                runner_repository_by_id = {
                    str(item.get("run_id") or ""): str(item.get("repository") or "Iustin-dev2014/Admin-Runners")
                    for item in active_runner_workflows if item.get("run_id")
                }
                for runner_run_id in runner_run_ids:
                    _check_cancelled()
                    try:
                        peer = peer_by_run.get(runner_run_id)
                        if peer and peer.get("online") and peer.get("ip"):
                            remote_action = ["touch", "/run/umn-personal-runner.stop"] if runner_run_id in active_runner_ids else ["systemctl", "poweroff", "--no-block"]
                            signal = _run(["tailscale", "ssh", "root@" + str(peer["ip"]), *remote_action], timeout=15)
                            if signal.returncode:
                                raise RuntimeError("Personal Runner shutdown signal failed: " + (signal.stderr or signal.stdout)[-220:])
                        stop_personal_runner(
                            runner_run_id, peer_snapshot,
                            repository=runner_repository_by_id.get(runner_run_id, "Iustin-dev2014/Admin-Runners"),
                        )
                        _wait_for_personal_runner_stopped(runner_run_id, active_personal_runner_runs)
                        _wait_for_personal_runner_peer_offline(runner_run_id, tailscale_peer_snapshot, personal_runner_peers)
                        _step("Personal Runner workflow and Tailscale device OFFLINE: " + runner_run_id)
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Personal Runner stop failed: " + runner_run_id + " · " + str(exc)[:180], False)
                for name in active_containers:
                    _check_cancelled()
                    try:
                        result = _sudo(["docker", "stop", "--time", "10", name], timeout=30)
                        if result.returncode:
                            raise RuntimeError((result.stderr or result.stdout)[-300:])
                        _wait_for_target_state("container", name, "stop", timeout=60)
                        _step("Container OFFLINE: " + name)
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Container stop failed: " + name + " · " + str(exc)[:180], False)
                for name in active_services:
                    _check_cancelled()
                    try:
                        result = _sudo(["systemctl", "stop", name], timeout=45)
                        if result.returncode:
                            raise RuntimeError((result.stderr or result.stdout)[-300:])
                        _wait_for_target_state("service", name, "stop", timeout=90)
                        _step("Service OFFLINE: " + name)
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Service stop failed: " + name + " · " + str(exc)[:180], False)
            else:
                snapshot = state.get("last_full_stop_snapshot") or {}
                services = [str(name) for name in (snapshot.get("services") or []) if str(name) in eligible_service_names]
                containers = [str(name) for name in (snapshot.get("containers") or []) if str(name) in eligible_container_names]
                offline = set(state.get("offline_targets") or [])
                total = len(services) + len(containers) + len(snapshot.get("minecraft_instances") or []) + int(snapshot.get("personal_runner_count") or 0)
                _record_job(total=max(total, 1), message="Restoring the services and runner fleet from the last Full Stop snapshot…")
                try:
                    known_service_items = {str(item.get("name") or ""): item for item in _unit_inventory()}
                except Exception:
                    known_service_items = None
                for name in sorted(services, key=lambda x: (0 if "postgres" in x else 1, x)):
                    _check_cancelled()
                    if known_service_items is not None and name not in known_service_items:
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Skipped stale Full Stop snapshot entry; systemd unit is no longer installed: " + name)
                        continue
                    if known_service_items is not None and not _bulk_lifecycle_eligible("service", known_service_items[name]):
                        _step("Skipped protected/read-only service; FULL START cannot start it: " + name)
                        continue
                    try:
                        result = _sudo(["systemctl", "start", name], timeout=60)
                        if result.returncode:
                            raise RuntimeError((result.stderr or result.stdout)[-300:])
                        _wait_for_target_state("service", name, "start", timeout=90)
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Service ONLINE: " + name)
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Service start failed: " + name + " · " + str(exc)[:180], False)
                try:
                    known_container_items = {str(item.get("name") or ""): item for item in _container_inventory()}
                except Exception:
                    known_container_items = None
                for name in containers:
                    _check_cancelled()
                    if known_container_items is not None and name not in known_container_items:
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Skipped stale Full Stop snapshot entry; Docker container no longer exists: " + name)
                        continue
                    if known_container_items is not None and not _bulk_lifecycle_eligible("container", known_container_items[name]):
                        _step("Skipped protected/read-only container; FULL START cannot start it: " + name)
                        continue
                    try:
                        result = _sudo(["docker", "start", name], timeout=45)
                        if result.returncode:
                            raise RuntimeError((result.stderr or result.stdout)[-300:])
                        _wait_for_target_state("container", name, "start", timeout=60)
                        offline.discard(name)
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Container ONLINE: " + name)
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        error_text = str(exc)
                        if "No such container" in error_text:
                            offline.discard(name)
                            state["offline_targets"] = sorted(offline)
                            _save_state(state)
                            _step("Skipped stale Full Stop snapshot entry; Docker container no longer exists: " + name)
                        else:
                            _step("Container start warning (live-state reconciliation follows): " + name + " · " + error_text[:180], False)
                try:
                    observed = inventory()
                    offline = _reconcile_service_container_gate_set(
                        offline, observed.get("services", []), observed.get("containers", [])
                    )
                    # Clear stale manual 503 entries as soon as the mapped
                    # systemd/Docker backend is live. Optional health tests and
                    # GitHub job conclusions are not site-availability gates.
                    _clear_recovered_site_maintenance(offline)
                    state = _state_file()
                    state["offline_targets"] = sorted(offline)
                    _save_state(state)
                    _write_maintenance_map(offline)
                    _step("Full Start maintenance gates reconciled against live systemd/Docker state.")
                except Exception as exc:
                    if isinstance(exc, OperationCancelled):
                        raise
                    _step("Full Start live gate reconciliation failed; remaining OFFLINE state preserved: " + str(exc)[:150], False)
                for instance in snapshot.get("minecraft_instances") or []:
                    _check_cancelled()
                    try:
                        dispatch_instance_start({"instance_id": instance["id"], "repository": instance["repository"], "ref": instance.get("ref") or "refs/heads/main", "java_version": instance.get("java_version") or "21", "tailscale_ip": instance.get("tailscale_ip") or ""})
                        # Minecraft provisioning is an independent GitHub
                        # workflow; dispatch it and let live workflow/peer
                        # telemetry report readiness without blocking Full Start.
                        offline.discard("minecraft:" + str(instance["id"]))
                        state["offline_targets"] = sorted(offline)
                        _save_state(state)
                        _step("Minecraft Hosting START dispatched; provisioning continues asynchronously: " + instance["id"])
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Minecraft Hosting start failed: " + instance["id"] + " · " + str(exc)[:180], False)
                runner_target_count = int(snapshot.get("personal_runner_count") or 0)
                previous_runner_ids = list(snapshot.get("personal_runner_runs") or [])
                previous_runner_repositories = snapshot.get("personal_runner_repositories") or {}
                for index in range(runner_target_count):
                    _check_cancelled()
                    try:
                        previous_id = str(previous_runner_ids[index]) if index < len(previous_runner_ids) else ""
                        repository = str(previous_runner_repositories.get(previous_id) or "Iustin-dev2014/Admin-Runners")
                        start_personal_runner(repository=repository)
                        _step("Personal Runner START dispatched: " + str(index + 1) + " · " + repository)
                    except Exception as exc:
                        if isinstance(exc, OperationCancelled):
                            raise
                        _step("Personal Runner start request could not be dispatched: " + str(exc)[:180], False)
                # A Personal Runner is a separate GitHub-hosted workflow and may
                # take several minutes to provision. Do not hold Full Start at
                # 99% waiting for a peer that is intentionally booting in the
                # background; workflow/peer status is monitored independently.
                if runner_target_count:
                    _step("Personal Runner workflows continue booting asynchronously; Full Start does not wait for Tailscale registration.")
            job = _job_snapshot()
            failed = any(not item.get("ok") for item in job.get("steps", []))
            if action == "full-start":
                final_state = _state_file()
                remaining_offline = set(final_state.get("offline_targets") or [])
                for runner_id in snapshot.get("personal_runner_runs") or []:
                    remaining_offline.discard("runner:" + str(runner_id))
                final_state["offline_targets"] = sorted(remaining_offline)
                if site_policy == "online":
                    site_modes = dict(final_state.get("site_modes") or {})
                    for site in before.get("sites") or []:
                        host = str(site.get("host") or "").strip().lower()
                        if host and host != "admin.umn.internal":
                            site_modes[host] = "online"
                    final_state["site_modes"] = site_modes
                # Retain the restore snapshot only if a managed service/container
                # is still genuinely offline; GitHub workflow checks are optional.
                remaining_service_container_gates = {
                    target for target in remaining_offline
                    if target in eligible_service_names or target in eligible_container_names
                }
                if not remaining_service_container_gates:
                    final_state.pop("last_full_stop_snapshot", None)
                    final_state.pop("service_only_snapshot", None)
                final_state["full_stop_active"] = bool(remaining_service_container_gates)
                _save_state(final_state)
                try:
                    persist_control_state()
                    _write_maintenance_map(remaining_offline)
                except Exception:
                    LOGGER.exception("Full Start state persistence or site-mode update failed; preserving actual live gates and retry snapshot.")
                    final_state["last_full_stop_snapshot"] = snapshot
                    final_state["full_stop_active"] = bool(remaining_service_container_gates)
                    _save_state(final_state)
                    _write_maintenance_map(remaining_offline)
            _record_job(state="completed", progress=100, message=("FULL STOP completed. DASHBIRD control plane remains online." if action == "full-stop" else "FULL START completed. Site gates follow live systemd/Docker state; GitHub checks do not block access."), completed=int(job.get("total") or 1))
        except OperationCancelled as exc:
            try:
                if action == "full-start":
                    snapshot = _state_file().get("last_full_stop_snapshot") or {}
                    targets = ([{"type": "service", "name": name} for name in snapshot.get("services") or []] +
                               [{"type": "container", "name": name} for name in snapshot.get("containers") or []])
                    reconcile_service_container_gates(targets)
                else:
                    _write_maintenance_map(set(_state_file().get("offline_targets") or []))
            except Exception:
                LOGGER.exception("Could not reconcile live target gates after Full Stop/Start cancellation.")
                try:
                    _write_maintenance_map(set(_state_file().get("offline_targets") or []))
                except Exception:
                    LOGGER.exception("Could not refresh the maintenance map after Full Stop/Start cancellation.")
            _record_job(state="cancelled", message=str(exc), progress=int(_job_snapshot().get("progress") or 0))
            _CANCEL_EVENT.clear()
        except Exception as exc:
            if isinstance(exc, OperationCancelled):
                raise
            LOGGER.exception("DASHBIRD %s operation failed.", action)
            _record_job(state="failed", message=type(exc).__name__ + ": " + str(exc)[:350])
            _CANCEL_EVENT.clear()

    def _drain_global_operation_queue() -> None:
        global _GLOBAL_QUEUE_ACTIVE
        while True:
            action = ""
            site_policy = "skip"
            with _LOCK:
                if not _GLOBAL_OPERATION_QUEUE:
                    _GLOBAL_QUEUE_ACTIVE = False
                    return
                if _JOB.get("state") == "running":
                    pass
                else:
                    action = _GLOBAL_OPERATION_QUEUE.pop(0)
                    if _GLOBAL_OPERATION_SITE_POLICIES:
                        site_policy = _GLOBAL_OPERATION_SITE_POLICIES.pop(0)
                    _CANCEL_EVENT.clear()
                    _JOB.update(state="running", action=action, progress=0, completed=0, total=1,
                                message="Queued operation starting…", steps=[])
            if not action:
                time.sleep(0.25)
                continue
            try:
                persisted = _state_file()
                if action == "full-start" and not persisted.get("last_full_stop_snapshot"):
                    _record_job(state="failed", message="There is no saved Full Stop snapshot to restore.")
                elif action == "start-services" and persisted.get("full_stop_active"):
                    _record_job(state="failed", message="FULL STOP mode is active. Use FULL START to restore the fleet.")
                elif action == "stop-services" and persisted.get("full_stop_active"):
                    # Stop Services remains an actionable command even after a
                    # Full Stop snapshot exists. Reconcile/stop any newly started
                    # application targets instead of returning a blocking no-op.
                    run_services_action(action)
                elif action == "full-stop":
                    run_full_action(action, site_policy)
                elif action == "full-start":
                    run_full_action(action, site_policy)
                elif action in {"start-services", "stop-services"}:
                    run_services_action(action)
                else:
                    _record_job(state="failed", message="Unsupported queued lifecycle action: " + action)
            except Exception as exc:
                LOGGER.exception("Queued DASHBIRD lifecycle action failed.")
                _record_job(state="failed", message=type(exc).__name__ + ": " + str(exc)[:300])

    def enqueue_global_operation(action: str, site_policy: str = "skip") -> dict[str, Any]:
        global _GLOBAL_QUEUE_ACTIVE
        if action not in {"full-stop", "full-start", "start-services", "stop-services"}:
            raise ValueError("Unsupported global lifecycle action.")
        allowed = {"maintenance", "closed", "skip"} if action == "full-stop" else {"online", "skip"} if action == "full-start" else {"skip"}
        if site_policy not in allowed:
            raise ValueError("Invalid site policy for " + action + ".")
        with _LOCK:
            _GLOBAL_OPERATION_QUEUE.append(action)
            _GLOBAL_OPERATION_SITE_POLICIES.append(site_policy)
            position = len(_GLOBAL_OPERATION_QUEUE)
            queued = _JOB.get("state") == "running" or _GLOBAL_QUEUE_ACTIVE
            if not _GLOBAL_QUEUE_ACTIVE:
                _GLOBAL_QUEUE_ACTIVE = True
                thread = threading.Thread(target=_drain_global_operation_queue, name="umn-critical-global-queue", daemon=True)
                thread.start()
        return {"queued": queued, "position": position}

    def launch_full_action(action: str):
        require_control()
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok(payload):
            abort(403)
        site_policy = str(payload.get("site_policy") or "skip")
        accepted = enqueue_global_operation(action, site_policy)
        return jsonify(ok=True, accepted=True, queued=accepted["queued"], queue_position=accepted["position"],
                       action=action, site_policy=site_policy,
                       message=action.upper() + (" queued." if accepted["queued"] else " started.")), 202

    @app.post("/dashboard/critical-control/full-stop")
    def critical_control_full_stop():
        return launch_full_action("full-stop")

    @app.post("/dashboard/critical-control/full-start")
    def critical_control_full_start():
        return launch_full_action("full-start")
