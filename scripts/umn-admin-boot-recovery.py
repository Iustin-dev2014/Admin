#!/usr/bin/env python3
"""Restore non-protected UMN workloads after an Admin Node restart.

Protected/read-only services and containers are deliberately manual-only:
their individual DASHBIRD START/STOP actions require a mega-warning and exact
confirmation. A workflow run must never bypass that operator confirmation.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server import umn_critical_control as control  # noqa: E402


def run(command, timeout=90):
    if os.geteuid() != 0:
        command = ["sudo", "-n", *command]
    result = subprocess.run(
        command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False,
    )
    return result.returncode, (result.stderr or result.stdout or "").strip()


def valid_hostname(value: str) -> bool:
    host = str(value or "").strip().lower().rstrip(".")
    return bool(
        (host.endswith(".umn.internal") or host.endswith(".pages.umn.internal"))
        and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,250}", host)
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--boot", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    log = logging.getLogger("umn-admin-boot-recovery")
    failures = []
    offline = set(control._state_file().get("offline_targets") or [])
    started_services = 0
    started_containers = 0
    protected_services_skipped = 0
    protected_containers_skipped = 0

    try:
        units = control._unit_inventory()
    except Exception as exc:
        units = []
        failures.append("systemd inventory: " + str(exc))
    priority = ("postgres", "mariadb", "mysql", "redis", "minio", "rabbitmq")
    candidates = []
    for item in units:
        name = str(item.get("name") or "")
        if not name:
            continue
        protected = bool(
            item.get("protected")
            or not item.get("manageable", False)
            or control._is_protected_unit(name)
        )
        active = str(item.get("state") or "").upper() == "ACTIVE"
        if protected:
            protected_services_skipped += 1
            if active:
                offline.discard(name)
                log.info("Protected/read-only service already online; left untouched: %s", name)
            else:
                offline.add(name)
                log.warning("Protected/read-only service remains MANUAL ONLY; workflow did not start it: %s", name)
            continue
        if not item.get("available"):
            continue
        if str(item.get("load_state") or "").lower() != "loaded":
            continue
        if str(item.get("enabled") or "").lower() == "masked":
            continue
        if str(item.get("service_type") or "").lower() == "oneshot":
            continue
        candidates.append(name)

    candidates.sort(
        key=lambda name: (
            0 if any(name.removesuffix(".service").startswith(p) for p in priority) else 1,
            name,
        )
    )
    for name in candidates:
        current = next((item for item in units if str(item.get("name") or "") == name), {})
        if str(current.get("state") or "").upper() == "ACTIVE":
            offline.discard(name)
            continue
        code, detail = run(["systemctl", "start", name], 90)
        if code:
            offline.add(name)
            failures.append(name + ": " + detail[-240:])
            log.error("Service start failed: %s · %s", name, detail[-240:])
        else:
            offline.discard(name)
            started_services += 1
            log.info("Non-protected service restored: %s", name)

    try:
        containers = control._container_inventory()
    except Exception as exc:
        containers = []
        # Docker may itself be a protected/manual-only service. Do not fail the
        # whole Admin recovery just because its operator-controlled daemon is off.
        log.warning("Docker inventory unavailable; container recovery is deferred until manual Docker START: %s", str(exc)[:240])
    for item in containers:
        name = str(item.get("name") or "")
        if not name:
            continue
        state = str(item.get("state") or "").upper()
        protected = bool(
            item.get("protected")
            or not item.get("manageable", False)
            or control._is_protected_container(name)
        )
        if protected:
            protected_containers_skipped += 1
            if state == "RUNNING":
                offline.discard(name)
                log.info("Protected/read-only container already online; left untouched: %s", name)
            else:
                offline.add(name)
                log.warning("Protected/read-only container remains MANUAL ONLY; workflow did not start it: %s", name)
            continue
        if state == "RUNNING":
            offline.discard(name)
            continue
        identifier = str(item.get("container_id") or name)
        command = ["docker", "unpause", identifier] if state == "PAUSED" else ["docker", "start", identifier]
        code, detail = run(command, 90)
        if code:
            offline.add(name)
            failures.append("Docker " + state.lower() + " container " + name + ": " + detail[-240:])
        else:
            offline.discard(name)
            started_containers += 1
            log.info("Non-protected Docker container restored: %s (%s)", name, state)

    state = control._state_file()
    hosts = {
        str(host).strip().lower()
        for host in (state.get("site_modes") or {})
        if valid_hostname(str(host))
    }
    hosts.add("admin.umn.internal")
    hosts_file = ROOT / "database" / "hosts.umn.internal"
    try:
        if hosts_file.is_file():
            for line in hosts_file.read_text(encoding="utf-8").splitlines():
                fields = line.strip().split()
                if not fields or fields[0].startswith("#"):
                    continue
                try:
                    ipaddress.ip_address(fields[0])
                    fields = fields[1:]
                except ValueError:
                    pass
                hosts.update(host.lower() for host in fields if valid_hostname(host))
    except OSError as exc:
        failures.append("Website host inventory: " + str(exc))
    registry_file = ROOT / "database" / "website-sites.json"
    try:
        document = json.loads(registry_file.read_text(encoding="utf-8"))
        for website in (document.get("sites") or {}).values():
            if isinstance(website, dict) and valid_hostname(website.get("hostname")):
                hosts.add(str(website["hostname"]).strip().lower().rstrip("."))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError) as exc:
        failures.append("Tenant website registry: " + str(exc))
    # Preserve every saved hostname and make the website gate ONLINE. This does
    # not start or stop protected infrastructure or mutate the tenant registry.
    state["site_modes"] = {host: "online" for host in sorted(hosts)}
    state["offline_targets"] = sorted(offline)
    # Do not discard Full Stop/service-only recovery snapshots here. Protected
    # targets may still be offline and require their own manual confirmation.
    control._save_state(state)
    try:
        control._write_maintenance_map(offline)
    except Exception as exc:
        failures.append("Nginx recovery map: " + str(exc))
        log.exception("Could not reconcile the website maintenance map")

    nginx_active, _ = run(["systemctl", "is-active", "--quiet", "nginx"], 15)
    if nginx_active == 0:
        code, detail = run(["nginx", "-t"], 20)
        if code:
            failures.append("Nginx config check: " + detail[-300:])
        else:
            code, detail = run(["systemctl", "reload", "nginx"], 20)
            if code:
                failures.append("Nginx reload: " + detail[-300:])
    else:
        log.warning("Protected nginx.service is offline and remains MANUAL ONLY; automatic reload skipped.")

    if not args.boot:
        try:
            from server.umn_api import sync_admin_vault_snapshot
            sync_admin_vault_snapshot()
        except Exception:
            failures.append("Admin Vault state synchronization failed")
            log.exception("Admin Vault sync failed")

    log.info(
        "Recovery inventory: %d services, %d containers, %d websites; "
        "%d protected services and %d protected containers were left manual-only.",
        len(units), len(containers), len(hosts), protected_services_skipped, protected_containers_skipped,
    )
    if failures:
        log.error("Recovery completed with %d issue(s): %s", len(failures), " | ".join(failures[:12]))
        return 1
    log.info(
        "PASS: restored %d non-protected services, %d non-protected containers and %d websites; "
        "protected/read-only targets were not started by the workflow.",
        started_services, started_containers, len(hosts),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
