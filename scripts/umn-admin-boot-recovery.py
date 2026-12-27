#!/usr/bin/env python3
"""Restore UMN services, containers and websites after an Admin Node restart."""
from __future__ import annotations
import argparse, ipaddress, logging, os, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from server import umn_critical_control as control

def run(command, timeout=90):
    if os.geteuid() != 0:
        command = ["sudo", "-n", *command]
    result=subprocess.run(command,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
    return result.returncode,(result.stderr or result.stdout or "").strip()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--boot",action="store_true")
    args=parser.parse_args()
    logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    log=logging.getLogger("umn-admin-boot-recovery")
    failures=[]
    for unit in ("containerd.service","docker.service","tailscaled.service","systemd-resolved.service","systemd-networkd.service","ssh.service","nginx.service"):
        code,detail=run(["systemctl","start",unit],60)
        if code: failures.append(unit+": "+detail[-240:]); log.error("Protected infrastructure failed: %s · %s",unit,detail[-240:])
        else: log.info("Protected infrastructure online: %s",unit)
    try: units=control._unit_inventory()
    except Exception as exc: units=[]; failures.append("systemd inventory: "+str(exc))
    priority=("postgres","mariadb","mysql","redis","minio","rabbitmq")
    candidates=[]
    for item in units:
        name=str(item.get("name") or "")
        if not name or not item.get("available"): continue
        # A fresh Admin Node workflow is the explicit recovery boundary:
        # restore every loaded service, including protected/read-only and
        # third-party units. Those flags restrict dashboard lifecycle actions,
        # not automatic boot recovery.
        if str(item.get("load_state") or "").lower()!="loaded": continue
        if str(item.get("enabled") or "").lower()=="masked": continue
        if str(item.get("service_type") or "").lower()=="oneshot": continue
        candidates.append(name)
    candidates.sort(key=lambda name:(0 if any(name.removesuffix(".service").startswith(p) for p in priority) else 1,name))
    for name in candidates:
        code,detail=run(["systemctl","start",name],90)
        if code: failures.append(name+": "+detail[-240:]); log.error("Service start failed: %s · %s",name,detail[-240:])
        else: log.info("Service online: %s",name)
    code,output=run(["docker","ps","-a","--no-trunc","--format","{{.ID}}|{{.State}}"],30)
    containers=[]
    if code:
        failures.append("Docker inventory: "+output[-240:])
    else:
        for line in output.splitlines():
            fields=line.split("|",1)
            if len(fields)==2 and fields[0].strip():
                containers.append((fields[0].strip(),fields[1].strip().lower()))
    recovered_containers=0
    for container_id,status in containers:
        if status=="running": continue
        command=["docker","unpause",container_id] if status=="paused" else ["docker","start",container_id]
        code,detail=run(command,90)
        if code: failures.append("Docker "+status+" container "+container_id+": "+detail[-240:])
        else:
            recovered_containers+=1
            log.info("Docker container restored: %s (%s)",container_id,status)
    state=control._state_file()
    hosts={str(h).strip().lower() for h in (state.get("site_modes") or {}) if str(h).strip()}
    hosts.add("admin.umn.internal")
    try:
        hosts_file=ROOT/"database"/"hosts.umn.internal"
        if hosts_file.is_file():
            for line in hosts_file.read_text(encoding="utf-8").splitlines():
                fields=line.strip().split()
                if not fields or fields[0].startswith("#"): continue
                try:
                    ipaddress.ip_address(fields[0])
                    fields=fields[1:]
                except ValueError:
                    pass
                hosts.update(host.lower() for host in fields if "." in host)
    except OSError as exc: failures.append("Website host inventory: "+str(exc))
    state["site_modes"]={host:"online" for host in sorted(hosts)}
    state["offline_targets"]=[]
    state["full_stop_active"]=False
    state.pop("last_full_stop_snapshot",None)
    state.pop("service_only_snapshot",None)
    control._save_state(state)
    try: control._write_maintenance_map(set())
    except Exception as exc: failures.append("Nginx recovery map: "+str(exc)); log.exception("Could not clear website maintenance map")
    code,detail=run(["nginx","-t"],20)
    if code: failures.append("Nginx config check: "+detail[-300:])
    else:
        code,detail=run(["systemctl","reload","nginx"],20)
        if code: failures.append("Nginx reload: "+detail[-300:])
    if not args.boot:
        try:
            from server.umn_api import sync_admin_vault_snapshot
            sync_admin_vault_snapshot()
        except Exception: failures.append("Admin Vault state synchronization failed"); log.exception("Admin Vault sync failed")
    if failures:
        log.error("Recovery completed with %d issue(s): %s",len(failures)," | ".join(failures[:12]))
        return 1
    log.info("PASS: recovered %d services, %d containers and %d websites",len(candidates),recovered_containers,len(hosts))
    return 0
if __name__=="__main__": raise SystemExit(main())
