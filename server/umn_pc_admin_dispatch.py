"""Admin Control Panel dispatch bridge for Windows PC mode."""
from __future__ import annotations
import hashlib,secrets,time
from typing import Any
try:
 from . import umn_pc_portal as portal
except ImportError:
 import umn_pc_portal as portal

def start_pc_from_admin(repository: str, memory_gib: int, vcpu: int) -> dict[str, Any]:
    repository=str(repository or "").strip()
    if repository not in portal.pc_configured_repositories():
        raise ValueError("Selected repository is not configured for UMN PC workflows.")
    memory=int(memory_gib); cpu=int(vcpu)
    if not 1<=memory<=16 or not 1<=cpu<=4:
        raise ValueError("PC profile must be 1..16 GiB RAM and 1..4 vCPU.")
    with portal.db() as connection:
        active = connection.execute(
            "SELECT COUNT(*) FROM pc_instances WHERE username='admin' COLLATE NOCASE AND state NOT IN ('stopped','deleted','error')"
        ).fetchone()[0]
    if active:
        raise RuntimeError("An Admin Windows PC session is already active. Stop it before starting another.")
    pc_id=secrets.token_hex(12)
    token=secrets.token_urlsafe(36)
    now=int(time.time())
    with portal.db() as connection:
        connection.execute(
            "INSERT INTO pc_instances(id,username,display_name,os,memory_gib,vcpu,state,repository,session_token_hash,created_at,updated_at) VALUES(?,?,?,'windows',?,?,'created',?,?,?,?)",
            (pc_id,"admin","Admin Windows PC",memory,cpu,repository,hashlib.sha256(token.encode()).hexdigest(),now,now),
        )
        row=connection.execute("SELECT * FROM pc_instances WHERE id=?",(pc_id,)).fetchone()
    try:
        portal.dispatch(dict(row))
    except Exception:
        with portal.db() as connection:
            connection.execute("DELETE FROM pc_instances WHERE id=?",(pc_id,))
        raise
    return {"pc_id":pc_id,"session_url":f"https://PC.umn.internal/admin/session/{pc_id}/{token}","mode":"windows-pc"}
