#!/usr/bin/env python3
"""Restore durable UMN Minecraft state snapshots from Admin/main into PostgreSQL."""
import base64
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = ROOT / "database" / "minecraft-server-states"
DATABASE_URL = os.environ.get("UMN_MINECRAFT_DATABASE_URL", "").strip()

def run_sql(instance_id, snapshot_sha256, snapshot):
    payload = base64.b64encode(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sql = (
        "CREATE TABLE IF NOT EXISTS minecraft_server_states (instance_id text PRIMARY KEY, received_at timestamptz NOT NULL DEFAULT now(), snapshot_sha256 text NOT NULL, snapshot jsonb NOT NULL); "
        "INSERT INTO minecraft_server_states(instance_id,received_at,snapshot_sha256,snapshot) "
        "VALUES (:'id',now(),:'sha',convert_from(decode(:'payload','base64'),'UTF8')::jsonb) "
        "ON CONFLICT(instance_id) DO UPDATE SET received_at=EXCLUDED.received_at,snapshot_sha256=EXCLUDED.snapshot_sha256,snapshot=EXCLUDED.snapshot;"
    )
    result = subprocess.run(["psql", DATABASE_URL, "-v", "ON_ERROR_STOP=1",
        "-v", "id=" + instance_id, "-v", "sha=" + snapshot_sha256,
        "-v", "payload=" + payload, "-c", sql], capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError("PostgreSQL restore failed for " + instance_id + ": " + (result.stderr or result.stdout)[-1200:])

def main():
    if not DATABASE_URL:
        raise SystemExit("UMN_MINECRAFT_DATABASE_URL is missing.")
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    count = 0
    for path in sorted(STATE_DIR.glob("*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        instance_id = str(record.get("instance_id", ""))
        snapshot = record.get("snapshot")
        sha = str(record.get("snapshot_sha256", ""))
        if not instance_id or not isinstance(snapshot, dict) or len(sha) != 64:
            raise RuntimeError("Invalid persisted Minecraft state record: " + str(path))
        run_sql(instance_id, sha, snapshot)
        count += 1
    print("[UMN Admin] Restored " + str(count) + " Minecraft server state record(s) into PostgreSQL.")

if __name__ == "__main__":
    main()
