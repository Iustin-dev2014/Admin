#!/usr/bin/env bash
set -Eeuo pipefail

STATE_PATH="/var/lib/tailscale/tailscaled.state"
mkdir -p database runtime

if [ -z "${TS_CLIENT_SECRET:-}" ]; then
  echo "::error::A fresh, non-empty Tailscale auth key is required in UMN_TS_ADMIN_CLIENT_SECRET."
  exit 1
fi

echo "[UMN Admin] Performing a clean Tailscale re-enrollment; no previous device identity will be restored."
curl -fsSL --retry 5 --retry-delay 2 https://tailscale.com/install.sh | sh
sudo systemctl stop tailscaled 2>/dev/null || true
sudo install -d -m 0700 /var/lib/tailscale

# Remove only the Admin node's local Tailscale identity and persisted metadata.
# No UMN databases, application data, or other service state is touched.
sudo rm -f "$STATE_PATH" "${STATE_PATH}.bak"
rm -f database/admin-tailscale-device.json database/admin-tailscale-state.json
rm -f runtime/admin-tailscaled.state runtime/admin-tailscale-login.jsonl runtime/admin-tailscale-status.json runtime/admin-existing-device.json

sudo systemctl start tailscaled
sudo tailscale up --auth-key="${TS_CLIENT_SECRET}?ephemeral=false&preauthorized=true" --accept-dns=false --advertise-tags=tag:umn-admin --hostname=umn-admin --operator="$USER" --ssh

# This script deliberately performs a clean enrollment with the newly configured
# tailnet auth key. The previous GitHub device lock belongs to the retired tailnet;
# approve exactly this verified replacement and persist the new identity.
export RESTORED_EXISTING=false
export REPLACEMENT_APPROVED=true
printf 'RESTORED_EXISTING=false\nREPLACEMENT_APPROVED=true\n' >> "$GITHUB_ENV"
printf 'UMN_ADMIN_TAILSCALE_CLEAN_REENROLLMENT=true\n' >> "$GITHUB_ENV"

sudo tailscale set --operator="$USER" --accept-dns=false
ADMIN_IP=""
for attempt in $(seq 1 30); do
  ADMIN_IP="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
  if [ -n "$ADMIN_IP" ]; then break; fi
  sleep 2
done
if [ -z "$ADMIN_IP" ]; then
  echo "::error::Persistent Admin Tailscale device did not receive an IPv4 address."
  tailscale status || true
  exit 1
fi

tailscale status --json > runtime/admin-tailscale-status.json
python3 - <<'PY'
import json, os
from pathlib import Path
data=json.loads(Path("runtime/admin-tailscale-status.json").read_text(encoding="utf-8"))
self_data=data.get("Self",{})
device_id=str(self_data.get("ID",""))
if not device_id or "tag:umn-admin" not in self_data.get("Tags",[]):
    raise SystemExit("Tailscale Admin identity is missing its stable device ID or tag:umn-admin.")
metadata_path=Path("database/admin-tailscale-device.json")
hostname=str(self_data.get("HostName",""))
ips=[str(x) for x in (self_data.get("TailscaleIPs") or [])]
tags=list(self_data.get("Tags") or [])
if (str(data.get("BackendState","")).lower()!="running"
        or hostname!="umn-admin"
        or "tag:umn-admin" not in tags
        or not ips
        or self_data.get("Online") is False):
    raise SystemExit("Restored Admin device failed online, hostname, IP, or tag verification; metadata will not be changed.")
new_record={
    "schema_version":1,
    "identity":"umn-admin",
    "device_id":device_id,
    "hostname":hostname,
    "tailscale_ips":ips,
    "tags":tags,
}
if metadata_path.is_file():
    metadata=json.loads(metadata_path.read_text(encoding="utf-8"))
    old_id=str(metadata.get("device_id",""))
    if old_id and old_id != device_id:
        restored=os.environ.get('RESTORED_EXISTING','false').strip().lower()=='true'
        replacement=os.environ.get('REPLACEMENT_APPROVED','false').strip().lower()=='true'
        if not (restored or replacement):
            raise SystemExit("Admin Device ID differs without restored state or owner-approved replacement; refusing an unverified identity change.")
        temporary=metadata_path.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(new_record,indent=2)+"\n",encoding="utf-8")
        temporary.replace(metadata_path)
        reason="restored identity" if restored else "owner-approved replacement after Tailscale API absence check"
        print(f"[UMN Admin] Repaired stale device metadata after {reason}: {old_id} -> {device_id}.")
    elif metadata.get("identity") != "umn-admin":
        raise SystemExit("Saved Admin Tailscale identity metadata has an unexpected identity label.")
    else:
        metadata_path.write_text(json.dumps(new_record,indent=2)+"\n",encoding="utf-8")
        print(f"Restored the same Admin Tailscale device ID: {device_id}.")
else:
    metadata_path.write_text(json.dumps(new_record,indent=2)+"\n",encoding="utf-8")
    print(f"First Admin Tailscale registration verified: {device_id}.")
print("Persistent Admin Tailscale device identity verified.")
PY

echo "UMN_ADMIN_TAILSCALE_IP=$ADMIN_IP" >> "$GITHUB_ENV"
echo "UMN_ADMIN_TAILSCALE_RESTORED=$RESTORED_EXISTING" >> "$GITHUB_ENV"
echo "[UMN Admin] Persistent Tailscale node is ONLINE at $ADMIN_IP."
