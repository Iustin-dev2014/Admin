#!/usr/bin/env bash
set -Eeuo pipefail

STATE_PATH="/var/lib/tailscale/tailscaled.state"
mkdir -p database runtime

if [ -z "${TS_CLIENT_SECRET:-}" ]; then
  echo "::error::A fresh, non-empty Tailscale auth key is required in UMN_TS_ADMIN_CLIENT_SECRET."
  exit 1
fi

echo "[UMN Admin] Restoring the encrypted Admin Tailscale identity when available."
curl -fsSL --retry 5 --retry-delay 2 https://tailscale.com/install.sh | sh
sudo systemctl stop tailscaled 2>/dev/null || true
sudo install -d -m 0700 /var/lib/tailscale
rm -f runtime/admin-tailscaled-state.b64 runtime/admin-tailscaled-state.raw runtime/admin-tailscale-status.json
RESTORED_EXISTING=false
REPLACEMENT_APPROVED=false
CLEAN_REENROLLMENT="${UMN_ADMIN_TAILSCALE_CLEAN_REENROLLMENT:-false}"
case "$CLEAN_REENROLLMENT" in
  true|false) ;;
  *) echo "::error::UMN_ADMIN_TAILSCALE_CLEAN_REENROLLMENT must be true or false."; exit 1 ;;
esac

# The owner explicitly approved migration to the newly configured tailnet.
# Do not restore the encrypted identity from the previous tailnet in this
# one-time path; start with a genuinely empty local state and register once.
if [ "$CLEAN_REENROLLMENT" = "true" ]; then
  if [ -s database/admin-tailscale-device.json ]; then
    python3 - <<'PY'
import json
from pathlib import Path
p=Path("database/admin-tailscale-device.json")
m=json.loads(p.read_text(encoding="utf-8"))
if m.get("identity")!="umn-admin" or not str(m.get("device_id","")).strip():
    raise SystemExit("Saved Admin Tailscale metadata is invalid; refusing clean migration.")
print("[UMN Admin] Owner-approved clean migration: previous device lock will be replaced only after the new-tailnet device is verified.")
PY
  fi
  sudo rm -f "$STATE_PATH"
  RESTORED_EXISTING=false
  REPLACEMENT_APPROVED=true
  echo "[UMN Admin] Previous encrypted identity will NOT be restored; enrolling a fresh stable device in the configured new tailnet."
fi

# The encrypted state and its device-ID lock are committed together in Admin/main.
# Restore that exact state before starting tailscaled; never mint a new identity
# merely because this is a fresh GitHub-hosted runner.
if [ "$CLEAN_REENROLLMENT" = "true" ]; then
  : # Explicit one-time clean migration; old encrypted state remains untouched until verified replacement is saved.
elif [ -s database/admin-tailscale-state.json ]; then
  if [ ! -s database/admin-tailscale-device.json ]; then
    echo "::error::Encrypted Tailscale state exists without its device-ID lock; refusing an unsafe restore."
    exit 1
  fi
  python3 - <<'PY'
import base64, hashlib, json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

private_key=os.environ.get("UMN_GH_APP_PRIVATE_KEY","").strip()
if not private_key:
    raise SystemExit("Admin state-encryption root is unavailable; refusing to create a replacement device.")
envelope=json.loads(Path("database/admin-tailscale-state.json").read_text(encoding="utf-8"))
metadata=json.loads(Path("database/admin-tailscale-device.json").read_text(encoding="utf-8"))
if envelope.get("schema_version") != 1 or envelope.get("identity") != "umn-admin" or envelope.get("encryption") != "AES-256-GCM":
    raise SystemExit("Saved Admin Tailscale state has an unsupported envelope; refusing identity replacement.")
if metadata.get("identity") != "umn-admin" or not str(metadata.get("device_id","")).strip():
    raise SystemExit("Saved Admin Tailscale device-ID lock is invalid; refusing identity replacement.")
key=hashlib.sha256(b"UMN-ADMIN-TAILSCALE-STATE-V1"+bytes([0])+private_key.encode("utf-8")).digest()
nonce=base64.b64decode(envelope["nonce"],validate=True)
ciphertext=base64.b64decode(envelope["ciphertext"],validate=True)
if len(nonce)!=12 or not ciphertext or len(ciphertext)>8*1024*1024:
    raise SystemExit("Saved Admin Tailscale state has an invalid encrypted payload.")
try:
    state=AESGCM(key).decrypt(nonce,ciphertext,b"umn-admin-tailscale-v1")
except Exception as exc:
    raise SystemExit("Saved Admin Tailscale state could not be authenticated/decrypted; refusing to create a new device.") from exc
if not state or len(state)>8*1024*1024:
    raise SystemExit("Decrypted Admin Tailscale state has an invalid size.")
try:
    decoded_state=json.loads(state.decode("utf-8"))
except Exception as exc:
    raise SystemExit("Decrypted Tailscale state is not valid UTF-8 JSON; refusing to install a corrupt daemon state.") from exc
if not isinstance(decoded_state,dict):
    raise SystemExit("Decrypted Tailscale state has an unexpected JSON structure; refusing to install it.")
Path("runtime/admin-tailscaled-state.raw").write_bytes(state)
print("[UMN Admin] Authenticated encrypted Tailscale state restored for the saved device ID: "+str(metadata["device_id"]))
PY
  sudo install -o root -g root -m 0600 runtime/admin-tailscaled-state.raw "$STATE_PATH"
  RESTORED_EXISTING=true
elif [ -s database/admin-tailscale-device.json ]; then
  echo "::error::A saved Admin device-ID lock exists but its encrypted Tailscale state is missing; refusing to register another device."
  exit 1
else
  echo "[UMN Admin] No prior Admin Tailscale identity exists; this is the one-time first enrollment."
fi

sudo systemctl start tailscaled

# systemctl start only confirms that the daemon process was launched; it does
# not mean the local backend/state store is ready. Never call "tailscale up"
# against a half-initialized backend (it can return HTTP 500 and leave the
# Admin node without an IP). Wait for a healthy local control socket first.
TAILSCALE_READY=false
for attempt in $(seq 1 60); do
  if sudo tailscale status --json > runtime/admin-tailscale-preflight.json 2>runtime/admin-tailscale-preflight.err; then
    if python3 - <<'PY'
import json, os
from pathlib import Path
try:
    d=json.loads(Path("runtime/admin-tailscale-preflight.json").read_text())
except Exception:
    raise SystemExit(1)
# A healthy backend may be Running, NeedsLogin, or Stopped while it is
# initializing; the important point is that the local state store responds.
if not isinstance(d,dict):
    raise SystemExit(1)
backend=str(d.get("BackendState",""))
if os.environ.get("RESTORED_EXISTING","false").lower()=="true":
    # A restored daemon state must recover the existing authenticated node.
    # NeedsLogin/NoState is not healthy for this path: do not run "tailscale up"
    # against an unhealthy or partially migrated state store.
    expected=json.loads(Path("database/admin-tailscale-device.json").read_text()).get("device_id","")
    actual=str((d.get("Self") or {}).get("ID",""))
    if backend!="Running" or not expected or actual!=expected:
        print(f"[UMN Admin] Waiting for restored state store: BackendState={backend!r}; saved_device_id_match={bool(expected and actual==expected)}")
        raise SystemExit(1)
elif backend not in {"NoState","NeedsLogin","Running","Stopped"}:
    print(f"[UMN Admin] Waiting for first-enrollment state store: BackendState={backend!r}")
    raise SystemExit(1)
PY
    then
      TAILSCALE_READY=true
      break
    fi
  fi
  sleep 2
done
if [ "$TAILSCALE_READY" != "true" ]; then
  echo "::error::Tailscale local backend/state store did not become healthy within 120 seconds; refusing to create a replacement device."
  echo "=== tailscaled service ==="
  sudo systemctl status --no-pager -l tailscaled || true
  echo "=== tailscaled journal ==="
  sudo journalctl -u tailscaled --no-pager -n 160 || true
  echo "=== state file metadata (no contents) ==="
  sudo stat "$STATE_PATH" || true
  cat runtime/admin-tailscale-preflight.err 2>/dev/null || true
  exit 1
fi

if [ "$RESTORED_EXISTING" = "true" ]; then
  # The restored state already authenticates this exact node in the new tailnet.
  # Reapply only the desired node settings; do not consume another auth key.
  if ! sudo tailscale up --accept-dns=false --advertise-tags=tag:umn-admin --hostname=umn-admin --operator="$USER" --ssh; then
    echo "::error::Restored Tailscale identity could not reconnect. Diagnostic evidence follows."
    sudo systemctl status --no-pager -l tailscaled || true
    sudo journalctl -u tailscaled --no-pager -n 160 || true
    sudo stat "$STATE_PATH" || true
    sudo tailscale status --json || true
    exit 1
  fi
else
  if ! sudo tailscale up --auth-key="${TS_CLIENT_SECRET}?ephemeral=false&preauthorized=true" --accept-dns=false --advertise-tags=tag:umn-admin --hostname=umn-admin --operator="$USER" --ssh; then
    echo "::error::Fresh Tailscale enrollment failed. Diagnostic evidence follows."
    sudo systemctl status --no-pager -l tailscaled || true
    sudo journalctl -u tailscaled --no-pager -n 160 || true
    sudo stat "$STATE_PATH" || true
    sudo tailscale status --json || true
    exit 1
  fi
fi

export RESTORED_EXISTING REPLACEMENT_APPROVED
printf 'RESTORED_EXISTING=%s\nREPLACEMENT_APPROVED=%s\n' "$RESTORED_EXISTING" "$REPLACEMENT_APPROVED" >> "$GITHUB_ENV"
printf 'UMN_ADMIN_TAILSCALE_CLEAN_REENROLLMENT=false\n' >> "$GITHUB_ENV"
printf 'UMN_ADMIN_TAILSCALE_RESTORED=%s\n' "$RESTORED_EXISTING" >> "$GITHUB_ENV"
printf 'UMN_ADMIN_TAILSCALE_REPLACEMENT_APPROVED=%s\n' "$REPLACEMENT_APPROVED" >> "$GITHUB_ENV"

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
