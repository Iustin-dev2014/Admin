#!/usr/bin/env bash
set -euo pipefail

STATE_FILE="database/admin-tailscale-state.json"
STATE_PATH="/var/lib/tailscale/tailscaled.state"
mkdir -p database runtime

# Reuse the runner's installed client. If a fresh install is required, prefer
# the official install script, then fall back to Tailscale's official apt repo.
if ! command -v tailscale >/dev/null 2>&1 || ! systemctl cat tailscaled.service >/dev/null 2>&1; then
  DNS_READY=0
  for attempt in $(seq 1 12); do
    if getent ahostsv4 tailscale.com >/dev/null 2>&1 || getent ahostsv4 pkgs.tailscale.com >/dev/null 2>&1; then
      DNS_READY=1
      break
    fi
    echo "[UMN Admin] Tailscale download hosts are not resolving yet (attempt $attempt/12); retrying..."
    sleep 5
  done

  if getent ahostsv4 tailscale.com >/dev/null 2>&1; then
    echo "[UMN Admin] Installing Tailscale through its official install script."
    curl -fsSL --retry 10 --retry-all-errors --retry-delay 3 --connect-timeout 10 --max-time 120 https://tailscale.com/install.sh | sh
  elif getent ahostsv4 pkgs.tailscale.com >/dev/null 2>&1; then
    echo "[UMN Admin] tailscale.com is unavailable; using Tailscale's official signed apt repository."
    . /etc/os-release
    DISTRO_ID="${ID:-}"
    DISTRO_CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
    case "$DISTRO_ID" in
      ubuntu|debian) ;;
      *)
        echo "::error::The official apt fallback supports Ubuntu/Debian runners only; detected: $DISTRO_ID."
        exit 1
        ;;
    esac
    if [ -z "$DISTRO_CODENAME" ]; then
      echo "::error::Could not determine the Ubuntu/Debian release codename for the Tailscale repository."
      exit 1
    fi
    sudo install -d -m 0755 /usr/share/keyrings
    curl -fsSL --retry 10 --retry-all-errors --retry-delay 3 --connect-timeout 10 --max-time 120 \
      "https://pkgs.tailscale.com/stable/$DISTRO_ID/$DISTRO_CODENAME.noarmor.gpg" \
      | sudo tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null
    curl -fsSL --retry 10 --retry-all-errors --retry-delay 3 --connect-timeout 10 --max-time 120 \
      "https://pkgs.tailscale.com/stable/$DISTRO_ID/$DISTRO_CODENAME.tailscale-keyring.list" \
      | sudo tee /etc/apt/sources.list.d/tailscale.list >/dev/null
    sudo apt-get update
    sudo apt-get install -y tailscale
  else
    echo "::error::Neither tailscale.com nor pkgs.tailscale.com resolved after 60 seconds."
    echo "--- resolver configuration (root-readable) ---"
    sudo cat /etc/resolv.conf || true
    echo "--- resolver status ---"
    resolvectl status || true
    if command -v dig >/dev/null 2>&1; then
      for resolver in 168.63.129.16 1.1.1.1; do
        echo "--- direct DNS probe via $resolver ---"
        dig +time=2 +tries=1 "@$resolver" tailscale.com A || true
        dig +time=2 +tries=1 "@$resolver" pkgs.tailscale.com A || true
      done
    fi
    exit 1
  fi
else
  echo "[UMN Admin] Tailscale CLI and system service are already installed; reusing the existing installation."
fi
sudo systemctl stop tailscaled 2>/dev/null || true
sudo install -d -m 0700 /var/lib/tailscale

RESTORED_EXISTING=false
REPLACEMENT_APPROVED=false
export RESTORED_EXISTING REPLACEMENT_APPROVED

# Runtime code is checked out from umn-runtime; persistent identity files live on main.
python3 - <<'PY'
import base64, os, requests
from pathlib import Path
token=os.environ.get("GH_TOKEN","").strip()
repo=os.environ.get("GITHUB_REPOSITORY","Iustin-dev2014/Admin").strip()
if not token or repo != "Iustin-dev2014/Admin":
    raise SystemExit("GitHub credentials are unavailable; cannot recover persistent Admin Tailscale identity.")
headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,"X-GitHub-Api-Version":"2022-11-28"}
for path in ("database/admin-tailscale-device.json","database/admin-tailscale-state.json"):
    response=requests.get(f"https://api.github.com/repos/{repo}/contents/{path}",headers=headers,params={"ref":"main"},timeout=30)
    if response.status_code==404:
        print(f"[UMN Admin] No saved {path} exists on main.")
        continue
    if response.status_code!=200:
        raise SystemExit(f"Could not retrieve persistent Tailscale file {path} (HTTP {response.status_code}).")
    data=base64.b64decode(response.json().get("content",""),validate=False)
    if not data:
        raise SystemExit(f"GitHub returned an empty persistent Tailscale file: {path}.")
    target=Path(path); target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes(data)
    print(f"[UMN Admin] Recovered {path} from the persistent main branch.")
PY

if [ -s "$STATE_FILE" ]; then
  RESTORED_EXISTING=true
  echo "[UMN Admin] Restoring the existing persistent Tailscale device identity."
  python3 - <<'PY'
import base64, hashlib, json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
private_key=os.environ.get("UMN_GH_APP_PRIVATE_KEY","").strip()
private_key=private_key.replace("\r\n","\n").replace("\\r\\n","\\n").replace("\\n","\n")
if not private_key: raise SystemExit("Admin state-encryption root is unavailable.")
key=hashlib.sha256(b"UMN-ADMIN-TAILSCALE-STATE-V1\0"+private_key.encode("utf-8")).digest()
envelope=json.loads(Path("database/admin-tailscale-state.json").read_text(encoding="utf-8"))
if envelope.get("schema_version") != 1 or envelope.get("identity") != "umn-admin": raise SystemExit("Persistent Admin Tailscale state metadata is invalid.")
nonce=base64.b64decode(envelope["nonce"],validate=True); ciphertext=base64.b64decode(envelope["ciphertext"],validate=True)
state=AESGCM(key).decrypt(nonce,ciphertext,b"umn-admin-tailscale-v1")
if not state or len(state)>8*1024*1024: raise SystemExit("Persistent Admin Tailscale state has an invalid size.")
Path("runtime/admin-tailscaled.state").write_bytes(state)
print(f"[UMN Admin] Decrypted the saved device state securely ({len(state)} bytes).")
PY
  sudo install -m 0600 runtime/admin-tailscaled.state "$STATE_PATH"
  rm -f runtime/admin-tailscaled.state
  sudo systemctl start tailscaled
  sudo tailscale up --accept-dns=false --advertise-tags=tag:umn-admin --hostname=umn-admin --operator="$USER" --ssh
  echo "[UMN Admin] Reconnected the same Tailscale device; no replacement node was created."
else
  if [ -s "database/admin-tailscale-device.json" ]; then
    echo "::warning::Saved Admin metadata exists but the encrypted daemon state is unavailable."
    OLD_DEVICE_ID="$(python3 -c 'import json; print(json.load(open("database/admin-tailscale-device.json")).get("device_id",""))')"
    if [[ ! "$OLD_DEVICE_ID" =~ ^[A-Za-z0-9]{8,80}$ ]]; then
      echo "::error::Saved Admin Device ID is missing or malformed; refusing to create a replacement."
      exit 1
    fi
    if [ -z "${UMN_TS_USER_API_KEY:-}" ]; then
      echo "::error::Tailscale device-read API credential is unavailable; cannot safely determine whether the old Admin node still exists."
      exit 1
    fi
    DEVICE_HTTP="$(curl -sS --connect-timeout 5 --max-time 15 -u "$UMN_TS_USER_API_KEY:" -o runtime/admin-existing-device.json -w '%{http_code}' "https://api.tailscale.com/api/v2/device/$OLD_DEVICE_ID" || true)"
    if [ "$DEVICE_HTTP" = "200" ]; then
      echo "::error::The saved Admin Tailscale device $OLD_DEVICE_ID still exists in the tailnet, but its encrypted local state is missing."
      echo "::error::No replacement will be created. Recover its state or explicitly remove that exact device from Tailscale first."
      exit 1
    elif [ "$DEVICE_HTTP" != "404" ]; then
      echo "::error::Could not verify whether the saved Admin device exists in Tailscale (HTTP ${DEVICE_HTTP:-network-error}); refusing to create a duplicate."
      exit 1
    fi
    echo "[UMN Admin] Tailscale API confirmed the old Admin Device ID $OLD_DEVICE_ID is absent; owner-approved replacement may proceed."
    echo "[UMN Admin] Starting an interactive, owner-approved replacement registration."
    sudo systemctl start tailscaled
    set +e
    timeout 20s sudo tailscale up --json --accept-dns=false --advertise-tags=tag:umn-admin --hostname=umn-admin --operator="$USER" --ssh > runtime/admin-tailscale-login.jsonl 2>&1
    LOGIN_RC=$?
    set -e
    cat runtime/admin-tailscale-login.jsonl || true
    AUTH_URL="$(grep -Eo 'https://login\.tailscale\.com/a/[A-Za-z0-9]+' runtime/admin-tailscale-login.jsonl | head -n 1 || true)"
    if [ -z "$AUTH_URL" ]; then
      AUTH_URL="$(tailscale status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("AuthURL") or "")' 2>/dev/null || true)"
    fi
    if [ -n "$AUTH_URL" ]; then
      echo "============================================================"
      echo "UMN ADMIN TAILSCALE REPLACEMENT APPROVAL REQUIRED"
      echo "Open this link and approve the new Admin device in your Tailscale account:"
      echo "$AUTH_URL"
      echo "============================================================"
      if [ -n "\${GITHUB_STEP_SUMMARY:-}" ]; then
        { echo "## UMN Admin — Tailscale device approval"; echo ""; echo "A replacement Admin device is waiting for owner approval."; echo ""; echo "[$AUTH_URL]($AUTH_URL)"; } >> "$GITHUB_STEP_SUMMARY"
      fi
      echo "::notice title=Tailscale approval required::$AUTH_URL"
    elif [ "$LOGIN_RC" -ne 0 ] && [ "$LOGIN_RC" -ne 124 ]; then
      echo "::warning::Tailscale login did not return an approval URL; checking daemon state before continuing."
    fi
    APPROVED=0
    for attempt in $(seq 1 900); do
      if tailscale status --json > runtime/admin-tailscale-status.json 2>/dev/null; then
        BACKEND="$(python3 -c 'import json;print(json.load(open("runtime/admin-tailscale-status.json")).get("BackendState",""))' 2>/dev/null || true)"
        DEVICE_ID="$(python3 -c 'import json;print((json.load(open("runtime/admin-tailscale-status.json")).get("Self") or {}).get("ID",""))' 2>/dev/null || true)"
        if [ "$BACKEND" = "Running" ] && [ -n "$DEVICE_ID" ]; then APPROVED=1; break; fi
      fi
      if [ "$attempt" -eq 900 ]; then
        echo "::error::Tailscale replacement approval was not completed within 15 minutes. The approval link is in the job log and step summary."
        exit 1
      fi
      sleep 1
    done
    REPLACEMENT_APPROVED=true
    echo "[UMN Admin] Owner-approved replacement device is online: $DEVICE_ID."
  else
    echo "[UMN Admin] No saved device identity exists; creating the first persistent Admin node."
    sudo systemctl start tailscaled
    sudo tailscale up --auth-key="\${TS_CLIENT_SECRET}?ephemeral=false&preauthorized=true" --accept-dns=false --advertise-tags=tag:umn-admin --hostname=umn-admin --operator="$USER" --ssh
    echo "[UMN Admin] First non-ephemeral Admin device registration completed."
  fi
fi
echo "RESTORED_EXISTING=$RESTORED_EXISTING" >> "$GITHUB_ENV"
echo "REPLACEMENT_APPROVED=$REPLACEMENT_APPROVED" >> "$GITHUB_ENV"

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
