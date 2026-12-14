#!/usr/bin/env python3
"""Encrypted GitHub-Contents transport for UMN persistent Tailscale state."""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import jwt
import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parents[1]
REPO = "Iustin-dev2014/Minecraft-Hosting"
BRANCH = "main"
REQUEST_DIR = ".umn-state-bridge/requests"
RESPONSE_DIR = ".umn-state-bridge/responses"
REQ_LABEL = b"UMN-STATE-GITHUB-BRIDGE-v1"
RESP_LABEL = b"UMN-STATE-GITHUB-BRIDGE-RESP-v1"
MAX_FILE = 900_000


def log(message):
    print("[UMN State Bridge] " + str(message), flush=True)


def private_key():
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not raw:
        raise RuntimeError("Admin GitHub App private key is unavailable.")
    key = serialization.load_pem_private_key(raw.encode(), password=None)
    if not hasattr(key, "key_size") or key.key_size < 2048:
        raise RuntimeError("Admin GitHub App key is not a supported RSA key.")
    return key


class GitHub:
    def __init__(self, app_id, key):
        self.app_id = int(app_id)
        self.key = key
        self.token = ""
        self.expires = 0

    def headers(self, force=False):
        if force or not self.token or time.time() > self.expires - 300:
            now = int(time.time())
            app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": str(self.app_id)},
                                 self.key, algorithm="RS256")
            h = {"Accept": "application/vnd.github+json",
                 "Authorization": "Bearer " + app_jwt,
                 "X-GitHub-Api-Version": "2022-11-28"}
            installation = requests.get(f"https://api.github.com/repos/{REPO}/installation",
                                        headers=h, timeout=20)
            if installation.status_code != 200:
                raise RuntimeError(f"GitHub App installation lookup failed (HTTP {installation.status_code}).")
            response = requests.post(
                f"https://api.github.com/app/installations/{installation.json()['id']}/access_tokens",
                headers=h,
                json={"repositories": ["Minecraft-Hosting"], "permissions": {"contents": "write"}},
                timeout=20)
            if response.status_code != 201:
                raise RuntimeError(f"GitHub App token creation failed (HTTP {response.status_code}).")
            self.token = response.json()["token"]
            self.expires = time.time() + 3300
        return {"Accept": "application/vnd.github+json",
                "Authorization": "Bearer " + self.token,
                "X-GitHub-Api-Version": "2022-11-28"}

    def get(self, path):
        url = f"https://api.github.com/repos/{REPO}/contents/{path}"
        retryable = {408, 429, 500, 502, 503, 504}
        last_error = "unknown GitHub Contents API error"
        for attempt in range(1, 7):
            try:
                r = requests.get(url, headers=self.headers(), params={"ref": BRANCH}, timeout=30)
                if r.status_code == 404:
                    return None
                if r.status_code == 200:
                    return r.json()
                if r.status_code not in retryable:
                    raise RuntimeError(f"GitHub read failed for {path} (HTTP {r.status_code}).")
                last_error = f"HTTP {r.status_code}"
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {str(exc)[:240]}"
            if attempt < 6:
                time.sleep(min(2 ** (attempt - 1), 20))
        raise RuntimeError(f"GitHub read failed for {path} after six retries: {last_error}.")

    def put(self, path, raw, message):
        if len(raw) > MAX_FILE:
            raise RuntimeError(f"Bridge file exceeds safe GitHub Contents API limit ({len(raw)} bytes).")
        url = f"https://api.github.com/repos/{REPO}/contents/{path}"
        retryable = {408, 409, 422, 429, 500, 502, 503, 504}
        last_error = "unknown GitHub Contents API error"
        for attempt in range(1, 7):
            try:
                current = requests.get(url, headers=self.headers(), params={"ref": BRANCH}, timeout=25)
                if current.status_code == 200:
                    current_data = current.json()
                    try:
                        existing = base64.b64decode(current_data.get("content", ""), validate=False)
                    except Exception:
                        existing = b""
                    if existing == raw:
                        log(f"GitHub Contents already contains {path}; treating previous write as successful.")
                        return current_data
                    sha = current_data.get("sha", "")
                elif current.status_code == 404:
                    sha = ""
                elif current.status_code in retryable:
                    last_error = f"lookup HTTP {current.status_code}"
                    if attempt < 6:
                        time.sleep(min(2 ** (attempt - 1), 20))
                    continue
                else:
                    raise RuntimeError(f"GitHub could not inspect {path} (HTTP {current.status_code}).")
                body = {"message": message, "content": base64.b64encode(raw).decode(), "branch": BRANCH}
                if sha:
                    body["sha"] = sha
                saved = requests.put(url, headers=self.headers(), json=body, timeout=30)
                if saved.status_code in (200, 201):
                    return saved.json()
                if saved.status_code not in retryable:
                    raise RuntimeError(f"GitHub write failed for {path} (HTTP {saved.status_code}).")
                last_error = f"write HTTP {saved.status_code}"
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {str(exc)[:240]}"
            if attempt < 6:
                time.sleep(min(2 ** (attempt - 1), 20))
        raise RuntimeError(f"GitHub write failed for {path} after six retries: {last_error}.")

    def delete(self, path, sha, message):
        current_sha = sha
        url = f"https://api.github.com/repos/{REPO}/contents/{path}"
        last_error = "unknown GitHub Contents API error"
        for attempt in range(1, 7):
            try:
                r = requests.delete(url, headers=self.headers(),
                                    json={"message": message, "sha": current_sha, "branch": BRANCH},
                                    timeout=25)
                if r.status_code in (200, 404):
                    return
                if r.status_code in (409, 422):
                    latest = self.get(path)
                    if not latest:
                        return
                    current_sha = latest.get("sha", "")
                    if not current_sha:
                        raise RuntimeError(f"GitHub did not return a refreshed SHA while deleting {path}.")
                    last_error = f"conflict HTTP {r.status_code}"
                elif r.status_code in {408, 429, 500, 502, 503, 504}:
                    latest = self.get(path)
                    if not latest:
                        return
                    current_sha = latest.get("sha", current_sha)
                    last_error = f"HTTP {r.status_code}"
                else:
                    raise RuntimeError(f"GitHub delete failed for {path} (HTTP {r.status_code}).")
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {str(exc)[:240]}"
            if attempt < 6:
                time.sleep(min(2 ** (attempt - 1), 20))
        raise RuntimeError(f"GitHub delete failed for {path} after six retries: {last_error}.")


def encrypt_response(response_key, request_id, instance_id, action, status, payload,
                      response_public_key=None):
    aes_key = response_key
    wrapped = None
    if response_public_key:
        public = serialization.load_pem_public_key(response_public_key.encode())
        aes_key = os.urandom(32)
        wrapped = public.encrypt(aes_key, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(),
            label=RESP_LABEL))
    nonce = os.urandom(12)
    aad = f"{instance_id}|{action}|{request_id}|response".encode()
    ciphertext = AESGCM(aes_key).encrypt(
        nonce, json.dumps({"status": status, "payload": payload},
                          separators=(",", ":")).encode(), aad)
    envelope = {"schema_version": 1, "request_id": request_id,
                "instance_id": instance_id, "action": action,
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode()}
    if wrapped is not None:
        envelope["wrapped_key"] = base64.b64encode(wrapped).decode()
    return json.dumps(envelope, separators=(",", ":")).encode()


def process_request(api, gh, private, item):
    path = item.get("path", "")
    name = item.get("name", "")
    if not re.fullmatch(r"umn-[0-9]{5,20}-[0-9]+-[0-9]+-(restore|save)\.json", name):
        return
    envelope_file = gh.get(path)
    if not envelope_file:
        return
    raw = base64.b64decode(envelope_file.get("content", ""), validate=False)
    if not raw or len(raw) > MAX_FILE:
        log(f"Skipped malformed or oversized request {name}.")
        return
    envelope = json.loads(raw.decode("utf-8"))
    current_public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    current_key_id = hashlib.sha256(current_public_pem.encode()).hexdigest()
    if envelope.get("key_id") != current_key_id:
        log(f"Skipped request encrypted for a different Admin key: {name}.")
        return
    request_id = name[:-5]
    instance_id = str(envelope.get("instance_id", ""))
    action = str(envelope.get("action", ""))
    if (envelope.get("schema_version") != 1 or envelope.get("request_id") != request_id
            or not re.fullmatch(r"umn-[0-9]{5,20}", instance_id)
            or action not in {"restore", "save"}
            or not name.startswith(instance_id + "-")):
        log(f"Skipped request with invalid identity: {name}.")
        return
    nonce = base64.b64decode(envelope["nonce"], validate=True)
    wrapped = base64.b64decode(envelope["wrapped_key"], validate=True)
    ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
    key = private.decrypt(wrapped, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                algorithm=hashes.SHA256(), label=REQ_LABEL))
    aad = f"{instance_id}|{action}|{request_id}".encode()
    message = json.loads(AESGCM(key).decrypt(nonce, ciphertext, aad).decode("utf-8"))
    if (message.get("request_id") != request_id or message.get("instance_id") != instance_id
            or message.get("action") != action):
        raise RuntimeError("Decrypted bridge request identity mismatch.")
    oidc = str(message.get("oidc_token", ""))
    response_public_key = str(message.get("response_public_key", ""))
    response_mode = str(message.get("response_mode", "legacy-rsa"))
    payload = message.get("payload")
    if (not oidc or len(oidc) > 20000 or not isinstance(payload, dict)
            or (response_mode != "symmetric-v2" and not response_public_key.startswith("-----BEGIN PUBLIC KEY-----"))):
        raise RuntimeError("Decrypted bridge request is incomplete.")
    from umn_api import app
    endpoint = f"/get/tailscale-state/{instance_id}"
    with app.test_client() as client:
        if action == "restore":
            result = client.post(endpoint + "/restore", json=payload,
                                 headers={"Authorization": "Bearer " + oidc})
        else:
            result = client.put(endpoint, json=payload,
                                headers={"Authorization": "Bearer " + oidc})
        response_status = result.status_code
        response_payload = result.get_json(silent=True)
        if not isinstance(response_payload, dict):
            # Preserve a bounded, non-secret HTTP error detail instead of
            # collapsing Flask's 403/503 HTML response into invalid_admin_response.
            detail = result.get_data(as_text=True)[:500]
            response_payload = {
                "ok": False,
                "error": "admin_http_error",
                "detail": detail or "Admin returned a non-JSON response.",
            }
    response_raw = encrypt_response(key, request_id, instance_id,
                                    action, response_status, response_payload,
                                    None if response_mode == "symmetric-v2" else response_public_key)
    response_path = f"{RESPONSE_DIR}/{request_id}.json"
    existing_response = gh.get(response_path)
    if existing_response:
        gh.delete(path, envelope_file["sha"], f"UMN: consume duplicate state bridge request {request_id}")
        log(f"Request {request_id} already has a response; removed the duplicate request.")
        return
    gh.put(response_path, response_raw, f"UMN: encrypted state bridge response {request_id}")
    gh.delete(path, envelope_file["sha"], f"UMN: consume encrypted state bridge request {request_id}")
    if response_status in (200, 404):
        log(f"Processed {action} request for {instance_id}; Admin returned HTTP {response_status}.")
    else:
        detail = str(response_payload.get("detail", response_payload.get("error", "")))[:240]
        log(f"Admin rejected {action} request for {instance_id}; HTTP {response_status}: {detail}")


def publish_discovery(gh, private):
    path = "umn-gateway.json"
    current = gh.get(path)
    if not current:
        raise RuntimeError("Minecraft Hosting discovery document is missing.")
    document = json.loads(base64.b64decode(current["content"], validate=False).decode())
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    key_id = hashlib.sha256(public_pem.encode()).hexdigest()
    document["schema_version"] = 3
    document.pop("bootstrap", None)
    document["state_bridge"] = {
        "transport": "github-contents",
        "request_dir": REQUEST_DIR,
        "response_dir": RESPONSE_DIR,
        "key_id": key_id,
        "public_key": public_pem,
    }
    gh.put(path, (json.dumps(document, indent=2) + "\n").encode(),
           "UMN: publish encrypted GitHub state bridge discovery")
    verified = gh.get(path)
    check = json.loads(base64.b64decode(verified["content"], validate=False).decode())
    bridge = check.get("state_bridge", {})
    if check.get("schema_version") != 3 or bridge.get("key_id") != key_id:
        raise RuntimeError("GitHub state bridge discovery read-back verification failed.")
    log("Published schema-v3 GitHub Contents bridge; no public tunnel is required.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--poll-seconds", type=int, default=10)
    args = parser.parse_args()
    app_id = os.environ.get("UMN_GH_APP_ID", "").strip()
    if not app_id.isdigit():
        raise SystemExit("UMN_GH_APP_ID is missing or invalid.")
    private = private_key()
    gh = GitHub(app_id, private)
    sys.path.insert(0, str(ROOT / "server"))
    publish_discovery(gh, private)
    ready = ROOT / "runtime" / "umn-state-github-bridge.ready"
    ready.parent.mkdir(parents=True, exist_ok=True)
    ready.write_text(str(int(time.time())))
    while True:
        try:
            listing = gh.get(REQUEST_DIR)
            items = listing if isinstance(listing, list) else []
            for item in items[:50]:
                try:
                    process_request(None, gh, private, item)
                except Exception as exc:
                    log(f"Request processing failed for {item.get('name', 'unknown')}: {type(exc).__name__}: {str(exc)[:240]}")
        except Exception as exc:
            log(f"Polling failed; will retry: {type(exc).__name__}: {str(exc)[:240]}")
            gh.token = ""
        time.sleep(max(5, min(args.poll_seconds, 60)))


if __name__ == "__main__":
    main()
