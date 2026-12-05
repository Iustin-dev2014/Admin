#!/usr/bin/env python3
"""Install and bootstrap the private UMN Stalwart mail service.

The service is deliberately private: SMTP port 25 is blocked in both
directions, while IMAPS and SMTPS are reachable only over tailscale0.
"""
import json
import base64
import hashlib
import hmac
import shutil
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID, ExtensionOID

import requests

CONFIG_BACKUP = Path(os.environ.get("STALWART_CONFIG_PATH", "runtime/stalwart-config.json"))
CONFIG_PATH = Path("/etc/stalwart/config.json")
MAIL_CA_KEY = Path("runtime/umn-mail-ca.key")
MAIL_CA_CERT = Path("runtime/umn-mail-ca.crt")
SERVER_KEY = Path("runtime/umn-mail-server.key")
SERVER_CERT = Path("runtime/umn-mail-server.crt")
ROOT_CA_CONFIG = Path("database/umn-root-ca.json")
MANAGED_CA_MARKER = Path("runtime/.umn-mail-ca-managed")
ENV_PATH = Path("/etc/stalwart/stalwart.env")
PORTS = "465,993,443,8080,995,4190,8181,8182,9443"
JMAP_CAPS = ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"]


def run(args, *, check=True, capture=True):
    result = subprocess.run(
        [str(x) for x in args],
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        check=False,
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"Command failed ({result.returncode}): {args[0]}: {detail[-1200:]}")
    return result


def config_exists():
    # /etc/stalwart/config.json is root-owned; check it through sudo rather
    # than relying on the unprivileged runner's directory traversal rights.
    return run(["sudo", "test", "-s", str(CONFIG_PATH)], check=False).returncode == 0


def firewall():
    # Place explicit allow rules before a deny rule so pre-existing broad
    # ACCEPT policies cannot accidentally expose mail listeners publicly.
    for binary in ("iptables", "ip6tables"):
        if subprocess.run(["sudo", "sh", "-c", f"command -v {binary} >/dev/null 2>&1"]).returncode != 0:
            continue
        smtp_drop = ["sudo", binary, "-C", "INPUT", "-p", "tcp", "--dport", "25", "-j", "DROP"]
        if subprocess.run(smtp_drop, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
            run(["sudo", binary, "-I", "INPUT", "1", "-p", "tcp", "--dport", "25", "-j", "DROP"])
        # Insert DROP first, then the two exceptions at position 1. The final
        # order is loopback ACCEPT, tailscale0 ACCEPT, non-tailnet DROP.
        rules = [
            ["!", "-i", "tailscale0", "-p", "tcp", "-m", "multiport", "--dports", PORTS, "-j", "DROP"],
            ["-i", "tailscale0", "-p", "tcp", "-m", "multiport", "--dports", PORTS, "-j", "ACCEPT"],
            ["-i", "lo", "-p", "tcp", "-m", "multiport", "--dports", PORTS, "-j", "ACCEPT"],
        ]
        for rule in rules:
            exists = subprocess.run(
                ["sudo", binary, "-C", "INPUT", *rule],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ).returncode == 0
            if not exists:
                run(["sudo", binary, "-I", "INPUT", "1", *rule])
    # This network is internal-only; it must never become an open relay.
    for binary in ("iptables", "ip6tables"):
        check = subprocess.run(
            ["sudo", binary, "-C", "OUTPUT", "-p", "tcp", "--dport", "25", "-j", "REJECT"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if check.returncode:
            run(["sudo", binary, "-I", "OUTPUT", "1", "-p", "tcp", "--dport", "25", "-j", "REJECT"])


def write_service_environment(password):
    temporary = Path("runtime/stalwart.env")
    temporary.parent.mkdir(parents=True, exist_ok=True)
    body = (
        "STALWART_RECOVERY_ADMIN=admin:" + password + "\n"
        "STALWART_RECOVERY_MODE_BIND=127.0.0.1\n"
        "STALWART_RECOVERY_MODE_PORT=8080\n"
    )
    temporary.write_text(body, encoding="utf-8")
    os.chmod(temporary, 0o600)
    run(["sudo", "install", "-m", "0600", str(temporary), str(ENV_PATH)])


def install_binary():
    if Path("/usr/local/bin/stalwart").is_file():
        return
    run(["curl", "--proto", "=https", "--tlsv1.2", "-fsSL",
         "https://get.stalw.art/install.sh", "-o", "/tmp/umn-stalwart-install.sh"])
    run(["sudo", "sh", "/tmp/umn-stalwart-install.sh"], capture=True)
    if not Path("/usr/local/bin/stalwart").is_file():
        raise RuntimeError("The official Stalwart installer completed without installing /usr/local/bin/stalwart.")


def jmap_call(url, password, method, args, call_id="umn"):
    response = requests.post(
        url,
        auth=("admin", password),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        json={"using": JMAP_CAPS, "methodCalls": [[method, args, call_id]]},
        timeout=30,
    )
    try:
        data = response.json()
    except Exception as exc:
        raise RuntimeError(f"Stalwart JMAP returned non-JSON HTTP {response.status_code}: {response.text[:400]}") from exc
    if response.status_code >= 400:
        raise RuntimeError(f"Stalwart JMAP HTTP {response.status_code}: {str(data)[:800]}")
    for item in data.get("methodResponses", []):
        if isinstance(item, list) and item and item[0] == "error":
            raise RuntimeError("Stalwart JMAP error: " + json.dumps(item[1], sort_keys=True)[:800])
    return data


def jmap_method_result(payload, method):
    for item in payload.get("methodResponses", []):
        if isinstance(item, list) and len(item) >= 2 and item[0] == method:
            return item[1]
    raise RuntimeError(f"Stalwart did not return the expected {method} response.")


def wait_http(url, timeout=90):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            response = requests.get(url, timeout=3)
            if response.status_code < 500:
                return
            last = f"HTTP {response.status_code}"
        except Exception as exc:
            last = str(exc)
        time.sleep(2)

    # A refused connection is often a bind/startup failure, not a bad HTTP
    # path. Collect the socket owner and sanitized systemd diagnostics so the
    # next run identifies the actual conflict instead of suggesting a blind
    # port change.
    diagnostics = []
    for command, label in (
        (["sudo", "ss", "-ltnp"], "Listening TCP sockets"),
        (["sudo", "systemctl", "status", "--no-pager", "-l", "stalwart"], "Stalwart systemd status"),
        (["sudo", "journalctl", "-u", "stalwart", "--no-pager", "-n", "50"], "Stalwart journal"),
    ):
        result = run(command, check=False)
        detail = (result.stdout or "") + (result.stderr or "")
        diagnostics.append(f"--- {label} ---\\n{detail[-5000:]}")
    combined = "\\n".join(diagnostics)
    for secret_name in ("STALWART_ADMIN_PASSWORD", "STALWART_DB_PASSWORD", "STALWART_DATABASE_URL", "STALWART_RECOVERY_ADMIN", "MAIL_ADMIN_PASSWORD", "MAIL_RECOVERY_PASSWORD", "DATABASE_URL", "DB_PASSWORD"):
        secret = os.environ.get(secret_name, "")
        if secret:
            combined = combined.replace(secret, "[REDACTED]")
    raise RuntimeError(
        f"Stalwart did not open its local setup/API listener at {url}: {last}\\n"
        + combined[-12000:]
    )


def install_config_file(source):
    """Install config.json with traversal/read permissions for the Stalwart service user."""
    run(["sudo", "install", "-d", "-o", "stalwart", "-g", "stalwart",
         "-m", "0750", str(CONFIG_PATH.parent)])
    run(["sudo", "install", "-o", "stalwart", "-g", "stalwart",
         "-m", "0640", str(source), str(CONFIG_PATH)])
    # Verify permissions as the actual daemon account before systemd starts it.
    run(["sudo", "-u", "stalwart", "test", "-x", str(CONFIG_PATH.parent)])
    run(["sudo", "-u", "stalwart", "test", "-r", str(CONFIG_PATH)])


def write_postgres_config(database_password):
    """Write Stalwart's required DataStore-only config.json if bootstrap did not create it."""
    config = {
        "@type": "PostgreSql",
        "host": "127.0.0.1",
        "port": 5432,
        "database": "stalwart",
        "authUsername": "stalwart",
        "authSecret": {"@type": "Value", "secret": database_password},
    }
    temporary = Path("runtime/stalwart-bootstrap-config.json")
    temporary.parent.mkdir(parents=True, exist_ok=True)
    temporary.write_text(json.dumps(config, separators=(",", ":")) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    install_config_file(temporary)
    saved = json.loads(run(["sudo", "cat", str(CONFIG_PATH)]).stdout)
    if (saved.get("@type") != "PostgreSql" or saved.get("host") != "127.0.0.1"
            or saved.get("database") != "stalwart" or saved.get("authUsername") != "stalwart"):
        raise RuntimeError("The generated Stalwart PostgreSQL config.json failed read-back verification.")
    print("[UMN Mail] Created and verified the PostgreSQL-only Stalwart config.json.", flush=True)

def bootstrap(password, database_password):
    service_url = "http://127.0.0.1:8080"
    wait_http(service_url + "/admin")
    bootstrap_payload = {
        "update": {
            "singleton": {
                "defaultHostname": "mail.umn.internal",
                "defaultDomain": "mail.umn.internal",
                "requestTlsCertificate": False,
                "generateDkimKeys": False,
                "dataStore": {
                    "@type": "PostgreSql",
                    "host": "127.0.0.1",
                    "port": 5432,
                    "database": "stalwart",
                    "authUsername": "stalwart",
                    "authSecret": {"@type": "Value", "secret": database_password},
                },
                "blobStore": {"@type": "Default"},
                "searchStore": {"@type": "Default"},
                "inMemoryStore": {"@type": "Default"},
                "directory": {"@type": "Internal"},
                "dnsServer": {"@type": "Manual"},
            }
        }
    }
    response = jmap_call(service_url + "/jmap/", password, "x:Bootstrap/set", bootstrap_payload)
    result = jmap_method_result(response, "x:Bootstrap/set")
    rejected = result.get("notUpdated") or {}
    if rejected:
        # Never include the submitted bootstrap object: it contains the DB secret.
        raise RuntimeError("Stalwart rejected x:Bootstrap/set: " + json.dumps(rejected, sort_keys=True)[:1200])
    updated = result.get("updated") or {}
    if "singleton" not in updated:
        raise RuntimeError("Stalwart returned x:Bootstrap/set without confirming the singleton update.")

    # Some Stalwart builds accept the Bootstrap API update but leave the
    # DataStore-only file to the deployment tool. Allow a short write window,
    # then create the documented config.json ourselves and verify it.
    for _ in range(10):
        if config_exists():
            break
        time.sleep(1)
    if not config_exists():
        write_postgres_config(database_password)


def ensure_database_password(database_password):
    if not config_exists():
        return
    try:
        config_text = run(["sudo", "cat", str(CONFIG_PATH)]).stdout
        config = json.loads(config_text)
    except Exception as exc:
        raise RuntimeError("Restored Stalwart config.json is invalid or unreadable; refusing to start.") from exc
    if config.get("@type") != "PostgreSql":
        raise RuntimeError("Restored Stalwart config.json does not point to PostgreSQL.")
    config["authSecret"] = {"@type": "Value", "secret": database_password}
    CONFIG_BACKUP.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_BACKUP.write_text(json.dumps(config, separators=(",", ":")) + "\n", encoding="utf-8")
    os.chmod(CONFIG_BACKUP, 0o600)
    install_config_file(CONFIG_BACKUP)



def load_managed_root_ca():
    if not ROOT_CA_CONFIG.is_file():
        return None
    record = json.loads(ROOT_CA_CONFIG.read_text(encoding="utf-8"))
    if record.get("schema_version") != 1 or record.get("state") != "created":
        return None
    certificate_pem = str(record.get("certificate_pem", ""))
    envelope = record.get("encrypted_private_key")
    if not certificate_pem.startswith("-----BEGIN CERTIFICATE-----") or not isinstance(envelope, dict):
        raise RuntimeError("Persistent UMN Root CA record is incomplete; refusing to issue a mail certificate.")
    raw = os.environ.get("UMN_GH_APP_PRIVATE_KEY", "").strip()
    raw = raw.replace("\\r\\n", "\\n").replace("\\n", "\n")
    if not raw:
        raise RuntimeError("GitHub App private key is unavailable for Root CA decryption.")
    app_key = serialization.load_pem_private_key(raw.encode("utf-8"), password=None)
    if getattr(app_key, "key_size", 0) < 2048:
        raise RuntimeError("GitHub App key is too small to unwrap the Root CA key.")
    try:
        wrapped = base64.b64decode(envelope["wrapped_key"], validate=True)
        nonce = base64.b64decode(envelope["nonce"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        if envelope.get("algorithm") != "AES-256-GCM + RSA-OAEP-SHA256" or len(nonce) != 12:
            raise ValueError("Unsupported Root CA encryption envelope.")
        wrapping_key = app_key.decrypt(
            wrapped,
            asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                              algorithm=hashes.SHA256(), label=b"UMN-ROOT-CA-WRAP-v1"),
        )
        private_pem = AESGCM(wrapping_key).decrypt(
            nonce, ciphertext, b"UMN-ROOT-CA-KEY-v1"
        )
        private_key = serialization.load_pem_private_key(private_pem, password=None)
        certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
        cert_public = certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        key_public = private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if hashlib.sha256(cert_public).digest() != hashlib.sha256(key_public).digest():
            raise ValueError("Root CA private key does not match its public certificate.")
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not constraints.ca:
            raise ValueError("The configured root certificate is not a CA.")
        now = datetime.now(timezone.utc)
        not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
        not_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
        if not_before > now or not_after <= now:
            raise ValueError("The configured Root CA is not currently valid.")
        return private_key, certificate
    except Exception as exc:
        raise RuntimeError("Persistent UMN Root CA could not be verified and decrypted.") from exc


def install_mail_fullchain():
    tls_dir = Path("/etc/stalwart/tls")
    run(["sudo", "mkdir", "-p", str(tls_dir)])
    fullchain = Path("runtime/umn-mail-fullchain.pem")
    fullchain.write_bytes(SERVER_CERT.read_bytes() + MAIL_CA_CERT.read_bytes())
    run(["sudo", "install", "-m", "0640", str(fullchain), str(tls_dir / "fullchain.pem")])
    run(["sudo", "install", "-m", "0640", str(SERVER_KEY), str(tls_dir / "privkey.pem")])
    run(["sudo", "chown", "stalwart:stalwart",
         str(tls_dir / "fullchain.pem"), str(tls_dir / "privkey.pem")])
    return tls_dir


def create_managed_mail_certificate(root_key, root_certificate):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    root_expiry = root_certificate.not_valid_after.replace(tzinfo=None)
    leaf_expiry = min(now + timedelta(days=365), root_expiry - timedelta(minutes=5))
    if leaf_expiry <= now + timedelta(days=7):
        raise RuntimeError("UMN Root CA expires too soon to issue a valid mail server certificate.")
    server_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail.umn.internal")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_certificate.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(leaf_expiry)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("mail.umn.internal")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False,
            key_encipherment=True, data_encipherment=False,
            key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=None, decipher_only=None,
        ), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    MAIL_CA_KEY.unlink(missing_ok=True)
    MAIL_CA_CERT.write_bytes(root_certificate.public_bytes(serialization.Encoding.PEM))
    SERVER_KEY.write_bytes(server_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    SERVER_CERT.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    os.chmod(MAIL_CA_CERT, 0o644)
    os.chmod(SERVER_KEY, 0o600)
    os.chmod(SERVER_CERT, 0o644)
    MANAGED_CA_MARKER.write_text("managed-root-ca-v1\n", encoding="utf-8")
    return install_mail_fullchain()


def create_private_certificate():
    MAIL_CA_KEY.parent.mkdir(parents=True, exist_ok=True)
    managed_root = load_managed_root_ca()
    if managed_root:
        return create_managed_mail_certificate(*managed_root)
    if MANAGED_CA_MARKER.exists():
        MAIL_CA_KEY.unlink(missing_ok=True)
        MAIL_CA_CERT.unlink(missing_ok=True)
        MANAGED_CA_MARKER.unlink(missing_ok=True)
    if MAIL_CA_KEY.exists() != MAIL_CA_CERT.exists():
        raise RuntimeError("UMN Mail CA key/certificate pair is incomplete.")
    if not MAIL_CA_KEY.exists():
        run(["openssl", "req", "-x509", "-newkey", "rsa:4096", "-sha256",
             "-days", "3650", "-nodes", "-subj", "/CN=UMN Mail Private CA",
             "-keyout", str(MAIL_CA_KEY), "-out", str(MAIL_CA_CERT)])
        os.chmod(MAIL_CA_KEY, 0o600)
        os.chmod(MAIL_CA_CERT, 0o644)
    run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
         "-out", str(SERVER_KEY)])
    csr = Path("runtime/umn-mail-server.csr")
    extensions = Path("runtime/umn-mail-server.ext")
    extensions.write_text(
        "subjectAltName=DNS:mail.umn.internal\n"
        "extendedKeyUsage=serverAuth\n"
        "keyUsage=digitalSignature,keyEncipherment\n",
        encoding="utf-8",
    )
    run(["openssl", "req", "-new", "-key", str(SERVER_KEY),
         "-subj", "/CN=mail.umn.internal", "-out", str(csr)])
    run(["openssl", "x509", "-req", "-in", str(csr),
         "-CA", str(MAIL_CA_CERT), "-CAkey", str(MAIL_CA_KEY),
         "-CAcreateserial", "-out", str(SERVER_CERT),
         "-days", "365", "-sha256", "-extfile", str(extensions)])
    tls_dir = Path("/etc/stalwart/tls")
    run(["sudo", "mkdir", "-p", str(tls_dir)])
    fullchain = Path("runtime/umn-mail-fullchain.pem")
    fullchain.write_bytes(SERVER_CERT.read_bytes() + MAIL_CA_CERT.read_bytes())
    run(["sudo", "install", "-m", "0640", str(fullchain), str(tls_dir / "fullchain.pem")])
    run(["sudo", "install", "-m", "0640", str(SERVER_KEY), str(tls_dir / "privkey.pem")])
    run(["sudo", "chown", "stalwart:stalwart",
         str(tls_dir / "fullchain.pem"), str(tls_dir / "privkey.pem")])
    return tls_dir


def install_stalwart_certificate(password, tls_dir):
    certificate = {
        "certificate": {"@type": "File", "filePath": str(tls_dir / "fullchain.pem")},
        "privateKey": {"@type": "File", "filePath": str(tls_dir / "privkey.pem")},
    }
    query_payload = jmap_call("http://127.0.0.1:8080/jmap/", password, "x:Certificate/query", {}, "cert-query")
    query = jmap_method_result(query_payload, "x:Certificate/query")
    ids = query.get("ids", []) if isinstance(query, dict) else []
    existing = "umn-mail" in ids
    if existing:
        update_payload = jmap_call("http://127.0.0.1:8080/jmap/", password, "x:Certificate/set",
                                   {"update": {"umn-mail": certificate}}, "cert-update")
        result = jmap_method_result(update_payload, "x:Certificate/set")
    else:
        create_payload = jmap_call("http://127.0.0.1:8080/jmap/", password, "x:Certificate/set",
                                   {"create": {"umn-mail": certificate}}, "cert-create")
        result = jmap_method_result(create_payload, "x:Certificate/set")
    if not isinstance(result, dict) or not (result.get("created") or result.get("updated")):
        raise RuntimeError("Stalwart did not confirm installation of the UMN Mail TLS certificate.")



BULWARK_FULL_VERSION = "1.22.2"
BULWARK_FULL_IMAGE = "ghcr.io/bulwarkmail/webmail:" + BULWARK_FULL_VERSION
BULWARK_DATA_DIR = Path("/var/lib/umn-bulwark")
BULWARK_ENV_FILE = Path("/etc/umn-bulwark.env")
BULWARK_NGINX_SITE = Path("/etc/nginx/sites-available/umn-bulwark.conf")
BULWARK_ADMIN_PASSWORD_FILE = Path("/var/lib/umn-bulwark-admin-password")


def install_bulwark_full(admin_ip):
    """Deploy the full Node.js/Docker edition behind private HTTPS on port 9443."""
    if run(["sh", "-c", "command -v docker >/dev/null 2>&1 && command -v nginx >/dev/null 2>&1"], check=False).returncode:
        run(["sudo", "apt-get", "update"])
        run(["sudo", "apt-get", "install", "-y", "docker.io", "nginx"])
    run(["sudo", "systemctl", "enable", "--now", "docker"])
    run(["sudo", "docker", "pull", BULWARK_FULL_IMAGE])

    # The application data, admin console, plugins, themes, sessions and synced
    # settings live on the persistent Admin VM disk, not inside the container.
    run(["sudo", "install", "-d", "-o", "1001", "-g", "1001", "-m", "0750", str(BULWARK_DATA_DIR)])
    run(["sudo", "install", "-d", "-m", "0750", "/etc/umn"])
    run(["sudo", "install", "-m", "0644", str(MAIL_CA_CERT), "/etc/umn/umn-mail-ca.crt"])
    run(["sudo", "install", "-d", "-o", "root", "-g", "www-data", "-m", "0750", "/etc/nginx/umn-mail-tls"])
    run(["sudo", "install", "-o", "root", "-g", "www-data", "-m", "0644",
         "/etc/stalwart/tls/fullchain.pem", "/etc/nginx/umn-mail-tls/fullchain.pem"])
    run(["sudo", "install", "-o", "root", "-g", "www-data", "-m", "0640",
         "/etc/stalwart/tls/privkey.pem", "/etc/nginx/umn-mail-tls/privkey.pem"])

    # Keep secrets stable across workflow restarts. The admin password is
    # stored with mode 0600 for the authenticated Admin Dashbird process.
    if not BULWARK_ADMIN_PASSWORD_FILE.is_file():
        recovered_password = ""
        if BULWARK_ENV_FILE.is_file():
            existing_env_for_password = run(["sudo", "cat", str(BULWARK_ENV_FILE)]).stdout
            for line in existing_env_for_password.splitlines():
                if line.startswith("ADMIN_PASSWORD="):
                    recovered_password = line.split("=", 1)[1].strip()
                    break
        admin_password = recovered_password or secrets.token_urlsafe(36)
        temporary_password = Path("/tmp/umn-bulwark-admin-password")
        temporary_password.write_text(admin_password + "\n", encoding="utf-8")
        os.chmod(temporary_password, 0o600)
        run(["sudo", "install", "-m", "0600", str(temporary_password), str(BULWARK_ADMIN_PASSWORD_FILE)])
        run(["sudo", "chown", f"{os.getuid()}:{os.getgid()}", str(BULWARK_ADMIN_PASSWORD_FILE)])
        temporary_password.unlink(missing_ok=True)
    admin_password = run(["sudo", "cat", str(BULWARK_ADMIN_PASSWORD_FILE)]).stdout.strip()
    if len(admin_password) < 32:
        raise RuntimeError("The persistent Bulwark administrator password is missing or too short.")

    if not BULWARK_ENV_FILE.is_file():
        session_secret = secrets.token_hex(32)
        env_text = "\n".join([
            "HOSTNAME=127.0.0.1",
            "PORT=3000",
            "APP_NAME=UMN Mail",
            "APP_SHORT_NAME=UMN Mail",
            "JMAP_SERVER_URL=https://mail.umn.internal",
            "SESSION_SECRET=" + session_secret,
            "SETTINGS_SYNC_ENABLED=true",
            "ADMIN_PASSWORD=" + admin_password,
            "EXTENSION_DIRECTORY_URL=https://extensions.bulwarkmail.org",
            "BULWARK_TELEMETRY=off",
            "NODE_EXTRA_CA_CERTS=/etc/umn/umn-mail-ca.crt",
            "",
        ])
        temporary_env = Path("/tmp/umn-bulwark.env")
        temporary_env.write_text(env_text, encoding="utf-8")
        os.chmod(temporary_env, 0o600)
        run(["sudo", "install", "-m", "0600", str(temporary_env), str(BULWARK_ENV_FILE)])
        temporary_env.unlink(missing_ok=True)
    else:
        existing_env = run(["sudo", "cat", str(BULWARK_ENV_FILE)]).stdout
        if "ADMIN_PASSWORD=" not in existing_env or "SESSION_SECRET=" not in existing_env:
            raise RuntimeError("Persistent Bulwark environment is incomplete; refusing to overwrite its secrets.")
        if "NODE_EXTRA_CA_CERTS=" not in existing_env:
            temporary_env = Path("/tmp/umn-bulwark-env-additions")
            temporary_env.write_text(
                existing_env.rstrip() + "\nNODE_EXTRA_CA_CERTS=/etc/umn/umn-mail-ca.crt\n",
                encoding="utf-8",
            )
            os.chmod(temporary_env, 0o600)
            run(["sudo", "install", "-m", "0600", str(temporary_env), str(BULWARK_ENV_FILE)])
            temporary_env.unlink(missing_ok=True)

    nginx_config = """server {
    listen 9443 ssl;
    server_name mail.umn.internal;
    ssl_certificate /etc/nginx/umn-mail-tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/umn-mail-tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNMAIL:10m;
    ssl_session_timeout 10m;
    client_max_body_size 50m;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
        proxy_buffering off;
    }
}
"""
    temporary_nginx = Path("/tmp/umn-bulwark-nginx.conf")
    temporary_nginx.write_text(nginx_config, encoding="utf-8")
    run(["sudo", "install", "-m", "0644", str(temporary_nginx), str(BULWARK_NGINX_SITE)])
    temporary_nginx.unlink(missing_ok=True)
    run(["sudo", "ln", "-sfn", str(BULWARK_NGINX_SITE), "/etc/nginx/sites-enabled/umn-bulwark.conf"])
    run(["sudo", "rm", "-f", "/etc/nginx/sites-enabled/default"], check=False)
    run(["sudo", "nginx", "-t"])

    # Host networking lets Bulwark reach Stalwart's private JMAP listener at
    # 127.0.0.1:8080 while browsers keep using the trusted HTTPS mail hostname.
    run(["sudo", "docker", "rm", "-f", "umn-bulwark"], check=False)
    run([
        "sudo", "docker", "run", "--detach", "--name", "umn-bulwark",
        "--restart", "unless-stopped", "--network", "host",
        "--env-file", str(BULWARK_ENV_FILE),
        "--volume", str(BULWARK_DATA_DIR) + ":/app/data",
        "--volume", "/etc/umn/umn-mail-ca.crt:/etc/umn/umn-mail-ca.crt:ro",
        BULWARK_FULL_IMAGE,
    ])
    run(["sudo", "systemctl", "enable", "--now", "nginx"])
    run(["sudo", "systemctl", "reload", "nginx"])
    print(
        f"[UMN Mail] Bulwark Full {BULWARK_FULL_VERSION} deployed as {BULWARK_FULL_IMAGE}; "
        "persistent application state is stored under /var/lib/umn-bulwark.",
        flush=True,
    )


def verify_bulwark_full(admin_ip):
    """Require a trusted TLS handshake and the full edition's healthy API."""
    context = ssl.create_default_context(cafile=str(MAIL_CA_CERT))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    last_status = "no HTTP response"
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            raw = socket.create_connection((admin_ip, 9443), timeout=8)
            with context.wrap_socket(raw, server_hostname="mail.umn.internal") as tls:
                tls.sendall(
                    b"GET /api/health HTTP/1.1\r\n"
                    b"Host: mail.umn.internal\r\n"
                    b"Connection: close\r\n\r\n"
                )
                response = tls.makefile("rb").read()
                status_line = response.split(b"\r\n", 1)[0].decode("ascii", "replace")
                if b" 200 " in status_line and b"healthy" in response.lower():
                    print("[UMN Mail] Bulwark Full HTTPS and /api/health verified on mail.umn.internal:9443.", flush=True)
                    return
                last_status = status_line + " " + response[-500:].decode("utf-8", "replace")
        except Exception as exc:
            last_status = f"{type(exc).__name__}: {exc}"
        time.sleep(3)
    logs = run(["sudo", "docker", "logs", "--tail", "60", "umn-bulwark"], check=False)
    detail = (logs.stdout or "") + (logs.stderr or "")
    raise RuntimeError(
        "Bulwark Full did not pass its trusted HTTPS health check on port 9443: "
        + last_status + "\nContainer log:\n" + detail[-5000:]
    )


def remove_bulwark_lite(password):
    """Remove only the old Lite application after Full has passed its health check."""
    url = "http://127.0.0.1:8080/jmap/"
    query = jmap_method_result(
        jmap_call(url, password, "x:Application/query", {}, "umn-lite-query"),
        "x:Application/query",
    )
    ids = query.get("ids", []) if isinstance(query, dict) else []
    apps = []
    if ids:
        apps = jmap_method_result(
            jmap_call(url, password, "x:Application/get", {"ids": ids}, "umn-lite-get"),
            "x:Application/get",
        ).get("list", [])
    old = [str(item.get("id")) for item in apps
           if item.get("description") == "UMN Bulwark Webmail" and item.get("id")]
    # Clear the Lite-only root redirect before destroying its Stalwart app.
    http_state = jmap_method_result(
        jmap_call(url, password, "x:Http/get", {"ids": ["singleton"]}, "umn-read-http-settings"),
        "x:Http/get",
    )
    http_items = http_state.get("list", []) if isinstance(http_state, dict) else []
    redirect_root = http_items[0].get("redirectRoot") if http_items else None
    if redirect_root:
        http = jmap_method_result(
            jmap_call(url, password, "x:Http/set",
                      {"update": {"singleton": {"redirectRoot": None}}},
                      "umn-clear-lite-redirect"),
            "x:Http/set",
        )
        if (http.get("notUpdated") or {}).get("singleton"):
            raise RuntimeError("Stalwart refused to remove the old Lite root redirect; keeping Lite intact as a safe fallback.")
    if old:
        result = jmap_method_result(
            jmap_call(url, password, "x:Application/set", {"destroy": old}, "umn-remove-lite"),
            "x:Application/set",
        )
        destroyed = set(result.get("destroyed") or [])
        if set(old) - destroyed:
            raise RuntimeError("Stalwart did not confirm removal of every old Bulwark Lite application.")
        run(["sudo", "rm", "-rf", "/var/lib/stalwart/apps/umn-webmail"], check=False)
        print("[UMN Mail] Previous Bulwark Lite Stalwart Application removed after Full passed health checks.", flush=True)
    else:
        print("[UMN Mail] No previous Bulwark Lite Stalwart Application remained to remove.", flush=True)
    reload_result = jmap_method_result(
        jmap_call(url, password, "x:Action/set",
                  {"create": {"umn-http-reload-full": {"@type": "ReloadSettings"}}},
                  "umn-http-reload-full"),
        "x:Action/set",
    )
    if not (reload_result.get("created") or {}).get("umn-http-reload-full"):
        raise RuntimeError("Stalwart did not confirm the HTTP settings reload after Lite removal.")


def configure():
    password = os.environ.get("STALWART_ADMIN_PASSWORD", "").strip()
    database_password = os.environ.get("STALWART_DB_PASSWORD", "").strip()
    admin_ip = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "").strip()
    if len(password) < 24 or len(database_password) < 32:
        raise RuntimeError("UMN Mail recovery or PostgreSQL credentials are missing or too short.")
    if not admin_ip.startswith("100."):
        raise RuntimeError("Admin Tailscale IPv4 is not available; refusing to expose UMN Mail.")
    firewall()
    install_binary()
    run(["sudo", "systemctl", "stop", "stalwart"], check=False)
    write_service_environment(password)
    if CONFIG_BACKUP.is_file():
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        install_config_file(CONFIG_BACKUP)
        print("[UMN Mail] Restored Stalwart config.json from the verified encrypted snapshot.", flush=True)
    else:
        if config_exists():
            raise RuntimeError("A local Stalwart config exists but no verified snapshot config was restored; refusing to overwrite it.")
        print("[UMN Mail] No Stalwart configuration exists; performing first-run bootstrap against PostgreSQL.", flush=True)
    first_run = not config_exists()
    if first_run:
        # Stalwart cannot start its recovery/JMAP listener without the
        # DataStore config file. Provision the PostgreSQL-only bootstrap
        # config before starting systemd; Bootstrap/set then fills the
        # remaining singleton settings in PostgreSQL.
        write_postgres_config(database_password)
    ensure_database_password(database_password)
    # Fail before systemd if the daemon cannot traverse /etc/stalwart and read config.json.
    run(["sudo", "-u", "stalwart", "test", "-x", str(CONFIG_PATH.parent)])
    run(["sudo", "-u", "stalwart", "test", "-r", str(CONFIG_PATH)])
    run(["sudo", "systemctl", "enable", "stalwart"], check=False)
    start_result = run(["sudo", "systemctl", "start", "stalwart"], check=False)
    if start_result.returncode:
        status = run(["sudo", "systemctl", "status", "--no-pager", "-l", "stalwart"], check=False)
        journal = run(["sudo", "journalctl", "-u", "stalwart", "--no-pager", "-n", "80"], check=False)
        diagnostic = "\n".join(filter(None, [
            (start_result.stderr or start_result.stdout or "").strip(),
            (status.stdout or status.stderr or "").strip(),
            (journal.stdout or journal.stderr or "").strip(),
        ]))
        for secret in (password, database_password):
            if secret:
                diagnostic = diagnostic.replace(secret, "[REDACTED]")
        raise RuntimeError("Stalwart failed to start. systemd diagnostics:\n" + diagnostic[-10000:])
    if first_run:
        bootstrap(password, database_password)
        ensure_database_password(database_password)
        run(["sudo", "systemctl", "restart", "stalwart"])
    wait_http("http://127.0.0.1:8080/admin", timeout=90)
    # Ensure a durable private CA and a hostname-valid TLS certificate for mail clients.
    tls_dir = create_private_certificate()
    install_stalwart_certificate(password, tls_dir)
    run(["sudo", "systemctl", "restart", "stalwart"])
    wait_http("http://127.0.0.1:8080/admin", timeout=90)
    # Verify a real authenticated JMAP session/API response, not just a TCP port.
    jmap_call("http://127.0.0.1:8080/jmap/", password, "Core/echo",
              {"health": "umn-mail"}, "verify")
    # Verify TLS handshakes and the actual certificate identity.
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID
    verify_tls_identity(admin_ip)
    install_bulwark_full(admin_ip)
    verify_bulwark_full(admin_ip)
    remove_bulwark_lite(password)
    print("[UMN Mail] Stalwart is online; IMAPS, POP3S and SMTPS present hostname-valid private certificates; authenticated JMAP is responding.", flush=True)
    print("[UMN Mail] Incoming/outgoing public SMTP port 25 is blocked; client access is Tailscale-only.", flush=True)



def verify_tls_identity(admin_ip):
    if not MAIL_CA_CERT.is_file():
        raise RuntimeError("The active UMN Mail trust certificate is missing; refusing an unverified TLS check.")
    context = ssl.create_default_context(cafile=str(MAIL_CA_CERT))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    for port in (443, 993, 995, 465):
        try:
            raw = socket.create_connection((admin_ip, port), timeout=8)
            with context.wrap_socket(raw, server_hostname="mail.umn.internal") as tls:
                if tls.version() is None:
                    raise RuntimeError(f"UMN Mail TLS negotiation failed on port {port}.")
                peer = tls.getpeercert()
                if not peer:
                    raise RuntimeError(f"UMN Mail did not present a verifiable certificate on port {port}.")
        except ssl.SSLCertVerificationError as exc:
            raise RuntimeError(
                f"UMN Mail certificate verification failed on port {port}; "
                "the presented chain must validate to the currently published UMN Mail trust CA "
                "and cover mail.umn.internal."
            ) from exc


def renew_certificate():
    password = os.environ.get("STALWART_ADMIN_PASSWORD", "").strip()
    admin_ip = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "").strip()
    if len(password) < 24 or not admin_ip:
        raise RuntimeError("Stalwart administrator password or Admin Tailscale IP is unavailable for certificate renewal.")
    if run(["sudo", "systemctl", "is-active", "--quiet", "stalwart"], check=False).returncode:
        print("[UMN Mail] Stalwart is stopped; the selected Root CA will be used on the next service start.", flush=True)
        return
    tls_dir = create_private_certificate()
    install_stalwart_certificate(password, tls_dir)
    run(["sudo", "systemctl", "restart", "stalwart"])
    if Path("/etc/nginx/umn-mail-tls").is_dir():
        run(["sudo", "install", "-o", "root", "-g", "www-data", "-m", "0644",
             "/etc/stalwart/tls/fullchain.pem", "/etc/nginx/umn-mail-tls/fullchain.pem"])
        run(["sudo", "install", "-o", "root", "-g", "www-data", "-m", "0640",
             "/etc/stalwart/tls/privkey.pem", "/etc/nginx/umn-mail-tls/privkey.pem"])
    run(["sudo", "install", "-m", "0644", str(MAIL_CA_CERT), "/etc/umn/umn-mail-ca.crt"], check=False)
    run(["sudo", "systemctl", "reload", "nginx"], check=False)
    run(["sudo", "docker", "restart", "umn-bulwark"], check=False)
    wait_http("http://127.0.0.1:8080/admin", timeout=90)
    jmap_call("http://127.0.0.1:8080/jmap/", password, "Core/echo",
              {"health": "umn-mail-certificate-renewal"}, "verify-renew")
    verify_tls_identity(admin_ip)
    verify_bulwark_full(admin_ip)
    print("[UMN Mail] Certificate renewal verified: authenticated JMAP, Bulwark Full HTTPS and hostname-valid IMAPS/SMTPS TLS.", flush=True)


def health():
    if run(["sudo", "systemctl", "is-active", "--quiet", "stalwart"], check=False).returncode:
        raise RuntimeError("Stalwart systemd service is not active.")
    admin_ip = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "").strip()
    if not admin_ip:
        raise RuntimeError("Admin Tailscale IP is missing from mail health check.")
    verify_tls_identity(admin_ip)
    verify_bulwark_full(admin_ip)
    response = requests.get("http://127.0.0.1:8080/admin", timeout=5)
    if response.status_code >= 500:
        raise RuntimeError(f"Stalwart local management listener returned HTTP {response.status_code}.")
    print("[UMN Mail] Health check passed: Stalwart client TLS plus Bulwark Full HTTPS/API are healthy.")


def stop():
    run(["sudo", "docker", "stop", "umn-bulwark"], check=False)
    run(["sudo", "systemctl", "stop", "nginx"], check=False)
    run(["sudo", "systemctl", "stop", "stalwart"], check=False)
    print("[UMN Mail] Bulwark, Nginx and Stalwart stopped before PostgreSQL shutdown.", flush=True)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"configure", "renew-certificate", "health", "stop"}:
        raise SystemExit("Usage: umn-mail-service.py configure|renew-certificate|health|stop")
    try:
        {"configure": configure, "renew-certificate": renew_certificate,
         "health": health, "stop": stop}[sys.argv[1]]()
    except Exception as exc:
        print("[UMN Mail] ERROR: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
