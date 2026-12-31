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
import pwd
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
STALWART_HTTPS_PORT = 9443
BULWARK_HTTPS_PORT = 443
STALWART_JMAP_URL = "https://mail.umn.internal:9443"
BULWARK_PRIMARY_URL = "https://mail.umn.internal"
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


def jmap_call(url, password, method, args, call_id="umn", verify=True):
    if url.startswith(STALWART_JMAP_URL) and verify is True and MAIL_CA_CERT.is_file():
        verify = str(MAIL_CA_CERT)
    response = requests.post(
        url,
        auth=("admin", password),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        json={"using": JMAP_CAPS, "methodCalls": [[method, args, call_id]]},
        timeout=30,
        verify=verify,
    )
    try:
        data = response.json()
    except Exception as exc:
        raise RuntimeError(f"Stalwart JMAP returned non-JSON HTTP {response.status_code}: {response.text[:400]}") from exc
    if response.status_code >= 400:
        raise RuntimeError(f"Stalwart JMAP HTTP {response.status_code}: {str(data)[:800]}")
    if not isinstance(data, dict):
        raise RuntimeError(
            f"Stalwart JMAP {method} returned HTTP {response.status_code} "
            f"with JSON type {type(data).__name__}, expected an object; "
            f"body={response.text[:800]!r}"
        )
    method_responses = data.get("methodResponses", [])
    if not isinstance(method_responses, list):
        raise RuntimeError(
            f"Stalwart JMAP {method} returned an invalid methodResponses value: "
            f"{type(method_responses).__name__}; body={response.text[:800]!r}"
        )
    for item in method_responses:
        if isinstance(item, list) and item and item[0] == "error":
            raise RuntimeError("Stalwart JMAP error: " + json.dumps(item[1], sort_keys=True)[:800])
    return data


def jmap_method_result(payload, method):
    if not isinstance(payload, dict):
        raise RuntimeError(
            f"Stalwart returned an invalid JMAP payload for {method}: "
            f"expected an object, received {type(payload).__name__}."
        )
    for item in payload.get("methodResponses", []):
        if isinstance(item, list) and len(item) >= 2 and item[0] == method:
            result = item[1]
            if not isinstance(result, dict):
                # Do not let a null/malformed extension response turn into a
                # generic "'NoneType' object has no attribute 'get'" later.
                # Include only the specific method result for diagnosis.
                detail = json.dumps(result, sort_keys=True, default=str)[:1200]
                raise RuntimeError(
                    f"Stalwart returned an invalid {method} result: "
                    f"expected an object, received {type(result).__name__}: {detail}"
                )
            return result
    raise RuntimeError(
        f"Stalwart did not return the expected {method} response; "
        f"received method names: "
        f"{[item[0] for item in payload.get('methodResponses', []) if isinstance(item, list) and item]}."
    )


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
        diagnostics.append(f"--- {label} ---\n{detail[-5000:]}")
    combined = "\n".join(diagnostics)
    for secret_name in ("STALWART_ADMIN_PASSWORD", "STALWART_DB_PASSWORD", "STALWART_DATABASE_URL", "STALWART_RECOVERY_ADMIN", "MAIL_ADMIN_PASSWORD", "MAIL_RECOVERY_PASSWORD", "DATABASE_URL", "DB_PASSWORD"):
        secret = os.environ.get(secret_name, "")
        if secret:
            combined = combined.replace(secret, "[REDACTED]")
    raise RuntimeError(
        f"Stalwart did not open its local setup/API listener at {url}: {last}\n"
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



def _load_managed_root_ca_strict():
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
    raw = raw.replace("\\r\n", "\n").replace("\n", "\n")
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
        not_after = certificate.not_valid_after_utc
        not_before = certificate.not_valid_before_utc
        if not_before > now or not_after <= now:
            raise ValueError("The configured Root CA is not currently valid.")
        return private_key, certificate
    except Exception as exc:
        raise RuntimeError("Persistent UMN Root CA could not be verified and decrypted.") from exc


def load_managed_root_ca():
    try:
        return _load_managed_root_ca_strict()
    except Exception as exc:
        # Keep Mail available if an older encrypted Root CA snapshot cannot be
        # unwrapped after an Admin key rotation. In that case the dedicated
        # UMN Mail CA is used and is downloadable from the Mail tab.
        print("[UMN Mail] WARNING: managed Root CA could not be opened; using the dedicated Mail CA instead. Reason: "
              + type(exc).__name__ + ": " + str(exc)[:300], flush=True)
        return None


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
    root_expiry = root_certificate.not_valid_after_utc.replace(tzinfo=None)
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
        print("[UMN Mail] WARNING: incomplete legacy Mail CA pair found; regenerating the dedicated Mail CA.", flush=True)
        MAIL_CA_KEY.unlink(missing_ok=True)
        MAIL_CA_CERT.unlink(missing_ok=True)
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
    """Prepare Bulwark Full and its Nginx site for the primary HTTPS port."""
    global BULWARK_FULL_VERSION, BULWARK_FULL_IMAGE
    updater_source = Path(__file__).resolve().parent / "umn-bulwark-update.py"
    if updater_source.is_file():
        version_probe = run([sys.executable, str(updater_source), "check"], check=False)
        if version_probe.returncode == 0:
            try:
                update_state = json.loads(version_probe.stdout or "{}")
                candidate = str(update_state.get("latest_compatible_version") or "")
                installed = str(update_state.get("installed_version") or "")
                if re.fullmatch(r"\d+\.\d+\.\d+", candidate):
                    candidate_tuple = tuple(int(part) for part in candidate.split("."))
                    installed_tuple = tuple(int(part) for part in installed.split(".")) if re.fullmatch(r"\d+\.\d+\.\d+", installed) else (0, 0, 0)
                    # Never downgrade a running image automatically. If the
                    # Stalwart compatibility gate is lower than the installed
                    # image, preserve the current image and report the mismatch.
                    if installed_tuple > candidate_tuple:
                        candidate = installed
                    BULWARK_FULL_VERSION = candidate
                    BULWARK_FULL_IMAGE = "ghcr.io/bulwarkmail/webmail:" + candidate
                    print(
                        f"[UMN Mail] Selected Bulwark {candidate} from the official Stalwart-aware release policy "
                        f"(Stalwart {update_state.get('stalwart_version', 'unknown')}).",
                        flush=True,
                    )
            except Exception as exc:
                print(f"[UMN Mail] Bulwark release selection failed closed; keeping {BULWARK_FULL_VERSION}: {exc}", flush=True)
        else:
            print(f"[UMN Mail] Bulwark update catalog is unavailable; keeping pinned {BULWARK_FULL_VERSION}.", flush=True)
    if run(["sh", "-c", "command -v docker >/dev/null 2>&1 && command -v nginx >/dev/null 2>&1"], check=False).returncode:
        run(["sudo", "apt-get", "update"])
        run(["sudo", "apt-get", "install", "-y", "docker.io", "nginx"])
    run(["sudo", "systemctl", "enable", "--now", "docker"])
    run(["sudo", "docker", "pull", BULWARK_FULL_IMAGE])

    # The Full edition owns a dedicated data directory. Lite's Stalwart app
    # and its files are intentionally left in place as a dormant fallback.
    run(["sudo", "install", "-d", "-o", "1001", "-g", "1001", "-m", "0750", str(BULWARK_DATA_DIR)])
    run(["sudo", "install", "-d", "-m", "0750", "/etc/umn"])
    run(["sudo", "install", "-m", "0644", str(MAIL_CA_CERT), "/etc/umn/umn-mail-ca.crt"])
    # The shared HTTPS ingress uses the Admin Root-CA certificate for all
    # Admin/API/Cloud hostnames, while mail.umn.internal keeps its Mail cert.
    admin_cert = Path("runtime/umn-admin-tls.crt")
    admin_key = Path("runtime/umn-admin-tls.key")
    admin_root = Path("runtime/umn-root-ca.crt")
    if not admin_cert.is_file() or not admin_key.is_file() or not admin_root.is_file():
        raise RuntimeError("The Admin HTTPS certificate/key or Root CA is missing; refusing to publish shared HTTPS ingress.")
    nginx_tls = Path("/etc/nginx/umn")
    run(["sudo", "install", "-d", "-m", "0750", str(nginx_tls)])
    run(["sudo", "install", "-m", "0644", str(admin_cert), str(nginx_tls / "admin.crt")])
    run(["sudo", "install", "-m", "0600", str(admin_key), str(nginx_tls / "admin.key")])
    run(["sudo", "install", "-m", "0644", str(admin_root), str(nginx_tls / "root-ca.crt")])

    # Keep the password file and the value actually consumed by Bulwark's
    # environment in strict agreement. The previous code could create a new
    # password file while preserving an older ADMIN_PASSWORD in the env file,
    # causing the dashboard to display a credential that could never log in.
    existing_env = ""
    if run(["sudo", "test", "-f", str(BULWARK_ENV_FILE)], check=False).returncode == 0:
        existing_env = run(["sudo", "cat", str(BULWARK_ENV_FILE)]).stdout
    env_values = {}
    for line in existing_env.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            env_values[key.strip()] = value.strip()
    env_password = env_values.get("ADMIN_PASSWORD", "")
    file_password = ""
    if run(["sudo", "test", "-f", str(BULWARK_ADMIN_PASSWORD_FILE)], check=False).returncode == 0:
        file_password = run(["sudo", "cat", str(BULWARK_ADMIN_PASSWORD_FILE)]).stdout.strip()
    admin_password = env_password if len(env_password) >= 32 else file_password
    if len(admin_password) < 32:
        admin_password = secrets.token_urlsafe(36)
    if len(admin_password) < 32:
        raise RuntimeError("Could not establish a valid persistent Bulwark administrator password.")

    # The environment is authoritative when already configured, because
    # this is the exact credential used by the running webmail application.
    if file_password != admin_password:
        temporary_password = Path("/tmp/umn-bulwark-admin-password")
        temporary_password.write_text(admin_password + "\n", encoding="utf-8")
        os.chmod(temporary_password, 0o600)
        run(["sudo", "install", "-m", "0600", str(temporary_password), str(BULWARK_ADMIN_PASSWORD_FILE)])
        temporary_password.unlink(missing_ok=True)

    if not existing_env:
        session_secret = secrets.token_hex(32)
        env_text = "\n".join([
            "HOSTNAME=127.0.0.1",
            "PORT=3000",
            "APP_NAME=UMN Mail",
            "APP_SHORT_NAME=UMN Mail",
            "JMAP_SERVER_URL=" + STALWART_JMAP_URL,
            "SESSION_SECRET=" + session_secret,
            "SETTINGS_SYNC_ENABLED=true",
            "ADMIN_PASSWORD=" + admin_password,
            "EXTENSION_DIRECTORY_URL=https://extensions.bulwarkmail.org",
            "BULWARK_TELEMETRY=off",
            "NODE_EXTRA_CA_CERTS=/etc/umn/umn-mail-ca.crt",
            "",
        ])
    else:
        if not env_values.get("SESSION_SECRET"):
            raise RuntimeError("Persistent Bulwark environment is missing SESSION_SECRET; refusing to reset its session key.")
        lines = []
        wrote_password = False
        for line in existing_env.splitlines():
            if line.startswith("ADMIN_PASSWORD="):
                lines.append("ADMIN_PASSWORD=" + admin_password)
                wrote_password = True
            elif line.startswith("JMAP_SERVER_URL="):
                lines.append("JMAP_SERVER_URL=" + STALWART_JMAP_URL)
            elif line.startswith("NODE_EXTRA_CA_CERTS="):
                lines.append("NODE_EXTRA_CA_CERTS=/etc/umn/umn-mail-ca.crt")
            else:
                lines.append(line)
        if not wrote_password:
            lines.append("ADMIN_PASSWORD=" + admin_password)
        if not any(line.startswith("JMAP_SERVER_URL=") for line in lines):
            lines.append("JMAP_SERVER_URL=" + STALWART_JMAP_URL)
        if not any(line.startswith("NODE_EXTRA_CA_CERTS=") for line in lines):
            lines.append("NODE_EXTRA_CA_CERTS=/etc/umn/umn-mail-ca.crt")
        env_text = "\n".join(lines) + "\n"
    temporary_env = Path("/tmp/umn-bulwark.env")
    temporary_env.write_text(env_text, encoding="utf-8")
    os.chmod(temporary_env, 0o600)
    run(["sudo", "install", "-m", "0600", str(temporary_env), str(BULWARK_ENV_FILE)])
    temporary_env.unlink(missing_ok=True)

    # Admin-managed values override environment variables. Keep the existing
    # Bulwark configuration intact while moving only its JMAP endpoint.
    admin_config = BULWARK_DATA_DIR / "admin" / "config.json"
    if run(["sudo", "test", "-f", str(admin_config)], check=False).returncode == 0:
        config_text = run(["sudo", "cat", str(admin_config)]).stdout
        try:
            admin_settings = json.loads(config_text)
        except Exception as exc:
            raise RuntimeError("Persistent Bulwark admin/config.json is invalid; refusing to replace or reset it.") from exc
        if not isinstance(admin_settings, dict):
            raise RuntimeError("Persistent Bulwark admin/config.json is not an object; refusing to overwrite it.")
        admin_settings["jmapServerUrl"] = STALWART_JMAP_URL
        temporary_config = Path("/tmp/umn-bulwark-admin-config.json")
        temporary_config.write_text(json.dumps(admin_settings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(temporary_config, 0o600)
        run(["sudo", "install", "-o", "1001", "-g", "1001", "-m", "0640",
             str(temporary_config), str(admin_config)])
        temporary_config.unlink(missing_ok=True)

    # Bulwark reads ADMIN_PASSWORD only on first launch, then stores its
    # hash in admin.json. Reset only that hash on each controlled deployment
    # so the password returned by DASHBIRD is always the credential that the
    # freshly-started console actually accepts. Preserve config.json, policy,
    # plugins, themes, audit data and every mailbox.
    admin_password_state = BULWARK_DATA_DIR / "admin" / "admin.json"
    if run(["sudo", "test", "-L", str(admin_password_state)], check=False).returncode == 0:
        raise RuntimeError("Bulwark admin.json is unexpectedly a symlink; refusing to reset it.")
    if run(["sudo", "test", "-f", str(admin_password_state)], check=False).returncode == 0:
        run(["sudo", "rm", "-f", "--", str(admin_password_state)])
        print("[UMN Mail] Reset only Bulwark's admin password hash; the dashboard bootstrap password will be applied on container start.", flush=True)

    nginx_config = f"""# SNI router for every private UMN HTTPS hostname.
# mail.umn.internal is served by Bulwark; all other UMN web/API hosts
# are forwarded to the existing Admin Flask TLS listener on 8443.
# Bind only to the Admin Tailscale IP: the runner's outbound-proxy owns
# 127.0.0.2:443, which conflicts with a wildcard 0.0.0.0:443 listener.
map $host $umn_critical_mode {{
    default "online";
    include /etc/nginx/umn/critical-control.map;
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name mail.umn.internal;
    ssl_certificate /etc/stalwart/tls/fullchain.pem;
    ssl_certificate_key /etc/stalwart/tls/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNBULWARK:10m;
    ssl_session_timeout 10m;
    client_max_body_size 50m;
    location / {{
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_request_buffering off;
        proxy_send_timeout 3600s;
        proxy_read_timeout 3600s;
        proxy_buffering off;
    }}
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name nexora.umn.internal;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNNEXORA:10m;
    ssl_session_timeout 10m;
    client_max_body_size 64m;
    # JupyterHub normally scopes its session cookie to /hub/. The public
    # /home landing route must see that same session to redirect signed-in users.
    proxy_cookie_path /hub/ /;
    location = / {{
        return 302 /home;
    }}
    location = /home {{
        # /hub/home is JupyterHub's built-in authenticated home, not our
        # public presentation. /hub/nexora serves the public page and itself
        # redirects authenticated users into the Hub.
        proxy_pass http://127.0.0.1:8000/hub/nexora;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }}
    location = /nexora/sign-up {{
        return 302 https://signup.api.umn.internal/nexora/sign-up;
    }}
    location = /nexora/verify-email {{
        return 302 https://signup.api.umn.internal/nexora/verify-email$is_args$args;
    }}
    location / {{
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }}
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name PC.umn.internal pc.umn.internal;
    access_log off;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNPC:10m;
    ssl_session_timeout 10m;
    client_max_body_size 16m;
    location = / {{ return 302 /home; }}
    location = /_pc_auth {{
        internal;
        proxy_pass http://127.0.0.1:8788/pc/internal/auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header Cookie $http_cookie;
        proxy_set_header X-Original-URI $request_uri;
        proxy_connect_timeout 5s;
        proxy_read_timeout 10s;
    }}
    location ~ "^/session/([a-f0-9]{{24}})/([A-Za-z0-9_-]{{40,100}})/queue$" {{
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
        proxy_read_timeout 30s;
    }}
    location ~ "^/session/([a-f0-9]{{24}})/([A-Za-z0-9_-]{{40,100}})/(.*)$" {{
        auth_request /_pc_auth;
        auth_request_set $pc_upstream $upstream_http_x_pc_upstream;
        resolver 100.100.100.100 valid=30s ipv6=off;
        rewrite "^/session/([a-f0-9]{{24}})/([A-Za-z0-9_-]{{40,100}})/(.*)$" /$3 break;
        proxy_pass http://$pc_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header X-Forwarded-Proto https;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_send_timeout 3600s;
        proxy_read_timeout 3600s;
    }}
    location / {{
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }}
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name pages.umn.internal *.pages.umn.internal;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNNEXORAPAGES:10m;
    ssl_session_timeout 10m;
    client_max_body_size 32m;
    # Every Pages request is authorized by the Hub session or per-page Basic password.
    auth_request /_nexora_pages_auth;
    auth_request_set $nexora_page_auth_mode $upstream_http_x_nexora_auth_mode;
    auth_request_set $nexora_page_backend_from_auth $upstream_http_x_nexora_page_backend;
    error_page 401 = @nexora_pages_auth_failed;
    location @nexora_pages_auth_failed {{
        if ($nexora_page_auth_mode = "login") {{
            return 302 https://nexora.umn.internal/hub/login?next=$scheme://$host$request_uri;
        }}
        # Always emit a Basic challenge for password-protected pages. A
        # missing upstream header must never turn the challenge into a bare
        # 401 that browsers cannot prompt for.
        add_header WWW-Authenticate 'Basic realm="UMN NEXORA Page", charset="UTF-8"' always;
        return 401;
    }}
    location = /_nexora_pages_auth {{
        internal;
        proxy_pass http://127.0.0.1:8000/hub/nexora/api/pages-auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host nexora.umn.internal;
        proxy_set_header X-Original-Host $host;
        proxy_set_header Cookie $http_cookie;
        proxy_set_header Authorization $http_authorization;
        proxy_connect_timeout 5s;
        proxy_read_timeout 180s;
        proxy_send_timeout 180s;
    }}
    location / {{
        # Backend is returned by auth_request after Wake-on-Request startup; no Nginx reload race.
        proxy_pass http://$nexora_page_backend_from_auth;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }}
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name pypi.api.umn.internal;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNNEXORAPYPI:10m;
    ssl_session_timeout 10m;
    client_max_body_size 64m;
    location = /simple/nexora {{ return 301 /simple/nexora/; }}
    location = /simple/nexora/ {{
        alias /var/lib/umn-pypi/simple/nexora/index.html;
        default_type text/html;
        add_header Cache-Control "no-cache";
    }}
    location /packages/ {{
        alias /var/lib/umn-pypi/packages/;
        default_type application/octet-stream;
        add_header Cache-Control "public, max-age=31536000, immutable";
    }}
    location /simple/ {{
        proxy_pass https://pypi.org/simple/;
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_name pypi.org;
        proxy_set_header Host pypi.org;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_cache umn_pypi;
        proxy_cache_lock on;
        proxy_cache_valid 200 1h;
        proxy_cache_valid 404 30s;
        proxy_cache_revalidate on;
        proxy_set_header Accept-Encoding "";
        sub_filter_once off;
        sub_filter_types text/html application/vnd.pypi.simple.v1+json application/vnd.pypi.simple.v1+html;
        sub_filter "https://files.pythonhosted.org/" "https://pypi.api.umn.internal/files/";
    }}
    location /files/ {{
        proxy_pass https://files.pythonhosted.org/;
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_name files.pythonhosted.org;
        proxy_set_header Host files.pythonhosted.org;
        proxy_cache umn_pypi;
        proxy_cache_lock on;
        proxy_cache_valid 200 365d;
        proxy_cache_valid 404 30s;
        proxy_cache_revalidate on;
        add_header Cache-Control "public, max-age=31536000, immutable";
    }}
    location / {{ return 404; }}
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name vgpu.umn.internal;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNVGPU:10m;
    ssl_session_timeout 10m;
    client_max_body_size 2m;
    location / {{
        proxy_pass http://127.0.0.1:8002;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
    }}
}}
server {{
    listen {admin_ip}:443 ssl;
    server_name signup.api.umn.internal;
    absolute_redirect off;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNSIGNUP:10m;
    ssl_session_timeout 10m;
    client_max_body_size 64m;
    location = / {{ return 302 /nexora/sign-up; }}
    location = /hub {{ return 302 /nexora/sign-up; }}
    location = /hub/ {{ return 302 /nexora/sign-up; }}
    location ^~ /hub/ {{ return 404; }}
    location ^~ /vgpu/api/ {{
        proxy_pass http://127.0.0.1:8002/vgpu/api/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
    }}
    # Keep browser sessions host-only on vgpu.umn.internal; the required signup.api
    # entry point redirects to the portal, while the machine enrollment API stays private here.
    location ^~ /vgpu/ {{
        return 302 https://vgpu.umn.internal$request_uri;
    }}
    location ^~ /nexora/ {{
        proxy_pass http://127.0.0.1:8002/nexora/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_read_timeout 30s;
        proxy_send_timeout 30s;
    }}
    location / {{
        proxy_pass https://{admin_ip}:8443;
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_name admin.umn.internal;
        proxy_ssl_trusted_certificate /etc/nginx/umn/root-ca.crt;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }}
}}
server {{
    listen {admin_ip}:443 ssl default_server;
    server_name admin.umn.internal api.umn.internal auth.api.umn.internal shop.umn.internal checkout.api.umn.internal cloud.umn.internal legacy.cloud.umn.internal share.cloud.umn.internal umn.internal;
    ssl_certificate /etc/nginx/umn/admin.crt;
    ssl_certificate_key /etc/nginx/umn/admin.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:UMNADMIN:10m;
    ssl_session_timeout 10m;
    # UMN Cloud permits 50 MiB objects; leave room for DAV/multipart framing.
    # Stream request bodies directly to Admin instead of buffering large uploads to disk.
    client_max_body_size 64m;
    client_body_timeout 300s;
    location = /nexora {{ return 308 /nexora/sign-up; }}
    location ^~ /nexora/ {{
        proxy_pass http://127.0.0.1:8000/hub/nexora/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
    }}
    location / {{
        proxy_pass https://{admin_ip}:8443;
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_name admin.umn.internal;
        proxy_ssl_trusted_certificate /etc/nginx/umn/root-ca.crt;
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
    }}
}}
"""
    # NEXORA Pages uses a generated map from wildcard hostnames to the
    # currently active user's isolated notebook container and published port.
    pages_map = Path("/tmp/umn-nexora-pages-map.conf")
    pages_map.write_text(
        '# Managed by UMN NEXORA. Do not edit by hand.\n'
        'map $host $umn_nexora_page_backend {\n    default "";\n}\n',
        encoding="utf-8",
    )
    run(["sudo", "install", "-m", "0644", str(pages_map), "/etc/nginx/conf.d/umn-nexora-pages-map.conf"])
    pages_map.unlink(missing_ok=True)
    pypi_cache = Path("/tmp/umn-nexora-pypi-cache.conf")
    pypi_cache.write_text(
        "proxy_cache_path /var/cache/nginx/umn-pypi levels=1:2 keys_zone=umn_pypi:20m "
        "max_size=2g inactive=7d use_temp_path=off;\n",
        encoding="utf-8",
    )
    run(["sudo", "install", "-d", "-m", "0755", "/var/cache/nginx/umn-pypi"])
    run(["sudo", "install", "-m", "0644", str(pypi_cache), "/etc/nginx/conf.d/umn-nexora-pypi-cache.conf"])
    pypi_cache.unlink(missing_ok=True)

    nginx_config = nginx_config.replace(
        "server {\n",
        "server {\n    default_type text/html;\n    if ($umn_critical_mode = \"maintenance\") { return 503 '<!doctype html><html><head><meta charset=utf-8><title>UMN service offline</title></head><body><main><h1>Service temporarily unavailable</h1><p>This UMN application is intentionally stopped or under maintenance.</p><p>Open <a href=https://admin.umn.internal/control-panel>DASHBIRD Critical Control</a> to inspect and restore it.</p></main></body></html>'; }\n    if ($umn_critical_mode = \"closed\") { return 444; }\n",
    )
    run(["sudo", "install", "-d", "-m", "0755", "/etc/nginx/umn"])
    control_state_path = Path(os.environ.get(
        "UMN_CRITICAL_CONTROL_STATE",
        str(Path(__file__).resolve().parents[1] / "database" / "critical-control-state.json"),
    ))
    control_state = json.loads(control_state_path.read_text(encoding="utf-8")) if control_state_path.is_file() else {}
    site_modes = control_state.get("site_modes") if isinstance(control_state.get("site_modes"), dict) else {}
    # Public site gates are operator intent, not a side effect of stopped
    # backend services. STOP ALL supplies the explicit 503/444/SKIP choice.
    all_site_hosts = {str(host) for host in site_modes if str(host) != "admin.umn.internal"}
    maintenance_map = Path("/tmp/umn-critical-control.map")
    maintenance_map.write_text(
        "".join(
            f'"{host}" "{site_modes.get(host) or "online"}";\n'
            for host in sorted(all_site_hosts)
        ),
        encoding="utf-8",
    )
    run(["sudo", "install", "-m", "0644", str(maintenance_map), "/etc/nginx/umn/critical-control.map"])
    maintenance_map.unlink(missing_ok=True)

    temporary_nginx = Path("/tmp/umn-bulwark-nginx.conf")
    temporary_nginx.write_text(nginx_config, encoding="utf-8")
    run(["sudo", "install", "-m", "0644", str(temporary_nginx), str(BULWARK_NGINX_SITE)])
    temporary_nginx.unlink(missing_ok=True)
    run(["sudo", "ln", "-sfn", str(BULWARK_NGINX_SITE), "/etc/nginx/sites-enabled/umn-bulwark.conf"])
    # Do not start Nginx yet: Stalwart currently owns 443. Move its HTTPS
    # listener to 9443 first, then Nginx takes 443 in start_bulwark_proxy().
    run(["sudo", "rm", "-f", "/etc/nginx/sites-enabled/default"])
    run(["sudo", "nginx", "-t"])

    # The Full container listens only on 127.0.0.1:3000. Nginx will expose it
    # on the standard HTTPS port 443 after Stalwart releases that port.
    run(["sudo", "docker", "rm", "-f", "umn-bulwark"], check=False)
    run([
        "sudo", "docker", "run", "--detach", "--name", "umn-bulwark",
        "--restart", "unless-stopped", "--network", "host",
        # Host networking shares sockets, not the host's custom /etc/hosts.
        # Keep the canonical hostname for TLS/SNI while resolving it to the
        # current Admin Tailscale IP inside the Bulwark container.
        "--add-host", "mail.umn.internal:" + admin_ip,
        "--env-file", str(BULWARK_ENV_FILE),
        "--volume", str(BULWARK_DATA_DIR) + ":/app/data",
        "--volume", "/etc/umn/umn-mail-ca.crt:/etc/umn/umn-mail-ca.crt:ro",
        BULWARK_FULL_IMAGE,
    ])
    print(
        f"[UMN Mail] Bulwark Full {BULWARK_FULL_VERSION} container deployed; "
        f"public HTTPS activation is pending the Stalwart listener move to {STALWART_HTTPS_PORT}.",
        flush=True,
    )


def verify_bulwark_full_local():
    """Verify the container directly before transferring public HTTPS port 443."""
    deadline = time.time() + 120
    last_status = "no HTTP response"
    while time.time() < deadline:
        try:
            response = requests.get("http://127.0.0.1:3000/api/ready", timeout=5)
            if response.status_code == 200:
                print("[UMN Mail] Bulwark Full local /api/ready verified before HTTPS port transfer.", flush=True)
                return
            last_status = f"HTTP {response.status_code}: {response.text[:300]}"
        except Exception as exc:
            last_status = f"{type(exc).__name__}: {exc}"
        time.sleep(3)
    logs = run(["sudo", "docker", "logs", "--tail", "60", "umn-bulwark"], check=False)
    raise RuntimeError("Bulwark Full local readiness failed: " + last_status + "\n" + (logs.stdout or "")[-5000:])


def install_bulwark_update_controller():
    """Install a guarded manual/automatic updater without touching Stalwart or mailbox data."""
    source = Path(__file__).resolve().parent / "umn-bulwark-update.py"
    if not source.is_file():
        raise RuntimeError("The UMN Bulwark update controller source is missing.")
    run(["sudo", "install", "-m", "0755", str(source), "/usr/local/sbin/umn-bulwark-update"])

    api_user = pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r"[a-z_][a-z0-9_-]*[$]?", api_user):
        raise RuntimeError("The Admin API service account name is not safe for a sudoers rule.")
    sudoers_source = Path("/tmp/umn-bulwark-update.sudoers")
    sudoers_source.write_text(
        f"{api_user} ALL=(root) NOPASSWD: /usr/local/sbin/umn-bulwark-update\n",
        encoding="utf-8",
    )
    os.chmod(sudoers_source, 0o440)
    run(["sudo", "install", "-m", "0440", str(sudoers_source), "/etc/sudoers.d/umn-bulwark-update"])
    sudoers_source.unlink(missing_ok=True)
    run(["sudo", "visudo", "-cf", "/etc/sudoers.d/umn-bulwark-update"])

    service = Path("/tmp/umn-bulwark-update.service")
    service.write_text(
        "[Unit]\nDescription=Stalwart-aware UMN Bulwark Full automatic updater\n"
        "After=docker.service network-online.target\nWants=network-online.target\n\n"
        "[Service]\nType=oneshot\nExecStart=/usr/local/sbin/umn-bulwark-update auto\n",
        encoding="utf-8",
    )
    timer = Path("/tmp/umn-bulwark-update.timer")
    timer.write_text(
        "[Unit]\nDescription=Check for compatible UMN Bulwark updates twice daily\n\n"
        "[Timer]\nOnBootSec=20min\nOnUnitActiveSec=12h\nRandomizedDelaySec=15min\n"
        "Persistent=true\nUnit=umn-bulwark-update.service\n\n"
        "[Install]\nWantedBy=timers.target\n",
        encoding="utf-8",
    )
    run(["sudo", "install", "-m", "0644", str(service), "/etc/systemd/system/umn-bulwark-update.service"])
    run(["sudo", "install", "-m", "0644", str(timer), "/etc/systemd/system/umn-bulwark-update.timer"])
    service.unlink(missing_ok=True)
    timer.unlink(missing_ok=True)
    run(["sudo", "systemctl", "daemon-reload"])
    run(["sudo", "systemctl", "enable", "--now", "umn-bulwark-update.timer"])
    probe = run(["sudo", "-n", "/usr/local/sbin/umn-bulwark-update", "check"], check=False)
    if probe.returncode == 0:
        state = json.loads(probe.stdout or "{}")
        print(
            "[UMN Mail] Bulwark update controller ready: "
            + str(state.get("message", "status checked"))
            + f" · installed={state.get('installed_version')} · compatible={state.get('latest_compatible_version')}.",
            flush=True,
        )
    else:
        print("[UMN Mail] Bulwark updater installed; initial catalog check failed closed: " + (probe.stdout or "")[-1000:], flush=True)


def move_stalwart_https_listener(password):
    """Move only Stalwart's implicit-TLS HTTP listener from 443 to 9443."""
    url = "http://127.0.0.1:8080/jmap/"
    query = jmap_method_result(
        jmap_call(url, password, "x:NetworkListener/query", {"filter": {}}, "umn-listener-query"),
        "x:NetworkListener/query",
    )
    ids = query.get("ids", [])
    if not isinstance(ids, list) or not ids:
        raise RuntimeError("Stalwart returned no NetworkListener IDs; refusing to guess which listener to move.")
    result = jmap_method_result(
        jmap_call(url, password, "x:NetworkListener/get", {"ids": ids}, "umn-listener-get"),
        "x:NetworkListener/get",
    )
    listeners = result.get("list", [])
    if not isinstance(listeners, list):
        raise RuntimeError("Stalwart returned an invalid NetworkListener list.")
    candidates_443 = []
    candidates_9443 = []
    occupied_9443 = []
    for item in listeners:
        if not isinstance(item, dict):
            continue
        bind = item.get("bind")
        if not isinstance(bind, dict):
            continue
        addresses = list(bind.keys())
        uses_9443 = any(str(address).rsplit(":", 1)[-1] == str(STALWART_HTTPS_PORT)
                        for address in addresses)
        uses_443 = any(str(address).rsplit(":", 1)[-1] == "443" for address in addresses)
        if uses_9443:
            occupied_9443.append(item)
        if item.get("protocol") == "http" and uses_443:
            candidates_443.append(item)
        if item.get("protocol") == "http" and uses_9443:
            candidates_9443.append(item)

    # The migration must be safe to run on every later workflow restart.
    # Once the single HTTPS listener is already on 9443, leave it untouched.
    if not candidates_443 and len(candidates_9443) == 1 and len(occupied_9443) == 1:
        moved = candidates_9443[0]
        if moved.get("implicitTls") is not True:
            raise RuntimeError("The existing Stalwart listener on 9443 is not confirmed as implicit TLS.")
        # Recover an interrupted first migration: the database may already
        # say 9443 while the daemon still has its previous listener in memory.
        try:
            jmap_call(STALWART_JMAP_URL + "/jmap/", password, "Core/echo",
                      {"health": "umn-mail-public-https"}, "verify-existing-public-https",
                      verify=str(MAIL_CA_CERT))
        except Exception:
            print("[UMN Mail] Stalwart listener is configured for 9443 but not responding there; "
                  "restarting safely after releasing the previous Nginx listener.", flush=True)
            run(["sudo", "systemctl", "stop", "nginx"], check=False)
            run(["sudo", "systemctl", "restart", "stalwart"])
            wait_http("http://127.0.0.1:8080/admin", timeout=90)
        else:
            print("[UMN Mail] Stalwart HTTPS listener is already correctly active on 9443.",
                  flush=True)
        return
    if occupied_9443:
        raise RuntimeError(
            f"Stalwart port {STALWART_HTTPS_PORT} is already occupied by "
            f"{[item.get('name') or item.get('id') for item in occupied_9443]}; "
            "refusing an ambiguous listener migration."
        )
    if len(candidates_443) != 1:
        raise RuntimeError(
            f"Expected exactly one Stalwart HTTP listener on port 443, found {len(candidates_443)}; "
            "refusing to change an ambiguous listener configuration."
        )
    listener = candidates_443[0]
    if listener.get("implicitTls") is not True:
        raise RuntimeError("The Stalwart HTTP listener on port 443 is not confirmed as implicit TLS; refusing to move it.")
    listener_id = listener.get("id")
    old_bind = listener.get("bind")
    if not listener_id or not isinstance(old_bind, dict):
        raise RuntimeError("The Stalwart HTTPS listener is missing its ID or bind map.")
    new_bind = {}
    changed = 0
    for address, enabled in old_bind.items():
        address = str(address)
        if address.rsplit(":", 1)[-1] == "443":
            address = address.rsplit(":", 1)[0] + ":" + str(STALWART_HTTPS_PORT)
            changed += 1
        new_bind[address] = enabled
    if not changed:
        raise RuntimeError("No port-443 bind address could be safely transformed.")
    update = jmap_method_result(
        jmap_call(url, password, "x:NetworkListener/set",
                  {"update": {listener_id: {"bind": new_bind}}},
                  "umn-move-stalwart-https"),
        "x:NetworkListener/set",
    )
    if listener_id in (update.get("notUpdated") or {}):
        detail = json.dumps(update["notUpdated"][listener_id], sort_keys=True)[:800]
        raise RuntimeError("Stalwart refused the HTTPS listener move: " + detail)
    if listener_id not in (update.get("updated") or {}):
        raise RuntimeError("Stalwart did not confirm the HTTPS listener move to port 9443.")
    print(
        f"[UMN Mail] Stalwart HTTPS listener updated from 443 to {STALWART_HTTPS_PORT}; "
        "IMAPS/POP3S/SMTPS listeners are unchanged.",
        flush=True,
    )
    # Nginx currently owns 9443 from the previous deployment. Release it
    # before restarting Stalwart on that port.
    run(["sudo", "systemctl", "stop", "nginx"], check=False)
    run(["sudo", "systemctl", "restart", "stalwart"])
    wait_http("http://127.0.0.1:8080/admin", timeout=90)


def start_bulwark_proxy():
    """Start Nginx on 443 only after Stalwart has moved to 9443."""
    run(["sudo", "nginx", "-t"])
    run(["sudo", "systemctl", "enable", "nginx"])
    nginx_start = run(["sudo", "systemctl", "start", "nginx"], check=False)
    if nginx_start.returncode:
        status = run(["sudo", "systemctl", "status", "--no-pager", "-l", "nginx"], check=False)
        journal = run(["sudo", "journalctl", "-u", "nginx", "--no-pager", "-n", "60"], check=False)
        sockets = run(["sudo", "ss", "-ltnp"], check=False)
        diagnostic = "\n".join(filter(None, [
            (nginx_start.stderr or nginx_start.stdout or "").strip(),
            (status.stdout or status.stderr or "").strip(),
            (journal.stdout or journal.stderr or "").strip(),
            "--- Listening TCP sockets ---\n" + (sockets.stdout or sockets.stderr or "").strip(),
        ]))
        raise RuntimeError("Nginx failed to start on the Bulwark primary HTTPS port 443:\n" + diagnostic[-12000:])
    run(["sudo", "systemctl", "reload", "nginx"])
    print("[UMN Mail] Bulwark Full is now the primary HTTPS site on mail.umn.internal:443.", flush=True)


def verify_admin_https_routes(admin_ip):
    """Verify Admin/API/auth/share/signup SNI routes independently of Mail."""
    root_ca = Path("runtime/umn-root-ca.crt")
    if not root_ca.is_file():
        raise RuntimeError("The Admin Root CA is missing; cannot verify shared HTTPS ingress.")
    context = ssl.create_default_context(cafile=str(root_ca))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    checks = [
        ("admin.umn.internal", "/health", {200}),
        ("api.umn.internal", "/health", {200}),
        ("vgpu.umn.internal", "/", {200}),
        ("auth.api.umn.internal", "/health", {200}),
        # A deliberately invalid token must reach UMN Cloud's public-share
        # handler and return its normal 404, not an ingress/default-vhost error.
        ("share.cloud.umn.internal", "/share/health-check/invalid-token", {404}),
        ("signup.api.umn.internal", "/cloud/sign-up", {200}),
        # Wildcard Pages SNI must validate even before any page is deployed.
        ("nexora-smoke.pages.umn.internal", "/", {404}),
    ]
    for hostname, path, accepted in checks:
        raw = socket.create_connection((admin_ip, 443), timeout=10)
        with context.wrap_socket(raw, server_hostname=hostname) as tls:
            request_text = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {hostname}\r\n"
                "Connection: close\r\n\r\n"
            )
            tls.sendall(request_text.encode("ascii"))
            response = tls.makefile("rb").read()
        status_line = response.split(b"\r\n", 1)[0].decode("ascii", "replace")
        try:
            status = int(status_line.split()[1])
        except Exception as exc:
            raise RuntimeError(f"Shared HTTPS ingress returned an invalid response for {hostname}: {status_line}") from exc
        if status not in accepted:
            raise RuntimeError(
                f"Shared HTTPS ingress routed {hostname} incorrectly: {status_line}; "
                "expected the Admin/API/Cloud application behind port 8443."
            )
    print("[UMN Ingress] Admin, API, auth, public-share, signup and wildcard NEXORA Pages SNI routes verified on port 443.", flush=True)


def verify_cloud_https_routes(admin_ip):
    """Verify Cloud routes independently; failures must never stop Stalwart."""
    root_ca = Path("runtime/umn-root-ca.crt")
    if not root_ca.is_file():
        raise RuntimeError("The Admin Root CA is missing; cannot verify Cloud HTTPS ingress.")
    context = ssl.create_default_context(cafile=str(root_ca))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    for hostname, path in (("cloud.umn.internal", "/status.php"), ("legacy.cloud.umn.internal", "/cloud/")):
        raw = socket.create_connection((admin_ip, 443), timeout=10)
        with context.wrap_socket(raw, server_hostname=hostname) as tls:
            request_text = f"GET {path} HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n"
            tls.sendall(request_text.encode("ascii"))
            response = tls.makefile("rb").read()
        status_line = response.split(b"\r\n", 1)[0].decode("ascii", "replace")
        try:
            status = int(status_line.split()[1])
        except Exception as exc:
            raise RuntimeError(f"Cloud HTTPS ingress returned an invalid response for {hostname}: {status_line}") from exc
        if status != 200:
            raise RuntimeError(f"Cloud HTTPS ingress for {hostname} returned {status_line}; expected HTTP 200 from the Cloud application.")
    print("[UMN Cloud] Cloud and legacy WebDAV HTTPS routes verified independently of Mail.", flush=True)


def _mail_public_site_mode():
    """Return the operator-selected public mode for Mail, defaulting to online."""
    state_path = Path(os.environ.get(
        "UMN_CRITICAL_CONTROL_STATE",
        str(Path(__file__).resolve().parents[1] / "database" / "critical-control-state.json"),
    ))
    if not state_path.is_file():
        return "online"
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError("Could not read the persisted DASHBIRD site-mode state for Mail HTTPS verification.") from exc
    site_modes = state.get("site_modes") if isinstance(state, dict) else {}
    mode = str((site_modes or {}).get("mail.umn.internal") or "online").strip().lower()
    if mode not in {"online", "maintenance", "closed"}:
        raise RuntimeError("DASHBIRD contains an unsupported public mode for mail.umn.internal: " + mode)
    if mode != "online":
        map_path = Path("/etc/nginx/umn/critical-control.map")
        expected = f'"mail.umn.internal" "{mode}";'
        try:
            map_text = map_path.read_text(encoding="utf-8")
        except Exception as exc:
            raise RuntimeError("The Mail public site gate is selected but the Nginx site-mode map is unavailable.") from exc
        if expected not in map_text:
            raise RuntimeError("The Mail public site gate does not match the persisted DASHBIRD mode: " + mode)
    return mode


def verify_bulwark_full(admin_ip):
    """Verify Bulwark's backend and the operator-selected public HTTPS mode."""
    context = ssl.create_default_context(cafile=str(MAIL_CA_CERT))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    public_mode = _mail_public_site_mode()
    last_status = "no HTTP response"
    deadline = time.time() + 120
    while time.time() < deadline:
        try:
            raw = socket.create_connection((admin_ip, BULWARK_HTTPS_PORT), timeout=8)
            with context.wrap_socket(raw, server_hostname="mail.umn.internal") as tls:
                tls.sendall(
                    b"GET /api/ready HTTP/1.1\r\n"
                    b"Host: mail.umn.internal\r\n"
                    b"Connection: close\r\n\r\n"
                )
                response = tls.makefile("rb").read()
                status_line = response.split(b"\r\n", 1)[0].decode("ascii", "replace")
                if public_mode == "online" and " 200 " in status_line:
                    print(
                        f"[UMN Mail] Bulwark Full trusted HTTPS and /api/ready verified on "
                        f"mail.umn.internal:{BULWARK_HTTPS_PORT}.",
                        flush=True,
                    )
                    return
                if public_mode == "maintenance" and " 503 " in status_line and b"Service temporarily unavailable" in response:
                    print(
                        "[UMN Mail] Bulwark Full backend is healthy; public HTTPS correctly remains gated with HTTP 503 by DASHBIRD.",
                        flush=True,
                    )
                    return
                if public_mode == "closed" and response == b"":
                    print(
                        "[UMN Mail] Bulwark Full backend is healthy; public HTTPS correctly remains closed with Nginx 444 by DASHBIRD.",
                        flush=True,
                    )
                    return
                last_status = status_line + " " + response[-500:].decode("utf-8", "replace")
        except Exception as exc:
            last_status = f"{type(exc).__name__}: {exc}"
        time.sleep(3)
    logs = run(["sudo", "docker", "logs", "--tail", "60", "umn-bulwark"], check=False)
    detail = (logs.stdout or "") + (logs.stderr or "")
    raise RuntimeError(
        f"Bulwark Full did not match the trusted HTTPS policy ({public_mode}) on port {BULWARK_HTTPS_PORT}: "
        + last_status + "\nContainer log:\n" + detail[-5000:]
    )

def park_bulwark_lite(password):
    """Make Full's origin usable first, then disable Lite without deleting its data."""
    # The recovery/admin listener on 8080 is not the production JMAP path.
    # Bulwark Full and Admin both use the certificate-validated 9443 listener.
    url = STALWART_JMAP_URL + "/jmap/"
    primary_webmail = BULWARK_PRIMARY_URL + "/"

    # CORS and the primary-root redirect are the critical Full login path.
    # Apply and reload these before touching the dormant Lite application so
    # a failure while querying the old app cannot leave Full unusable.
    http = jmap_method_result(
        jmap_call(url, password, "x:Http/set",
                  {"update": {"singleton": {
                      "redirectRoot": primary_webmail,
                      "usePermissiveCors": True,
                  }}},
                  "umn-set-bulwark-primary-and-cors"),
        "x:Http/set",
    )
    not_updated = http.get("notUpdated") or {}
    if not isinstance(not_updated, dict):
        raise RuntimeError("Stalwart returned an invalid notUpdated map for the HTTP singleton.")
    if "singleton" in not_updated:
        detail = json.dumps(not_updated["singleton"], sort_keys=True, default=str)[:800]
        raise RuntimeError("Stalwart refused the Bulwark root redirect/CORS settings: " + detail)

    # Stalwart may acknowledge a singleton update with a null value in
    # "updated". Never treat that patch response as the full object. Read the
    # singleton back explicitly and verify the persisted settings instead.
    http_readback = jmap_method_result(
        jmap_call(url, password, "x:Http/get", {"ids": ["singleton"]},
                  "umn-verify-bulwark-http-settings"),
        "x:Http/get",
    )
    http_items = http_readback.get("list")
    if (not isinstance(http_items, list) or not http_items
            or not isinstance(http_items[0], dict)):
        raise RuntimeError(
            "Stalwart x:Http/get did not return the HTTP singleton as an object; "
            "CORS/root settings could not be verified."
        )
    settings = http_items[0]
    if settings.get("redirectRoot") != primary_webmail:
        raise RuntimeError(
            "Stalwart did not persist the Bulwark Full root redirect; Lite files remain untouched."
        )
    if settings.get("usePermissiveCors") is not True:
        raise RuntimeError(
            "Stalwart did not persist permissive CORS for Bulwark's separate HTTPS port; "
            "Lite files remain untouched."
        )

    reload_result = jmap_method_result(
        jmap_call(url, password, "x:Action/set",
                  {"create": {"umn-http-reload-full": {"@type": "ReloadSettings"}}},
                  "umn-http-reload-full"),
        "x:Action/set",
    )
    if not (reload_result.get("created") or {}).get("umn-http-reload-full"):
        raise RuntimeError("Stalwart did not confirm the Bulwark Full CORS/root settings reload.")
    print("[UMN Mail] Bulwark Full CORS and primary-root redirect are active.", flush=True)

    # Lite is only parked after Full's login path has been configured.
    query = jmap_method_result(
        jmap_call(url, password, "x:Application/query", {"filter": {}}, "umn-lite-query"),
        "x:Application/query",
    )
    ids = query.get("ids", [])
    if not isinstance(ids, list):
        raise RuntimeError("Stalwart returned an invalid application ID list while parking Bulwark Lite.")
    apps = []
    if ids:
        app_result = jmap_method_result(
            jmap_call(url, password, "x:Application/get", {"ids": ids}, "umn-lite-get"),
            "x:Application/get",
        )
        apps = app_result.get("list", [])
        if not isinstance(apps, list):
            raise RuntimeError("Stalwart returned an invalid application list while parking Bulwark Lite.")
    old = [
        str(item.get("id")) for item in apps
        if isinstance(item, dict)
        and item.get("description") == "UMN Bulwark Webmail"
        and item.get("id")
    ]
    if old:
        result = jmap_method_result(
            jmap_call(url, password, "x:Application/set",
                      {"update": {app_id: {"enable": False} for app_id in old}},
                      "umn-park-lite"),
            "x:Application/set",
        )
        failed = result.get("notUpdated") or {}
        if any(app_id in failed for app_id in old):
            raise RuntimeError("Stalwart refused to park the old Bulwark Lite app; its files remain untouched.")
    print(
        "[UMN Mail] Bulwark Lite is parked: its application and files remain as a dormant fallback; "
        "the primary root route belongs to Bulwark Full.",
        flush=True,
    )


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
        # Do not create config.json before first start. Stalwart detects the
        # missing file and enters bootstrap mode; x:Bootstrap/set is rejected
        # once a config file already exists.
        print("[UMN Mail] Starting Stalwart without config.json so it enters bootstrap mode.", flush=True)
    ensure_database_password(database_password)
    # The service account must traverse /etc/stalwart in every mode.
    run(["sudo", "-u", "stalwart", "test", "-x", str(CONFIG_PATH.parent)])
    # config.json is intentionally absent during first-run bootstrap. Check
    # readability only when restoring or reusing an existing configuration.
    if not first_run:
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
    install_bulwark_full(admin_ip)
    verify_bulwark_full_local()
    install_bulwark_update_controller()
    move_stalwart_https_listener(password)
    verify_tls_identity(admin_ip, ports=(STALWART_HTTPS_PORT, 993, 995, 465))
    jmap_call(STALWART_JMAP_URL + "/jmap/", password, "Core/echo",
              {"health": "umn-mail-public-https"}, "verify-public-https",
              verify=str(MAIL_CA_CERT))
    start_bulwark_proxy()
    verify_bulwark_full(admin_ip)
    # Shared Admin/Cloud routes have independent health checks and cannot block Mail.
    park_bulwark_lite(password)
    print("[UMN Mail] Stalwart is online; IMAPS, POP3S and SMTPS present hostname-valid private certificates; authenticated JMAP is responding.", flush=True)
    print("[UMN Mail] Incoming/outgoing public SMTP port 25 is blocked; client access is Tailscale-only.", flush=True)



def verify_tls_identity(admin_ip, ports=(STALWART_HTTPS_PORT, 993, 995, 465)):
    if not MAIL_CA_CERT.is_file():
        raise RuntimeError("The active UMN Mail trust certificate is missing; refusing an unverified TLS check.")
    context = ssl.create_default_context(cafile=str(MAIL_CA_CERT))
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    for port in ports:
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
    wait_http("http://127.0.0.1:8080/admin", timeout=90)
    run(["sudo", "systemctl", "reload", "nginx"])
    jmap_call("http://127.0.0.1:8080/jmap/", password, "Core/echo",
              {"health": "umn-mail-certificate-renewal"}, "verify-renew")
    verify_tls_identity(admin_ip)
    verify_bulwark_full(admin_ip)
    print("[UMN Mail] Certificate renewal verified: authenticated JMAP plus hostname-valid IMAPS/SMTPS TLS.", flush=True)


def health():
    if run(["sudo", "systemctl", "is-active", "--quiet", "stalwart"], check=False).returncode:
        raise RuntimeError("Stalwart systemd service is not active.")
    admin_ip = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "").strip()
    if not admin_ip:
        raise RuntimeError("Admin Tailscale IP is missing from mail health check.")
    verify_tls_identity(admin_ip)
    verify_bulwark_full(admin_ip)
    # The recovery listener on 8080 is not a production dependency. Verify
    # authenticated JMAP through Stalwart's stable, certificate-validated
    # HTTPS listener instead.
    password = os.environ.get("STALWART_ADMIN_PASSWORD", "").strip()
    jmap_call(STALWART_JMAP_URL + "/jmap/", password, "Core/echo",
              {"health": "umn-mail-health"}, "verify-health",
              verify=str(MAIL_CA_CERT))
    # Scope Mail health to Stalwart + Bulwark only. Shared ingress failures
    # are diagnosed separately and must never stop a healthy mail service.
    print("[UMN Mail] Health check passed: Bulwark HTTPS/API, authenticated Stalwart JMAP and private mail TLS listeners.")


def stop():
    run(["sudo", "docker", "stop", "umn-bulwark"], check=False)
    run(["sudo", "systemctl", "stop", "nginx"], check=False)
    run(["sudo", "systemctl", "stop", "stalwart"], check=False)
    print("[UMN Mail] Bulwark Full, Nginx and Stalwart stopped before PostgreSQL shutdown.", flush=True)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"configure", "renew-certificate", "health", "ingress-health", "stop"}:
        raise SystemExit("Usage: umn-mail-service.py configure|renew-certificate|health|ingress-health|stop")
    def ingress_health():
        admin_ip = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "").strip()
        if not admin_ip:
            raise RuntimeError("Admin Tailscale IP is missing from ingress health check.")
        verify_admin_https_routes(admin_ip)
        verify_cloud_https_routes(admin_ip)
    try:
        {"configure": configure, "renew-certificate": renew_certificate,
         "health": health, "ingress-health": ingress_health, "stop": stop}[sys.argv[1]]()
    except Exception as exc:
        print("[UMN Mail] ERROR: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
