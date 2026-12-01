#!/usr/bin/env python3
"""Install and bootstrap the private UMN Stalwart mail service.

The service is deliberately private: SMTP port 25 is blocked in both
directions, while IMAPS and SMTPS are reachable only over tailscale0.
"""
import json
import shutil
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import requests

CONFIG_BACKUP = Path(os.environ.get("STALWART_CONFIG_PATH", "runtime/stalwart-config.json"))
CONFIG_PATH = Path("/etc/stalwart/config.json")
MAIL_CA_KEY = Path("runtime/umn-mail-ca.key")
MAIL_CA_CERT = Path("runtime/umn-mail-ca.crt")
SERVER_KEY = Path("runtime/umn-mail-server.key")
SERVER_CERT = Path("runtime/umn-mail-server.crt")
ENV_PATH = Path("/etc/stalwart/stalwart.env")
PORTS = "465,993,443,8080,995,4190,8181,8182"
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


def create_private_certificate():
    MAIL_CA_KEY.parent.mkdir(parents=True, exist_ok=True)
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
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for port in (993, 465):
        raw = socket.create_connection((admin_ip, port), timeout=8)
        with context.wrap_socket(raw, server_hostname="mail.umn.internal") as tls:
            if tls.version() is None:
                raise RuntimeError(f"UMN Mail TLS negotiation failed on port {port}.")
            cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
            names = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            if "mail.umn.internal" not in names.get_values_for_type(x509.DNSName):
                raise RuntimeError(f"UMN Mail certificate does not cover mail.umn.internal on port {port}.")
    print("[UMN Mail] Stalwart is online, authenticated JMAP is responding, and IMAPS/SMTPS present a hostname-valid private certificate.", flush=True)
    print("[UMN Mail] Incoming/outgoing public SMTP port 25 is blocked; client access is Tailscale-only.", flush=True)


def health():
    if run(["sudo", "systemctl", "is-active", "--quiet", "stalwart"], check=False).returncode:
        raise RuntimeError("Stalwart systemd service is not active.")
    admin_ip = os.environ.get("UMN_ADMIN_TAILSCALE_IP", "").strip()
    if not admin_ip:
        raise RuntimeError("Admin Tailscale IP is missing from mail health check.")
    for port in (993, 465):
        with socket.create_connection((admin_ip, port), timeout=5):
            pass
    response = requests.get("http://127.0.0.1:8080/admin", timeout=5)
    if response.status_code >= 500:
        raise RuntimeError(f"Stalwart local management listener returned HTTP {response.status_code}.")
    print("[UMN Mail] Health check passed: service active, private IMAPS/SMTPS listeners reachable.")


def stop():
    run(["sudo", "systemctl", "stop", "stalwart"], check=False)
    print("[UMN Mail] Stalwart stopped before PostgreSQL shutdown.", flush=True)


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"configure", "health", "stop"}:
        raise SystemExit("Usage: umn-mail-service.py configure|health|stop")
    try:
        {"configure": configure, "health": health, "stop": stop}[sys.argv[1]]()
    except Exception as exc:
        print("[UMN Mail] ERROR: " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
