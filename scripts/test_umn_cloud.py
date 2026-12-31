#!/usr/bin/env python3
"""Offline security and lifecycle tests for the UMN Cloud beta.

Verifies that Nextcloud and UMN Cloud use one shared UMN accounts database.

This suite is intentionally network-free; live Vault sync is verified by Admin startup.
The same suite is run again whenever the Cloud account security model changes.
"""
import io
import json
import base64
import os
import re
import importlib.util
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from flask import Flask

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import umn_cloud


class UmnCloudTests(unittest.TestCase):
    def test_nextcloud_shared_identity_backend_uses_case_insensitive_active_status(self):
        backend = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "UserBackend.php").read_text(encoding="utf-8")
        self.assertIn("lower(trim(status)) = 'active'", backend)
        self.assertNotIn("AND status = 'active'", backend)
        self.assertNotIn("WHERE status = 'active'", backend)
        vault_restore = (Path(__file__).resolve().parents[1] / "scripts" / "umn-admin-vault-restore.py").read_text(encoding="utf-8")
        self.assertIn("if count < 1:", vault_restore)
        self.assertIn("active verified accounts", vault_restore)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="umn-cloud-test-")
        root = Path(self.temp.name)
        self.mail = []
        self.patches = [
            patch.object(umn_cloud, "DB_PATH", root / "database" / "umn-cloud.sqlite3"),
            patch.object(umn_cloud, "DATA_ROOT", root / "data"),
            patch.object(umn_cloud, "CLOUD_HOST", "cloud.test"),
            patch.object(umn_cloud, "SIGNUP_HOST", "signup.test"),
            patch.object(umn_cloud, "CLOUD_BASE", "https://cloud.test"),
            patch.object(umn_cloud, "SIGNUP_BASE", "https://signup.test"),
            patch.object(umn_cloud, "_queue_vault_sync", lambda: True),
            patch.dict(os.environ, {"UMN_GH_APP_PRIVATE_KEY": "test-cloud-encryption-key"}),
        ]
        for item in self.patches:
            item.start()
        self.app = Flask(__name__)
        self.app.secret_key = "test-session-secret"
        self.app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        self.app.config["UMN_DASHBOARD_AUTH_CHECK"] = lambda: True
        self.app.config["UMN_DASHBOARD_CSRF_CHECK"] = lambda: True
        umn_cloud.register_cloud_routes(self.app, self.mailer)
        self.signup_client = self.app.test_client()
        self.cloud_client = self.app.test_client()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def mailer(self, recipient, subject, plain, html):
        if getattr(self, "mail_failure", False):
            raise RuntimeError("Simulated Stalwart SMTP rejection")
        self.mail.append((recipient, subject, plain, html))
        return True

    @staticmethod
    def hidden_value(body, name):
        match = re.search(r'name="' + re.escape(name) + r'" value="([^"]*)"', body)
        if not match:
            raise AssertionError("Missing hidden field: " + name)
        return match.group(1)

    def create_account(self):
        page = self.signup_client.get("/cloud/sign-up", base_url="https://signup.test")
        self.assertEqual(page.status_code, 200)
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = self.signup_client.post(
            "/cloud/sign-up", base_url="https://signup.test",
            data={"csrf": csrf, "username": "clouduser", "email": "clouduser@mail.umn.internal",
                  "password": "Correct-Horse-Battery-1!", "password_confirm": "Correct-Horse-Battery-1!"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self.mail), 1)
        body = response.get_data(as_text=True)
        pending_id = self.hidden_value(body, "pending_id")
        csrf = self.hidden_value(body, "csrf")
        code_match = re.search(r"(?<!\d)(\d{6})(?!\d)", self.mail[0][2])
        self.assertIsNotNone(code_match)
        verified = self.signup_client.post(
            "/cloud/verify", base_url="https://signup.test",
            data={"csrf": csrf, "pending_id": pending_id, "code": code_match.group(1)},
        )
        self.assertEqual(verified.status_code, 200)
        self.assertIn("Acord UMN Cloud", verified.get_data(as_text=True))
        csrf = self.hidden_value(verified.get_data(as_text=True), "csrf")
        completed = self.signup_client.post(
            "/cloud/complete", base_url="https://signup.test",
            data={"csrf": csrf, "pending_id": pending_id, "agree": "yes"},
        )
        self.assertEqual(completed.status_code, 303)
        handoff_url = completed.headers["Location"]
        self.assertIn("/cloud/auth/complete?token=", handoff_url)
        handoff = self.cloud_client.get(handoff_url)
        self.assertEqual(handoff.status_code, 303)
        home = self.cloud_client.get("/cloud/", base_url="https://cloud.test")
        self.assertEqual(home.status_code, 200)
        self.assertIn("My Cloud", home.get_data(as_text=True))
        return self.cloud_client

    def test_signup_requires_verified_email_and_terms_then_creates_session(self):
        client = self.create_account()
        with umn_cloud.db() as conn:
            row = conn.execute("SELECT username,email,terms_version,email_verified_at FROM accounts").fetchone()
        self.assertEqual(row["username"], "clouduser")
        self.assertEqual(row["email"], "clouduser@mail.umn.internal")
        self.assertEqual(row["terms_version"], umn_cloud.TERMS_VERSION)
        self.assertTrue(row["email_verified_at"])
        self.assertEqual(client.get("/cloud/api/list", base_url="https://cloud.test").status_code, 200)

    def test_password_recovery_checks_account_and_sends_real_um_n_mail(self):
        self.create_account()
        client = self.app.test_client()
        page = client.get("/cloud/password/forgot", base_url="https://cloud.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        missing = client.post(
            "/cloud/password/forgot", base_url="https://cloud.test",
            data={"csrf": csrf, "identity": "does-not-exist"},
        )
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Cont UMN inexistent", missing.get_data(as_text=True))
        self.assertEqual(len(self.mail), 1)

        page = client.get("/cloud/password/forgot", base_url="https://cloud.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        accepted = client.post(
            "/cloud/password/forgot", base_url="https://cloud.test",
            data={"csrf": csrf, "identity": "clouduser"},
        )
        self.assertEqual(accepted.status_code, 200)
        self.assertIn("Email acceptat de UMN Mail", accepted.get_data(as_text=True))
        self.assertEqual(self.mail[-1][0], "clouduser@mail.umn.internal")
        self.assertIn("resetarea parolei", self.mail[-1][1].lower())
        token_match = re.search(r"/cloud/password/reset\?token=([A-Za-z0-9_-]+)", self.mail[-1][2])
        self.assertIsNotNone(token_match)
        token = token_match.group(1)

        reset_page = client.get(
            "/cloud/password/reset?token=" + token,
            base_url="https://cloud.test",
        )
        self.assertEqual(reset_page.status_code, 200)
        csrf = self.hidden_value(reset_page.get_data(as_text=True), "csrf")
        changed = client.post(
            "/cloud/password/reset", base_url="https://cloud.test",
            data={"csrf": csrf, "token": token,
                  "password": "New-UMN-Cloud-Password-2026!",
                  "password_confirm": "New-UMN-Cloud-Password-2026!"},
        )
        self.assertEqual(changed.status_code, 200)
        self.assertIn("parola a fost schimbată", changed.get_data(as_text=True).lower())
        with umn_cloud.db() as conn:
            account = conn.execute(
                "SELECT password_salt,password_hash,session_version FROM accounts WHERE username='clouduser'"
            ).fetchone()
        self.assertEqual(
            bytes(account["password_hash"]),
            umn_cloud._hash_password("New-UMN-Cloud-Password-2026!", bytes(account["password_salt"])),
        )
        expired = client.get(
            "/cloud/password/reset?token=" + token,
            base_url="https://cloud.test",
        )
        self.assertEqual(expired.status_code, 410)

    def test_password_recovery_never_claims_success_when_smtp_rejects(self):
        self.create_account()
        self.mail_failure = True
        client = self.app.test_client()
        page = client.get("/cloud/password/forgot", base_url="https://cloud.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = client.post(
            "/cloud/password/forgot", base_url="https://cloud.test",
            data={"csrf": csrf, "identity": "clouduser"},
        )
        self.assertEqual(response.status_code, 502)
        self.assertIn("Emailul nu a fost trimis", response.get_data(as_text=True))
        with umn_cloud.db() as conn:
            count = conn.execute("SELECT COUNT(*) FROM password_reset_tokens").fetchone()[0]
        self.assertEqual(count, 0)

    def test_signin_sets_the_persistent_cloud_session_cookie(self):
        self.create_account()
        client = self.app.test_client()
        page = client.get("/cloud/sign-in", base_url="https://cloud.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = client.post(
            "/cloud/sign-in", base_url="https://cloud.test",
            data={"csrf": csrf, "identity": "clouduser",
                  "password": "Correct-Horse-Battery-1!"},
        )
        self.assertEqual(response.status_code, 303)
        self.assertIn("umn_cloud_session=", response.headers.get("Set-Cookie", ""))
        home = client.get("/cloud/", base_url="https://cloud.test")
        self.assertIn("My Cloud", home.get_data(as_text=True))

    def test_plan_quotas_follow_verified_bank_subscriptions(self):
        bank = Path(self.temp.name) / "bank.sqlite3"
        connection = __import__("sqlite3").connect(bank)
        connection.execute("CREATE TABLE subscriptions(owner TEXT,plan TEXT,status TEXT,period_end INTEGER,created_at INTEGER)")
        connection.executemany(
            "INSERT INTO subscriptions VALUES(?,?,?,?,?)",
            [("PREMIUMUSER", "annual", "active", umn_cloud.now()+86400, umn_cloud.now()),
             ("MAXUSER", "max_annual", "active", umn_cloud.now()+86400, umn_cloud.now()),
             ("clouduser@mail.umn.internal", "max_annual", "active", umn_cloud.now()+86400, umn_cloud.now())],
        )
        connection.commit()
        connection.close()
        with patch.object(umn_cloud, "BANK_DB_PATH", bank):
            self.assertEqual(umn_cloud._account_entitlement("premiumuser", "premiumuser@mail.umn.internal")[1:],
                             ("premium", 500 * 1024 * 1024))
            self.assertEqual(umn_cloud._account_entitlement("maxuser", "maxuser@mail.umn.internal")[1:],
                             ("max", 1024 * 1024 * 1024))
            self.assertEqual(umn_cloud._account_entitlement("clouduser", "clouduser@mail.umn.internal")[1:],
                             ("max", 1024 * 1024 * 1024))
            self.assertEqual(umn_cloud._account_entitlement("freeuser", "freeuser@mail.umn.internal")[1:],
                             ("free", 100 * 1024 * 1024))

    def test_signup_applies_active_subscription_quota_automatically(self):
        bank = Path(self.temp.name) / "bank.sqlite3"
        connection = __import__("sqlite3").connect(bank)
        connection.execute("CREATE TABLE subscriptions(owner TEXT,plan TEXT,status TEXT,period_end INTEGER,created_at INTEGER)")
        connection.execute("INSERT INTO subscriptions VALUES(?,?,?,?,?)",
                           ("clouduser", "annual", "ACTIVE", umn_cloud.now()+86400, umn_cloud.now()))
        connection.commit()
        connection.close()
        with patch.object(umn_cloud, "BANK_DB_PATH", bank):
            self.create_account()
        with umn_cloud.db() as conn:
            account = conn.execute("SELECT plan,billing_owner,quota_bytes FROM accounts WHERE username='clouduser'").fetchone()
        self.assertEqual(account["plan"], "premium")
        self.assertEqual(account["billing_owner"], "clouduser")
        self.assertEqual(account["quota_bytes"], 500 * 1024 * 1024)

    def test_dashboard_can_map_bank_owner_to_plan_and_extend_manual_quota(self):
        self.create_account()
        bank = Path(self.temp.name) / "bank.sqlite3"
        connection = __import__("sqlite3").connect(bank)
        connection.execute("CREATE TABLE subscriptions(owner TEXT,plan TEXT,status TEXT,period_end INTEGER,created_at INTEGER)")
        connection.execute("INSERT INTO subscriptions VALUES(?,?,?,?,?)",
                           ("Iustin-dev2014", "max_annual", "ACTIVE", umn_cloud.now()+86400, umn_cloud.now()))
        connection.commit()
        connection.close()
        with patch.object(umn_cloud, "BANK_DB_PATH", bank):
            admin = self.app.test_client()
            with umn_cloud.db() as conn:
                user_id = conn.execute("SELECT user_id FROM accounts WHERE username='clouduser'").fetchone()["user_id"]
            mapped = admin.post(
                "/api/dashboard/cloud/plan", base_url="https://admin.umn.internal",
                headers={"X-CSRF-Token": "test-csrf"},
                json={"user_id": user_id, "billing_owner": "Iustin-dev2014"},
            )
            self.assertEqual(mapped.status_code, 200)
            self.assertEqual(mapped.get_json()["plan"], "max")
            self.assertEqual(mapped.get_json()["quota_bytes"], 1024 * 1024 * 1024)
            extended = admin.post(
                "/api/dashboard/cloud/quota", base_url="https://admin.umn.internal",
                headers={"X-CSRF-Token": "test-csrf"},
                json={"user_id": user_id, "quota_bytes": 2 * 1024 * 1024 * 1024},
            )
            self.assertEqual(extended.status_code, 200)
            with umn_cloud.db() as conn:
                account = conn.execute("SELECT quota_bytes,quota_source FROM accounts WHERE user_id=?", (user_id,)).fetchone()
            self.assertEqual(account["quota_bytes"], 2 * 1024 * 1024 * 1024)
            self.assertEqual(account["quota_source"], "manual")

    def test_cloud_file_manager_javascript_parses_and_populates_listing(self):
        client = self.create_account()
        page = client.get("/cloud/", base_url="https://cloud.test")
        body = page.get_data(as_text=True)
        match = re.search(r"<script>\s*(const csrf = .*?)\s*</script>", body, re.S)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory(prefix="umn-cloud-js-") as directory:
            script = Path(directory) / "cloud.js"
            harness = Path(directory) / "harness.js"
            script.write_text(match.group(1), encoding="utf-8")
            harness.write_text(
                "const fs=require('fs');const vm=require('vm');"
                "const ids={};global.document={getElementById:(id)=>ids[id]||(ids[id]={textContent:'',innerHTML:'',files:[],click(){}})};"
                "global.fetch=async()=>({ok:true,status:200,json:async()=>({ok:true,path:'',used:0,count:1,quota:104857600,"
                "entries:[{name:'smoke.txt',path:'smoke.txt',type:'file',size:5}]})});"
                "vm.runInThisContext(fs.readFileSync(process.argv[2],'utf8'));"
                "setTimeout(()=>{if(!ids.files.innerHTML.includes('smoke.txt'))process.exit(2);"
                "if(!ids.status.textContent.includes('Files loaded'))process.exit(3);},0);",
                encoding="utf-8",
            )
            result = subprocess.run(["node", str(harness), str(script)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_cloud_login_cookie_survives_admin_session_secret_rotation(self):
        client = self.create_account()
        cookie = client.get_cookie("umn_cloud_session", domain="cloud.test")
        self.assertIsNotNone(cookie)
        # A new Admin workflow gets a different Flask/DASHBIRD secret, but the
        # Cloud session is signed with the stable UMN Cloud key.
        new_app = Flask("umn-cloud-new-admin-run")
        new_app.secret_key = "different-admin-run-secret"
        new_app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
        new_app.config["UMN_DASHBOARD_AUTH_CHECK"] = lambda: True
        new_app.config["UMN_DASHBOARD_CSRF_CHECK"] = lambda: True
        umn_cloud.register_cloud_routes(new_app, self.mailer)
        new_client = new_app.test_client()
        new_client.set_cookie("umn_cloud_session", cookie.value, domain="cloud.test")
        response = new_client.get("/cloud/", base_url="https://cloud.test")
        self.assertEqual(response.status_code, 200)
        self.assertIn("My Cloud", response.get_data(as_text=True))

    def test_user_files_are_encrypted_and_downloaded_as_plaintext(self):
        client = self.create_account()
        home = client.get("/cloud/", base_url="https://cloud.test")
        csrf_match = re.search(r'const csrf = "([^"]+)"', home.get_data(as_text=True))
        self.assertIsNotNone(csrf_match)
        csrf = csrf_match.group(1)
        response = client.post(
            "/cloud/api/upload", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            data={"path": "", "file": (io.BytesIO(b"private user file"), "secret.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertFalse(payload["vault_synced"])
        self.assertTrue(payload["vault_sync_queued"])
        stored = next((Path(umn_cloud.DATA_ROOT) / "users").glob("*/secret.txt"))
        raw = stored.read_bytes()
        self.assertTrue(raw.startswith(umn_cloud.FILE_MAGIC))
        self.assertNotIn(b"private user file", raw)
        downloaded = client.get("/cloud/download?path=secret.txt", base_url="https://cloud.test")
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.data, b"private user file")
        data_root = Path(umn_cloud.DATA_ROOT)
        subprocess.run(["git", "init", "--quiet", "--object-format=sha256", str(data_root)], check=True)
        subprocess.run(["git", "-C", str(data_root), "config", "user.name", "UMN Cloud Test"], check=True)
        subprocess.run(["git", "-C", str(data_root), "config", "user.email", "umn-cloud-test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(data_root), "add", "--all"], check=True)
        subprocess.run(["git", "-C", str(data_root), "commit", "--quiet", "-m", "first encrypted version"], check=True)
        first_commit = subprocess.check_output(["git", "-C", str(data_root), "rev-parse", "HEAD"], text=True).strip()
        with umn_cloud.db() as conn:
            user_id = conn.execute("SELECT user_id FROM accounts WHERE username='clouduser'").fetchone()["user_id"]
        stored.write_bytes(umn_cloud._encrypt_file(user_id, b"second version"))
        subprocess.run(["git", "-C", str(data_root), "add", "--all"], check=True)
        subprocess.run(["git", "-C", str(data_root), "commit", "--quiet", "-m", "second encrypted version"], check=True)
        history = client.get("/cloud/api/history?path=secret.txt", base_url="https://cloud.test")
        self.assertEqual(history.status_code, 200)
        self.assertEqual(len(history.get_json()["items"]), 2)
        restored = client.post(
            "/cloud/api/history/restore", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf}, json={"path": "secret.txt", "commit": first_commit},
        )
        self.assertEqual(restored.status_code, 200)
        restored_download = client.get("/cloud/download?path=secret.txt", base_url="https://cloud.test")
        self.assertEqual(restored_download.data, b"private user file")
        admin = self.app.test_client()
        admin_history = admin.get(
            "/api/dashboard/cloud/file-history?user_id=" + user_id + "&path=secret.txt",
            base_url="https://admin.umn.internal",
        )
        self.assertEqual(admin_history.status_code, 200)
        second_commit = next(x["commit"] for x in admin_history.get_json()["items"] if x["commit"] != first_commit)
        admin_restore = admin.post(
            "/api/dashboard/cloud/file-history/restore", base_url="https://admin.umn.internal",
            headers={"X-CSRF-Token": "test-csrf"},
            json={"user_id": user_id, "path": "secret.txt", "commit": second_commit},
        )
        self.assertEqual(admin_restore.status_code, 200)
        admin_restored_download = client.get("/cloud/download?path=secret.txt", base_url="https://cloud.test")
        self.assertEqual(admin_restored_download.data, b"second version")

    def test_dashboard_can_manage_sharing_permission_and_global_file_inventory(self):
        client = self.create_account()
        home = client.get("/cloud/", base_url="https://cloud.test")
        csrf_match = re.search(r'const csrf = "([^"]+)"', home.get_data(as_text=True))
        csrf = csrf_match.group(1)
        upload = client.post(
            "/cloud/api/upload", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            data={"path": "", "file": (io.BytesIO(b"dashboard inventory file"), "inventory.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(upload.status_code, 200)
        admin = self.app.test_client()
        inventory = admin.get("/api/dashboard/cloud", base_url="https://admin.umn.internal")
        self.assertEqual(inventory.status_code, 200)
        data = inventory.get_json()
        self.assertEqual(data["total_users"], 1)
        self.assertTrue(any(x["path"] == "inventory.txt" for x in data["files"]))
        permission = admin.post(
            "/api/dashboard/cloud/sharing", base_url="https://admin.umn.internal",
            headers={"X-CSRF-Token": "test-csrf"},
            json={"user_id": data["users"][0]["user_id"], "enabled": False},
        )
        self.assertEqual(permission.status_code, 200)
        share = client.post(
            "/cloud/api/share", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf}, json={"path": "inventory.txt", "days": 7},
        )
        self.assertEqual(share.status_code, 403)

    def test_user_cannot_traverse_outside_private_root(self):
        client = self.create_account()
        response = client.get("/cloud/api/list?path=..%2F..", base_url="https://cloud.test")
        self.assertIn(response.status_code, (400, 404))
        self.assertEqual(client.get("/cloud/api/list", base_url="https://signup.test").status_code, 404)

    def test_admin_vault_restores_complete_website_registry_and_hostnames_before_services(self):
        root = Path(__file__).resolve().parents[1]
        api_source = (root / "server" / "umn_api.py").read_text(encoding="utf-8")
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        restore = (root / "scripts" / "umn-admin-vault-restore.py").read_text(encoding="utf-8")

        self.assertIn('"database/website-sites.json"', api_source)
        self.assertIn('"database/critical-control-state.json"', api_source)
        self.assertIn('"database/hosts.umn.internal"', api_source)
        self.assertNotIn('if relative == "database/hosts.umn.internal":', api_source)
        restore_call = workflow.index("python scripts/umn-admin-vault-restore.py")
        refresh_hosts = workflow.index('path = Path("database/hosts.umn.internal")')
        self.assertLess(restore_call, refresh_hosts)
        self.assertIn("active verified accounts", restore)
        self.assertIn("if count < 1:", restore)
        self.assertIn("refusing to start Nextcloud", restore)
        self.assertIn("active verified UMN accounts", restore)

    def test_admin_vault_accepts_empty_but_valid_identity_database(self):
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root))
        script = root / "scripts" / "umn-admin-vault-restore.py"
        spec = importlib.util.spec_from_file_location("umn_admin_vault_restore_test", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="umn-empty-identity-") as directory:
            database = Path(directory) / "umn-cloud.sqlite3"
            import sqlite3
            with sqlite3.connect(database) as connection:
                connection.execute(
                    "CREATE TABLE accounts (user_id TEXT PRIMARY KEY, username TEXT, email TEXT, "
                    "password_salt TEXT, password_hash BLOB, status TEXT, email_verified_at INTEGER)"
                )
            self.assertEqual(module.validate_identity_database(database), 0)

    def test_admin_vault_rejects_missing_identity_schema_even_when_empty(self):
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root))
        script = root / "scripts" / "umn-admin-vault-restore.py"
        spec = importlib.util.spec_from_file_location("umn_admin_vault_restore_schema_test", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="umn-bad-identity-") as directory:
            database = Path(directory) / "umn-cloud.sqlite3"
            import sqlite3
            with sqlite3.connect(database) as connection:
                connection.execute("CREATE TABLE unrelated (id INTEGER)")
            with self.assertRaises(SystemExit):
                module.validate_identity_database(database)

    def test_admin_boot_recovery_starts_all_loaded_services_and_restores_sites_online(self):
        script_path = Path(__file__).resolve().parent / "umn-admin-boot-recovery.py"
        spec = importlib.util.spec_from_file_location("umn_admin_boot_recovery_test", script_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        events = []
        saved = {}
        with tempfile.TemporaryDirectory(prefix="umn-admin-boot-test-") as directory:
            root = Path(directory)
            (root / "database").mkdir()
            (root / "database" / "hosts.umn.internal").write_text(
                "100.64.0.10 tenant-site.umn.internal\n", encoding="utf-8"
            )
            units = [
                {"name": "third-party.service", "available": True, "manageable": True, "load_state": "loaded",
                 "enabled": "disabled", "service_type": "simple"},
                {"name": "protected-readonly.service", "available": True, "manageable": False, "load_state": "loaded",
                 "enabled": "enabled", "service_type": "simple"},
                {"name": "masked.service", "available": True, "manageable": True, "load_state": "loaded",
                 "enabled": "masked", "service_type": "simple"},
                {"name": "oneshot.service", "available": True, "manageable": True, "load_state": "loaded",
                 "enabled": "enabled", "service_type": "oneshot"},
            ]
            module.ROOT = root
            module.run = lambda command, timeout=90: events.append(command) or (0, "")
            with patch.object(module.control, "_unit_inventory", return_value=units), patch.object(module.control, "_state_file", return_value={"site_modes": {"saved-site.umn.internal": "maintenance"}}), patch.object(module.control, "_save_state", side_effect=lambda value: saved.update(value)), patch.object(module.control, "_write_maintenance_map"):
                with patch.object(sys, "argv", ["umn-admin-boot-recovery.py", "--boot"]):
                    result = module.main()
        self.assertEqual(result, 0)
        started = {command[-1] for command in events if len(command) >= 3 and command[-2] == "start"}
        self.assertIn("third-party.service", started)
        self.assertNotIn("protected-readonly.service", started)
        self.assertNotIn("masked.service", started)
        self.assertNotIn("oneshot.service", started)
        self.assertEqual(saved["site_modes"]["tenant-site.umn.internal"], "online")
        self.assertEqual(saved["site_modes"]["saved-site.umn.internal"], "online")
        self.assertEqual(saved["offline_targets"], ["protected-readonly.service"])

    def test_admin_vault_sync_refuses_to_overwrite_a_nonempty_identity_with_empty_database(self):
        root = Path(__file__).resolve().parents[1]
        api_source = (root / "server" / "umn_api.py").read_text(encoding="utf-8")
        guard_start = api_source.index("def _validate_identity_database_before_vault_sync")
        sync_start = api_source.index("def sync_admin_vault_snapshot", guard_start)
        guard = api_source[guard_start:sync_start]
        sync = api_source[sync_start:api_source.index("def restore_admin_vault_snapshot", sync_start)]
        self.assertIn("PRAGMA quick_check", guard)
        self.assertIn("SELECT COUNT(*) FROM accounts", guard)
        self.assertIn("active_verified < 1", guard)
        self.assertIn("if count < 1 or active_verified < 1", guard)
        self.assertIn("Refusing to overwrite the last Admin-Vault UMN identity snapshot", guard)
        self.assertIn("_validate_identity_database_before_vault_sync()", sync)
        self.assertLess(sync.index("_validate_identity_database_before_vault_sync()"), sync.index("_vault_snapshot_files()"))

    def test_nextcloud_writable_audit_probe_does_not_require_a_user_row(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        restore = (root / "scripts" / "umn-admin-vault-restore.py").read_text(encoding="utf-8")
        self.assertIn("(user[0] if user else None, \"nextcloud_permission_probe\"", workflow)
        self.assertNotIn('raise SystemExit("Shared UMN database has no account for the writable-audit probe.")', workflow)
        self.assertIn("zero accounts is a valid empty state and signup remains available", workflow)
        self.assertIn("No active verified accounts exist yet; there are no welcome emails to send", workflow)
        self.assertIn("active verified accounts", restore)

    def test_vault_restore_removes_only_untracked_bootstrap_markers(self):
        script_path = Path(__file__).resolve().parent / "umn-cloud-vault-sync.py"
        spec = importlib.util.spec_from_file_location("umn_cloud_vault_sync_test", script_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="umn-cloud-git-test-") as directory:
            root = Path(directory)
            module.DATA_DIR = root
            subprocess.run(["git", "init", "--quiet", "--object-format=sha256", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "UMN Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "umn-test@example.invalid"], check=True)
            (root / ".gitignore").write_text("*.tmp\\n", encoding="utf-8")
            (root / ".ocdata").write_text("bootstrap marker\\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "--quiet", "-m", "tracked ignore"], check=True)
            module.remove_untracked_bootstrap_markers(os.environ.copy())
            self.assertTrue((root / ".gitignore").is_file())
            self.assertFalse((root / ".ocdata").exists())

    def test_nextcloud_signup_alias_keeps_the_existing_email_verification_flow(self):
        page = self.signup_client.get("/nextcloud/sign-up", base_url="https://signup.test")
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn('action="/nextcloud/sign-up"', body)
        self.assertIn("cod de verificare din 6 cifre", body.lower())
        csrf = self.hidden_value(body, "csrf")
        rejected = self.signup_client.post(
            "/nextcloud/sign-up", base_url="https://signup.test",
            data={
                "csrf": csrf, "username": "aliasuser", "email": "not-an-umn-email@example.com",
                "password": "Correct-Horse-Battery-1!", "password_confirm": "Correct-Horse-Battery-1!",
            },
        )
        self.assertEqual(rejected.status_code, 400)
        self.assertNotEqual(rejected.status_code, 404)

    def test_vault_sync_excludes_runner_workspaces_from_validation_and_git_staging(self):
        script_path = Path(__file__).resolve().parent / "umn-cloud-vault-sync.py"
        spec = importlib.util.spec_from_file_location("umn_cloud_vault_sync_workspace_test", script_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="umn-cloud-workspace-test-") as directory:
            root = Path(directory)
            workspace = root / "nexora" / "workspaces"
            workspace.mkdir(parents=True)
            (workspace / "runner-private.json").write_text("private runner data", encoding="utf-8")
            (root / "visible.txt").write_text("x", encoding="utf-8")
            module.DATA_DIR = root
            with patch.object(module, "MAX_FILE_BYTES", 1):
                self.assertEqual(module.validate_limits(), 1)
            subprocess.run(["git", "init", "--quiet", str(root)], check=True)
            module.stage_vault_changes(os.environ.copy())
            tracked = subprocess.run(
                ["git", "-C", str(root), "ls-files"], check=True, text=True, capture_output=True
            ).stdout.splitlines()
            self.assertIn("visible.txt", tracked)
            self.assertNotIn("nexora/workspaces/runner-private.json", tracked)

    def test_cloud_signup_opens_separate_portal_in_new_window(self):
        page = self.cloud_client.get("/cloud/", base_url="https://cloud.test")
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn("https://signup.test/cloud/sign-up", body)
        self.assertIn('target="_blank" rel="noopener"', body)

    def test_cloud_and_signup_hosts_force_https(self):
        cloud = self.cloud_client.get("/cloud/", base_url="http://cloud.test")
        self.assertEqual(cloud.status_code, 308)
        self.assertEqual(cloud.headers["Location"], "https://cloud.test/cloud/")
        signup = self.signup_client.get("/cloud/sign-up", base_url="http://signup.test")
        self.assertEqual(signup.status_code, 308)
        self.assertEqual(signup.headers["Location"], "https://signup.test/cloud/sign-up")

    def test_signup_rejects_non_umn_email(self):
        page = self.signup_client.get("/cloud/sign-up", base_url="https://signup.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = self.signup_client.post(
            "/cloud/sign-up", base_url="https://signup.test",
            data={"csrf": csrf, "username": "clouduser", "email": "outside@example.com",
                  "password": "Correct-Horse-Battery-1!", "password_confirm": "Correct-Horse-Battery-1!"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.mail, [])


    def test_password_protected_share_uses_share_subdomain_and_requires_password(self):
        client = self.create_account()
        home = client.get("/cloud/", base_url="https://cloud.test")
        home_html = home.get_data(as_text=True)
        script_match = re.search(r"<script>(.*?)</script>", home_html, re.S)
        self.assertIsNotNone(script_match, "UMN Cloud Files page is missing its interactive script.")
        script_path = Path(self.temp.name) / "umn-cloud-inline.js"
        script_path.write_text(script_match.group(1), encoding="utf-8")
        js_check = subprocess.run(["node", "--check", str(script_path)], capture_output=True, text=True)
        self.assertEqual(js_check.returncode, 0, js_check.stderr)
        csrf = re.search(r'const csrf = "([^"]+)"', home_html).group(1)
        upload = client.post(
            "/cloud/api/upload", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            data={"path": "", "file": (io.BytesIO(b"share secret"), "report.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(upload.status_code, 200)
        created = client.post(
            "/cloud/api/share", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            json={"path": "report.txt", "days": 7, "password": "share-pass-123"},
        )
        self.assertEqual(created.status_code, 200)
        payload = created.get_json()
        self.assertTrue(payload["password_protected"])
        self.assertTrue(payload["url"].startswith("https://share.cloud.umn.internal/share/report.txt/"))
        token = payload["url"].rsplit("/", 1)[-1]
        share_url = "/share/report.txt/" + token
        locked = self.app.test_client()
        page = locked.get(share_url, base_url="https://share.cloud.umn.internal")
        self.assertEqual(page.status_code, 200)
        self.assertIn("password protected", page.get_data(as_text=True).lower())
        wrong = locked.post(share_url, base_url="https://share.cloud.umn.internal",
                            data={"password": "wrong-password"})
        self.assertEqual(wrong.status_code, 403)
        opened = locked.post(share_url, base_url="https://share.cloud.umn.internal",
                             data={"password": "share-pass-123"})
        self.assertEqual(opened.status_code, 200)
        self.assertEqual(opened.data, b"share secret")
        legacy_opened = locked.post("/cloud/share/" + token, base_url="https://cloud.umn.internal",
                                    data={"password": "share-pass-123"})
        self.assertEqual(legacy_opened.status_code, 200)
        self.assertEqual(legacy_opened.data, b"share secret")

    def test_public_share_restores_unloaded_file_after_admin_restart(self):
        client = self.create_account()
        home = client.get("/cloud/", base_url="https://cloud.test")
        csrf = re.search(r'const csrf = "([^"]+)"', home.get_data(as_text=True)).group(1)
        upload = client.post(
            "/cloud/api/upload", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            data={"path": "", "file": (io.BytesIO(b"share secret"), "report.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(upload.status_code, 200)
        created = client.post(
            "/cloud/api/share", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            json={"path": "report.txt", "days": 7, "password": "share-pass-123"},
        )
        self.assertEqual(created.status_code, 200)
        token = created.get_json()["url"].rsplit("/", 1)[-1]
        share_url = "/share/report.txt/" + token
        with umn_cloud.db() as conn:
            user_id = conn.execute("SELECT user_id FROM accounts").fetchone()["user_id"]
        target = umn_cloud._resolve_user_path({"user_id": user_id}, "report.txt")
        target.unlink()
        cache_index = {"entries": [{
            "user_id": user_id, "path": "report.txt", "kind": "file",
            "key": "cloud-test-file", "sha256": "a" * 64, "loaded": False,
        }]}

        def restore_public_share(job_id, user, relative, kind, entry):
            restored = umn_cloud._resolve_user_path(user, relative, allow_missing=True)
            restored.parent.mkdir(parents=True, exist_ok=True)
            restored.write_bytes(umn_cloud._encrypt_file(user["user_id"], b"share secret"))
            umn_cloud.CACHE_RESTORE_JOBS[job_id]["status"] = "complete"

        locked = self.app.test_client()
        with patch.object(umn_cloud, "_read_cache_index", return_value=cache_index), \
             patch.object(umn_cloud, "_cache_restore_worker", side_effect=restore_public_share):
            page = locked.get(share_url, base_url="https://share.cloud.umn.internal")
            self.assertEqual(page.status_code, 200)
            self.assertIn("password protected", page.get_data(as_text=True).lower())
            opened = locked.post(
                share_url, base_url="https://share.cloud.umn.internal",
                data={"password": "share-pass-123"},
            )
            self.assertEqual(opened.status_code, 200)
            self.assertEqual(opened.data, b"share secret")
            self.assertEqual(opened.headers.get("Cache-Control"), "private, no-store")
            # Refreshing/reopening the same public URL must not invalidate the share.
            reopened = locked.post(
                share_url, base_url="https://share.cloud.umn.internal",
                data={"password": "share-pass-123"},
            )
            self.assertEqual(reopened.status_code, 200)
            self.assertEqual(reopened.data, b"share secret")

    def test_cache_snapshot_jobs_are_bound_to_the_owning_cloud_account(self):
        token_path = Path(self.temp.name) / "cache-bridge.token"
        token_path.write_text("test-bridge-secret", encoding="utf-8")

        class FakeResponse:
            status_code = 202
            def json(self):
                return {"job_id": "a" * 32}

        class FakeSession:
            trust_env = True
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def post(self, url, json, headers, timeout):
                self.request = (url, json, headers, timeout)
                return FakeResponse()

        fake = FakeSession()
        with patch.object(umn_cloud, "CACHE_BRIDGE_TOKEN_PATH", token_path), \
             patch.object(umn_cloud.requests, "Session", return_value=fake):
            job_id, error = umn_cloud._cache_snapshot_start(
                {"user_id": "cloud-user-1"}, "Reports/annual.pdf", "file"
            )
        self.assertIsNone(error)
        self.assertEqual(job_id, "a" * 32)
        self.assertEqual(fake.request[0], "http://127.0.0.1:8765/snapshot")
        self.assertEqual(fake.request[1], {"path": "Reports/annual.pdf", "kind": "file", "user_id": "cloud-user-1"})
        self.assertEqual(fake.request[2]["Authorization"], "Bearer test-bridge-secret")
        self.assertFalse(fake.trust_env)
        self.assertEqual(umn_cloud.CACHE_SNAPSHOT_JOBS[job_id]["user_id"], "cloud-user-1")

    def test_nextcloud_cache_progress_endpoint_is_loopback_only_and_account_scoped(self):
        self.create_account()
        with umn_cloud.db() as conn:
            user_id = conn.execute(
                "SELECT user_id FROM accounts WHERE username='clouduser'"
            ).fetchone()["user_id"]
        token_path = Path(self.temp.name) / "cache-bridge.token"
        token_path.write_text("test-bridge-secret", encoding="utf-8")

        class FakeResponse:
            status_code = 200
            def json(self):
                return {"job": {"job_id": "a" * 32, "status": "running", "percent": 42, "key": "cloud-file-key"}}

        class FakeSession:
            trust_env = True
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def get(self, url, params, headers, timeout):
                self.request = (url, params, headers, timeout)
                return FakeResponse()

        fake = FakeSession()
        with patch.object(umn_cloud, "CACHE_BRIDGE_TOKEN_PATH", token_path), \
             patch.object(umn_cloud.requests, "Session", return_value=fake), \
             patch.dict(umn_cloud.CACHE_SNAPSHOT_LATEST, {user_id: "a" * 32}), \
             patch.dict(umn_cloud.CACHE_SNAPSHOT_LATEST_ERRORS, {}, clear=True):
            response = self.app.test_client().get(
                "/cloud/internal/cache/latest?username=clouduser",
                base_url="http://127.0.0.1:8787",
                headers={"Authorization": "Bearer test-bridge-secret"},
            )
            denied = self.app.test_client().get(
                "/cloud/internal/cache/latest?username=clouduser",
                base_url="http://127.0.0.1:8787",
                headers={"Authorization": "Bearer wrong-token"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["job"]["job_id"], "a" * 32)
        self.assertEqual(response.json["job"]["key"], "cloud-file-key")
        self.assertFalse(fake.trust_env)
        self.assertEqual(fake.request[1], {"job_id": "a" * 32})
        self.assertEqual(denied.status_code, 401)

    def test_cloud_cache_stage_preserves_local_webdav_file_payloads(self):
        script_path = Path(__file__).resolve().parent / "umn-cloud-cache-stage.py"
        spec = importlib.util.spec_from_file_location("umn_cloud_cache_stage_test", script_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix="umn-cloud-stage-test-") as directory:
            root = Path(directory)
            data = root / "data"
            index = root / "cache-index.json"
            file_path = data / "users" / "cloud-user-1" / "Pictures" / "photo.jpg"
            file_path.parent.mkdir(parents=True)
            file_path.write_bytes(b"encrypted-photo-payload")
            index.write_text(json.dumps({"schema": 1, "entries": [
                {"user_id": "cloud-user-1", "path": "Pictures/photo.jpg", "kind": "file", "loaded": False},
                {"user_id": "cloud-user-1", "path": "Pictures", "kind": "folder", "loaded": False},
            ]}), encoding="utf-8")
            module.DATA = data
            module.INDEX = index
            module.main()
            self.assertEqual(file_path.read_bytes(), b"encrypted-photo-payload")
            entries = json.loads(index.read_text(encoding="utf-8"))["entries"]
            self.assertTrue(entries[0]["loaded"])
            self.assertTrue(entries[1]["loaded"])

    def test_nextcloud_login_does_not_initialize_logincredential_storage_inside_password_check(self):
        backend = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "UserBackend.php").read_text(encoding="utf-8")
        check_password = backend.split("public function checkPassword", 1)[1].split("public function userExists", 1)[0]
        self.assertIn("return (string)$row['username'];", check_password)
        self.assertNotIn("$this->initializeFirstLogin($uid)", check_password)
        self.assertIn("public function initializeFirstLogin(string $uid): void", backend)
        self.assertIn("public function initializeFirstLogin(string $uid): void", backend)
        self.assertIn("PostLoginEvent credentials listener", backend)
        self.assertIn("$config->getUserValue($uid, 'umn_auth', 'filesystem_bootstrap_complete', '0')", backend)
        self.assertIn("$config->setUserValue($uid, 'umn_auth', 'filesystem_bootstrap_complete', '1')", backend)
        self.assertIn("Do not infer first login from getLastLogin()", backend)
        self.assertNotIn("$user->getLastLogin() === 0", backend)
        self.assertIn("\\OC_Util::copySkeleton($uid, $userFolder)", backend)
        self.assertIn("UserFirstTimeLoggedInEvent($user)", backend)
        self.assertIn("$user->updateLastLoginTimestamp()", backend)
        self.assertIn("$rootId < 1", backend)
        app = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "AppInfo" / "Application.php").read_text(encoding="utf-8")
        self.assertIn("PostLoginEvent::class, LoginCredentialsListener::class, 100", app)
        self.assertIn("PostLoginEvent::class, PostLoginListener::class, -100", app)
        credentials_listener = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "Listener" / "LoginCredentialsListener.php").read_text(encoding="utf-8")
        self.assertIn("LoginCredentials::CREDENTIALS_IDENTIFIER", credentials_listener)
        self.assertIn("$this->credentialsManager->store(", credentials_listener)
        self.assertIn("$event->getLoginName()", credentials_listener)
        self.assertIn("$event->getPassword()", credentials_listener)
        self.assertIn("$event->isTokenLogin()", credentials_listener)
        listener = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "Listener" / "PostLoginListener.php").read_text(encoding="utf-8")
        self.assertIn("PostLoginEvent", listener)
        self.assertIn("initializeFirstLogin", listener)
        controller = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "Controller" / "CacheProgressController.php").read_text(encoding="utf-8")
        self.assertNotIn("initializeFirstLogin", controller)
        self.assertIn("password::logincredentials", backend)
        self.assertIn("PostLoginListener::class, -100", app)
        smoke = (Path(__file__).resolve().parents[1] / "scripts" / "umn-nextcloud-auth-smoke.py").read_text(encoding="utf-8")
        self.assertNotIn('occ + ["app:disable", "activity"]', smoke)
        self.assertNotIn("activity_bootstrap_disabled", smoke)

    def test_webdav_propfind_reads_encrypted_file_size_without_decrypting_payload(self):
        cloud_source = (Path(__file__).resolve().parents[1] / "server" / "umn_cloud.py").read_text(encoding="utf-8")
        self.assertIn("def _plaintext_file_size(path):", cloud_source)
        self.assertIn("overhead = len(FILE_MAGIC) + 12 + 16", cloud_source)
        self.assertIn("plain_size = _plaintext_file_size(item) if item.is_file() else 0", cloud_source)
        self.assertNotIn("len(_decrypt_file(user[\"user_id\"], item.read_bytes()))", cloud_source)

    def test_vault_sync_is_debounced_to_batch_rapid_uploads(self):
        cloud_source = (Path(__file__).resolve().parents[1] / "server" / "umn_cloud.py").read_text(encoding="utf-8")
        self.assertIn("VAULT_SYNC_TIMER = None", cloud_source)
        self.assertIn("threading.Timer(2.0, start_after_quiet_window)", cloud_source)
        self.assertIn("schedule_locked()", cloud_source)
        self.assertIn("sync coalesced; another pass is queued", cloud_source)

    def test_cache_bridge_coalesces_mutations_during_active_snapshot_and_debounces_queue(self):
        bridge = (Path(__file__).resolve().parents[1] / ".github" / "actions" / "umn-cloud-cache" / "bridge.js").read_text(encoding="utf-8")
        self.assertIn("function scheduleSnapshotQueue()", bridge)
        self.assertIn("},3500);", bridge)
        self.assertIn("flock", bridge)
        self.assertIn(".umn-cloud-vault-sync.lock", bridge)
        self.assertIn("loadRegisteredUserIds()", bridge)
        self.assertIn("activeUserJobs.has(userId)", bridge)
        self.assertIn("Waiting for the current account snapshot", bridge)
        self.assertIn("activeSnapshot=false;scheduleSnapshotQueue();", bridge)

    def test_upload_and_webdav_files_are_fsynced_before_success_response(self):
        cloud_source = (Path(__file__).resolve().parents[1] / "server" / "umn_cloud.py").read_text(encoding="utf-8")
        self.assertIn("def _durable_replace(target, payload, suffix):", cloud_source)
        self.assertIn("os.fsync(stream.fileno())", cloud_source)
        self.assertIn("os.replace(temporary, target)", cloud_source)
        self.assertIn("os.fsync(directory_fd)", cloud_source)
        self.assertIn('_durable_replace(target, encrypted, ".upload-")', cloud_source)
        self.assertIn('_durable_replace(target, encrypted, ".webdav-")', cloud_source)
        self.assertIn('"UMN_CLOUD_DATA_DIR": str(DATA_ROOT)', cloud_source)
        self.assertIn('env={**os.environ.copy(), "UMN_CLOUD_DATA_DIR": str(DATA_ROOT)}', cloud_source)

    def test_nextcloud_auth_smoke_checks_authenticated_cache_progress_endpoint(self):
        smoke = (Path(__file__).resolve().parents[1] / "scripts" / "umn-nextcloud-auth-smoke.py").read_text(encoding="utf-8")
        self.assertIn("/index.php/apps/umn_auth/cache-progress/latest", smoke)
        self.assertIn("cache-progress endpoint returned HTTP 200", smoke)
        self.assertIn("progress_payload", smoke)
        self.assertIn("valid_session.put(", smoke)
        self.assertIn("valid_session.delete(", smoke)
        self.assertIn('"requesttoken": browser_requesttoken', smoke)
        self.assertIn("browser_requesttoken = files_form.request_token or valid_form.request_token", smoke)
        self.assertIn("DELETE unexpectedly created a new cache snapshot key", smoke)
        self.assertLess(smoke.index("progress_status = valid_session.get"), smoke.index("if valid_result.status_code >= 400"))

    def test_webdav_delete_moves_to_vault_trash_without_creating_a_cache_snapshot(self):
        cloud_source = (Path(__file__).resolve().parents[1] / "server" / "umn_cloud.py").read_text(encoding="utf-8")
        delete_block = cloud_source.split('            if method == "DELETE":', 1)[1].split('            if method in {"MOVE", "COPY"}:', 1)[0]
        self.assertIn('target.rename(stored)', delete_block)
        self.assertIn('stored.rename(target)', delete_block)
        self.assertIn('except Exception:', delete_block)
        self.assertIn('_cache_index_remove(user["user_id"], original)', delete_block)
        self.assertIn('_queue_vault_sync()', delete_block)
        self.assertNotIn('_cache_snapshot_start(', delete_block)
        self.assertNotIn('X-UMN-Cache-Job-ID', delete_block)

    def test_admin_workflow_rechecks_live_nextcloud_upload_access_policy(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn("Enforce UMN Cloud upload access policy after Nextcloud startup", workflow)
        self.assertIn("occ app:disable files_accesscontrol", workflow)
        self.assertIn("files_accesscontrol is still enabled", workflow)
        self.assertIn("umn-nextcloud-upload-access-policy", workflow)

    def test_nextcloud_cache_progress_route_resolves_case_sensitive_controller_class(self):
        routes = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "appinfo" / "routes.php").read_text(encoding="utf-8")
        controller = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "Controller" / "CacheProgressController.php").read_text(encoding="utf-8")
        self.assertIn("'name' => 'cacheProgress#latest'", routes)
        self.assertIn("final class CacheProgressController", controller)
        self.assertNotIn("'name' => 'cacheprogress#latest'", routes)

    def test_cache_progress_controller_is_read_only_and_returns_retryable_json(self):
        controller = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "Controller" / "CacheProgressController.php").read_text(encoding="utf-8")
        self.assertNotIn("initializeFirstLogin", controller)
        self.assertIn("'status' => 'failed'", controller)
        self.assertIn("], 200);", controller)

    def test_nextcloud_progress_ui_does_not_poll_after_webdav_delete(self):
        script = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "js" / "cache-progress.js").read_text(encoding="utf-8")
        mutation_filter = script.split("function isCloudMutation", 1)[1].split("const originalOpen", 1)[0]
        self.assertIn("['PUT', 'MKCOL', 'MOVE', 'COPY']", mutation_filter)
        self.assertNotIn("'DELETE'", mutation_filter)

    def test_nextcloud_cache_progress_uses_admin_tailscale_listener_and_valid_occ_syntax(self):
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        controller = (root / "nextcloud" / "umn_auth" / "lib" / "Controller" / "CacheProgressController.php").read_text(encoding="utf-8")
        nextcloud_step = workflow.split("name: Install and start Nextcloud with the shared UMN identity database and UMN WebDAV files", 1)[1].split("\n      - name:", 1)[0]
        self.assertIn('-e UMN_ADMIN_TAILSCALE_IP="$ADMIN_IP"', nextcloud_step)
        self.assertIn("getenv('UMN_ADMIN_TAILSCALE_IP')", controller)
        self.assertIn("FILTER_VALIDATE_IP, FILTER_FLAG_IPV4", controller)
        self.assertIn("http://' . $adminIp . ':8787/cloud/internal/cache/latest?username='", controller)
        self.assertNotIn("http://127.0.0.1:8787/cloud/internal/cache/latest", controller)
        self.assertIn('files_external:config "$ROOT_MOUNT_ID" host "$ADMIN_IP:8787"', nextcloud_step)
        self.assertIn('files_external:config "$ROOT_MOUNT_ID" root /cloud/webdav/', nextcloud_step)
        self.assertIn('files_external:config "$ROOT_MOUNT_ID" secure false', nextcloud_step)
        self.assertNotIn('files_external:config "$ROOT_MOUNT_ID" set ', nextcloud_step)

    def test_bulwark_nginx_quotes_pc_session_regex_quantifiers(self):
        service = (Path(__file__).resolve().parents[1] / "scripts" / "umn-mail-service.py").read_text(encoding="utf-8")
        self.assertIn('location ~ "^/session/([a-f0-9]{{24}})/([A-Za-z0-9_-]{{40,100}})/queue$" {{', service)
        self.assertIn('location ~ "^/session/([a-f0-9]{{24}})/([A-Za-z0-9_-]{{40,100}})/(.*)$" {{', service)
        self.assertIn('rewrite "^/session/([a-f0-9]{{24}})/([A-Za-z0-9_-]{{40,100}})/(.*)$" /$3 break;', service)
        self.assertNotIn('location ~ ^/session/([a-f0-9]{{24}})', service)
        self.assertNotIn('rewrite ^/session/([a-f0-9]{{24}})', service)

    def test_admin_mail_console_password_matches_the_active_bulwark_credential(self):
        root = Path(__file__).resolve().parents[1]
        service = (root / "scripts" / "umn-mail-service.py").read_text(encoding="utf-8")
        api = (root / "server" / "umn_api.py").read_text(encoding="utf-8")
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn('env_password = env_values.get("ADMIN_PASSWORD", "")', service)
        self.assertIn('admin_password = env_password if len(env_password) >= 32 else file_password', service)
        self.assertIn('if file_password != admin_password:', service)
        self.assertIn('admin_password_state = BULWARK_DATA_DIR / "admin" / "admin.json"', service)
        self.assertIn('["sudo", "rm", "-f", "--", str(admin_password_state)]', service)
        self.assertIn('admin_config = BULWARK_DATA_DIR / "admin" / "config.json"', service)
        self.assertIn('"ADMIN_PASSWORD=" + admin_password', service)
        self.assertIn('["sudo", "-n", "cat", password_file]', api)
        self.assertIn('["sudo", "-n", "cat", "/etc/umn-bulwark.env"]', api)
        self.assertIn('result["webmail_admin_password"] = bulwark_admin_password', api)
        self.assertIn('_REPOSITORY_ROOT = str(Path(__file__).resolve().parents[1])', api)
        self.assertIn('_SERVER_MODULE_DIR = str(Path(__file__).resolve().parent)', api)
        self.assertIn('for _module_path in (_REPOSITORY_ROOT, _SERVER_MODULE_DIR):', api)
        self.assertIn('if _module_path not in sys.path:', api)
        self.assertIn('sys.path.insert(0, _module_path)', api)
        self.assertTrue((Path(__file__).resolve().parents[1] / "server" / "__init__.py").is_file())
        self.assertIn("Verify UMN Mail Admin mailbox and Bulwark Console credentials", workflow)
        mail_smoke = workflow.split("name: Verify UMN Mail Admin mailbox and Bulwark Console credentials", 1)[1].split("\n      - name:", 1)[0]
        self.assertIn("UMN_GH_APP_ID: ${{ vars.UMN_GH_APP_ID }}", mail_smoke)
        self.assertIn("ensure_admin_mailbox()", workflow)
        self.assertIn('state.get("passwordHash")', workflow)
        self.assertIn('Cache-Control', api)

    def test_nextcloud_welcome_mail_setting_is_idempotent(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn('NEXTCLOUD_WELCOME_MAIL="$(docker exec -u www-data umn-nextcloud php occ config:app:get core newUser.sendEmail 2>/dev/null || true)"', workflow)
        self.assertIn('if [ "$NEXTCLOUD_WELCOME_MAIL" != "false" ]; then', workflow)
        self.assertIn('Duplicate welcome mail is already disabled; no config rewrite needed.', workflow)

    def test_nextcloud_uses_um_n_cloud_as_the_root_with_write_sharing_and_branding(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn("files_external:create", workflow)
        self.assertIn("/ dav password::logincredentials", workflow)
        self.assertIn('-c host="$ADMIN_IP:8787"', workflow)
        self.assertIn("-c root=/cloud/webdav/ -c secure=false", workflow)
        self.assertIn('files_external:config "$ROOT_MOUNT_ID" host "$ADMIN_IP:8787"', workflow)
        self.assertIn('files_external:config "$ROOT_MOUNT_ID" secure false', workflow)
        self.assertNotIn('files_external:config "$ROOT_MOUNT_ID" set ', workflow)
        self.assertIn("php occ files:cleanup", workflow)
        self.assertIn("external-mounts-final.json", workflow)
        self.assertIn("DAV_PRECHECK_CODE=", workflow)
        self.assertIn('http://$ADMIN_IP:8787/cloud/webdav/', workflow)
        self.assertIn('php occ files_external:verify "$ROOT_MOUNT_ID"', workflow)
        self.assertIn('user=$SMOKE_USER', workflow)
        self.assertIn("unavailable external-storage error", workflow)
        self.assertIn("cache-progress endpoint|browser-session.*(upload|DELETE)", workflow)
        self.assertIn("runtime/umn-nextcloud/auth-smoke.log", workflow)
        self.assertIn("runtime/umn-nextcloud/auth-smoke-after-password-rotation.log", workflow)
        self.assertIn('files_external:option "$ROOT_MOUNT_ID" enable_sharing true', workflow)
        self.assertIn('files_external:option "$ROOT_MOUNT_ID" readonly false', workflow)
        self.assertIn('files_external:option "$ROOT_MOUNT_ID" filesystem_check_changes 1', workflow)
        self.assertIn('theming:config name "UMN Cloud"', workflow)
        self.assertIn('theming:config logo /var/www/html/custom_apps/umn_branding/umn-cloud-logo.svg', workflow)
        self.assertIn('config:system:set defaultapp --value=files', workflow)
        self.assertIn("config:system:delete lost_password_link", workflow)
        self.assertIn("syncSharedIdentityEmails", (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "AppInfo" / "Application.php").read_text(encoding="utf-8"))
        identity_application = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "AppInfo" / "Application.php").read_text(encoding="utf-8")
        identity_backend = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "UserBackend.php").read_text(encoding="utf-8")
        self.assertIn("email_verified_at > 0", identity_application)
        self.assertNotIn("email_verified_at IS NOT NULL", identity_application)
        self.assertEqual(identity_backend.count("COALESCE(CAST(email_verified_at AS INTEGER), 0) > 0"), 3)
        self.assertNotIn("email_verified_at IS NOT NULL", identity_backend)
        self.assertIn("initializeFirstLogin", identity_backend)
        self.assertIn("return $this->findByIdentity((string)$uid) !== null;", identity_backend)
        self.assertIn("ISetupManager::class)", identity_backend)
        self.assertIn("isSetupComplete($user)", identity_backend)
        self.assertIn("setupManager->setupForUser($user)", identity_backend)
        self.assertIn("getUserFolder($uid)", identity_backend)
        self.assertIn("$config->getUserValue($uid, 'umn_auth', 'filesystem_bootstrap_complete', '0')", identity_backend)
        self.assertIn("$config->setUserValue($uid, 'umn_auth', 'filesystem_bootstrap_complete', '1')", identity_backend)
        self.assertNotIn("$firstLogin", identity_backend)
        self.assertIn("skeletondirectory", workflow)
        self.assertIn(".umn-empty-skeleton", workflow)
        smoke_source = (Path(__file__).resolve().parents[1] / "scripts" / "umn-nextcloud-auth-smoke.py").read_text(encoding="utf-8")
        self.assertIn("Storage with mount id", smoke_source)
        self.assertIn("Storage is temporarily not available", smoke_source)
        self.assertIn('config:app:get theming name', workflow)
        self.assertIn("Verified writable Nextcloud appdata path", workflow)
        proxy_source = (Path(__file__).resolve().parents[1] / "scripts" / "umn-mail-service.py").read_text(encoding="utf-8")
        self.assertIn("client_max_body_size 64m", proxy_source)
        self.assertIn("proxy_request_buffering off", proxy_source)
        self.assertIn("proxy_send_timeout 3600s", proxy_source)
        self.assertIn("legacy.cloud.umn.internal", proxy_source)
        self.assertIn("location ^~ /nexora/", proxy_source)
        self.assertIn("proxy_pass http://127.0.0.1:8000/hub/nexora/", proxy_source)
        nexora_config = (Path(__file__).resolve().parents[1] / "server" / "umn_nexora_config.py").read_text()
        self.assertIn('c.JupyterHub.hub_port=8091', nexora_config)
        self.assertIn('admin_ip=os.environ.get("UMN_ADMIN_TAILSCALE_IP","").strip()', nexora_config)
        self.assertIn('c.JupyterHub.hub_bind_url=f"http://{admin_ip}:8091"', nexora_config)
        self.assertIn('c.JupyterHub.hub_connect_url=f"http://{admin_ip}:8091"', nexora_config)
        self.assertNotIn("127.0.0.1:8081", nexora_config)
        self.assertIn('c.JupyterHub.trusted_downstream_ips=["127.0.0.1",admin_ip]', nexora_config)
        nexora_hub = (Path(__file__).resolve().parents[1] / "server" / "umn_nexora_hub.py").read_text(encoding="utf-8")
        self.assertNotIn('(r"/nexora/sign-up",NexoraSignupHandler)', nexora_hub)
        self.assertIn('(r"/nexora/account",NexoraAccountHandler)', nexora_hub)
        self.assertIn('(r"/nexora/api/oneshot",NexoraOneShotHandler)', nexora_hub)
        self.assertIn("verify_pending_signup", nexora_hub)
        signup_service = (Path(__file__).resolve().parents[1] / "server" / "umn_nexora_signup.py").read_text(encoding="utf-8")
        self.assertIn("action='/nexora/sign-up'", signup_service)
        self.assertIn("class Signup", signup_service)
        self.assertIn("def csrf(self)", signup_service)
        self.assertIn("umn_nexora_signup_session", signup_service)
        self.assertIn("signup.api.umn.internal/nexora/sign-up", workflow)
        self.assertIn("umn-nexora-signup.service", (Path(__file__).resolve().parents[1] / "scripts" / "umn-nexora-service.py").read_text(encoding="utf-8"))
        self.assertIn("server_name signup.api.umn.internal", proxy_source)
        self.assertIn("proxy_pass http://127.0.0.1:8002/nexora/", proxy_source)
        self.assertIn('app.listen(8002,address="127.0.0.1")', signup_service)
        self.assertNotIn("8001", signup_service)
        self.assertIn("127.0.0.1:8002/health", (Path(__file__).resolve().parents[1] / "scripts" / "umn-nexora-service.py").read_text(encoding="utf-8"))
        self.assertIn("absolute_redirect off;", proxy_source)
        self.assertIn("location = /hub/", proxy_source)
        nexora_identity = (Path(__file__).resolve().parents[1] / "server" / "umn_nexora_hub.py").read_text(encoding="utf-8")
        self.assertIn("pending_signups", nexora_identity)
        self.assertIn("create_pending_signup", nexora_identity)
        self.assertIn("verify_pending_signup", nexora_identity)
        self.assertIn("/hub/lab", workflow)
        self.assertIn("class NexoraAccountHandler", nexora_hub)
        self.assertIn("action='/hub/nexora/account'", nexora_hub)
        self.assertIn('self.get_body_argument("confirm","")!="yes"', nexora_hub)
        self.assertIn("password_matches(row,password)", nexora_hub)
        self.assertIn("self.users.delete(user.orm_user)", nexora_hub)
        self.assertIn("X-XSRFToken", nexora_hub)
        self.assertIn("JupyterHub automatically prefixes every extra_handler with /hub/", nexora_hub)
        self.assertNotIn('(r"/hub/nexora/sign-up",NexoraSignupHandler)', nexora_hub)
        self.assertIn("self.xsrf_form_html()", nexora_hub)
        self.assertIn('proxy_set_header X-Forwarded-For $remote_addr;', proxy_source)
        self.assertIn('self.set_header("Cache-Control","no-store, max-age=0")', nexora_hub)
        self.assertIn("def verify_cloud_https_routes(admin_ip):", proxy_source)
        self.assertIn('("cloud.umn.internal", "/status.php")', proxy_source)
        self.assertIn('("legacy.cloud.umn.internal", "/cloud/")', proxy_source)
        mail_health = proxy_source.split("def health():", 1)[1].split("def stop():", 1)[0]
        self.assertNotIn("verify_admin_https_routes(", mail_health)
        self.assertNotIn("verify_cloud_https_routes(", mail_health)
        self.assertIn("verify_bulwark_full(admin_ip)", mail_health)
        mail_service = proxy_source
        updater = (Path(__file__).resolve().parents[1] / "scripts" / "umn-bulwark-update.py").read_text(encoding="utf-8")
        admin_api = (Path(__file__).resolve().parents[1] / "server" / "umn_api.py").read_text(encoding="utf-8")
        self.assertIn("latest_compatible_version", mail_service)
        self.assertIn("umn-bulwark-update.timer", mail_service)
        self.assertIn("OnUnitActiveSec=12h", mail_service)
        self.assertIn("BULWARK_BREAKING_VERSION = (1, 23, 0)", updater)
        self.assertIn("STALWART_MINIMUM = (1, 0, 3)", updater)
        self.assertIn("def backup_data()", updater)
        self.assertIn("restore_backup(archive, stamp)", updater)
        self.assertIn("wait_ready()", updater)
        self.assertIn("fcntl.LOCK_EX | fcntl.LOCK_NB", updater)
        self.assertIn("@app.get(\"/dashboard/mail/bulwark/updates\")", admin_api)
        self.assertIn("@app.post(\"/dashboard/mail/bulwark/update\")", admin_api)
        self.assertIn("dashboard_csrf_ok(payload)", admin_api)
        self.assertIn("admin-mail-bulwark-updates", admin_api)
        self.assertIn("Update now", admin_api)
        self.assertIn("Diagnose shared HTTPS ingress independently of Mail", workflow)
        self.assertIn("ingress-health", workflow)
        self.assertIn("$data . \"/appdata_\" . $instance", workflow)
        self.assertIn('CACHE_LOG_LINE=1', workflow)
        self.assertIn('emit_cloud_cache_logs', workflow)
        self.assertIn("Flush all queued UMN Cloud file writes to Admin-Vault", workflow)
        self.assertIn('UMN_CLOUD_VAULT_SYNC_WAIT: "1"', workflow)
        self.assertIn("php occ upgrade --no-interaction", workflow)
        self.assertIn("NEXTCLOUD_BOOTSTRAP=0", workflow)
        self.assertIn("maintenance:install --no-interaction", workflow)
        self.assertIn("NC_SCHEMA_PRESENT", workflow)
        self.assertIn('sudo chmod 0640 "$identity_file"', workflow)
        self.assertIn("auth.webauthn.enabled --type=boolean --value=true", workflow)
        nextcloud_auth_smoke = (Path(__file__).resolve().parents[1] / "scripts" / "umn-nextcloud-auth-smoke.py").read_text(encoding="utf-8")
        self.assertIn("/index.php/login/webauthn/start", nextcloud_auth_smoke)
        self.assertIn("/index.php/login/webauthn/finish", nextcloud_auth_smoke)
        self.assertIn("HTTP 400", nextcloud_auth_smoke)
        self.assertIn("valid challenge and RP ID", nextcloud_auth_smoke)
        self.assertIn('app:list", "--enabled", "--output=json', nextcloud_auth_smoke)
        self.assertNotIn('app:disable", "activity', nextcloud_auth_smoke)
        self.assertNotIn('app:enable", "activity', nextcloud_auth_smoke)
        self.assertIn("Activity remains enabled during UMN first-login storage bootstrap", nextcloud_auth_smoke)
        nexora_service_step = workflow[workflow.index("name: Install and start UMN NEXORA notebook platform"):workflow.index("name: Save reusable NEXORA Python runtime")]
        self.assertIn("if: ${{ !cancelled() }}", nexora_service_step)
        mail_delivery_step = workflow[workflow.index("name: Prepare authenticated UMN Mail delivery for NEXORA verification codes"):workflow.index("name: Send the NEXORA welcome guide once to every existing verified account")]
        self.assertIn("steps.umn-mail-service.outcome == 'success'", mail_delivery_step)
        self.assertNotIn("steps.umn-nexora-service.outcome", mail_delivery_step)
        mail_health_step = workflow[workflow.index("name: Verify UMN Mail and shared HTTPS ingress after Nextcloud"):workflow.index("name: Diagnose shared HTTPS ingress independently of Mail")]
        self.assertIn("steps.umn-mail-service.outcome == 'success'", mail_health_step)
        self.assertIn("steps.umn-nextcloud-service.outcome == 'success'", mail_health_step)
        self.assertIn("UMN shared identity database is not readable by the Nextcloud PHP user", workflow)
        self.assertIn("umask 0002", workflow)
        self.assertIn("nextcloud_permission_probe", workflow)
        self.assertIn('setfacl -m "u:${RUNNER_USER}:rw"', workflow)
        self.assertIn('SELECT COUNT(*) FROM accounts', workflow)
        self.assertIn("zero accounts is a valid empty state and signup remains available", workflow)
        self.assertIn("No active verified accounts exist yet; there are no welcome emails to send", workflow)
        self.assertIn('grep -qi "MTX 3060" /tmp/umn-vgpu-portal.html', workflow)
        self.assertIn('grep -qi "direct în NEXORA" /tmp/umn-vgpu-portal.html', workflow)
        self.assertIn('grep -qi "nu mai folosește conturi separate" /tmp/umn-vgpu-portal.html', workflow)
        self.assertNotIn("VGPU_SIGNUP_CODE", workflow)
        self.assertLess(workflow.index("php occ upgrade --no-interaction"), workflow.index("php occ app:enable files_external"))
        self.assertIn('nextcloud/branding:/var/www/html/custom_apps/umn_branding:ro', workflow)
        self.assertIn("overwrite.cli.url --type=string --value=https://share.cloud.umn.internal", workflow)
        cloud_source = (Path(__file__).resolve().parents[1] / "server" / "umn_cloud.py").read_text(encoding="utf-8")
        self.assertIn('SHARE_HOST = os.environ.get("UMN_CLOUD_SHARE_HOST", "share.cloud.umn.internal")', cloud_source)
        self.assertIn("if host in {NEXTCLOUD_HOST, SHARE_HOST}", cloud_source)
        self.assertIn("share_create_response", cloud_source)
        self.assertIn("share.cloud.umn.internal", cloud_source)
        self.assertIn("cache_snapshot_latest_internal", cloud_source)
        self.assertIn('@bp.get("/cloud/password/forgot")', cloud_source)
        self.assertIn('@bp.route("/cloud/password/reset", methods=["GET", "POST"])', cloud_source)
        self.assertIn("password_reset_tokens", cloud_source)
        self.assertIn("Emailul nu a fost trimis", cloud_source)
        self.assertIn("speedLabel(instantRate)", cloud_source)
        self.assertIn("_queue_vault_sync()", cloud_source)
        self.assertIn("X-UMN-Vault-Sync-Queued", cloud_source)
        self.assertIn('_cache_snapshot_start(user, str(relative), "file")', cloud_source)
        self.assertIn('_cache_snapshot_start(user, str(relative), "folder")', cloud_source)
        app_source = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "AppInfo" / "Application.php").read_text(encoding="utf-8")
        self.assertIn("Util::addScript(self::APP_ID, \"cache-progress\")", app_source)
        self.assertIn("umn-nextcloud-cache-token:/run/umn-cloud-cache-bridge.token:ro", workflow)
        progress_js = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "js" / "cache-progress.js").read_text(encoding="utf-8")
        self.assertIn("renderTransfer(event.loaded, event.total, speed, url)", progress_js)
        self.assertIn("function retryPoll(message)", progress_js)
        self.assertIn("Waiting for Admin to register the file snapshot.", progress_js)
        self.assertIn("progress service returned HTTP", progress_js)
        self.assertIn("Nextcloud rejected the file operation (HTTP ", progress_js)
        self.assertIn("addEventListener('error'", progress_js)
        self.assertIn("files_accesscontrol", workflow)
        self.assertIn("Disabled files_accesscontrol", workflow)
        progress_controller = (Path(__file__).resolve().parents[1] / "nextcloud" / "umn_auth" / "lib" / "Controller" / "CacheProgressController.php").read_text(encoding="utf-8")
        self.assertIn("IClientService", progress_controller)
        self.assertIn("Cache progress is temporarily unavailable", progress_controller)
        self.assertNotIn("curl_init(", progress_controller)
        spawner_source = (Path(__file__).resolve().parents[1] / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("except subprocess.TimeoutExpired as exc:", spawner_source)
        self.assertIn("timeout=35,check=False", spawner_source)
        bridge = (Path(__file__).resolve().parents[1] / ".github" / "actions" / "umn-cloud-cache" / "bridge.js").read_text(encoding="utf-8")
        self.assertIn('stdio:["ignore",workerLogFd,workerLogFd]', bridge)

    def test_upload_limit_is_configured_and_413_is_json(self):
        self.assertGreaterEqual(self.app.config["MAX_CONTENT_LENGTH"],
                                umn_cloud.MAX_FILE_BYTES + 2 * 1024 * 1024)
        client = self.create_account()
        home = client.get("/cloud/", base_url="https://cloud.test")
        csrf = re.search(r'const csrf = "([^"]+)"', home.get_data(as_text=True)).group(1)
        response = client.post(
            "/cloud/api/upload", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            data={"path": "", "file": (io.BytesIO(b"x" * (umn_cloud.MAX_FILE_BYTES + 1)), "too-large.bin")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.get_json()["error"], "file_too_large")


    def test_folder_share_downloads_a_zip_of_decrypted_files(self):
        client = self.create_account()
        home = client.get("/cloud/", base_url="https://cloud.test")
        csrf = re.search(r'const csrf = "([^"]+)"', home.get_data(as_text=True)).group(1)
        made = client.post(
            "/cloud/api/mkdir", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf}, json={"path": "", "name": "SharedFolder"},
        )
        self.assertEqual(made.status_code, 200)
        upload = client.post(
            "/cloud/api/upload", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            data={"path": "SharedFolder", "file": (io.BytesIO(b"folder content"), "nested.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(upload.status_code, 200)
        created = client.post(
            "/cloud/api/share", base_url="https://cloud.test",
            headers={"X-CSRF-Token": csrf},
            json={"path": "SharedFolder", "days": 1},
        )
        self.assertEqual(created.status_code, 200)
        self.assertFalse(created.get_json()["password_protected"])
        token = created.get_json()["url"].rsplit("/", 1)[-1]
        response = self.app.test_client().get(
            "/share/SharedFolder/" + token, base_url="https://share.cloud.umn.internal",
        )
        self.assertEqual(response.status_code, 200)
        import zipfile
        with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
            self.assertEqual(archive.read("nested.txt"), b"folder content")


    def test_webdav_bridge_authenticates_um_n_cloud_accounts_and_keeps_files_encrypted(self):
        client = self.create_account()
        credentials = __import__("base64").b64encode(
            b"clouduser@mail.umn.internal:Correct-Horse-Battery-1!"
        ).decode("ascii")
        headers = {"Authorization": "Basic " + credentials}
        unauthorized = self.app.test_client().put(
            "/cloud/webdav/new.txt", base_url="http://127.0.0.1:8787",
            data=b"not allowed",
        )
        self.assertEqual(unauthorized.status_code, 401)
        webdav = self.app.test_client()
        with patch.object(umn_cloud, "_queue_vault_sync", return_value=True), \
             patch.object(umn_cloud, "_cache_snapshot_start", return_value=("b" * 32, None)) as snapshot:
            created = webdav.put(
                "/cloud/webdav/webdav.txt", base_url="http://127.0.0.1:8787",
                headers=headers, data=b"WebDAV private content",
            )
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.headers.get("X-UMN-Cache-Job-ID"), "b" * 32)
        self.assertEqual(snapshot.call_args.args[1:], ("webdav.txt", "file"))
        authenticated_head = webdav.head(
            "/cloud/webdav/", base_url="http://127.0.0.1:8787", headers=headers,
        )
        self.assertEqual(authenticated_head.status_code, 200)
        with patch.object(umn_cloud, "_queue_vault_sync", return_value=True), \
             patch.object(umn_cloud, "_cache_snapshot_start", return_value=("c" * 32, None)) as folder_snapshot:
            folder = webdav.open(
                "/cloud/webdav/Reports", base_url="http://127.0.0.1:8787",
                method="MKCOL", headers=headers,
            )
        self.assertEqual(folder.status_code, 201)
        self.assertEqual(folder.headers.get("X-UMN-Cache-Job-ID"), "c" * 32)
        self.assertEqual(folder_snapshot.call_args.args[1:], ("Reports", "folder"))
        with umn_cloud.db() as conn:
            user_id = conn.execute("SELECT user_id FROM accounts WHERE username='clouduser'").fetchone()["user_id"]
        stored = Path(umn_cloud.DATA_ROOT) / "users" / user_id / "webdav.txt"
        self.assertTrue(stored.read_bytes().startswith(umn_cloud.FILE_MAGIC))
        self.assertNotIn(b"WebDAV private content", stored.read_bytes())
        listing = webdav.open(
            "/cloud/webdav/", base_url="http://127.0.0.1:8787",
            method="PROPFIND", headers={**headers, "Depth": "1"},
        )
        self.assertEqual(listing.status_code, 207)
        self.assertIn("webdav.txt", listing.get_data(as_text=True))
        self.assertIn(">22</", listing.get_data(as_text=True))
        with umn_cloud.db() as conn:
            quota_user = dict(conn.execute(
                "SELECT user_id,quota_bytes FROM accounts WHERE username='clouduser'"
            ).fetchone())
        used_bytes, _ = umn_cloud._usage(quota_user)
        root_properties = ET.fromstring(listing.data).find(".//{DAV:}prop")
        self.assertEqual(root_properties.find("{DAV:}quota-used-bytes").text, str(used_bytes))
        self.assertEqual(
            root_properties.find("{DAV:}quota-available-bytes").text,
            str(max(0, quota_user["quota_bytes"] - used_bytes)),
        )
        downloaded = webdav.get(
            "/cloud/webdav/webdav.txt", base_url="http://127.0.0.1:8787",
            headers=headers,
        )
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.data, b"WebDAV private content")

        # Nextcloud's DAV storage probes a dot-prefixed temporary name before
        # creating a file. It must receive 404 (not 400) and then be able to PUT.
        hidden_path = ".umn-progress-smoke-test.txt"
        missing_hidden = webdav.open(
            "/cloud/webdav/" + hidden_path, base_url="http://127.0.0.1:8787",
            method="PROPFIND", headers={**headers, "Depth": "0"},
        )
        self.assertEqual(missing_hidden.status_code, 404)
        with patch.object(umn_cloud, "_queue_vault_sync", return_value=True), \
             patch.object(umn_cloud, "_cache_snapshot_start", return_value=("d" * 32, None)):
            hidden_upload = webdav.put(
                "/cloud/webdav/" + hidden_path, base_url="http://127.0.0.1:8787",
                headers=headers, data=b"Nextcloud temporary upload probe",
            )
        self.assertEqual(hidden_upload.status_code, 201)
        self.assertEqual(hidden_upload.headers.get("X-UMN-Cache-Job-ID"), "d" * 32)
        with self.assertRaises(ValueError):
            umn_cloud._safe_relative(".umn-folder")


    def test_webdav_put_stays_successful_when_post_commit_audit_or_vault_queue_fails(self):
        client = self.create_account()
        credentials = __import__("base64").b64encode(
            b"clouduser@mail.umn.internal:Correct-Horse-Battery-1!"
        ).decode("ascii")
        headers = {"Authorization": "Basic " + credentials}
        webdav = self.app.test_client()
        with (
            patch.object(umn_cloud, "_audit", side_effect=RuntimeError("simulated audit outage")),
            patch.object(umn_cloud, "_queue_vault_sync", side_effect=RuntimeError("simulated Vault queue outage")),
            patch.object(umn_cloud, "_cache_snapshot_start", return_value=("e" * 32, None)),
        ):
            response = webdav.put(
                "/cloud/webdav/post-commit-resilience.txt",
                base_url="http://127.0.0.1:8787",
                headers=headers,
                data=b"durably committed despite secondary outages",
            )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.headers.get("X-UMN-Cache-Job-ID"), "e" * 32)
        with umn_cloud.db() as conn:
            user_id = conn.execute(
                "SELECT user_id FROM accounts WHERE username='clouduser'"
            ).fetchone()["user_id"]
        stored = Path(umn_cloud.DATA_ROOT) / "users" / user_id / "post-commit-resilience.txt"
        self.assertTrue(stored.is_file())
        self.assertTrue(stored.read_bytes().startswith(umn_cloud.FILE_MAGIC))
        self.assertEqual(
            umn_cloud._decrypt_file(user_id, stored.read_bytes()),
            b"durably committed despite secondary outages",
        )

    def test_filestash_configuration_uses_um_n_cloud_passthrough_credentials(self):
        with tempfile.TemporaryDirectory(prefix="umn-filestash-config-") as directory:
            with patch.dict(os.environ, {
                "UMN_CLOUD_FILESTASH_HOST": "files.cloud.umn.internal",
                "UMN_CLOUD_WEBDAV_INTERNAL_URL": "http://100.64.0.10:8787/cloud/webdav/",
                "UMN_CLOUD_FILESTASH_STATE_DIR": directory,
            }):
                script = Path(__file__).resolve().parent / "umn-cloud-filestash.py"
                spec = importlib.util.spec_from_file_location("umn_cloud_filestash_test", script)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                module.main()
            config = __import__("json").loads(
                (Path(directory) / "config" / "config.json").read_text(encoding="utf-8")
            )
            self.assertEqual(config["general"]["host"], "files.cloud.umn.internal")
            self.assertEqual(config["middleware"]["identity_provider"]["type"], "passthrough")
            mapping = __import__("json").loads(config["middleware"]["attribute_mapping"]["params"])
            self.assertEqual(mapping["umn-cloud"]["type"], "webdav")
            self.assertEqual(mapping["umn-cloud"]["username"], "{{ .user }}")
            self.assertEqual(mapping["umn-cloud"]["password"], "{{ .password }}")

    def test_filestash_reverse_proxy_routes_only_the_configured_hostname(self):
        class FakeUpstream:
            status_code = 200
            headers = {"Content-Type": "text/plain"}
            def iter_content(self, chunk_size):
                yield b"filestash-upstream"
            def close(self):
                pass
        with patch("umn_cloud.requests.Session.request", autospec=True, return_value=FakeUpstream()) as mocked:
            response = self.app.test_client().get("/about", base_url="https://files.cloud.umn.internal")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"filestash-upstream")
        self.assertFalse(mocked.call_args.args[0].trust_env)
        self.assertEqual(mocked.call_args.args[1], "GET")
        blocked = self.app.test_client().get("/about", base_url="https://other.test")
        self.assertEqual(blocked.status_code, 404)


    def test_legacy_nextcloud_password_sync_route_is_removed(self):
        response = self.app.test_client().get(
            "/cloud/sync-nextcloud", base_url="https://signup.test"
        )
        self.assertEqual(response.status_code, 404)

    def test_signup_creates_one_shared_identity_without_local_nextcloud_provisioning(self):
        self.create_account()
        with umn_cloud.db() as conn:
            pending = conn.execute(
                "SELECT COUNT(*) AS n FROM pending_signups"
            ).fetchone()["n"]
            account = conn.execute(
                "SELECT username,email,password_salt,password_hash,status "
                "FROM accounts WHERE username='clouduser'"
            ).fetchone()
            pending_columns = {
                row["name"] for row in conn.execute(
                    "PRAGMA table_info(pending_signups)"
                )
            }
        self.assertEqual(pending, 0)
        self.assertEqual(account["username"], "clouduser")
        self.assertEqual(account["email"], "clouduser@mail.umn.internal")
        self.assertEqual(account["status"], "active")
        self.assertEqual(len(bytes(account["password_salt"])), 16)
        self.assertEqual(len(bytes(account["password_hash"])), 32)
        self.assertNotIn("encrypted_password", pending_columns)
        self.assertNotIn(b"Correct-Horse-Battery-1!", bytes(account["password_hash"]))

    def test_pending_signup_stores_only_the_shared_database_password_hash(self):
        page = self.signup_client.get(
            "/cloud/sign-up", base_url="https://signup.test"
        )
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = self.signup_client.post(
            "/cloud/sign-up", base_url="https://signup.test",
            data={
                "csrf": csrf,
                "username": "pendinguser",
                "email": "pendinguser@mail.umn.internal",
                "password": "Correct-Horse-Battery-3!",
                "password_confirm": "Correct-Horse-Battery-3!",
            },
        )
        self.assertEqual(response.status_code, 200)
        pending_id = self.hidden_value(response.get_data(as_text=True), "pending_id")
        with umn_cloud.db() as conn:
            row = conn.execute(
                "SELECT password_salt,password_hash FROM pending_signups WHERE pending_id=?",
                (pending_id,),
            ).fetchone()
            columns = {
                item["name"] for item in conn.execute(
                    "PRAGMA table_info(pending_signups)"
                )
            }
        self.assertNotIn("encrypted_password", columns)
        self.assertEqual(len(bytes(row["password_salt"])), 16)
        self.assertEqual(
            bytes(row["password_hash"]),
            umn_cloud._hash_password(
                "Correct-Horse-Battery-3!", bytes(row["password_salt"])
            ),
        )

    def test_init_db_removes_legacy_encrypted_pending_password_column(self):
        with umn_cloud.db() as conn:
            conn.execute("ALTER TABLE pending_signups ADD COLUMN encrypted_password BLOB")
        umn_cloud.init_db()
        with umn_cloud.db() as conn:
            columns = {
                row["name"] for row in conn.execute(
                    "PRAGMA table_info(pending_signups)"
                )
            }
        self.assertNotIn("encrypted_password", columns)

    def test_umn_signin_uses_the_shared_account_without_secondary_nextcloud_sync(self):
        self.create_account()
        client = self.app.test_client()
        page = client.get("/cloud/sign-in", base_url="https://cloud.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = client.post(
            "/cloud/sign-in", base_url="https://cloud.test",
            data={
                "csrf": csrf,
                "identity": "clouduser@mail.umn.internal",
                "password": "Correct-Horse-Battery-1!",
            },
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "/")
        self.assertIn("umn_cloud_session", response.headers.get("Set-Cookie", ""))

    def test_same_account_password_authenticates_um_n_cloud_webdav(self):
        self.create_account()
        token = base64.b64encode(
            b"clouduser:Correct-Horse-Battery-1!"
        ).decode("ascii")
        response = self.app.test_client().open(
            "/cloud/webdav/", base_url="https://cloud.test",
            method="PROPFIND", headers={
                "Authorization": "Basic " + token,
                "Depth": "0",
            },
        )
        self.assertEqual(response.status_code, 207)

    def test_nextcloud_oidc_routes_and_database_tables_are_removed(self):
        response = self.app.test_client().get(
            "/nextcloud/openid/.well-known/openid-configuration",
            base_url="https://api.umn.internal",
        )
        self.assertEqual(response.status_code, 404)
        with umn_cloud.db() as conn:
            tables = {
                row["name"] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        self.assertFalse(any(name.startswith("oidc_") for name in tables))

    def test_nextcloud_proxy_preserves_duplicate_cookie_headers(self):
        class RawHeaders:
            def getlist(self, name):
                return ["a=first; Path=/; Secure", "b=second; Path=/; Secure"] if name.lower() == "set-cookie" else []

        class FakeUpstream:
            status_code = 200
            headers = {"Content-Type": "text/plain"}
            raw = type("Raw", (), {"headers": RawHeaders()})()
            def iter_content(self, chunk_size):
                yield b"ok"
            def close(self):
                pass

        cookie_header = "a=old; a=current; b=present"
        with patch("umn_cloud.requests.Session.request", autospec=True, return_value=FakeUpstream()) as mocked:
            response = self.app.test_client(use_cookies=False).get(
                "/login", base_url="https://cloud.umn.internal",
                headers={"Cookie": cookie_header},
            )
        self.assertEqual(mocked.call_args.kwargs["headers"]["Cookie"], cookie_header)
        self.assertNotIn("cookies", mocked.call_args.kwargs)
        self.assertEqual(response.headers.getlist("Set-Cookie"),
                         ["a=first; Path=/; Secure", "b=second; Path=/; Secure"])

    def test_nextcloud_proxy_forwards_webdav_propfind_method(self):
        class FakeUpstream:
            status_code = 207
            headers = {"Content-Type": "application/xml"}
            def iter_content(self, chunk_size):
                yield b"<d:multistatus/>"
            def close(self):
                pass

        body = b"<d:propfind xmlns:d='DAV:'><d:prop/></d:propfind>"
        with patch("umn_cloud.requests.Session.request", autospec=True, return_value=FakeUpstream()) as mocked:
            response = self.app.test_client(use_cookies=False).open(
                "/remote.php/dav/files/clouduser/",
                base_url="https://cloud.umn.internal",
                method="PROPFIND",
                data=body,
                content_type="application/xml",
                headers={"Depth": "0"},
            )
        self.assertEqual(response.status_code, 207)
        self.assertEqual(mocked.call_args.args[1], "PROPFIND")
        self.assertEqual(mocked.call_args.args[2],
                         "http://127.0.0.1:8081/remote.php/dav/files/clouduser/")
        self.assertEqual(mocked.call_args.kwargs["data"], body)
        self.assertEqual(mocked.call_args.kwargs["headers"]["Depth"], "0")

    def test_nextcloud_proxy_forwards_login_form_body_bytes(self):
        class FakeUpstream:
            status_code = 303
            headers = {"Content-Type": "text/html", "Location": "/index.php/login"}
            def iter_content(self, chunk_size):
                yield b""
            def close(self):
                pass

        body = (
            b"user=umn-auth-smoke&password=not-a-real-password"
            b"&requesttoken=fresh-session-token&rememberme=0"
        )
        with patch("umn_cloud.requests.Session.request", autospec=True, return_value=FakeUpstream()) as mocked:
            response = self.app.test_client(use_cookies=False).post(
                "/index.php/login",
                base_url="https://cloud.umn.internal",
                data=body,
                content_type="application/x-www-form-urlencoded",
                headers={"Origin": "https://cloud.umn.internal", "Referer": "https://cloud.umn.internal/index.php/login"},
            )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(mocked.call_args.kwargs["data"], body)
        self.assertEqual(mocked.call_args.kwargs["headers"]["Content-Length"], str(len(body)))
        self.assertEqual(mocked.call_args.kwargs["headers"]["Content-Type"], "application/x-www-form-urlencoded")

    def test_cloud_hostname_proxies_to_nextcloud_and_legacy_hostname_keeps_um_n_ui(self):
        class FakeUpstream:
            status_code = 200
            headers = {"Content-Type": "text/html"}
            def iter_content(self, chunk_size):
                yield b"nextcloud-ui"
            def close(self):
                pass
        with patch("umn_cloud.requests.Session.request", autospec=True, return_value=FakeUpstream()) as mocked:
            response = self.app.test_client().get("/", base_url="https://cloud.umn.internal")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"nextcloud-ui")
        self.assertFalse(mocked.call_args.args[0].trust_env)
        self.assertEqual(mocked.call_args.args[1], "GET")
        self.assertEqual(mocked.call_args.args[2], "http://127.0.0.1:8081/")
        legacy = self.app.test_client().get("/", base_url="https://cloud.test")
        self.assertEqual(legacy.status_code, 308)
        self.assertEqual(legacy.headers["Location"], "https://cloud.test/cloud/")


if __name__ == "__main__":
    unittest.main(verbosity=2)
