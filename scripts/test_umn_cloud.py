#!/usr/bin/env python3
"""Offline security and lifecycle tests for the UMN Cloud beta.

Includes recovery of existing UMN accounts into classic local Nextcloud authentication.

This suite is intentionally network-free; live Vault sync is verified by Admin startup.
The same suite is run again whenever the Cloud account security model changes.
"""
import io
import base64
import os
import re
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flask import Flask

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import umn_cloud


class UmnCloudTests(unittest.TestCase):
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
            patch.object(umn_cloud, "_sync_vault", lambda: True),
            patch.dict(os.environ, {"UMN_GH_APP_PRIVATE_KEY": "test-cloud-encryption-key"}),
        ]
        for item in self.patches:
            item.start()
        self.nextcloud_provisioner = patch.object(umn_cloud, "_provision_nextcloud_user", return_value=True)
        self.nextcloud_provisioner_mock = self.nextcloud_provisioner.start()
        self.patches.append(self.nextcloud_provisioner)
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
        self.mail.append((recipient, subject, plain, html))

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
            [("premiumuser", "annual", "ACTIVE", umn_cloud.now()+86400, umn_cloud.now()),
             ("maxuser", "max_annual", "ACTIVE", umn_cloud.now()+86400, umn_cloud.now()),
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
        self.assertTrue(payload["vault_synced"])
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
        created = webdav.put(
            "/cloud/webdav/webdav.txt", base_url="http://127.0.0.1:8787",
            headers=headers, data=b"WebDAV private content",
        )
        self.assertEqual(created.status_code, 201)
        authenticated_head = webdav.head(
            "/cloud/webdav/", base_url="http://127.0.0.1:8787", headers=headers,
        )
        self.assertEqual(authenticated_head.status_code, 200)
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
        downloaded = webdav.get(
            "/cloud/webdav/webdav.txt", base_url="http://127.0.0.1:8787",
            headers=headers,
        )
        self.assertEqual(downloaded.status_code, 200)
        self.assertEqual(downloaded.data, b"WebDAV private content")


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


    def test_existing_umn_account_can_explicitly_sync_nextcloud_from_signup_portal(self):
        self.create_account()
        client = self.app.test_client()
        page = client.get("/cloud/sync-nextcloud", base_url="https://signup.test")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Activează accesul Nextcloud", page.get_data(as_text=True))
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = client.post(
            "/cloud/sync-nextcloud", base_url="https://signup.test",
            data={"csrf": csrf, "identity": "clouduser@mail.umn.internal",
                  "password": "Correct-Horse-Battery-1!"},
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["Location"], "https://cloud.umn.internal/index.php/login")
        call = self.nextcloud_provisioner_mock.call_args
        self.assertEqual(
            call.args,
            ("clouduser", "clouduser@mail.umn.internal", "Correct-Horse-Battery-1!"),
        )
        self.assertEqual(call.kwargs, {"reset_existing": True})

    def test_existing_umn_account_sync_rejects_wrong_password_without_touching_nextcloud(self):
        self.create_account()
        client = self.app.test_client()
        page = client.get("/cloud/sync-nextcloud", base_url="https://signup.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        provisioner_calls = self.nextcloud_provisioner_mock.call_count
        response = client.post(
            "/cloud/sync-nextcloud", base_url="https://signup.test",
            data={"csrf": csrf, "identity": "clouduser@mail.umn.internal",
                  "password": "Definitely-Wrong-Password!"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.nextcloud_provisioner_mock.call_count, provisioner_calls)

    def test_pending_signup_password_is_encrypted_and_bound_to_identity(self):
        password = "Correct-Horse-Battery-1!"
        envelope = umn_cloud._encrypt_pending_password(
            password, "pending-test-id", "clouduser@mail.umn.internal"
        )
        self.assertNotIn(password.encode("utf-8"), envelope)
        self.assertEqual(
            umn_cloud._decrypt_pending_password(
                envelope, "pending-test-id", "clouduser@mail.umn.internal"
            ),
            password,
        )
        with self.assertRaises(RuntimeError):
            umn_cloud._decrypt_pending_password(
                envelope, "different-pending-id", "clouduser@mail.umn.internal"
            )
        with self.assertRaises(RuntimeError):
            umn_cloud._decrypt_pending_password(
                envelope, "pending-test-id", "other@mail.umn.internal"
            )

    def test_signup_provisions_nextcloud_with_the_exact_verified_email_and_password(self):
        self.create_account()
        provisioner = self.nextcloud_provisioner_mock
        self.assertEqual(provisioner.call_count, 1)
        provisioner.assert_called_once_with(
            "clouduser", "clouduser@mail.umn.internal",
            "Correct-Horse-Battery-1!", reset_existing=True,
        )
        with umn_cloud.db() as conn:
            pending = conn.execute("SELECT COUNT(*) AS n FROM pending_signups").fetchone()["n"]
            account = conn.execute("SELECT email,password_hash FROM accounts WHERE username='clouduser'").fetchone()
        self.assertEqual(pending, 0)
        self.assertEqual(account["email"], "clouduser@mail.umn.internal")
        self.assertNotIn(b"Correct-Horse-Battery-1!", bytes(account["password_hash"]))

    def test_successful_umn_signin_retries_nextcloud_password_synchronization(self):
        self.create_account()
        client = self.app.test_client()
        page = client.get("/cloud/sign-in", base_url="https://cloud.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = client.post(
            "/cloud/sign-in", base_url="https://cloud.test",
            data={"csrf": csrf, "identity": "clouduser@mail.umn.internal",
                  "password": "Correct-Horse-Battery-1!"},
        )
        self.assertEqual(response.status_code, 303)
        provisioner = self.nextcloud_provisioner_mock
        self.assertEqual(provisioner.call_count, 2)
        self.assertEqual(provisioner.call_args.args,
                         ("clouduser", "clouduser@mail.umn.internal", "Correct-Horse-Battery-1!"))

    def test_signup_waits_for_nextcloud_and_keeps_encrypted_retry_state(self):
        page = self.signup_client.get("/cloud/sign-up", base_url="https://signup.test")
        csrf = self.hidden_value(page.get_data(as_text=True), "csrf")
        response = self.signup_client.post(
            "/cloud/sign-up", base_url="https://signup.test",
            data={"csrf": csrf, "username": "retryuser", "email": "retryuser@mail.umn.internal",
                  "password": "Correct-Horse-Battery-2!", "password_confirm": "Correct-Horse-Battery-2!"},
        )
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        pending_id = self.hidden_value(body, "pending_id")
        csrf = self.hidden_value(body, "csrf")
        code = re.search(r"(?<!\d)(\d{6})(?!\d)", self.mail[0][2]).group(1)
        verified = self.signup_client.post(
            "/cloud/verify", base_url="https://signup.test",
            data={"csrf": csrf, "pending_id": pending_id, "code": code},
        )
        csrf = self.hidden_value(verified.get_data(as_text=True), "csrf")
        self.nextcloud_provisioner_mock.side_effect = RuntimeError("Nextcloud temporarily unavailable")
        failed = self.signup_client.post(
            "/cloud/complete", base_url="https://signup.test",
            data={"csrf": csrf, "pending_id": pending_id, "agree": "yes"},
        )
        self.assertEqual(failed.status_code, 503)
        self.assertIn("Reîncearcă provisionarea", failed.get_data(as_text=True))
        with umn_cloud.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 0)
            pending = conn.execute(
                "SELECT encrypted_password FROM pending_signups WHERE pending_id=?", (pending_id,)
            ).fetchone()
        self.assertTrue(pending["encrypted_password"])
        self.assertEqual(
            umn_cloud._decrypt_pending_password(
                pending["encrypted_password"], pending_id, "retryuser@mail.umn.internal"
            ),
            "Correct-Horse-Battery-2!",
        )
        self.nextcloud_provisioner_mock.side_effect = None
        retry_body = failed.get_data(as_text=True)
        retry_csrf = self.hidden_value(retry_body, "csrf")
        retried = self.signup_client.post(
            "/cloud/complete", base_url="https://signup.test",
            data={"csrf": retry_csrf, "pending_id": pending_id, "agree": "yes"},
        )
        self.assertEqual(retried.status_code, 303)
        with umn_cloud.db() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending_signups").fetchone()[0], 0)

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
