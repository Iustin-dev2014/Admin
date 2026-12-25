from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from server import umn_service_admin as admin


class ServiceAdminTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.cloud = self.root / "cloud.sqlite3"
        self.nexora = self.root / "nexora.sqlite3"
        self.mail = self.root / "mailboxes.json"
        with sqlite3.connect(self.cloud) as db:
            db.executescript("""
                CREATE TABLE accounts(user_id TEXT PRIMARY KEY,username TEXT,email TEXT,quota_bytes INTEGER,plan TEXT,billing_owner TEXT,quota_source TEXT,status TEXT,created_at INTEGER,last_login_at INTEGER,session_version INTEGER,sharing_enabled INTEGER);
                CREATE TABLE shares(share_id TEXT PRIMARY KEY,user_id TEXT,revoked_at INTEGER);
                CREATE TABLE trash(trash_id TEXT PRIMARY KEY,user_id TEXT);
                CREATE TABLE audit(event_id INTEGER PRIMARY KEY AUTOINCREMENT,user_id TEXT,action TEXT,detail TEXT,created_at INTEGER);
                INSERT INTO accounts VALUES('cloud-1','alice','alice@mail.umn.internal',104857600,'free','alice','plan','active',1,2,1,1);
                INSERT INTO shares VALUES('share-1','cloud-1',NULL);
                INSERT INTO trash VALUES('trash-1','cloud-1');
            """)
        with sqlite3.connect(self.nexora) as db:
            db.executescript("""
                CREATE TABLE accounts(username TEXT PRIMARY KEY,email TEXT,status TEXT,created_at INTEGER,email_verified_at INTEGER);
                CREATE TABLE sanctions(username TEXT PRIMARY KEY,status TEXT,reason TEXT,created_at INTEGER,expires_at INTEGER,created_by TEXT);
                CREATE TABLE nexora_sessions(username TEXT PRIMARY KEY,started_at INTEGER,deadline INTEGER,budget_seconds INTEGER);
                CREATE TABLE onboarding_emails(username TEXT PRIMARY KEY,email TEXT,status TEXT,attempts INTEGER);
                CREATE TABLE jobs(id TEXT PRIMARY KEY,username TEXT,state TEXT);
                CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT,action TEXT,detail TEXT,created_at INTEGER);
                INSERT INTO accounts VALUES('alice','alice@example.com','active',1,2);
                INSERT INTO nexora_sessions VALUES('alice',10,500,300);
                INSERT INTO jobs VALUES('job-1','alice','running');
            """)
        self.mail.write_text(json.dumps({"schema_version":1,"mailboxes":{"mail-1":{"email":"alice@mail.umn.internal","status":"active","localpart":"alice","stalwart_id":"stalwart-1","password_ciphertext":"encrypted","newsletter_subscribed":True}}}),encoding="utf-8")
        self.stack = (
            patch.object(admin, "CLOUD_DB", self.cloud),
            patch.object(admin, "NEXORA_DB", self.nexora),
            patch.object(admin, "MAILBOXES_FILE", self.mail),
        )
        for item in self.stack:
            item.start()

    def tearDown(self):
        for item in reversed(self.stack):
            item.stop()
        self.temp.cleanup()

    def test_cloud_inventory_hides_secrets_and_exposes_account_limits(self):
        result = admin.list_accounts("cloud")
        self.assertEqual(result["accounts"][0]["username"], "alice")
        self.assertEqual(result["accounts"][0]["active_shares"], 1)
        self.assertNotIn("password_hash", result["accounts"][0])
        self.assertIn("set_quota", result["actions"])

    def test_cloud_quota_and_session_revocation_are_applied(self):
        admin.apply_account_action("cloud", "cloud-1", "set_quota", {"quota_bytes": 200 * 1024 * 1024})
        admin.apply_account_action("cloud", "cloud-1", "revoke_sessions", {})
        admin.apply_account_action("cloud", "cloud-1", "set_billing_owner", {"billing_owner":"finance-admin"})
        with sqlite3.connect(self.cloud) as db:
            row = db.execute("SELECT quota_bytes,quota_source,session_version,billing_owner FROM accounts WHERE user_id='cloud-1'").fetchone()
        self.assertEqual(row, (200 * 1024 * 1024, "manual", 3, "finance-admin"))

    def test_cloud_rejects_allocation_over_repository_limit(self):
        with self.assertRaisesRegex(ValueError, "5 GiB"):
            admin.apply_account_action("cloud", "cloud-1", "set_quota", {"quota_bytes": 6 * 1024 * 1024 * 1024})

    def test_nexora_sanction_and_session_budget_are_audited(self):
        admin.apply_account_action("nexora", "alice", "set_sanction", {"status":"banned","reason":"policy violation"}, actor="owner")
        admin.apply_account_action("nexora", "alice", "set_session_budget", {"budget_seconds":900})
        admin.apply_account_action("nexora", "alice", "set_resource_limits", {"cpu_limit":2,"memory_gib":8,"workspace_limit_mib":2048}, actor="owner")
        result = admin.list_accounts("nexora")
        account = result["accounts"][0]
        self.assertEqual(account["sanction_status"], "banned")
        self.assertEqual(account["session_budget_seconds"], 900)
        self.assertEqual(account["cpu_limit"], 2)
        self.assertEqual(account["memory_gib"], 8)
        self.assertEqual(account["workspace_limit_mib"], 2048)
        self.assertEqual(account["active_jobs"], 1)

    def test_mail_action_changes_only_newsletter_metadata(self):
        admin.apply_account_action("mail", "mail-1", "set_newsletter", {"enabled":False})
        data = json.loads(self.mail.read_text(encoding="utf-8"))
        self.assertFalse(data["mailboxes"]["mail-1"]["newsletter_subscribed"])
        self.assertNotIn("password_ciphertext", admin.list_accounts("mail")["accounts"][0])

    def test_mail_quota_is_updated_in_stalwart_and_registry(self):
        from types import SimpleNamespace
        api = SimpleNamespace(
            stalwart_jmap=lambda method, args: {"list":[{"id":"stalwart-1"}]} if method=="x:Account/get" else {},
            persist_paths=lambda paths, message: None, MAILBOXES_PATH=self.mail,
        )
        with patch.dict(sys.modules, {"umn_api":api}):
            admin.apply_account_action("mail", "mail-1", "set_quota", {"quota_bytes":2*1024*1024*1024})
        data = json.loads(self.mail.read_text(encoding="utf-8"))
        self.assertEqual(data["mailboxes"]["mail-1"]["quota_bytes"],2*1024*1024*1024)

    def test_mail_suspend_and_reactivate_preserve_original_permissions(self):
        from types import SimpleNamespace
        calls=[]
        def jmap(method,args):
            calls.append((method,args))
            if method=="x:Account/get":
                return {"list":[{"id":"stalwart-1","permissions":{"@type":"Inherit"}}]}
            return {}
        api=SimpleNamespace(stalwart_jmap=jmap,persist_paths=lambda paths,message:None,MAILBOXES_PATH=self.mail)
        with patch.dict(sys.modules,{"umn_api":api}):
            admin.apply_account_action("mail","mail-1","set_status",{"status":"suspended"})
            suspended=json.loads(self.mail.read_text(encoding="utf-8"))
            self.assertEqual(suspended["mailboxes"]["mail-1"]["status"],"suspended")
            self.assertEqual(suspended["mailboxes"]["mail-1"]["admin_suspend_original_permissions"],{"@type":"Inherit"})
            admin.apply_account_action("mail","mail-1","set_status",{"status":"active"})
        restored=json.loads(self.mail.read_text(encoding="utf-8"))
        self.assertEqual(restored["mailboxes"]["mail-1"]["status"],"active")
        self.assertNotIn("admin_suspend_original_permissions",restored["mailboxes"]["mail-1"])
        updates=[call[1]["update"]["stalwart-1"] for call in calls if call[0]=="x:Account/set"]
        self.assertTrue(updates[0]["permissions"]["disabledPermissions"]["authenticate"])
        self.assertEqual(updates[1]["permissions"],{"@type":"Inherit"})

    def test_mail_alias_is_verified_before_it_is_saved(self):
        from types import SimpleNamespace
        calls=[]
        def jmap(method,args):
            calls.append((method,args))
            if method=="x:Account/get":
                return {"list":[{"id":"stalwart-1","aliases":{}}]}
            return {}
        api = SimpleNamespace(
            stalwart_jmap=jmap, find_stalwart_domain=lambda:"domain-1",
            decrypt_mail_password=lambda value:"test-password",
            verify_stalwart_mail_login=lambda address,password: self.assertEqual(address,"alice2@mail.umn.internal"),
            persist_paths=lambda paths,message: None, MAILBOXES_PATH=self.mail,
        )
        with patch.dict("sys.modules", {"umn_api":api}):
            admin.apply_account_action("mail","mail-1","add_alias",{"localpart":"alice2"})
        data=json.loads(self.mail.read_text(encoding="utf-8"))
        self.assertEqual(data["mailboxes"]["mail-1"]["managed_aliases"][0]["localpart"],"alice2")
        self.assertEqual(calls[-1][1]["update"]["stalwart-1"]["aliases/0"]["name"],"alice2")


if __name__ == "__main__":
    unittest.main()
