"""Tests for NEXORA's independent account store."""
import asyncio
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from server import umn_nexora_hub as hub
except ImportError:
    hub = None


@unittest.skipIf(hub is None, "NEXORA identity tests require the JupyterHub runtime dependencies")
class NexoraIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "nexora.sqlite3"
        self.patch_db = patch.object(hub, "NEXORA_DB", self.db_path)
        self.patch_db.start()
        hub.init_db()

    def tearDown(self):
        self.patch_db.stop()
        self.temp.cleanup()

    def test_account_is_created_and_authenticated_from_nexora_database(self):
        hub.create_account("alice", "alice@mail.umn.internal", "correct-horse-battery")
        row = hub.account("ALICE")
        self.assertIsNotNone(row)
        self.assertEqual(row["username"], "alice")
        self.assertTrue(hub.password_matches(row, "correct-horse-battery"))
        self.assertFalse(hub.password_matches(row, "wrong-password"))

    def test_cloud_identity_collision_does_not_apply_to_nexora(self):
        cloud_db = Path(self.temp.name) / "cloud.sqlite3"
        with sqlite3.connect(cloud_db) as db:
            db.execute("CREATE TABLE accounts(username TEXT PRIMARY KEY,email TEXT)")
            db.execute("INSERT INTO accounts(username,email) VALUES(?,?)",
                       ("sharedname", "same@mail.umn.internal"))
        with patch.dict(os.environ, {"UMN_CLOUD_DB_PATH": str(cloud_db)}):
            hub.create_account("sharedname", "same@mail.umn.internal", "correct-horse-battery")
        self.assertEqual(hub.account("sharedname")["username"], "sharedname")

    def test_jupyterhub_authenticator_accepts_the_nexora_local_account(self):
        hub.create_account("authuser", "authuser@mail.umn.internal", "correct-horse-battery")
        authenticator = hub.UMNIdentityAuthenticator()
        result = asyncio.run(authenticator.authenticate(
            None, {"username": "authuser", "password": "correct-horse-battery"}
        ))
        self.assertEqual(result, "authuser")

    def test_username_and_email_are_unique_case_insensitively(self):
        hub.create_account("Alice", "alice@mail.umn.internal", "correct-horse-battery")
        with self.assertRaises(sqlite3.IntegrityError):
            hub.create_account("alice", "other@mail.umn.internal", "correct-horse-battery")
        with self.assertRaises(sqlite3.IntegrityError):
            hub.create_account("other", "ALICE@mail.umn.internal", "correct-horse-battery")

    def test_reserved_admin_name_and_short_password_are_rejected(self):
        with self.assertRaises(ValueError):
            hub.create_account("admin", "admin@mail.umn.internal", "correct-horse-battery")
        with self.assertRaises(ValueError):
            hub.create_account("validuser", "user@mail.umn.internal", "short")

    def test_nexora_extra_handlers_are_prefixed_once_under_hub_for_xsrf_cookies(self):
        from jupyterhub.app import JupyterHub
        from traitlets.config import Config

        config = Config()
        hub.configure(config)
        handlers = JupyterHub.add_url_prefix("/hub/", list(config.JupyterHub.extra_handlers))
        paths = {handler[0] for handler in handlers}
        self.assertIn("/hub/nexora/sign-up", paths)
        self.assertIn("/hub/nexora/account", paths)
        self.assertIn("/hub/nexora/api/oneshot", paths)
        self.assertNotIn("/hub/hub/nexora/sign-up", paths)


if __name__ == "__main__":
    unittest.main()
