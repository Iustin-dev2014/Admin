"""Tests for NEXORA's independent account store."""
import asyncio
import inspect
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
        with patch.object(hub, "send_verification_email") as send:
            hub.create_pending_signup("alice", "alice@mail.umn.internal", "correct-horse-battery")
        with patch.object(hub, "deliver_onboarding_email"):
            hub.verify_pending_signup("alice@mail.umn.internal", send.call_args.args[1])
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
            with patch.object(hub, "send_verification_email") as send:
                hub.create_pending_signup("sharedname", "same@mail.umn.internal", "correct-horse-battery")
            with patch.object(hub, "deliver_onboarding_email"):
                hub.verify_pending_signup("same@mail.umn.internal", send.call_args.args[1])
        self.assertEqual(hub.account("sharedname")["username"], "sharedname")

    def test_jupyterhub_authenticator_accepts_the_nexora_local_account(self):
        with patch.object(hub, "send_verification_email") as send:
            hub.create_pending_signup("authuser", "authuser@mail.umn.internal", "correct-horse-battery")
        with patch.object(hub, "deliver_onboarding_email"):
            hub.verify_pending_signup("authuser@mail.umn.internal", send.call_args.args[1])
        authenticator = hub.UMNIdentityAuthenticator()
        result = asyncio.run(authenticator.authenticate(
            None, {"username": "authuser", "password": "correct-horse-battery"}
        ))
        self.assertEqual(result, "authuser")

    def test_email_verification_required_before_account_creation(self):
        with patch.object(hub, "send_verification_email") as send:
            hub.create_pending_signup("pendinguser", "pending@mail.umn.internal", "correct-horse-battery")
        self.assertIsNone(hub.account("pendinguser"))
        code = send.call_args.args[1]
        self.assertRegex(code, r"^[A-Za-z0-9]{24}$")
        with self.assertRaises(ValueError):
            hub.verify_pending_signup("pending@mail.umn.internal", "A" * 24)
        self.assertIsNone(hub.account("pendinguser"))
        with patch.object(hub, "deliver_onboarding_email"):
            hub.verify_pending_signup("pending@mail.umn.internal", code)
        self.assertGreater(hub.account("pendinguser")["email_verified_at"], 0)

    def test_username_and_email_are_unique_case_insensitively(self):
        with patch.object(hub, "send_verification_email") as send:
            hub.create_pending_signup("Alice", "alice@mail.umn.internal", "correct-horse-battery")
        with patch.object(hub, "deliver_onboarding_email"):
            hub.verify_pending_signup("alice@mail.umn.internal", send.call_args.args[1])
        with self.assertRaises(ValueError):
            hub.create_pending_signup("alice", "other@mail.umn.internal", "correct-horse-battery")
        with self.assertRaises(ValueError):
            hub.create_pending_signup("other", "ALICE@mail.umn.internal", "correct-horse-battery")

    def test_reserved_admin_name_and_short_password_are_rejected(self):
        with self.assertRaises(RuntimeError):
            hub.create_account("validuser", "user@mail.umn.internal", "correct-horse-battery")
        with self.assertRaises(ValueError):
            hub.create_pending_signup("admin", "admin@mail.umn.internal", "correct-horse-battery")
        with self.assertRaises(ValueError):
            hub.create_pending_signup("validuser", "user@mail.umn.internal", "short")


    def test_legacy_cleanup_preserves_unverified_accounts_and_workspace_files(self):
        with patch.object(hub, "send_verification_email") as send:
            hub.create_pending_signup("verifieduser", "verified@mail.umn.internal", "correct-horse-battery")
        with patch.object(hub, "deliver_onboarding_email"):
            hub.verify_pending_signup("verified@mail.umn.internal", send.call_args.args[1])
        with hub.connect() as db:
            db.execute(
                "INSERT INTO accounts(username,email,password_salt,password_hash,status,created_at,email_verified_at) VALUES(?,?,?,?,?,?,?)",
                ("legacyuser", "legacy@mail.umn.internal", b"x" * 16, b"y" * 32, "active", 1, 0),
            )
        workspace = Path(self.temp.name) / "workspaces" / "legacyuser"
        workspace.mkdir(parents=True)
        marker = workspace / "important.ipynb"
        marker.write_text("user data must survive")
        with patch("server.umn_nexora_spawner.workspace_path",
                   side_effect=lambda name: Path(self.temp.name) / "workspaces" / name):
            removed = hub.purge_legacy_accounts()
        self.assertEqual(removed, 0)
        self.assertIsNotNone(hub.account("verifieduser"))
        self.assertIsNotNone(hub.account("legacyuser"))
        self.assertEqual(marker.read_text(), "user data must survive")

    def test_signup_csrf_is_browser_scoped_and_validated_without_jupyterhub_ip_identity(self):
        class FakeHandler:
            _xsrf_safe_methods = {"GET", "HEAD", "OPTIONS"}
            _signup_session_cookie = hub.NexoraSignupBaseHandler._signup_session_cookie
            _signup_csrf_message = hub.NexoraSignupBaseHandler._signup_csrf_message
            _signup_session = hub.NexoraSignupBaseHandler._signup_session
            _signup_csrf_token = hub.NexoraSignupBaseHandler._signup_csrf_token

            def __init__(self):
                self.cookie = None
                self.options = None
                self.body = None
                self.request = type("Request", (), {"method": "GET", "headers": {}, "remote_ip": "192.0.2.1"})()

            def get_cookie(self, name):
                return self.cookie

            def set_cookie(self, name, value, **kwargs):
                self.cookie = value
                self.options = kwargs

            def get_body_argument(self, name, default=None):
                return self.body if name == "_xsrf" else default

        first = FakeHandler()
        token = hub.NexoraSignupBaseHandler.xsrf_token.fget(first)
        self.assertEqual(len(token), 64)
        self.assertTrue(first.options["secure"])
        self.assertTrue(first.options["httponly"])
        self.assertEqual(first.options["samesite"], "Lax")
        self.assertEqual(first.options["path"], "/")

        # A change in the client's IP between GET and POST does not change the
        # browser token; only the browser's HttpOnly session cookie matters.
        first.request.method = "POST"
        first.request.remote_ip = "2001:db8::42"
        first.body = token.decode("ascii")
        hub.NexoraSignupBaseHandler.check_xsrf_cookie(first)

        first.body = "0" * 64
        with self.assertRaises(hub.HTTPError):
            hub.NexoraSignupBaseHandler.check_xsrf_cookie(first)

        second = FakeHandler()
        second_token = hub.NexoraSignupBaseHandler.xsrf_token.fget(second)
        self.assertNotEqual(token, second_token)
        second.request.method = "POST"
        second.body = token.decode("ascii")
        with self.assertRaises(hub.HTTPError):
            hub.NexoraSignupBaseHandler.check_xsrf_cookie(second)

        second.body = None
        with self.assertRaises(hub.HTTPError):
            hub.NexoraSignupBaseHandler.check_xsrf_cookie(second)

    def test_nexora_extra_handlers_are_prefixed_once_under_hub_for_xsrf_cookies(self):
        from jupyterhub.app import JupyterHub
        from traitlets.config import Config

        config = Config()
        hub.configure(config)
        handlers = JupyterHub.add_url_prefix("/hub/", list(config.JupyterHub.extra_handlers))
        paths = {handler[0] for handler in handlers}
        self.assertNotIn("/hub/nexora/sign-up", paths)
        self.assertNotIn("/hub/nexora/verify-email", paths)
        self.assertNotIn("/hub/nexora/resend-code", paths)
        self.assertNotIn("/hub/home/?$", paths)
        self.assertIn("/hub/nexora/?$", paths)
        self.assertIn("/hub/lab/?$", paths)
        self.assertNotIn("default_url", config.JupyterHub)
        self.assertEqual(config.Spawner.default_url, "/lab")
        self.assertIn("/hub/nexora/account", paths)
        self.assertIn("/hub/nexora/api/oneshot", paths)
        self.assertIn("/hub/nexora/api/root-restart", paths)
        self.assertIn("/hub/nexora/api/accelerator", paths)
        self.assertIn("class NexoraAcceleratorHandler", inspect.getsource(hub))
        self.assertIn("class NexoraRootRestartHandler", inspect.getsource(hub))
        self.assertIn('self.redirect("/hub/spawn?"', inspect.getsource(hub.NexoraLabRedirectHandler.get))
        self.assertNotIn("/hub/hub/nexora/sign-up", paths)


if __name__ == "__main__":
    unittest.main()
