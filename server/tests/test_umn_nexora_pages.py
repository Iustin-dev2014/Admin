"""Tests for the NEXORA Pages SDK and publishing contract."""
import asyncio
import hashlib
import secrets
import sys
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

SDK = Path(__file__).resolve().parents[2] / "nexora" / "python-sdk"
sys.path.insert(0, str(SDK))

import nexora
from server.umn_nexora_features import NexoraAPIHandler, NexoraPagesAuthHandler, _effective_page_access_mode, _page_access_policy, _verify_page_password
from server.umn_nexora_hub import NexoraAdminHandler, NexoraHomeHandler
from tornado.web import HTTPError


class NexoraPagesSdkTests(unittest.TestCase):
    @patch.object(nexora, "_request", return_value={
        "ok": True, "url": "https://iustin.pages.umn.internal", "subdomain": "iustin"
    })
    def test_publish_uses_requested_port_and_subdomain(self, request):
        result = nexora.publish(port=8080, subdomain="iustin")
        self.assertEqual(result, "https://iustin.pages.umn.internal")
        request.assert_called_once_with("POST", {
            "port": 8080, "subdomain": "iustin", "public": True,
            "password": None, "wake_on_request": False, "command": None
        })

    def test_publish_rejects_invalid_port(self):
        for port in (0, 80, 65536, "not-a-port"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                nexora.publish(port=port, subdomain="iustin")

    def test_publish_rejects_invalid_subdomain(self):
        for slug in ("", "-bad", "bad-", "two.labels", "a" * 64):
            with self.subTest(slug=slug), self.assertRaises(ValueError):
                nexora.publish(port=8080, subdomain=slug)

    @patch.object(nexora, "_request", return_value={
        "ok": True, "url": "https://iustin.pages.umn.internal", "subdomain": "iustin"
    })
    def test_publish_normalizes_uppercase_subdomain(self, request):
        nexora.publish(port=8080, subdomain="Iustin")
        request.assert_called_once_with("POST", {
            "port": 8080, "subdomain": "iustin", "public": True,
            "password": None, "wake_on_request": False, "command": None
        })

    @patch.object(nexora, "_request", return_value={"ok": True, "url": "https://iustin.pages.umn.internal"})
    def test_publish_supports_umn_login_only_private_mode(self, request):
        nexora.publish(port=8080, subdomain="iustin", public=False)
        request.assert_called_once_with("POST", {
            "port": 8080, "subdomain": "iustin", "public": False,
            "password": None, "wake_on_request": False, "command": None
        })

    @patch.object(nexora, "_request", return_value={"ok": True, "url": "https://iustin.pages.umn.internal"})
    def test_publish_supports_password_and_wake_on_request(self, request):
        nexora.publish(port=8080, subdomain="iustin", public=False,
                       password="correct-horse-battery", wake_on_request=True, command="python app.py")
        request.assert_called_once_with("POST", {
            "port": 8080, "subdomain": "iustin", "public": False,
            "password": "correct-horse-battery", "wake_on_request": True, "command": "python app.py"
        })


    @patch.object(nexora, "_request", return_value={"ok": True, "url": "https://iustin.pages.umn.internal"})
    def test_password_alone_is_supported_with_default_public_argument(self, request):
        nexora.publish(port=8080, subdomain="iustin", password="correct-horse-battery")
        request.assert_called_once_with("POST", {
            "port": 8080, "subdomain": "iustin", "public": False,
            "password": "correct-horse-battery", "wake_on_request": False, "command": None
        })

    def test_password_policy_overrides_public_default(self):
        self.assertEqual(_page_access_policy(True, "correct-horse-battery"), ("password", False))
        self.assertEqual(_page_access_policy(False, "correct-horse-battery"), ("password", False))
        self.assertEqual(_page_access_policy(False, None), ("login", False))
        self.assertEqual(_page_access_policy(True, None), ("public", True))

    def test_existing_legacy_password_page_fails_closed(self):
        legacy_row = {"public": 1, "access_mode": "public", "password_salt": b"salt",
                      "password_hash": b"x" * 32}
        self.assertEqual(_effective_page_access_mode(legacy_row), "password")
        private_login = {"public": 0, "access_mode": "public", "password_hash": None}
        self.assertEqual(_effective_page_access_mode(private_login), "login")

    def test_page_password_hash_verification(self):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", b"correct-horse-battery", salt, 310000, dklen=32)
        self.assertTrue(_verify_page_password("correct-horse-battery", salt, digest))
        self.assertFalse(_verify_page_password("wrong-password", salt, digest))
        self.assertFalse(_verify_page_password("correct-horse-battery", b"", digest))
        self.assertFalse(_verify_page_password("", salt, digest))

    def test_password_page_accepts_correct_basic_auth_and_rejects_wrong_password(self):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", b"correct-horse-battery", salt, 310000, dklen=32)
        page = {
            "username": "iustin", "public": 0, "access_mode": "password",
            "password_salt": salt, "password_hash": digest, "wake_on_request": 0,
            "start_command": None, "active": 1, "container_ip": "172.29.0.10", "port": 8080
        }
        class FakeDB:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, query, params):
                self.query = query
                return self
            def fetchone(self):
                return page if "FROM nexora_pages" in self.query else None
        class FakeHandler:
            def __init__(self, password):
                encoded = __import__("base64").b64encode((": "+password).replace(": ",":").encode()).decode()
                self.request = SimpleNamespace(headers={
                    "X-Original-Host": "iustin.pages.umn.internal",
                    "Authorization": "Basic "+encoded
                })
                self.headers = {}
                self.status = None
                self.finished = False
            def set_header(self, name, value): self.headers[name] = value
            def set_status(self, status): self.status = status
            def finish(self): self.finished = True
        with patch("server.umn_nexora_features._ensure"), \
             patch("server.umn_nexora_features._start_page_reaper"), \
             patch("server.umn_nexora_features.connect", side_effect=lambda: FakeDB()):
            accepted = FakeHandler("correct-horse-battery")
            asyncio.run(NexoraPagesAuthHandler.get(accepted))
            self.assertEqual(accepted.status, 204)
            self.assertEqual(accepted.headers["X-NEXORA-Page-Backend"], "172.29.0.10:8080")
            rejected = FakeHandler("wrong-password")
            with self.assertRaises(HTTPError) as raised:
                asyncio.run(NexoraPagesAuthHandler.get(rejected))
            self.assertEqual(raised.exception.status_code, 401)
            self.assertIn("WWW-Authenticate", rejected.headers)

    def test_async_api_user_resolution_awaits_jupyterhub_user(self):
        user = SimpleNamespace(name="iustin")
        class FakeHandler:
            request = SimpleNamespace(headers={})
            settings = {}
            async def get_current_user(self):
                await asyncio.sleep(0)
                return user
        resolved = asyncio.run(NexoraAPIHandler.require_user(FakeHandler()))
        self.assertIs(resolved, user)

    def test_bearer_token_resolves_hub_user_through_find_user(self):
        token = "nexora-session-token"
        user = SimpleNamespace(name="iustin")
        class FakeDB:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, query, params):
                return self
            def fetchone(self):
                return {"username": "iustin", "host_port": 32768}
        class FakeHandler:
            request = SimpleNamespace(headers={"X-NEXORA-Pages-Token": token})
            settings = {}
            def __init__(self): self.looked_up = None
            async def get_current_user(self): return None
            def find_user(self, username):
                self.looked_up = username
                return user
        fake = FakeHandler()
        with patch("server.umn_nexora_features.connect", return_value=FakeDB()):
            resolved = asyncio.run(NexoraAPIHandler.require_user(fake))
        self.assertIs(resolved, user)
        self.assertEqual(fake.looked_up, "iustin")

    def test_stopped_session_bearer_token_is_rejected(self):
        class FakeDB:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, query, params): return self
            def fetchone(self): return {"username": "iustin", "host_port": 0}
        class FakeHandler:
            request = SimpleNamespace(headers={"X-NEXORA-Pages-Token": "expired-token"})
            settings = {}
            async def get_current_user(self): return None
            def find_user(self, username):
                raise AssertionError("A stopped session must not resolve to a Hub user.")
        with patch("server.umn_nexora_features.connect", return_value=FakeDB()):
            with self.assertRaises(HTTPError) as raised:
                asyncio.run(NexoraAPIHandler.require_user(FakeHandler()))
        self.assertEqual(raised.exception.status_code, 401)

    def test_nexora_api_success_responses_are_labeled_json(self):
        class FakeHandler:
            headers = {}
            def set_header(self, name, value): self.headers[name] = value
        fake = FakeHandler()
        NexoraAPIHandler.set_default_headers(fake)
        self.assertIn("application/json", fake.headers["Content-Type"])
        self.assertEqual(fake.headers["Cache-Control"], "no-store")
        self.assertEqual(fake.headers["X-Content-Type-Options"], "nosniff")

    def test_nexora_api_errors_are_json_not_html(self):
        import json
        class FakeHandler:
            _finished = False
            status = None
            headers = {}
            body = None
            def set_status(self, status): self.status = status
            def set_header(self, name, value): self.headers[name] = value
            def finish(self, body): self.body = body
        fake = FakeHandler()
        error = HTTPError(401, "Session expired")
        NexoraAPIHandler.write_error(fake, 401, exc_info=(None, error, None))
        self.assertEqual(fake.status, 401)
        self.assertIn("application/json", fake.headers["Content-Type"])
        self.assertEqual(json.loads(fake.body)["error"], "Session expired")

    def test_pages_nginx_forwards_basic_auth_and_always_emits_challenge(self):
        config = (Path(__file__).resolve().parents[2] / "scripts" / "umn-mail-service.py").read_text(encoding="utf-8")
        self.assertIn("proxy_set_header Authorization $http_authorization;", config)
        self.assertIn('Basic realm="UMN NEXORA Page", charset="UTF-8"', config)

    def test_public_home_handler_awaits_current_user(self):
        class FakeHandler:
            def __init__(self):
                self.headers = {}
                self.body = None
                self.redirected = None
            async def get_current_user(self):
                await asyncio.sleep(0)
                return None
            def set_header(self, name, value):
                self.headers[name] = value
            def redirect(self, url):
                self.redirected = url
            def finish(self, body):
                self.body = body
        fake = FakeHandler()
        asyncio.run(NexoraHomeHandler.get(fake))
        self.assertIsNone(fake.redirected)
        self.assertIn("NEXORA", fake.body)
        self.assertEqual(fake.headers["Cache-Control"], "no-store, max-age=0")

    def test_nexora_admin_handler_awaits_current_user_before_authorization(self):
        class FakeHandler:
            async def get_current_user(self):
                await asyncio.sleep(0)
                return SimpleNamespace(admin=False)
        with self.assertRaises(HTTPError) as raised:
            asyncio.run(NexoraAdminHandler.get(FakeHandler()))
        self.assertEqual(raised.exception.status_code, 403)

    def test_bearer_xsrf_hook_does_not_access_async_current_user_synchronously(self):
        class FakeHandler:
            request = SimpleNamespace(headers={"X-NEXORA-Pages-Token": "opaque-session-token"})
            def require_user(self):
                raise AssertionError("Async authentication must run inside the async handler.")
        NexoraAPIHandler.check_xsrf_cookie(FakeHandler())

    def test_publish_requires_command_for_wake_on_request(self):
        with self.assertRaises(ValueError):
            nexora.publish(port=8080, subdomain="iustin", wake_on_request=True)


    def test_publish_rejects_weak_password(self):
        with self.assertRaises(ValueError):
            nexora.publish(port=8080, subdomain="iustin", public=False, password="short")

    @patch.object(nexora, "_request", return_value={"ok": True})
    def test_unpublish_targets_the_requested_subdomain(self, request):
        self.assertTrue(nexora.unpublish("iustin"))
        request.assert_called_once_with("DELETE", {"subdomain": "iustin"})


if __name__ == "__main__":
    unittest.main()
