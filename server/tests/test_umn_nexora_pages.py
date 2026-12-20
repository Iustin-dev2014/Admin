"""Tests for the NEXORA Pages SDK and publishing contract."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SDK = Path(__file__).resolve().parents[2] / "nexora" / "python-sdk"
sys.path.insert(0, str(SDK))

import nexora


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
