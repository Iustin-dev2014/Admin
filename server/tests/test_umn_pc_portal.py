from __future__ import annotations

import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from server import umn_pc_portal as portal


ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "server" / "templates" / "pc_dashboard.html"


class PcPortalKeyHandlingTests(unittest.TestCase):
    def test_existing_openssh_and_pkcs8_ed25519_keys_are_loaded(self):
        for private_format in (serialization.PrivateFormat.OpenSSH, serialization.PrivateFormat.PKCS8):
            with self.subTest(private_format=private_format), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                key_dir = root / "runtime" / "pc-ssh"
                key_dir.mkdir(parents=True)
                key = ed25519.Ed25519PrivateKey.generate()
                private_path = key_dir / "admin_ed25519"
                private_path.write_bytes(key.private_bytes(
                    serialization.Encoding.PEM, private_format, serialization.NoEncryption()
                ))
                expected_public = key.public_key().public_bytes(
                    serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
                ) + b" umn-admin-pc"
                with patch.object(portal, "ROOT", root):
                    first_private, first_public = portal.ssh_pub()
                    second_private, second_public = portal.ssh_pub()
                self.assertEqual(first_public.encode(), expected_public)
                self.assertEqual(second_public, first_public)
                self.assertEqual(second_private, first_private)

    def test_pc_public_key_artifact_accepts_windows_zip_paths_and_validates_rsa(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        payload = {
            "request_id": "a" * 24,
            "workflow_run_id": 123456789,
            "public_key_pem": public_pem,
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(r"runner_temp\\pc-public.json", json.dumps(payload))
        data, public_key = portal.read_pc_public_key_artifact(buffer.getvalue())
        self.assertEqual(data["request_id"], payload["request_id"])
        self.assertEqual(data["workflow_run_id"], payload["workflow_run_id"])
        self.assertEqual(public_key.key_size, 3072)

    def test_pc_public_key_artifact_rejects_missing_payload(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("unexpected.json", "{}")
        with self.assertRaisesRegex(RuntimeError, "expected exactly one pc-public.json"):
            portal.read_pc_public_key_artifact(buffer.getvalue())


class PcDashboardJavaScriptTests(unittest.TestCase):
    def test_dashboard_script_parses_as_javascript(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        match = re.search(r"<script>(.*?)</script>", source, flags=re.DOTALL)
        self.assertIsNotNone(match, "PC dashboard must contain its client controller.")
        script = match.group(1).replace("{{ csrf|tojson }}", '"csrf-test-token"')
        self.assertNotIn("{{", script, "Unrendered template syntax remains in dashboard JavaScript.")
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable; GitHub Actions runner includes Node.js.")
        result = subprocess.run(
            [node, "--check", "-"],
            input=script,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_dashboard_actions_use_event_delegation_not_inline_handlers(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('id="createPcButton"', source)
        self.assertIn('id="logoutButton"', source)
        self.assertIn("pcList.addEventListener('click'", source)
        self.assertIn("button.dataset.action === 'start'", source)
        self.assertIn("button.dataset.action === 'stop'", source)
        self.assertNotRegex(source, r'onclick\s*=')

    def test_dashboard_api_handles_non_json_auth_responses(self):
        source = TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("response.headers.get('content-type')", source)
        self.assertIn("credentials: 'same-origin'", source)
        self.assertIn("Sesiunea UMN PC a expirat.", source)
        self.assertIn("cache: 'no-store'", source)


if __name__ == "__main__":
    unittest.main()
