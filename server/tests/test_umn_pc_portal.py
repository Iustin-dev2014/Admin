from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "server" / "templates" / "pc_dashboard.html"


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
