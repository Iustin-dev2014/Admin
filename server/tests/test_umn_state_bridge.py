"""Regression tests for the encrypted UMN Tailscale state bridge."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BRIDGE = (ROOT / "server" / "umn_state_github_bridge.py").read_text(encoding="utf-8")


class UMNStateBridgeTests(unittest.TestCase):
    def test_response_label_is_defined_for_rsa_wrapped_responses(self):
        self.assertIn('RESP_LABEL = b"UMN-STATE-GITHUB-BRIDGE-RESP-v1"', BRIDGE)
        self.assertIn("label=RESP_LABEL", BRIDGE)
        self.assertIn("if response_public_key:", BRIDGE)


if __name__ == "__main__":
    unittest.main()
