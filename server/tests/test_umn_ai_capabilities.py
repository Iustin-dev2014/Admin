import json
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "database" / "ai-capabilities.json"
API_SOURCE = (ROOT / "server" / "umn_api.py").read_text(encoding="utf-8")
AI_SOURCE = (ROOT / "server" / "umn_ai.py").read_text(encoding="utf-8")


class UMNAICapabilityRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_registry_is_versioned_and_action_names_are_unique(self):
        self.assertEqual(self.manifest.get("schema_version"), 1)
        read = self.manifest.get("read_actions", [])
        write = self.manifest.get("write_actions", [])
        names = [item["name"] for item in read + write]
        self.assertGreaterEqual(len(read), 15)
        self.assertGreaterEqual(len(write), 15)
        self.assertEqual(len(names), len(set(names)))

    def test_read_actions_are_get_only_and_never_require_confirmation(self):
        for item in self.manifest["read_actions"]:
            self.assertEqual(item.get("method"), "GET", item["name"])
            self.assertIs(item.get("confirmation"), False, item["name"])
            self.assertTrue(str(item.get("path", "")).startswith("/api/"), item["name"])

    def test_mutations_require_explicit_confirmation_and_safe_http_methods(self):
        for item in self.manifest["write_actions"]:
            self.assertIs(item.get("confirmation"), True, item["name"])
            self.assertIn(item.get("method"), {"POST", "PUT", "DELETE"}, item["name"])
            self.assertTrue(str(item.get("path", "")).startswith("/api/"), item["name"])
            self.assertTrue(item.get("roles"), item["name"])

    def test_server_command_is_registry_backed_and_owner_admin_only(self):
        item = next(x for x in self.manifest["write_actions"] if x["name"] == "server_command")
        self.assertEqual(item["method"], "POST")
        self.assertEqual(item["path"], "/api/command")
        self.assertEqual(item["roles"], ["Owner", "Admin"])
        self.assertIs(item["confirmation"], True)
        self.assertIn("server_command", AI_SOURCE)

    def test_mailbox_delete_requires_the_exact_owner_address(self):
        item = next(x for x in self.manifest["write_actions"] if x["name"] == "mailbox_delete")
        self.assertIn("exact current Owner mailbox address", item["args"]["confirmation"])
        self.assertIn("2FA", item["description"])

    def test_registry_api_is_bound_to_the_authenticated_instance(self):
        self.assertIn('@app.get("/api/v1/ai/capabilities/<instance_id>")', API_SOURCE)
        block = API_SOURCE.split('def umn_ai_capabilities(instance_id):', 1)[1].split(
            'if __name__ == "__main__":', 1
        )[0]
        self.assertIn('require_tag("tag:umn-instance")', block)
        self.assertIn("owner_mailbox_context(instance_id, remote_ip)", block)
        self.assertIn("read_json(AI_CAPABILITIES_PATH", block)


if __name__ == "__main__":
    unittest.main()
