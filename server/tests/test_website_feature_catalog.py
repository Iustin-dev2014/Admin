import ast
import unittest
from pathlib import Path


SOURCE = Path(__file__).resolve().parents[1] / "umn_api.py"


class WebsiteFeatureCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_feature_catalog_has_exactly_25_simple_and_25_advanced(self):
        values = {}
        for node in self.tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in {
                        "WEBSITE_SIMPLE_FEATURE_IDS", "WEBSITE_ADVANCED_FEATURE_IDS",
                        "WEBSITE_TRIAL_FEATURE_IDS"
                    }:
                        values[target.id] = ast.literal_eval(node.value)
        self.assertEqual(len(values["WEBSITE_SIMPLE_FEATURE_IDS"]), 25)
        self.assertEqual(len(values["WEBSITE_ADVANCED_FEATURE_IDS"]), 25)
        self.assertEqual(len(set(values["WEBSITE_SIMPLE_FEATURE_IDS"])), 25)
        self.assertEqual(len(set(values["WEBSITE_ADVANCED_FEATURE_IDS"])), 25)
        self.assertEqual(len(values["WEBSITE_TRIAL_FEATURE_IDS"]), 5)
        self.assertTrue(set(values["WEBSITE_TRIAL_FEATURE_IDS"]).issubset(values["WEBSITE_ADVANCED_FEATURE_IDS"]))
        self.assertFalse(set(values["WEBSITE_SIMPLE_FEATURE_IDS"]) & set(values["WEBSITE_ADVANCED_FEATURE_IDS"]))

    def test_tenant_content_is_encrypted_before_persistence(self):
        functions = {
            node.name: node for node in self.tree.body
            if isinstance(node, ast.FunctionDef)
        }
        writer = functions["website_put_site_content"]
        calls = {node.func.id for node in ast.walk(writer)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertIn("website_content_encrypt", calls)
        self.assertIn("content_envelope", ast.unparse(writer))
        writer_source = ast.unparse(writer)
        self.assertIn("site.pop", writer_source)
        self.assertIn("html", writer_source)
        self.assertIn("config", writer_source)

    def test_public_site_resolver_decrypts_content_from_admin_store(self):
        functions = {
            node.name: node for node in self.tree.body
            if isinstance(node, ast.FunctionDef)
        }
        resolver = ast.unparse(functions["website_resolve_published_site"])
        state = ast.unparse(functions["website_state_for_runner"])
        self.assertIn("website_content_decrypt", resolver)
        self.assertIn("website_content_decrypt", state)
        self.assertIn("website_runner_context", resolver)
        self.assertIn("website_runner_context", state)

    def test_free_trial_uses_all_simple_and_five_gifted_advanced_features(self):
        tree = ast.parse(self.source)
        trial = next(node for node in ast.walk(tree)
                     if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                     and node.name == "website_trial_for_instance")
        calls = [node for node in ast.walk(trial) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Name) and node.func.id == "_website_license_issue"]
        self.assertEqual(len(calls), 1)
        feature_arg = calls[0].args[-1]
        self.assertIsInstance(feature_arg, ast.BinOp)
        self.assertIsInstance(feature_arg.op, ast.Add)
        self.assertIsInstance(feature_arg.left, ast.Name)
        self.assertEqual(feature_arg.left.id, "WEBSITE_SIMPLE_FEATURE_IDS")
        self.assertIsInstance(feature_arg.right, ast.Name)
        self.assertEqual(feature_arg.right.id, "WEBSITE_TRIAL_FEATURE_IDS")



    def test_checkout_processing_route_is_plain_and_waits_at_least_five_seconds(self):
        route = next(node for node in ast.walk(self.tree)
                     if isinstance(node, ast.FunctionDef)
                     and node.name == "umn_checkout_processing")
        source = ast.unparse(route)
        self.assertIn("Processing...", source)
        self.assertIn("checkout.api.umn.internal", source)
        self.assertIn("5000", source)
        self.assertIn("Cache-Control", source)
        self.assertIn("no-referrer", source)

    def test_tls_hostname_discovery_matches_certificate_issuer_scope(self):
        functions = {
            node.name: node for node in self.tree.body
            if isinstance(node, ast.FunctionDef)
        }
        discovery = ast.unparse(functions["website_hostnames_for_certificate"])
        issuer = ast.unparse(functions["issue_instance_tls_certificate"])
        for source in (discovery, issuer):
            self.assertIn("get('status') == 'published'", source)
            self.assertIn("endswith('.umn.internal')", source)
            self.assertIn("count('.') == 2", source)
            self.assertIn("'*' not in", source)
        self.assertIn("website_runner_context(instance_id)", discovery)
        self.assertNotIn("load_website_licenses", discovery)
        self.assertIn("expected_names = sorted(set(expected_names))", issuer)

    def test_finance_card_key_migrates_legacy_v2_without_rotating_key(self):
        endpoint = next(node for node in ast.walk(self.tree)
                        if isinstance(node, ast.FunctionDef) and node.name == "get_runner_finance_card_key")
        source = ast.unparse(endpoint)
        self.assertIn('record.get("version") == 2', source)
        self.assertIn('record.get("version") == 3', source)
        self.assertIn("legacy_private_key.encode", source)
        self.assertIn('"version": 3', source)
        self.assertIn("migrate persistent card key to stable Admin root v3", source)

    def test_umn_shop_host_is_pinned_to_canonical_hosting_repository(self):
        function = next(node for node in ast.walk(self.tree)
                        if isinstance(node, ast.FunctionDef) and node.name == "active_finance_host")
        source = ast.unparse(function)
        self.assertIn("iustin-dev2014/minecraft-hosting", source)
        self.assertIn("repository", source)
        self.assertIn("status", source)
        self.assertIn("100.64.0.0/10", source)


if __name__ == "__main__":
    unittest.main()
