import ast
import pathlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "umn_api.py").read_text(encoding="utf-8")


class UMNFinanceReauthOriginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tree = ast.parse(SOURCE)
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "owner_2fa_parent_origin_allowed"
        )
        module = ast.Module(body=[function], type_ignores=[])
        namespace = {"re": re}
        exec(compile(module, "<owner_2fa_parent_origin_allowed>", "exec"), namespace)
        cls.allowed = staticmethod(namespace["owner_2fa_parent_origin_allowed"])

    def test_trusted_finance_and_dashboard_origins_are_allowed(self):
        for origin in (
            "https://checkout.api.umn.internal",
            "https://checkout.api.umn.internal:8443",
            "https://api.umn.internal:8443",
            "https://shop.umn.internal:8443",
            "https://dashboard.umn.internal:8443",
            "https://node.dashboard.umn.internal:8443",
        ):
            with self.subTest(origin=origin):
                self.assertTrue(self.allowed(origin))

    def test_untrusted_origins_and_ports_are_rejected(self):
        for origin in (
            "http://dashboard.umn.internal:8443",
            "https://evil.example",
            "https://dashboard.umn.internal.evil.example",
            "https://node.other.umn.internal:8443",
            "https://dashboard.umn.internal:9443",
        ):
            with self.subTest(origin=origin):
                self.assertFalse(self.allowed(origin))

    def test_password_page_uses_same_strict_origin_policy(self):
        self.assertIn("if not owner_2fa_parent_origin_allowed(parent_origin):", SOURCE)
        self.assertIn("owner_2fa_parent_origin_allowed(parent_origin)", SOURCE)


if __name__ == "__main__":
    unittest.main()
