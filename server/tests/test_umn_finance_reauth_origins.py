import ast
import pathlib
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "umn_api.py").read_text(encoding="utf-8")
FINANCIAL_SOURCE = (ROOT / "umn_financial.py").read_text(encoding="utf-8")


class UMNFinanceReauthOriginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tree = ast.parse(SOURCE)
        functions = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in {"owner_2fa_parent_origin_allowed", "owner_2fa_login_parent_origin"}
        ]
        module = ast.Module(body=functions, type_ignores=[])
        namespace = {"re": re}
        exec(compile(module, "<owner_2fa_origin_helpers>", "exec"), namespace)
        cls.allowed = staticmethod(namespace["owner_2fa_parent_origin_allowed"])
        cls.login_parent = staticmethod(namespace["owner_2fa_login_parent_origin"])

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


    def test_finance_2fa_challenge_targets_the_exact_checkout_or_dashboard_opener(self):
        dashboard = "https://node.dashboard.umn.internal:8443"
        self.assertEqual(
            self.login_parent({"parent_origin": "https://checkout.api.umn.internal:8443"}, dashboard),
            "https://checkout.api.umn.internal:8443",
        )
        self.assertEqual(
            self.login_parent({"parent_origin": "https://shop.umn.internal"}, dashboard),
            "https://shop.umn.internal",
        )
        self.assertEqual(self.login_parent({}, dashboard), dashboard)
        self.assertEqual(self.login_parent({"parent_origin": "https://evil.example"}, dashboard), "")

    def test_login_challenge_uses_validated_popup_origin_for_postmessage(self):
        self.assertIn('"parent_origin": challenge_origin', SOURCE)
        self.assertIn('owner_2fa_new_challenge(data, account_id, instance_id, email_address, challenge_origin, action, extra)', SOURCE)

    def test_owner_2fa_login_page_posts_to_the_challenge_opener_origin(self):
        self.assertIn("window.opener.postMessage(message,parentOrigin)", SOURCE)
        self.assertIn('owner_2fa_html_page("Confirmă autentificarea Owner", body, challenge.get("parent_origin") or challenge["origin"])', SOURCE)
        self.assertIn("allowedParentOriginPattern.test(requestedParentOrigin)", SOURCE)
        self.assertIn("checkout[.]api[.]umn[.]internal|api[.]umn[.]internal|shop[.]umn[.]internal", SOURCE)
        self.assertIn("(?::(?:443|8443))?$", SOURCE)

    def test_finance_password_challenge_uses_registered_admin_owner_identity(self):
        block = SOURCE.split('if action == "finance-password":', 1)[1].split(
            'if action == "email-send":', 1
        )[0]
        self.assertIn('authorized_owner = str(instance.get("account_login") or "").strip()', block)
        self.assertIn('"username": authorized_owner', block)
        self.assertNotIn('payload.get("username")', block)
        self.assertIn("parent_origin_allowed=bool(allowed_parent_origin)", block)

    def test_password_page_uses_same_strict_origin_policy(self):
        self.assertIn("if not owner_2fa_parent_origin_allowed(parent_origin):", SOURCE)
        self.assertIn("owner_2fa_parent_origin_allowed(parent_origin)", SOURCE)


    def test_finance_password_challenge_uses_canonical_auth_login_route(self):
        self.assertIn('/account/password/login/{token}', SOURCE)
        self.assertIn('@app.get("/account/password/login/<token>")', SOURCE)
        self.assertIn('@app.get("/account/finance/password/<token>")', SOURCE)



    def test_shop_checkout_repairs_signed_legacy_owner_handoff_session(self):
        self.assertIn('session.get("owner_2fa_verified") is True', FINANCIAL_SOURCE)
        self.assertIn('session["umn_finance_owner_handoff_verified"]=owner', FINANCIAL_SOURCE)
        self.assertIn('session["umn_finance_owner_handoff_expires"]=int(time.time())+900', FINANCIAL_SOURCE)

    def test_shop_database_restore_is_not_blocked_by_vault_sync_failure(self):
        self.assertIn("def finance_shop_restore_worker():", SOURCE)
        self.assertIn('name="umn-finance-shop-db-restore"', SOURCE)
        self.assertIn('if vault_restore_ok:', SOURCE)
        self.assertIn('restore_finance_shop_database()', SOURCE)

    def test_admin_vault_supports_binary_sqlite_snapshots_and_legacy_utf8_records(self):
        self.assertIn('content = base64.b64encode(raw).decode("ascii")', SOURCE)
        self.assertIn('encoding = "base64"', SOURCE)
        self.assertIn('raw = base64.b64decode(record["content"], validate=True)', SOURCE)
        self.assertIn('encoding = str(record.get("encoding") or "utf-8")', SOURCE)
        self.assertIn('Admin Vault snapshot uses an unsupported encoding', SOURCE)

    def test_shop_database_open_does_not_trigger_vault_persistence(self):
        db_fn = next(
            node for node in ast.parse(FINANCIAL_SOURCE).body
            if isinstance(node, ast.FunctionDef) and node.name == "db"
        )
        body = ast.get_source_segment(FINANCIAL_SOURCE, db_fn)
        self.assertIn("c.commit();return c", body)
        self.assertNotIn("commit(c);return c", body)

    def test_finance_sqlite_commit_is_real_and_checkpoints_wal_before_vault_sync(self):
        tree = ast.parse(FINANCIAL_SOURCE)
        commit_fn = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "commit"
        )
        body = ast.get_source_segment(FINANCIAL_SOURCE, commit_fn)
        self.assertIn("c.commit()", body)
        self.assertIn('PRAGMA wal_checkpoint(FULL)', body)
        recursive_calls = [
            node for node in ast.walk(commit_fn)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "commit"
        ]
        self.assertEqual(recursive_calls, [])


if __name__ == "__main__":
    unittest.main()
