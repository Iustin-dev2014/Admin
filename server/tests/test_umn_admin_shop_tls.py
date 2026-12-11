import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "umn_api.py").read_text(encoding="utf-8")


class UMNAdminShopTlsTests(unittest.TestCase):
    def test_admin_certificate_covers_shop_and_checkout_hostnames(self):
        block = SOURCE.split("def ensure_admin_tls_certificate():", 1)[1].split(
            "def reload_admin_tls_listener(", 1
        )[0]
        self.assertIn('"shop.umn.internal"', block)
        self.assertIn('"checkout.api.umn.internal"', block)
        self.assertIn("x509.SubjectAlternativeName", block)

    def test_shop_blueprint_is_registered_on_admin_and_database_is_vault_persisted(self):
        self.assertIn("import umn_financial as _umn_financial", SOURCE)
        self.assertIn("app.register_blueprint(_umn_financial.bp)", SOURCE)
        self.assertIn('app.config["UMN_FINANCE_ADMIN_CALL"] = _umn_finance_admin_call', SOURCE)
        self.assertIn('app.config["UMN_FINANCE_DB_PERSIST"] = _umn_finance_db_persist', SOURCE)
        self.assertIn("restore_finance_shop_database()", SOURCE)
        self.assertIn('persist_paths([path], "UMN Shop/Bank:', SOURCE)
        self.assertIn("PRAGMA integrity_check", SOURCE)

    def test_admin_internal_finance_calls_are_signed_and_replay_protected(self):
        self.assertIn("X-UMN-Finance-Signature", SOURCE)
        self.assertIn("FINANCE_INTERNAL_NONCES", SOURCE)
        self.assertIn("_finance_internal_request_valid()", SOURCE)
        self.assertIn("UMN-FINANCE-INTERNAL-API-v1", SOURCE)


if __name__ == "__main__":
    unittest.main()
