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
        self.assertIn('"api.umn.internal"', block)
        self.assertIn("x509.SubjectAlternativeName", block)
        self.assertIn('NameOID.COMMON_NAME, "api.umn.internal"', block)

    def test_admin_finance_debit_accepts_ai_credit_idempotency_references(self):
        block = SOURCE.split("def debit_runner_finance_card(", 1)[1].split(
            '@app.get("/api/v1/finance/<instance_id>")', 1
        )[0]
        self.assertIn('UMN-(?:SHOP|AI-CREDITS)-', block)
        self.assertIn("CARD_AI_CREDITS_PAYMENT", block)
        self.assertIn("UMN AI credits card payment", block)

    def test_ai_credit_delivery_verifies_ai_specific_debit_kind_and_legacy_pending_debits(self):
        ai_source = (ROOT / "umn_ai.py").read_text(encoding="utf-8")
        self.assertIn('debit.get("kind") not in {"CARD_AI_CREDITS_PAYMENT", "CARD_SHOP_PAYMENT"}', ai_source)

    def test_shop_blueprint_is_registered_on_admin_and_database_is_vault_persisted(self):
        self.assertIn("import umn_financial as _umn_financial", SOURCE)
        self.assertIn("app.register_blueprint(_umn_financial.bp)", SOURCE)
        self.assertIn('app.config["UMN_FINANCE_ADMIN_CALL"] = _umn_finance_admin_call', SOURCE)
        self.assertIn('app.config["UMN_FINANCE_DB_PERSIST"] = _umn_finance_db_persist', SOURCE)
        self.assertIn("restore_finance_shop_database()", SOURCE)
        self.assertIn('persist_paths([path], "UMN Shop/Bank:', SOURCE)
        self.assertIn("PRAGMA integrity_check", SOURCE)


    def test_shop_checkout_refreshes_only_already_verified_signed_owner_sessions(self):
        financial = (ROOT / "umn_financial.py").read_text(encoding="utf-8")
        self.assertIn('session.get("owner_2fa_verified") is True', financial)
        self.assertIn('session["umn_finance_owner_handoff_verified"]=owner', financial)
        self.assertIn('session["umn_finance_owner_handoff_expires"]=int(time.time())+900', financial)
        self.assertIn("fresh finance reauthentication checked by the payment handlers", financial)

    def test_admin_internal_finance_calls_are_signed_and_replay_protected(self):
        self.assertIn("X-UMN-Finance-Signature", SOURCE)
        self.assertIn("FINANCE_INTERNAL_NONCES", SOURCE)
        self.assertIn("_finance_internal_request_valid()", SOURCE)
        self.assertIn("UMN-FINANCE-INTERNAL-API-v1", SOURCE)


if __name__ == "__main__":
    unittest.main()
