import pathlib
import sys
import unittest

SERVER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))

from umn_finance_email_templates import (
    render_ai_credit_decline_html,
    render_ai_credit_receipt_html,
    render_shop_decline_html,
    render_shop_receipt_html,
)


class UMNFinanceEmailTemplateTests(unittest.TestCase):
    def setUp(self):
        self.details = {
            "order_id": "UMN-AICREDIT-" + "A" * 20,
            "invoice": "UMN-AIINV-" + "B" * 18,
            "quantity": "USD 2.00 AI Credits",
            "credits": "20.000 tokenuri · 20 mesaje · 20 minute",
            "amount": "10.00 RON",
            "owner": "owner",
            "instance_id": "umn-test-1",
            "duration": "1 lună",
            "license_id": "UMN-LICENSE-TEST",
            "expires": "2027-01-01T00:00:00+00:00",
            "transaction": "UMN-TRANSACTION-TEST",
            "method": "Card virtual UMN",
            "currency": "RON",
            "billing_address": {
                "name": "Owner <script>alert(1)</script>",
                "street": "Test Street 1",
                "city": "Piatra Neamt",
                "region": "Neamt",
                "postal_code": "610000",
                "country": "Romania",
            },
            "reason": "Card refuzat <img src=x onerror=alert(1)>",
            "created_at": 1798761600,
        }

    def test_all_payment_templates_are_complete_responsive_html_documents(self):
        templates = (
            render_ai_credit_receipt_html(self.details),
            render_ai_credit_decline_html(self.details),
            render_shop_receipt_html(self.details),
            render_shop_decline_html(self.details),
        )
        for document in templates:
            with self.subTest(lines=len(document.splitlines())):
                self.assertGreaterEqual(len(document.splitlines()), 100)
                self.assertTrue(document.startswith("<!doctype html>"))
                self.assertIn('<meta name="viewport"', document)
                self.assertIn("UMN · SECURE FINANCE", document)
                self.assertIn("</html>", document)

    def test_dynamic_values_are_escaped_and_decline_never_claims_success(self):
        receipt = render_ai_credit_receipt_html(self.details)
        decline_details = dict(self.details)\n        decline_details["transaction"] = "Nicio debitare confirmată"\n        decline = render_shop_decline_html(decline_details)
        self.assertIn("&lt;script&gt;", receipt)
        self.assertNotIn("<script>alert(1)</script>", receipt)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", decline)
        self.assertIn("Nicio debitare confirmată", decline)
        self.assertIn("Plata nu a fost finalizată", decline)
        self.assertNotIn("Plata internă UMN a fost procesată cu succes", decline)


if __name__ == "__main__":
    unittest.main()
