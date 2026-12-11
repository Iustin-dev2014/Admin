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


if __name__ == "__main__":
    unittest.main()
