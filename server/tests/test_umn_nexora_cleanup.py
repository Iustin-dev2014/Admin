"""Regression tests for the non-destructive NEXORA lifecycle."""
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from server import umn_nexora_hub
except ImportError:
    umn_nexora_hub = None


@unittest.skipIf(umn_nexora_hub is None, "NEXORA Hub dependencies are required")
class NexoraDataProtectionTests(unittest.TestCase):
    def test_legacy_account_cleanup_is_a_non_destructive_noop(self):
        with patch.object(umn_nexora_hub, "init_db", side_effect=AssertionError("database must not be touched")) as init_db:
            self.assertEqual(umn_nexora_hub.purge_legacy_accounts(), 0)
            init_db.assert_not_called()

    def test_account_deletion_is_available_only_after_explicit_user_confirmation(self):
        source = Path(umn_nexora_hub.__file__).read_text(encoding="utf-8")
        handler = source.split("class NexoraAccountHandler", 1)[1].split("class NexoraOneShotHandler", 1)[0]
        self.assertIn("action='/hub/nexora/account'", handler)
        self.assertIn('self.get_body_argument("confirm","")!="yes"', handler)
        self.assertIn("password_matches(row,password)", handler)
        self.assertIn("await self.stop_single_user(user,server_name)", handler)
        self.assertIn("self.users.delete(user.orm_user)", handler)
        self.assertIn("shutil.rmtree(item)", handler)
        service = (Path(umn_nexora_hub.__file__).resolve().parents[1] / "scripts" / "umn-nexora-service.py").read_text(encoding="utf-8")
        self.assertNotIn("purge_legacy_accounts()", service)


if __name__ == "__main__":
    unittest.main()
