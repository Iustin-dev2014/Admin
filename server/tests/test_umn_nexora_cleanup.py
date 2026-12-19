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

    def test_account_deletion_handler_is_disabled_and_workspace_deletion_is_absent(self):
        source = Path(umn_nexora_hub.__file__).read_text(encoding="utf-8")
        self.assertIn("NEXORA account deletion is disabled by persistent-data protection", source)
        self.assertNotIn("self.users.delete(user.orm_user)", source)
        self.assertNotIn("shutil.rmtree(item)", source)


if __name__ == "__main__":
    unittest.main()
