"""Regression tests for the non-destructive NEXORA lifecycle."""
import unittest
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


if __name__ == "__main__":
    unittest.main()
