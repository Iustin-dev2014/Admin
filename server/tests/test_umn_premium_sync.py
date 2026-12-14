import pathlib
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

SERVER = pathlib.Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(SERVER))
import umn_ai
from umn_premium_entitlements import sync_subscription_snapshot, revoke_subscription


class PremiumEntitlementSyncTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = pathlib.Path(self.temp.name) / "bank.sqlite3"
        connection = sqlite3.connect(str(self.db_path))
        connection.execute("""CREATE TABLE subscriptions(
            subscription_id TEXT PRIMARY KEY, owner TEXT NOT NULL, plan TEXT NOT NULL,
            card_id TEXT NOT NULL, status TEXT NOT NULL, amount_minor INTEGER NOT NULL,
            started_at INTEGER NOT NULL, period_start INTEGER NOT NULL, period_end INTEGER NOT NULL,
            next_charge_at INTEGER NOT NULL, carry_tokens INTEGER NOT NULL DEFAULT 0,
            carry_messages INTEGER NOT NULL DEFAULT 0, carry_processing INTEGER NOT NULL DEFAULT 0,
            allowance_tokens INTEGER NOT NULL DEFAULT 1000000,
            allowance_messages INTEGER NOT NULL DEFAULT 10000,
            allowance_processing INTEGER NOT NULL DEFAULT 600000,
            used_tokens INTEGER NOT NULL DEFAULT 0, used_messages INTEGER NOT NULL DEFAULT 0,
            used_processing INTEGER NOT NULL DEFAULT 0, last_charge_reference TEXT,
            cancel_requested_at INTEGER, billing_json TEXT NOT NULL DEFAULT '{}',
            quota_reset_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )""")
        connection.commit()
        connection.close()
        self.now = int(time.time())
        self.snapshot = {
            "subscription_id": "UMN-PREMIUM-" + "A" * 20,
            "plan": "annual", "card_id": "UMN-CARD-" + "B" * 18,
            "status": "ACTIVE", "amount_minor": 69110,
            "started_at": self.now, "period_start": self.now,
            "period_end": self.now + 365 * 86400,
            "next_charge_at": self.now + 365 * 86400,
            "carry_tokens": 0, "carry_messages": 0, "carry_processing": 0,
            "allowance_tokens": 1000000, "allowance_messages": 10000,
            "allowance_processing": 600000, "last_charge_reference": "UMN-SHOP-SUB-TEST",
            "quota_reset_at": self.now + 30 * 86400,
            "created_at": self.now, "updated_at": self.now,
        }
        self.ai_temp = tempfile.TemporaryDirectory()
        self.ai_path_patch = patch.object(umn_ai, "_AI_USAGE_PATH", pathlib.Path(self.ai_temp.name) / "usage.json")
        self.ai_path_patch.start()
        self.ai_atomic_patch = patch.object(umn_ai, "_AI_USAGE_ATOMIC_JSON", None)
        self.ai_atomic_patch.start()
        self.ai_persist_patch = patch.object(umn_ai, "_AI_USAGE_PERSIST_PATHS", None)
        self.ai_persist_patch.start()
        self.ai_registry_patch = patch.object(umn_ai, "_AI_REGISTRY_LOADER", lambda: {
            "instances": {"umn-premium-test": {"account_id": "premium-account", "account_login": "premium-owner"}}
        })
        self.ai_registry_patch.start()
        self.bank_env_patch = patch.dict(umn_ai.os.environ, {"UMN_BANK_DATA": str(self.db_path.parent)})
        self.bank_env_patch.start()

    def tearDown(self):
        self.bank_env_patch.stop()
        self.ai_registry_patch.stop()
        self.ai_persist_patch.stop()
        self.ai_atomic_patch.stop()
        self.ai_path_patch.stop()
        self.ai_temp.cleanup()
        self.temp.cleanup()

    def test_hosting_snapshot_becomes_the_entitlement_read_by_ai(self):
        synced = sync_subscription_snapshot(self.db_path, "premium-owner", self.snapshot)
        self.assertEqual(synced["subscription_id"], self.snapshot["subscription_id"])
        self.assertEqual(synced["owner"], "premium-owner")
        premium = umn_ai._ai_premium_subscription_for_account("premium-account")
        self.assertEqual(premium["subscription_id"], self.snapshot["subscription_id"])
        summary = umn_ai._ai_usage_summary("premium-account")
        self.assertTrue(summary["premium"]["active"])
        self.assertEqual(summary["premium"]["remaining"], {
            "tokens": 1000000, "messages": 10000, "processing_seconds": 600000
        })
        self.assertEqual(summary["limits"]["tokens"], 1000000)
        self.assertEqual(summary["limits"]["messages"], 10000)
        self.assertEqual(summary["limits"]["processing_seconds"], 600000)

    def test_repeated_sync_never_overwrites_ai_usage_and_rollover_carries_real_remainder(self):
        sync_subscription_snapshot(self.db_path, "premium-owner", self.snapshot)
        premium = umn_ai._ai_premium_subscription_for_account("premium-account")
        self.assertTrue(umn_ai._ai_premium_reserve_usage(premium, 1250, 2, 75))
        stale_snapshot = dict(self.snapshot)
        stale_snapshot.update({"updated_at": self.now + 5, "carry_tokens": 0,
                               "carry_messages": 0, "carry_processing": 0})
        sync_subscription_snapshot(self.db_path, "premium-owner", stale_snapshot)
        connection = sqlite3.connect(str(self.db_path))
        used = connection.execute(
            "SELECT used_tokens,used_messages,used_processing FROM subscriptions WHERE subscription_id=?",
            (self.snapshot["subscription_id"],),
        ).fetchone()
        connection.close()
        self.assertEqual(used, (1250, 2, 75))

        rollover = dict(self.snapshot)
        rollover.update({"quota_reset_at": self.snapshot["quota_reset_at"] + 30 * 86400,
                         "updated_at": self.now + 60})
        sync_subscription_snapshot(self.db_path, "premium-owner", rollover)
        connection = sqlite3.connect(str(self.db_path))
        row = connection.execute(
            "SELECT carry_tokens,carry_messages,carry_processing,used_tokens,used_messages,used_processing "
            "FROM subscriptions WHERE subscription_id=?",
            (self.snapshot["subscription_id"],),
        ).fetchone()
        connection.close()
        self.assertEqual(row, (998750, 9998, 599925, 0, 0, 0))

    def test_max_snapshot_becomes_the_max_entitlement_read_by_ai(self):
        snapshot = dict(self.snapshot)
        snapshot.update({
            "subscription_id": "UMN-MAX-" + "C" * 20,
            "plan": "max_annual",
            "amount_minor": 138220,
            "allowance_tokens": 2_000_000,
            "allowance_messages": 100_000,
            "allowance_processing": 6_000_000,
        })
        synced = sync_subscription_snapshot(self.db_path, "premium-owner", snapshot)
        self.assertEqual(synced["subscription_id"], snapshot["subscription_id"])
        self.assertEqual(synced["plan"], "max_annual")
        premium = umn_ai._ai_premium_subscription_for_account("premium-account")
        self.assertEqual(premium["subscription_id"], snapshot["subscription_id"])
        summary = umn_ai._ai_usage_summary("premium-account")
        self.assertTrue(summary["premium"]["active"])
        self.assertEqual(summary["premium"]["plan"], "max_annual")
        self.assertEqual(summary["premium"]["remaining"], {
            "tokens": 2_000_000, "messages": 100_000, "processing_seconds": 6_000_000
        })

    def test_max_plan_rejects_premium_id_and_wrong_allowances(self):
        snapshot = dict(self.snapshot)
        snapshot.update({"plan": "max_monthly"})
        with self.assertRaisesRegex(ValueError, "subscription_plan_id_mismatch"):
            sync_subscription_snapshot(self.db_path, "premium-owner", snapshot)
        snapshot.update({
            "subscription_id": "UMN-MAX-" + "D" * 20,
            "allowance_tokens": 1_000_000,
            "allowance_messages": 10_000,
            "allowance_processing": 600_000,
        })
        with self.assertRaisesRegex(ValueError, "invalid_subscription_allowance"):
            sync_subscription_snapshot(self.db_path, "premium-owner", snapshot)

    def test_subscription_id_cannot_be_reassigned_to_another_owner(self):
        sync_subscription_snapshot(self.db_path, "premium-owner", self.snapshot)
        with self.assertRaises(PermissionError):
            sync_subscription_snapshot(self.db_path, "another-owner", self.snapshot)

    def test_cancelled_snapshot_revokes_ai_entitlement(self):
        sync_subscription_snapshot(self.db_path, "premium-owner", self.snapshot)
        cancelled = dict(self.snapshot)
        cancelled.update({"status": "CANCELLED", "updated_at": self.now + 10})
        sync_subscription_snapshot(self.db_path, "premium-owner", cancelled)
        self.assertIsNone(umn_ai._ai_premium_subscription_for_account("premium-account"))
        self.assertTrue(revoke_subscription(self.db_path, "premium-owner", self.snapshot["subscription_id"]))


if __name__ == "__main__":
    unittest.main()
