import pathlib
import sqlite3
import sys
import tempfile
import time
import unittest

SERVER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))
from umn_premium_entitlements import sync_subscription_snapshot, revoke_subscription


class UMNSubscriptionEntitlementSyncTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = pathlib.Path(self.temp.name) / "bank.sqlite3"
        connection = sqlite3.connect(str(self.db_path))
        connection.execute("""
            CREATE TABLE subscriptions (
                subscription_id TEXT PRIMARY KEY, owner TEXT NOT NULL, plan TEXT NOT NULL,
                card_id TEXT NOT NULL, status TEXT NOT NULL, amount_minor INTEGER NOT NULL,
                started_at INTEGER NOT NULL, period_start INTEGER NOT NULL, period_end INTEGER NOT NULL,
                next_charge_at INTEGER NOT NULL, carry_tokens INTEGER NOT NULL,
                carry_messages INTEGER NOT NULL, carry_processing INTEGER NOT NULL,
                allowance_tokens INTEGER NOT NULL, allowance_messages INTEGER NOT NULL,
                allowance_processing INTEGER NOT NULL, used_tokens INTEGER NOT NULL,
                used_messages INTEGER NOT NULL, used_processing INTEGER NOT NULL,
                last_charge_reference TEXT NOT NULL, billing_json TEXT NOT NULL,
                quota_reset_at INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                cancel_requested_at INTEGER
            )
        """)
        connection.commit()
        connection.close()
        self.now = int(time.time())

    def tearDown(self):
        self.temp.cleanup()

    def snapshot(self, *, plan="max_annual", subscription_id="UMN-MAX-0123456789ABCDEF0123",
                 allowances=(2_000_000, 100_000, 6_000_000)):
        return {
            "subscription_id": subscription_id, "plan": plan, "card_id": "card-ref-1",
            "status": "ACTIVE", "amount_minor": 138220, "started_at": self.now,
            "period_start": self.now, "period_end": self.now + 365 * 86400,
            "next_charge_at": self.now + 365 * 86400, "carry_tokens": 0,
            "carry_messages": 0, "carry_processing": 0,
            "allowance_tokens": allowances[0], "allowance_messages": allowances[1],
            "allowance_processing": allowances[2], "last_charge_reference": "MAX-CHARGE-1",
            "quota_reset_at": self.now + 30 * 86400, "created_at": self.now,
            "updated_at": self.now,
        }

    def test_max_subscription_id_plan_and_quotas_sync_to_central_bank(self):
        result = sync_subscription_snapshot(self.db_path, "owner@example.umn.internal", self.snapshot())
        self.assertEqual(result["subscription_id"], "UMN-MAX-0123456789ABCDEF0123")
        self.assertEqual(result["plan"], "max_annual")
        self.assertEqual(result["allowance_tokens"], 2_000_000)
        self.assertEqual(result["allowance_messages"], 100_000)
        self.assertEqual(result["allowance_processing"], 6_000_000)

    def test_legacy_32_character_max_subscription_id_is_supported(self):
        legacy_id = "UMN-MAX-" + "a" * 32
        result = sync_subscription_snapshot(
            self.db_path, "owner@example.umn.internal",
            self.snapshot(subscription_id=legacy_id),
        )
        self.assertEqual(result["subscription_id"], legacy_id)

    def test_premium_subscription_remains_supported(self):
        snapshot = self.snapshot(plan="annual", subscription_id="UMN-PREMIUM-0123456789ABCDEF0123",
                                 allowances=(1_000_000, 10_000, 600_000))
        result = sync_subscription_snapshot(self.db_path, "owner@example.umn.internal", snapshot)
        self.assertEqual(result["plan"], "annual")
        self.assertEqual(result["allowance_tokens"], 1_000_000)

    def test_max_plan_cannot_use_premium_id_or_premium_quotas(self):
        with self.assertRaisesRegex(ValueError, "subscription_plan_id_mismatch"):
            sync_subscription_snapshot(
                self.db_path, "owner@example.umn.internal",
                self.snapshot(subscription_id="UMN-PREMIUM-0123456789ABCDEF0123"),
            )
        with self.assertRaisesRegex(ValueError, "invalid_subscription_allowance"):
            sync_subscription_snapshot(
                self.db_path, "owner@example.umn.internal",
                self.snapshot(allowances=(1_000_000, 10_000, 600_000)),
            )

    def test_max_subscription_can_be_revoked_without_invalid_id(self):
        sync_subscription_snapshot(self.db_path, "owner@example.umn.internal", self.snapshot())
        self.assertTrue(revoke_subscription(
            self.db_path, "owner@example.umn.internal", "UMN-MAX-0123456789ABCDEF0123"
        ))
        connection = sqlite3.connect(str(self.db_path))
        status = connection.execute(
            "SELECT status FROM subscriptions WHERE subscription_id=?",
            ("UMN-MAX-0123456789ABCDEF0123",),
        ).fetchone()[0]
        connection.close()
        self.assertEqual(status, "CANCELLED")


if __name__ == "__main__":
    unittest.main()
