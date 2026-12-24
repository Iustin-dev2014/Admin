"""Tests for NEXORA welcome-email delivery and idempotency."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from server import umn_nexora_hub as hub


class NexoraOnboardingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp.name) / "nexora.sqlite3"
        self.patch_db = patch.object(hub, "NEXORA_DB", self.db_path)
        self.patch_db.start()
        hub.init_db()

    def tearDown(self):
        self.patch_db.stop()
        self.temp.cleanup()

    def create_verified(self, username="welcomeuser", email="welcome@example.invalid"):
        with patch.object(hub, "send_verification_email") as send:
            hub.create_pending_signup(username, email, "correct-horse-battery")
        # These tests exercise queued/backfill delivery separately. Suppress
        # the immediate post-verification delivery without creating a ledger row.
        with patch.object(hub, "deliver_onboarding_email", return_value={"sent": False, "reason": "test_deferred"}):
            hub.verify_pending_signup(email, send.call_args.args[1])
        return username, email

    def test_newly_verified_account_can_receive_welcome_email_immediately(self):
        with patch.object(hub, "send_verification_email") as verification:
            hub.create_pending_signup("instantwelcome", "instant@example.invalid", "correct-horse-battery")
        username = hub.verify_pending_signup("instant@example.invalid", verification.call_args.args[1])
        with patch.object(hub, "send_onboarding_email") as welcome:
            result = hub.deliver_onboarding_email(username)
        self.assertEqual(username, "instantwelcome")
        self.assertTrue(result["sent"])
        welcome.assert_called_once_with("instantwelcome", "instant@example.invalid")
        with hub.connect() as db:
            row = db.execute("SELECT status,attempts,sent_at FROM onboarding_emails WHERE username=?", (username,)).fetchone()
        self.assertEqual(row["status"], "sent")
        self.assertEqual(row["attempts"], 1)
        self.assertGreater(row["sent_at"], 0)

    def test_welcome_html_explains_free_limits_and_security(self):
        page = hub.render_onboarding_email_html("welcomeuser", "welcome@example.invalid")
        self.assertIn("2", page)
        self.assertIn("16 GB RAM per sesiune", page)
        self.assertIn("10 GiB swap", page)
        self.assertIn("2,5 GiB RAM fizică", page)
        self.assertIn("3 vCPU", page)
        self.assertIn("10 GB", page)
        self.assertIn("WORKSPACE", page)
        self.assertIn("GPU", page)
        self.assertIn("MTX 2080", page)
        self.assertIn("MTX 3060", page)
        self.assertIn("Personal Runner", page)
        self.assertIn("runner", page.lower())
        self.assertIn("gVisor", page)
        self.assertIn("welcomeuser", page)
        self.assertNotIn("<script", page.lower())

    def test_welcome_delivery_is_sent_only_once_for_a_verified_account(self):
        username, email = self.create_verified()
        with patch.object(hub, "send_onboarding_email") as send:
            first = hub.deliver_onboarding_email(username)
            second = hub.deliver_onboarding_email(username)
        self.assertTrue(first["sent"])
        self.assertEqual(second["reason"], "already_sent")
        send.assert_called_once_with(username, email)
        with hub.connect() as db:
            row = db.execute("SELECT status,attempts,sent_at FROM onboarding_emails WHERE username=?", (username,)).fetchone()
        self.assertEqual(row["status"], "sent")
        self.assertEqual(row["attempts"], 1)
        self.assertGreater(row["sent_at"], 0)

    def test_failed_smtp_delivery_is_retried_and_then_marked_sent(self):
        username, _ = self.create_verified()
        with patch.object(hub, "send_onboarding_email", side_effect=[RuntimeError("temporary SMTP failure"), None]) as send:
            first = hub.deliver_onboarding_email(username)
            second = hub.deliver_onboarding_email(username)
        self.assertEqual(first["reason"], "smtp_failed")
        self.assertTrue(second["sent"])
        self.assertEqual(send.call_count, 2)
        with hub.connect() as db:
            row = db.execute("SELECT status,attempts,last_error FROM onboarding_emails WHERE username=?", (username,)).fetchone()
        self.assertEqual(row["status"], "sent")
        self.assertEqual(row["attempts"], 2)
        self.assertEqual(row["last_error"], "")

    def test_backfill_delivers_to_existing_verified_users(self):
        username, email = self.create_verified()
        with patch.object(hub, "send_onboarding_email") as send:
            result = hub.deliver_pending_onboarding_emails()
        self.assertEqual(result["sent"], 1)
        self.assertEqual(result["failed"], 0)
        send.assert_called_once_with(username, email)
        with patch.object(hub, "send_onboarding_email") as send_again:
            second = hub.deliver_pending_onboarding_emails()
        self.assertEqual(second["sent"], 0)
        send_again.assert_not_called()

    def test_backfill_sends_edition_five_once_to_existing_edition_four_users(self):
        username, email = self.create_verified("legacywelcome", "legacy@example.invalid")
        with hub.connect() as db:
            db.execute(
                """INSERT INTO onboarding_emails
                   (username,email,status,attempts,attempted_at,sent_at,message_id,last_error,email_version)
                   VALUES(?,?, 'sent',1,1,1,'<welcome-v4@umn.internal>','',4)""",
                (username, email),
            )
        with patch.object(hub, "send_onboarding_email") as send:
            first = hub.deliver_pending_onboarding_emails()
            second = hub.deliver_pending_onboarding_emails()
        self.assertEqual(first["sent"], 1)
        self.assertEqual(second["sent"], 0)
        send.assert_called_once_with(username, email)
        with hub.connect() as db:
            row = db.execute(
                "SELECT status,email_version,attempts FROM onboarding_emails WHERE username=?",
                (username,),
            ).fetchone()
        self.assertEqual(row["status"], "sent")
        self.assertEqual(row["email_version"], 5)
        self.assertEqual(row["attempts"], 2)

    def test_welcome_email_documents_the_new_nexora_features_and_limits(self):
        html = hub.render_onboarding_email_html("welcomeuser", "welcome@example.invalid")
        for phrase in ("16 GB RAM", "Resource Monitor live", "Version History",
                       "Background Jobs", "Usage Center", "Collaboration",
                       "Timerul sesiunii", "maximum 30 de minute", "Personal Runner", "MTX 3060"):
            self.assertIn(phrase, html)

    def test_unverified_or_missing_account_cannot_receive_welcome_email(self):
        result = hub.deliver_onboarding_email("does-not-exist")
        self.assertEqual(result["reason"], "account_not_verified")


if __name__ == "__main__":
    unittest.main()
