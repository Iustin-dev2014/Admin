import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import umn_ai_cache


class UmnAiPersistentCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"UMN_AI_CACHE_DIR": self.temp.name}, clear=False)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_exact_response_cache_round_trip_and_model_isolation(self):
        scope = umn_ai_cache.scope_id("umn-test", "owner-a")
        messages = [{"role": "user", "content": "Explain the UMN cache."}]
        key = umn_ai_cache.make_key(scope, "qwen3:4b", messages, {"runtime": "test"})
        self.assertIsNone(umn_ai_cache.get_response(key))
        umn_ai_cache.put_response(key, scope, "qwen3:4b", messages,
                                  {"reply": "The cache is ready.", "action": None})
        self.assertEqual(umn_ai_cache.get_response(key),
                         {"reply": "The cache is ready.", "action": None})
        other_model_key = umn_ai_cache.make_key(scope, "gemma4:e2b", messages, {"runtime": "test"})
        self.assertNotEqual(key, other_model_key)
        self.assertIsNone(umn_ai_cache.get_response(other_model_key))

    def test_full_response_cache_never_stores_actionable_operations(self):
        scope = umn_ai_cache.scope_id("umn-test", "owner-a")
        messages = [{"role": "user", "content": "Start the server"}]
        key = umn_ai_cache.make_key(scope, "qwen3:4b", messages)
        umn_ai_cache.put_response(key, scope, "qwen3:4b", messages,
                                  {"reply": "Confirm first.", "action": {"name": "server_start", "args": {}}})
        self.assertIsNone(umn_ai_cache.get_response(key))

    def test_redacts_payment_credentials_and_auth_secrets(self):
        value = umn_ai_cache.redact(
            "card 4167949393202725 CVV=686 password=hunter2 Bearer abcdefghijklmnopqrstuvwxyz"
        )
        self.assertNotIn("4167949393202725", value)
        self.assertNotIn("686", value)
        self.assertNotIn("hunter2", value)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", value)
        json_value = umn_ai_cache.redact('{"password":"p@ss","cvv":"123","api_key":"secret-key"}')
        self.assertNotIn("p@ss", json_value)
        self.assertNotIn("123", json_value)
        self.assertNotIn("secret-key", json_value)

    def test_context_and_conversation_memory_are_persisted_per_owner(self):
        scope = umn_ai_cache.scope_id("umn-test", "owner-a")
        umn_ai_cache.set_context(scope, "chat-123456789012", {"minecraft_version": "1.21.1", "password": "never-store-this", "cvv": "123"})
        self.assertEqual(umn_ai_cache.get_context(scope, "chat-123456789012"),
                         {"minecraft_version": "1.21.1", "password": "[REDACTED]", "cvv": "[REDACTED]"})
        umn_ai_cache.remember_conversation(scope, "qwen3:4b",
            [{"role": "user", "content": "How do I restart UMN?"}], "Use the restart control.")
        stats = umn_ai_cache.stats()
        self.assertEqual(stats["conversation_records"], 2)
        self.assertEqual(stats["context_entries"], 1)
        self.assertGreater(stats["database_bytes"], 0)

    def test_owner_scopes_are_separate(self):
        self.assertNotEqual(umn_ai_cache.scope_id("umn-test", "owner-a"),
                            umn_ai_cache.scope_id("umn-test", "owner-b"))


if __name__ == "__main__":
    unittest.main()
