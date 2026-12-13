import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

SERVER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))
import umn_ai
import umn_ai_cache


class UmnAiPersistentCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"UMN_AI_CACHE_DIR": self.temp.name}, clear=False)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_normalized_cache_key_only_collapses_whitespace_and_keeps_scope_and_model(self):
        make_normalized_key = umn_ai_cache.make_normalized_key
        scope = umn_ai_cache.scope_id("instance-a", "owner-a")
        base = [{"role": "user", "content": "Explain   the   cache\nlayer."}]
        whitespace_variant = [{"role": "user", "content": "Explain the cache layer."}]
        self.assertEqual(make_normalized_key(scope, "qwen3:4b", base),
                         make_normalized_key(scope, "qwen3:4b", whitespace_variant))
        normalized_key = make_normalized_key(scope, "qwen3:4b", base)
        umn_ai_cache.put_response(normalized_key, scope, "qwen3:4b", base,
                                  {"reply": "Whitespace-safe cached answer.", "action": None})
        self.assertEqual(umn_ai_cache.get_response(make_normalized_key(scope, "qwen3:4b", whitespace_variant)),
                         {"reply": "Whitespace-safe cached answer.", "action": None})
        self.assertNotEqual(make_normalized_key(scope, "qwen3:4b", base),
                            make_normalized_key(scope, "gemma4:e2b", whitespace_variant))
        self.assertNotEqual(make_normalized_key(scope, "qwen3:4b", base),
                            make_normalized_key(umn_ai_cache.scope_id("instance-b", "owner-a"), "qwen3:4b", whitespace_variant))
        self.assertNotEqual(make_normalized_key(scope, "qwen3:4b", base),
                            make_normalized_key(scope, "qwen3:4b", [{"role": "user", "content": "explain the cache layer."}]))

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

    def test_full_response_cache_keeps_long_complete_answers(self):
        scope = umn_ai_cache.scope_id("umn-test", "owner-a")
        messages = [{"role": "user", "content": "Give me the complete long explanation"}]
        key = umn_ai_cache.make_key(scope, "gemma4:e2b", messages)
        reply = "complete-answer " * 900
        umn_ai_cache.put_response(key, scope, "gemma4:e2b", messages,
                                  {"reply": reply, "action": None})
        self.assertEqual(umn_ai_cache.get_response(key)["reply"], reply)

    def test_full_response_cache_never_stores_actionable_operations(self):
        scope = umn_ai_cache.scope_id("umn-test", "owner-a")
        messages = [{"role": "user", "content": "Start the server"}]
        key = umn_ai_cache.make_key(scope, "qwen3:4b", messages)
        umn_ai_cache.put_response(key, scope, "qwen3:4b", messages,
                                  {"reply": "Confirm first.", "action": {"name": "server_start", "args": {}}})
        self.assertIsNone(umn_ai_cache.get_response(key))

    def test_redacts_payment_credentials_and_auth_secrets(self):
        value = umn_ai_cache.redact(
            "card 4167949393202725 CVV 686 password=hunter2 Bearer abcdefghijklmnopqrstuvwxyz"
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

    def test_sync_chat_returns_full_response_cache_hit_without_running_inference(self):
        from flask import Flask
        app = Flask(__name__)
        app.secret_key = "test-only"
        with patch.dict(os.environ, {"UMN_AI_LOCAL_ENABLED": "true"}, clear=False):
            umn_ai.register_ai_routes(
                app,
                lambda tag: "100.64.0.10",
                lambda instance_id, remote_ip: "owner-a",
                __import__("re").compile(r"[A-Za-z0-9_-]{3,64}"),
                lambda: {"mailboxes": {}},
                lambda ciphertext: "not-used",
            )
            with patch("umn_ai._consume_ai_access_token", return_value={
                    "mode": "local", "provider_slot": 0, "local_model": "qwen3:4b"}), \
                 patch("umn_ai._rate_limited", return_value=False), \
                 patch("umn_ai._ai_cache_get_response", return_value={
                    "reply": "Răspuns din cache", "action": None}), \
                 patch("umn_ai._ai_cache_remember"), \
                 patch("umn_ai._ai_cache_get_context", return_value={"persistent_marker": "restored"}) as get_context, \
                 patch("umn_ai._ai_cache_set_context") as set_context, \
                 patch("umn_ai._ai_usage_summary", return_value={"cached": True}), \
                 patch("umn_ai._stream_local_pool") as inference:
                response = app.test_client().post(
                    "/api/v1/ai/chat/umn-123",
                    json={"messages": [{"role": "user", "content": "Salut"}], "context": {},
                          "chat_id": "chat-123456789012",
                          "mode": "local", "local_model": "qwen3:4b"},
                    environ_base={"REMOTE_ADDR": "100.64.0.11"},
                )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["cached"])
        self.assertEqual(data["provider"], "persistent-cache")
        self.assertEqual(data["reply"], "Răspuns din cache")
        inference.assert_not_called()
        get_context.assert_called_once_with(umn_ai_cache.scope_id("umn-123", "owner-a"), "chat-123456789012")
        set_context.assert_not_called()

    def test_recent_memory_is_retrieved_per_owner_and_model(self):
        scope = umn_ai_cache.scope_id("umn-test", "owner-a")
        other_scope = umn_ai_cache.scope_id("umn-test", "owner-b")
        umn_ai_cache.remember_conversation(scope, "qwen3:4b",
            [{"role": "user", "content": "My preferred server is Forge."}],
            "I will remember the Forge server preference.")
        umn_ai_cache.remember_conversation(other_scope, "qwen3:4b",
            [{"role": "user", "content": "Private other account data."}], "Private response.")
        memory = umn_ai_cache.get_recent_memory(scope, "qwen3:4b", limit=6)
        self.assertEqual(len(memory), 2)
        self.assertIn("Forge", memory[0]["content"])
        self.assertNotIn("Private", " ".join(item["content"] for item in memory))
        self.assertEqual(umn_ai_cache.get_recent_memory(scope, "gemma4:e2b"), [])

    def test_owner_scopes_are_separate(self):
        self.assertNotEqual(umn_ai_cache.scope_id("umn-test", "owner-a"),
                            umn_ai_cache.scope_id("umn-test", "owner-b"))


if __name__ == "__main__":
    unittest.main()
