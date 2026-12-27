import importlib.util
import json
import os
import pathlib
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from flask import Flask

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("umn_max_features_test_module", ROOT / "umn_max_features.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class UMNMaxFeaturesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db_path = pathlib.Path(self.temp.name) / "max.sqlite3"
        self.env = patch.dict(os.environ, {
            "UMN_MAX_FEATURES_DB": str(self.db_path),
            "UMN_MAX_VAULT_KEY": "test-only-max-vault-key",
            "UMN_AI_MAX_CONCURRENCY": "1",
        })
        self.env.start()
        MODULE._TASK_THREADS_STARTED = True
        MODULE._MAX_ENTITLEMENT = lambda account_id: account_id == "max-account"
        MODULE._RUN_LOCAL = lambda account_id, model, prompt, tools=None, return_details=False, compute_target="auto", compute_device_id="", allow_colab_gpu=False: "Result: " + (prompt[:80] if isinstance(prompt, str) else str(prompt)[:80])
        self.app = Flask(__name__)
        self.app.secret_key = "max-feature-tests"
        MODULE.register_max_features(
            self.app,
            require_tag=lambda tag: "100.64.0.2",
            owner_mailbox_context=lambda instance, ip: "max-account" if instance == "umn-max" else "free-account",
            instance_id_re=__import__("re").compile(r"umn-[A-Za-z0-9-]{1,100}"),
            max_entitlement=lambda account_id: account_id == "max-account",
            run_local=MODULE._RUN_LOCAL,
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_priority_scheduler_serves_max_before_waiting_standard_requests(self):
        scheduler = MODULE.PriorityScheduler(capacity=1)
        self.assertTrue(scheduler.acquire(False, 0.1))
        order = []
        import threading
        standard_ready = threading.Event()
        max_ready = threading.Event()

        def wait_standard():
            standard_ready.set()
            scheduler.acquire(False, 2)
            order.append("standard")
            scheduler.release()

        def wait_max():
            max_ready.set()
            scheduler.acquire(True, 2)
            order.append("max")
            scheduler.release()

        standard = threading.Thread(target=wait_standard)
        standard.start()
        standard_ready.wait(1)
        time.sleep(0.03)
        maximum = threading.Thread(target=wait_max)
        maximum.start()
        max_ready.wait(1)
        time.sleep(0.03)
        scheduler.release()
        standard.join(2)
        maximum.join(2)
        self.assertEqual(order[0], "max")

    def test_vault_key_is_persistent_and_private_on_disk(self):
        with patch.dict(os.environ, {"UMN_MAX_VAULT_KEY": ""}):
            first = MODULE._vault_key()
            second = MODULE._vault_key()
        self.assertEqual(len(first), 32)
        self.assertEqual(first, second)
        key_path = self.db_path.with_name(".umn-max-vault.key")
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

    def test_vault_encrypts_at_rest_and_is_account_isolated(self):
        nonce, ciphertext = MODULE._encrypt("account-one", "private memory")
        self.assertNotIn(b"private memory", ciphertext)
        self.assertEqual(MODULE._decrypt("account-one", nonce, ciphertext), "private memory")
        with self.assertRaises(Exception):
            MODULE._decrypt("account-two", nonce, ciphertext)

    def test_max_feature_endpoints_are_entitlement_gated(self):
        allowed = self.client.get("/api/v1/ai/max/features/umn-max")
        self.assertEqual(allowed.status_code, 200)
        self.assertTrue(allowed.get_json()["encrypted_memory_vault"])
        denied = self.client.get("/api/v1/ai/max/features/umn-free")
        self.assertEqual(denied.status_code, 403)

    def test_vault_crud_round_trip(self):
        saved = self.client.post("/api/v1/ai/max/vault/umn-max",
                                 json={"label": "Project notes", "content": "remember this safely"})
        self.assertEqual(saved.status_code, 200, saved.get_json())
        entry_id = saved.get_json()["id"]
        conn = sqlite3.connect(str(self.db_path))
        stored = conn.execute("SELECT ciphertext FROM max_vault WHERE id=?", (entry_id,)).fetchone()[0]
        conn.close()
        self.assertNotIn(b"remember this safely", stored)
        loaded = self.client.get("/api/v1/ai/max/vault/umn-max/" + entry_id)
        self.assertEqual(loaded.get_json()["content"], "remember this safely")
        deleted = self.client.delete("/api/v1/ai/max/vault/umn-max/" + entry_id)
        self.assertTrue(deleted.get_json()["deleted"])

    def test_automation_checkpoints_each_step_and_returns_results(self):
        created = self.client.post("/api/v1/ai/max/automation/umn-max", json={
            "title": "Two-step task", "model": "qwen3:4b",
            "steps": ["Summarize the first item", "Write a concise conclusion"],
        })
        self.assertEqual(created.status_code, 202, created.get_json())
        task_id = created.get_json()["task_id"]
        MODULE._run_task(task_id)
        state = self.client.get("/api/v1/ai/max/automation/umn-max/" + task_id).get_json()["task"]
        self.assertEqual(state["status"], "completed")
        self.assertEqual(state["current_step"], 2)
        self.assertEqual(len(state["results"]), 2)

    def test_automation_history_endpoint_lists_checkpointed_tasks(self):
        created = self.client.post("/api/v1/ai/max/automation/umn-max", json={
            "title": "History task", "model": "qwen3:4b", "steps": ["First step"],
        })
        task_id = created.get_json()["task_id"]
        listing = self.client.get("/api/v1/ai/max/automation/umn-max")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.get_json()["tasks"][0]["id"], task_id)
        self.assertEqual(listing.get_json()["tasks"][0]["status"], "queued")

    def test_admin_workflow_persists_encrypted_vault_database_and_key(self):
        workflow = (pathlib.Path(__file__).resolve().parents[2] /
                    ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        cache_script = (pathlib.Path(__file__).resolve().parents[2] /
                        ".github" / "scripts" / "umn-ai-memory-cache.sh").read_text(encoding="utf-8")
        self.assertIn("database/umn-max-features.sqlite3", workflow)
        self.assertIn("database/.umn-max-vault.key", cache_script)
        self.assertIn("PRAGMA wal_checkpoint(TRUNCATE)", workflow)

    def test_secret_chat_forwards_explicit_gpu_target_to_local_runner(self):
        captured = {}
        original = MODULE._RUN_LOCAL
        def fake_runner(account_id, model, prompt, tools=None, return_details=False,
                        compute_target="auto", compute_device_id="", allow_colab_gpu=False):
            captured["target"] = compute_target
            captured["device"] = compute_device_id
            return {"reply": "GPU test response", "provider": model, "diagnostics": {},
                    "cached": False, "tool_calls": []}
        MODULE._RUN_LOCAL = fake_runner
        try:
            response = self.client.post("/api/v1/ai/max/secret-chat/umn-max/message", json={
                "model": "qwen3:4b", "compute_target": "gpu", "compute_device_id": "umn-gpu-runner",
                "messages": [{"role": "user", "content": "Test GPU"}],
            })
        finally:
            MODULE._RUN_LOCAL = original
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(captured, {"target": "gpu", "device": "umn-gpu-runner"})

    def test_secret_chat_message_uses_selected_local_model_and_max_gate(self):
        response = self.client.post("/api/v1/ai/max/secret-chat/umn-max/message", json={
            "model": "gemma4:e2b",
            "messages": [{"role": "user", "content": "Hello"}],
        })
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["provider"], "gemma4:e2b")
        denied = self.client.post("/api/v1/ai/max/secret-chat/umn-free/message", json={
            "model": "qwen3:4b", "messages": [{"role": "user", "content": "Hello"}],
        })
        self.assertEqual(denied.status_code, 403)

    def test_secret_chat_uses_decrypted_memory_vault_context_for_same_account(self):
        saved = self.client.post("/api/v1/ai/max/vault/umn-max", json={
            "label": "Project memory", "content": "Remember the blue server dashboard.",
        })
        self.assertEqual(saved.status_code, 200)
        original_runner = MODULE._RUN_LOCAL
        MODULE._RUN_LOCAL = lambda account_id, model, prompt, tools=None, return_details=False, compute_target="auto", compute_device_id="", allow_colab_gpu=False: prompt
        try:
            response = self.client.post("/api/v1/ai/max/secret-chat/umn-max/message", json={
                "model": "qwen3:4b", "messages": [{"role": "user", "content": "What should I remember?"}],
            })
        finally:
            MODULE._RUN_LOCAL = original_runner
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertIn("blue server dashboard", response.get_json()["reply"])

    def test_secret_chat_tool_catalog_exposes_more_than_fifty_registered_tools(self):
        response = self.client.get("/api/v1/ai/max/secret-chat/umn-max/tools")
        self.assertEqual(response.status_code, 200, response.get_json())
        tools = response.get_json()["tools"]
        self.assertGreaterEqual(len(tools), 50)
        names = {item["name"] for item in tools}
        self.assertIn("server_status", names)
        self.assertIn("send_email", names)
        self.assertIn("owner_mail_status", names)
        self.assertEqual(response.get_json()["supported_models"], {
            "qwen3:4b": True, "gemma4:e2b": True, "qwen35:4b": True,
        })

    def test_secret_chat_only_passes_selected_native_tools_to_model(self):
        captured = {}
        def fake_runner(account_id, model, prompt, tools=None, return_details=False, compute_target="auto", compute_device_id="", allow_colab_gpu=False):
            captured["tools"] = tools
            return {"reply": "", "provider": model, "diagnostics": {}, "cached": False,
                    "tool_calls": [{"id": "call-server-status", "type": "function",
                                   "function": {"name": "server_status", "arguments": {}}}]}
        original = MODULE._RUN_LOCAL
        MODULE._RUN_LOCAL = fake_runner
        try:
            response = self.client.post("/api/v1/ai/max/secret-chat/umn-max/message", json={
                "model": "qwen3:4b", "tools": ["server_status"],
                "messages": [{"role": "user", "content": "Verifică serverul"}],
            })
        finally:
            MODULE._RUN_LOCAL = original
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual([x["function"]["name"] for x in captured["tools"]], ["server_status"])
        self.assertEqual(response.get_json()["tool_calls"][0]["function"]["name"], "server_status")

    def test_secret_chat_rejects_unregistered_or_excessive_tool_selection(self):
        unknown = self.client.post("/api/v1/ai/max/secret-chat/umn-max/message", json={
            "model": "qwen3:4b", "tools": ["not_a_real_tool"],
            "messages": [{"role": "user", "content": "Run it"}],
        })
        self.assertEqual(unknown.status_code, 400)
        excessive = self.client.post("/api/v1/ai/max/secret-chat/umn-max/message", json={
            "model": "qwen3:4b", "tools": ["server_status"] * 13,
            "messages": [{"role": "user", "content": "Run it"}],
        })
        self.assertEqual(excessive.status_code, 400)
    def test_secret_chat_page_exposes_both_local_models_and_no_um_n_actions(self):
        response = self.client.get("/api/v1/ai/max/secret-chat/umn-max")
        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("qwen3:4b", page)
        self.assertIn("gemma4:e2b", page)
        self.assertIn("qwen35:4b", page)
        self.assertIn("/api/v1/ai/max/secret-chat/", page)
        self.assertIn("Răspuns complet", page)


if __name__ == "__main__":
    unittest.main()
