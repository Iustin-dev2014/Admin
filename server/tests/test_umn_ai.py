import importlib.util
import pathlib
import sys
import re
import os
import json
import unittest
from unittest.mock import patch
from flask import Flask

SERVER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))
import umn_ai


class UmnAiGatewayTests(unittest.TestCase):
    def test_parses_plain_reply_without_action(self):
        result = umn_ai._parse_answer('{"reply":"Salut!","action":null}')
        self.assertEqual(result["reply"], "Salut!")
        self.assertIsNone(result["action"])

    def test_native_gpu_tool_call_becomes_validated_send_email_action(self):
        result = umn_ai._tool_calls_to_answer([{
            "id": "call-1", "type": "function",
            "function": {"name": "send_email", "arguments": json.dumps({
                "to": "admin@admin.umn.internal", "subject": "salut", "body": "salut"
            })},
        }])
        self.assertIsNotNone(result)
        parsed = umn_ai._parse_answer(json.dumps(result))
        self.assertEqual(parsed["action"]["name"], "send_email")
        self.assertEqual(parsed["action"]["args"]["to"], "admin@admin.umn.internal")
        self.assertIn("confirm", parsed["reply"].lower())

    def test_unknown_native_tool_call_is_not_executed(self):
        result = umn_ai._tool_calls_to_answer([{
            "function": {"name": "run_shell", "arguments": "{\\"command\\":\\"id\\"}"},
        }])
        self.assertIsNone(result)

    def test_ai_streaming_uses_shared_thread_safe_keepalive_pool(self):
        self.assertIs(umn_ai._AI_HTTP_ADAPTER, umn_ai._AI_HTTP_ADAPTER)
        self.assertGreaterEqual(umn_ai._AI_HTTP_ADAPTER._pool_maxsize, 32)
        self.assertEqual(umn_ai._AI_HTTP_ADAPTER.max_retries.total, 0)

    def test_accepts_only_allowlisted_server_install(self):
        result = umn_ai._parse_answer('{"reply":"Gata","action":{"name":"server_install","args":{"minecraft":"1.20.1","software":"Forge","memory":"4G"}}}')
        self.assertEqual(result["action"]["name"], "server_install")
        self.assertEqual(result["action"]["args"]["software"], "Forge")

    def test_recovers_clear_server_start_command_when_model_omits_action(self):
        result = umn_ai._apply_action_intent(
            {"reply": "Sigur, serverul va porni.", "action": None},
            [{"role": "user", "content": "Te rog pornește serverul"}],
        )
        self.assertEqual(result["action"], {"name": "server_start", "args": {}})
        self.assertIn("confirmă", result["reply"].lower())

    def test_recovers_mod_install_command_and_keeps_project_query(self):
        result = umn_ai._apply_action_intent(
            {"reply": "Sigur, îl instalez.", "action": None},
            [{"role": "user", "content": "Baga-mi vreun mod JEI pe server"}],
        )
        self.assertEqual(result["action"]["name"], "mod_install")
        self.assertEqual(result["action"]["args"], {"type": "mods", "query": "jei"})

    def test_does_not_turn_questions_or_negations_into_server_commands(self):
        for phrase in ("De ce nu pornește serverul?", "Nu porni serverul"):
            result = umn_ai._apply_action_intent(
                {"reply": "Îți explic.", "action": None},
                [{"role": "user", "content": phrase}],
            )
            self.assertIsNone(result["action"])

    def test_rejects_unknown_action(self):
        result = umn_ai._parse_answer('{"reply":"Nu","action":{"name":"run_shell","args":{"command":"rm -rf /"}}}')
        self.assertIsNone(result["action"])

    def test_preserves_email_body_and_restricts_schema(self):
        body = "Mesaj de test " * 100
        import json
        result = umn_ai._parse_answer(json.dumps({"reply":"Confirmă trimiterea","action":{"name":"send_email","args":{"to":"test@example.com","subject":"Salut","body":body,"api_key":"do-not-copy"}}}))
        self.assertEqual(result["action"]["args"]["body"], body)
        self.assertNotIn("api_key", result["action"]["args"])

    def test_email_recipient_lists_are_normalized(self):
        import json
        result = umn_ai._parse_answer(json.dumps({"reply":"Confirmă","action":{"name":"send_email","args":{"to":["one@example.com","two@example.com"],"subject":"Salut","body":"Bună"}}}))
        self.assertEqual(result["action"]["args"]["to"], "one@example.com, two@example.com")

    def test_mail_send_requires_an_active_owner_mailbox(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        umn_ai.register_ai_routes(
            app,
            lambda tag: "100.64.0.10",
            lambda instance_id, remote_ip: "owner-account",
            re.compile(r"[A-Za-z0-9_-]{3,64}"),
            lambda: {"mailboxes": {}},
            lambda ciphertext: "not-used",
        )
        response = app.test_client().post("/api/v1/ai/mail/umn-123", json={
            "to": "person@example.com", "subject": "Salut", "body": "Mesaj de test"
        })
        self.assertEqual(response.status_code, 409)
        self.assertIn("Activează mai întâi", response.get_json()["error"])

    def test_local_mode_never_tries_cloud_provider_before_llama_cpp(self):
        configured = [{"slot": 1, "provider": "Cloud Provider"}]
        with patch("umn_ai._ordered_provider_configs", return_value=configured) as ordered:
            self.assertEqual(umn_ai._providers_for_mode("local", 0), [])
            ordered.assert_not_called()
            self.assertEqual(umn_ai._providers_for_mode("cloud", 1), configured)
            ordered.assert_called_once_with("cloud", 1)

    def test_multi_provider_configuration_is_limited_to_ten_entries(self):
        providers = [{"provider": "Gemini", "api_key": "test-key-" + str(i)} for i in range(12)]
        with patch.dict(os.environ, {
            "UMN_AI_PROVIDERS_JSON": json.dumps(providers),
            "UMN_AI_API_PROVIDER": "",
            "UMN_AI_API_KEY": "",
        }, clear=False):
            entries = umn_ai._provider_configs()
        self.assertEqual(len(entries), 10)
        self.assertEqual(entries[0]["provider"], "Gemini")

    def test_provider_errors_redact_every_configured_key(self):
        secret = "secret-umn-key"
        with patch.dict(os.environ, {
            "UMN_AI_PROVIDERS_JSON": json.dumps([{"provider": "Gemini", "api_key": secret}]),
            "UMN_AI_API_PROVIDER": "",
            "UMN_AI_API_KEY": "",
        }, clear=False):
            message = umn_ai._error_text({"error": {"message": "invalid " + secret}}, 401)
        self.assertNotIn(secret, message)
        self.assertIn("[redacted]", message)

    def test_qwen35_token_requires_an_active_premium_or_max_subscription(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        umn_ai.register_ai_routes(
            app,
            lambda tag: "100.64.0.10",
            lambda instance_id, remote_ip: "owner-account",
            re.compile(r"[A-Za-z0-9_-]{3,64}"),
            lambda: {"mailboxes": {}},
            lambda ciphertext: "not-used",
        )
        with patch.dict(os.environ, {"UMN_AI_LOCAL_ENABLED": "true"}), \
             patch("umn_ai._ai_premium_subscription_for_account", return_value=None):
            denied = app.test_client().post(
                "/api/ai/llama/token",
                json={"instance_id": "umn-123", "mode": "local", "local_model": "qwen35:4b"},
                environ_base={"REMOTE_ADDR": "100.64.0.11"},
            )
        self.assertEqual(denied.status_code, 403)
        self.assertIn("Premium", denied.get_json()["error"])

        with patch.dict(os.environ, {"UMN_AI_LOCAL_ENABLED": "true"}), \
             patch("umn_ai._ai_premium_subscription_for_account",
                   return_value={"plan": "max_annual", "subscription_id": "UMN-MAX-test"}):
            allowed = app.test_client().post(
                "/api/ai/llama/token",
                json={"instance_id": "umn-123", "mode": "local", "local_model": "qwen35:4b"},
                environ_base={"REMOTE_ADDR": "100.64.0.11"},
            )
        self.assertEqual(allowed.status_code, 200, allowed.get_json())
        self.assertEqual(allowed.get_json()["local_model"], "qwen35:4b")

    def test_worker_registration_creates_private_authenticated_lease(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        umn_ai.register_ai_routes(
            app,
            lambda tag: "100.64.0.10",
            lambda instance_id, remote_ip: "owner-account",
            re.compile(r"[A-Za-z0-9_-]{3,64}"),
            lambda: {"mailboxes": {}},
            lambda ciphertext: "not-used",
        )
        token = umn_ai.secrets.token_urlsafe(48)
        with umn_ai._AI_WORKERS_LOCK:
            umn_ai._AI_WORKERS.pop("umn-123:qwen3:4b", None)
        with patch("umn_ai.threading.Thread") as thread:
            response = app.test_client().post(
                "/api/v1/ai/worker/register/umn-123",
                json={"worker_token": token, "model": "qwen3:4b", "port": 11435,
                      "cpu_cores": 2, "cpu_percent": 20, "memory_available_mb": 8192,
                      "gpu_backend": "none"},
                environ_base={"REMOTE_ADDR": "100.64.0.11"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["registered"])
        self.assertEqual(response.get_json()["lease_seconds"], 45)
        with umn_ai._AI_WORKERS_LOCK:
            worker = dict(umn_ai._AI_WORKERS["umn-123:qwen3:4b"])
            umn_ai._AI_WORKERS.pop("umn-123:qwen3:4b", None)
        self.assertEqual(worker["base_url"], "http://100.64.0.10:11435")
        self.assertEqual(worker["worker_token"], token)
        self.assertEqual(worker["cpu_budget_percent"], 90)
        self.assertEqual(worker["model_cpu_budget_percent"], 90)
        self.assertNotIn(token, str(response.get_json()))
        thread.assert_called_once()

    def test_same_runner_can_register_all_three_local_models_as_distinct_workers(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        umn_ai.register_ai_routes(
            app,
            lambda tag: "100.64.0.10",
            lambda instance_id, remote_ip: "owner-account",
            re.compile(r"[A-Za-z0-9_-]{3,64}"),
            lambda: {"mailboxes": {}},
            lambda ciphertext: "not-used",
        )
        keys = ("umn-dual:qwen3:4b", "umn-dual:gemma4:e2b", "umn-dual:qwen35:4b")
        with umn_ai._AI_WORKERS_LOCK:
            for key in keys:
                umn_ai._AI_WORKERS.pop(key, None)
        with patch("umn_ai.threading.Thread"):
            for model, port in (("qwen3:4b", 11435), ("gemma4:e2b", 11436), ("qwen35:4b", 11437)):
                response = app.test_client().post(
                    "/api/v1/ai/worker/register/umn-dual",
                    json={"worker_token": umn_ai.secrets.token_urlsafe(48),
                          "model": model, "port": port, "cpu_cores": 4,
                          "cpu_percent": 12, "memory_available_mb": 8192,
                          "gpu_backend": "none"},
                    environ_base={"REMOTE_ADDR": "100.64.0.11"},
                )
                self.assertEqual(response.status_code, 200, response.get_json())
        with umn_ai._AI_WORKERS_LOCK:
            self.assertIn(keys[0], umn_ai._AI_WORKERS)
            self.assertIn(keys[1], umn_ai._AI_WORKERS)
            self.assertEqual(umn_ai._AI_WORKERS[keys[0]]["model_cpu_budget_percent"], 90)
            self.assertEqual(umn_ai._AI_WORKERS[keys[1]]["model_cpu_budget_percent"], 90)
            self.assertEqual(umn_ai._AI_WORKERS[keys[2]]["model_cpu_budget_percent"], 90)
            for key in keys:
                umn_ai._AI_WORKERS.pop(key, None)

    def test_distributed_scheduler_routes_only_to_selected_local_model(self):
        qwen = {
            "instance_id": "umn-dual", "account_id": "owner-account",
            "worker_token": "qwen-token", "base_url": "http://100.64.0.10:11435",
            "model": "qwen3:4b", "gpu_backend": "none", "active_requests": 0,
            "last_seen": __import__("time").time(),
        }
        gemma = {
            "instance_id": "umn-dual", "account_id": "owner-account",
            "worker_token": "gemma-token", "base_url": "http://100.64.0.10:11436",
            "model": "gemma4:e2b", "gpu_backend": "none", "active_requests": 0,
            "last_seen": __import__("time").time(),
        }
        keys = ("umn-dual:qwen3:4b", "umn-dual:gemma4:e2b")
        with umn_ai._AI_WORKERS_LOCK:
            umn_ai._AI_WORKERS[keys[0]] = qwen
            umn_ai._AI_WORKERS[keys[1]] = gemma
        try:
            diagnostics = {}
            with patch.object(umn_ai, "_stream_llama_cpp",
                              return_value=iter([("delta", "gemma-answer")])) as infer:
                events = list(umn_ai._stream_local_pool(
                    [{"role": "user", "content": "hello"}],
                    __import__("time").monotonic() + 30, False, diagnostics,
                    account_id="owner-account", local_model="gemma4:e2b"))
            self.assertTrue(any(event[0] == "done" for event in events))
            self.assertEqual(diagnostics["distributed_worker"]["model"], "gemma4:e2b")
            self.assertEqual(infer.call_args.args[0], "http://100.64.0.10:11436")
            self.assertEqual(infer.call_args.args[1], "gemma4:e2b")
        finally:
            with umn_ai._AI_WORKERS_LOCK:
                for key in keys:
                    umn_ai._AI_WORKERS.pop(key, None)

    def test_worker_registration_rejects_invalid_authentication_token(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        umn_ai.register_ai_routes(
            app,
            lambda tag: "100.64.0.10",
            lambda instance_id, remote_ip: "owner-account",
            re.compile(r"[A-Za-z0-9_-]{3,64}"),
            lambda: {"mailboxes": {}},
            lambda ciphertext: "not-used",
        )
        response = app.test_client().post(
            "/api/v1/ai/worker/register/umn-123",
            json={"worker_token": "short", "model": "qwen3:4b", "port": 11435,
                  "cpu_cores": 2, "cpu_percent": 20, "memory_available_mb": 8192},
            environ_base={"REMOTE_ADDR": "100.64.0.11"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("authentication token", response.get_json()["error"])

    def test_worker_registry_expires_after_missing_heartbeats(self):
        with umn_ai._AI_WORKERS_LOCK:
            umn_ai._AI_WORKERS["umn-stale"] = {
                "worker_token": "token", "last_seen": umn_ai.time.time() - 60,
                "active_requests": 0, "cpu_percent": 0, "memory_available_mb": 1000,
            }
        self.assertNotIn("umn-stale", [key for key, _ in umn_ai._ai_worker_snapshot()])

    def test_distributed_workers_are_isolated_by_owner_account(self):
        now = umn_ai.time.time()
        with umn_ai._AI_WORKERS_LOCK:
            original = dict(umn_ai._AI_WORKERS)
            umn_ai._AI_WORKERS.clear()
            umn_ai._AI_WORKERS.update({
                "umn-account-a": {"account_id": "account-a", "last_seen": now,
                                  "active_requests": 0, "cpu_percent": 1, "memory_available_mb": 2048},
                "umn-account-b": {"account_id": "account-b", "last_seen": now,
                                  "active_requests": 0, "cpu_percent": 1, "memory_available_mb": 2048},
            })
        try:
            self.assertEqual(["umn-account-a"], [key for key, _ in umn_ai._ai_worker_snapshot("account-a")])
            self.assertEqual(["umn-account-b"], [key for key, _ in umn_ai._ai_worker_snapshot("account-b")])
        finally:
            with umn_ai._AI_WORKERS_LOCK:
                umn_ai._AI_WORKERS.clear()
                umn_ai._AI_WORKERS.update(original)

    def test_local_token_endpoint_issues_short_lived_bearer_token(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        with patch.dict(os.environ, {"UMN_AI_LOCAL_ENABLED": "true"}, clear=False):
            umn_ai.register_ai_routes(
                app,
                lambda tag: "100.64.0.10",
                lambda instance_id, remote_ip: "owner-account",
                re.compile(r"[A-Za-z0-9_-]{3,64}"),
                lambda: {"mailboxes": {}},
                lambda ciphertext: "not-used",
            )
            response = app.test_client().post(
                "/api/ai/llama/token",
                json={"instance_id": "umn-123", "mode": "local", "provider_slot": 0},
                environ_base={"REMOTE_ADDR": "100.64.0.11"},
            )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(data["token"])
        self.assertEqual(data["mode"], "local")
        self.assertEqual(data["expires_in"], 180)

    def test_provider_slots_preserve_unconfigured_positions(self):
        providers = [{"provider": "", "api_key": ""}, {"provider": "Gemini", "api_key": "key-two"}]
        with patch.dict(os.environ, {
            "UMN_AI_PROVIDERS_JSON": json.dumps(providers),
            "UMN_AI_API_PROVIDER": "",
            "UMN_AI_API_KEY": "",
        }, clear=False):
            slots = umn_ai._provider_slots()
        self.assertEqual(len(slots), 10)
        self.assertFalse(slots[0]["configured"])
        self.assertTrue(slots[1]["configured"])
        self.assertEqual(slots[1]["provider"], "Gemini")

    def test_gateway_access_token_is_single_use_and_mode_bound(self):
        from flask import request
        token = "test-one-time-token"
        digest = umn_ai.hashlib.sha256(token.encode("utf-8")).hexdigest()
        with umn_ai._AI_ACCESS_LOCK:
            umn_ai._AI_ACCESS_TOKENS[digest] = {
                "instance_id": "umn-123", "mode": "local", "provider_slot": 0,
                "expires": umn_ai.time.time() + 60,
            }
        app = Flask(__name__)
        app.secret_key = "test-only"
        with app.test_request_context(
            "/api/v1/ai/chat/stream/umn-123",
            headers={"Authorization": "Bearer " + token},
            json={"mode": "local", "provider_slot": 0},
        ):
            self.assertIsNotNone(umn_ai._consume_ai_access_token("umn-123", request.get_json()))
        with app.test_request_context(
            "/api/v1/ai/chat/stream/umn-123",
            headers={"Authorization": "Bearer " + token},
            json={"mode": "local", "provider_slot": 0},
        ):
            self.assertIsNone(umn_ai._consume_ai_access_token("umn-123", request.get_json()))

    def test_provider_metadata_exposes_ten_slots_without_secrets(self):
        providers = [{"provider": "Claude", "api_key": "must-not-leak"}]
        app = Flask(__name__)
        app.secret_key = "test-only"
        with patch.dict(os.environ, {
            "UMN_AI_PROVIDERS_JSON": json.dumps(providers),
            "UMN_AI_API_PROVIDER": "",
            "UMN_AI_API_KEY": "",
        }, clear=False):
            umn_ai.register_ai_routes(
                app,
                lambda tag: "100.64.0.10",
                lambda instance_id, remote_ip: "owner-account",
                re.compile(r"[A-Za-z0-9_-]{3,64}"),
                lambda: {"mailboxes": {}},
                lambda ciphertext: "not-used",
            )
            response = app.test_client().get(
                "/api/ai/providers?instance_id=umn-123",
                environ_base={"REMOTE_ADDR": "100.64.0.11"},
            )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(len(data["providers"]), 10)
        self.assertEqual(data["providers"][0]["provider"], "Claude")
        self.assertNotIn("api_key", str(data))

    def test_rejects_unsupported_user_role(self):
        result = umn_ai._parse_answer('{"reply":"Nu","action":{"name":"account_user_create","args":{"username":"helper","role":"Owner"}}}')
        self.assertIsNone(result["action"])


    def test_selected_colab_t4_executes_inference_through_dashbird_job_pull(self):
        device = {
            "device_id": "gpu-colab-test",
            "gpu_name": "Tesla T4",
            "models": ["qwen3:4b"],
            "worker_state": "ready",
        }
        diagnostics = {}
        with patch("umn_ai.get_colab_gpu_workers", return_value=[device]), \
             patch("umn_ai.submit_colab_inference", return_value={
                 "choices": [{"message": {"content": "Colab T4 answer"}}],
                 "timings": {"predicted_per_second": 31.2},
             }) as submit:
            events = list(umn_ai._stream_local_pool(
                [{"role": "user", "content": "hello"}],
                umn_ai.time.monotonic() + 30,
                False,
                diagnostics,
                account_id="owner-account",
                local_model="qwen3:4b",
                compute_target="gpu",
                compute_device_id="gpu-colab-test",
                allow_colab_gpu=True,
            ))
        # Every event from the GPU pull worker must match the scheduler's
        # (kind, node, value) contract; the caller unpacks exactly three fields.
        self.assertTrue(events)
        self.assertTrue(all(len(event) == 3 for event in events), events)
        delta_events = [event for event in events if event[0] == "delta"]
        metrics_events = [event for event in events if event[0] == "metrics"]
        self.assertEqual(len(delta_events), 1)
        self.assertEqual(delta_events[0][2], "Colab T4 answer")
        self.assertEqual(len(metrics_events), 1)
        self.assertEqual(metrics_events[0][2]["predicted_per_second"], 31.2)
        self.assertTrue(any(event[0] == "done" for event in events))
        # Exercise the exact three-variable unpack used by the Admin scheduler.
        unpacked = [(kind, node, value) for kind, node, value in events]
        self.assertEqual(len(unpacked), len(events))
        self.assertEqual(diagnostics["distributed_worker"]["device_id"], "gpu-colab-test")
        self.assertEqual(submit.call_args.args[0], "gpu-colab-test")
        self.assertEqual(submit.call_args.args[1], "owner-account")
        self.assertEqual(submit.call_args.args[2], "qwen3:4b")

    def test_gpu_tool_calls_use_three_item_scheduler_events(self):
        device = {
            "device_id": "gpu-kaggle-test",
            "gpu_name": "Tesla T4 + Tesla T4",
            "provider": "Kaggle",
            "gpu_count": 2,
            "models": ["qwen3:4b"],
            "worker_state": "ready",
        }
        tool_call = {
            "id": "call-1",
            "function": {"name": "server_status", "arguments": "{}"},
        }
        with patch("umn_ai.get_colab_gpu_workers", return_value=[device]), \
             patch("umn_ai.submit_colab_inference", return_value={
                 "choices": [{"message": {"content": "", "tool_calls": [tool_call]}}],
                 "timings": {},
             }):
            events = list(umn_ai._stream_local_pool(
                [{"role": "user", "content": "check status"}],
                umn_ai.time.monotonic() + 30,
                False,
                {},
                account_id="owner-account",
                local_model="qwen3:4b",
                tools=[{"type": "function", "function": {"name": "server_status"}}],
                compute_target="gpu",
                compute_device_id="gpu-kaggle-test",
                allow_colab_gpu=True,
            ))
        tool_events = [event for event in events if event[0] == "tool_calls" and len(event) == 3]
        self.assertEqual(len(tool_events), 1)
        self.assertEqual(tool_events[0][2][0]["function"]["name"], "server_status")
        self.assertEqual(tool_events[0][2][0]["function"]["arguments"], {})

    def test_explicit_colab_gpu_failure_does_not_fall_back_to_cpu(self):
        device = {
            "device_id": "gpu-colab-test",
            "gpu_name": "Tesla T4",
            "models": ["qwen3:4b"],
            "worker_state": "ready",
        }
        with patch("umn_ai.get_colab_gpu_workers", return_value=[device]), \
             patch("umn_ai.submit_colab_inference", side_effect=RuntimeError("worker offline")), \
             patch("umn_ai._stream_llama_cpp") as cpu_or_network_fallback:
            events = list(umn_ai._stream_local_pool(
                [{"role": "user", "content": "hello"}],
                umn_ai.time.monotonic() + 30,
                True,
                {},
                account_id="owner-account",
                local_model="qwen3:4b",
                compute_target="gpu",
                compute_device_id="gpu-colab-test",
                allow_colab_gpu=True,
            ))
        self.assertTrue(any(event[0] == "error" for event in events))
        cpu_or_network_fallback.assert_not_called()


    def test_colab_worker_enables_local_model_token_without_admin_cpu_runtime(self):
        app = Flask(__name__)
        app.secret_key = "test-only"
        umn_ai.register_ai_routes(
            app,
            lambda tag: "100.64.0.10",
            lambda instance_id, remote_ip: "owner-account",
            re.compile(r"[A-Za-z0-9_-]{3,64}"),
            lambda: {"mailboxes": {}},
            lambda ciphertext: "not-used",
        )
        with patch.dict(os.environ, {"UMN_AI_LOCAL_ENABLED": "false"}), \
             patch("umn_ai.get_colab_gpu_workers", return_value=[{
                 "device_id": "gpu-colab-test", "models": ["qwen3:4b"],
                 "gpu_name": "Tesla T4",
             }]):
            response = app.test_client().post(
                "/api/ai/llama/token",
                json={"instance_id": "umn-123", "mode": "local", "local_model": "qwen3:4b",
                      "allow_colab_gpu": True},
                environ_base={"REMOTE_ADDR": "100.64.0.11"},
            )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["local_model"], "qwen3:4b")


if __name__ == "__main__":
    unittest.main()
