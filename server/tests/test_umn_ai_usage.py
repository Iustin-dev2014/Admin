import os
import pathlib
import re
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from flask import Flask

SERVER = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SERVER))
import umn_ai


class AIUsageQuotaTests(unittest.TestCase):
    def setUp(self):
        with umn_ai._AI_WORKERS_LOCK:
            self.saved_workers = dict(umn_ai._AI_WORKERS)
            umn_ai._AI_WORKERS.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.path_patch = patch.object(umn_ai, "_AI_USAGE_PATH", pathlib.Path(self.temp.name) / "ai-usage.json")
        self.path_patch.start()
        self.atomic_patch = patch.object(umn_ai, "_AI_USAGE_ATOMIC_JSON", None)
        self.atomic_patch.start()
        self.persist_patch = patch.object(umn_ai, "_AI_USAGE_PERSIST_PATHS", None)
        self.persist_patch.start()
        self.registry_patch = patch.object(umn_ai, "_AI_REGISTRY_LOADER", None)
        self.registry_patch.start()
        self.bank_env_patch = patch.dict(os.environ, {}, clear=False)
        self.bank_env_patch.start()

    def tearDown(self):
        with umn_ai._AI_WORKERS_LOCK:
            umn_ai._AI_WORKERS.clear()
            umn_ai._AI_WORKERS.update(self.saved_workers)
        self.bank_env_patch.stop()
        self.registry_patch.stop()
        self.persist_patch.stop()
        self.atomic_patch.stop()
        self.path_patch.stop()
        self.temp.cleanup()

    def test_free_monthly_defaults_are_exact(self):
        summary = umn_ai._ai_usage_summary("account-1")
        self.assertEqual(summary["limits"]["messages"], 200)
        self.assertEqual(summary["limits"]["tokens"], 200000)
        self.assertEqual(summary["limits"]["processing_seconds"], 12000)

    def test_active_premium_entitlement_is_included_in_usage_display_and_enforcement(self):
        bank_root = pathlib.Path(self.temp.name) / "finance-shop"
        bank_root.mkdir()
        bank_path = bank_root / "bank.sqlite3"
        connection = sqlite3.connect(str(bank_path))
        connection.execute("CREATE TABLE subscriptions(subscription_id TEXT PRIMARY KEY, owner TEXT, plan TEXT, status TEXT, period_end INTEGER, created_at INTEGER, allowance_tokens INTEGER, allowance_messages INTEGER, allowance_processing INTEGER, carry_tokens INTEGER, carry_messages INTEGER, carry_processing INTEGER, used_tokens INTEGER, used_messages INTEGER, used_processing INTEGER, updated_at INTEGER)")
        connection.execute("INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("UMN-PREMIUM-TEST", "owner", "annual", "ACTIVE", int(time.time()) + 86400,
             int(time.time()), 1000000, 10000, 600000, 0, 0, 0, 0, 0, 0, int(time.time())))
        connection.commit()
        connection.close()
        os.environ["UMN_BANK_DATA"] = str(bank_root)
        umn_ai._AI_REGISTRY_LOADER = lambda: {"instances": {
            "umn-test-1": {"account_id": "premium-account", "account_login": "owner"}
        }}

        store = umn_ai._ai_usage_load()
        account, _, usage = umn_ai._ai_usage_account(store, "premium-account")
        account["limits"] = {"messages": 1, "tokens": 1, "processing_seconds": 1}
        usage["messages"] = 3
        usage["tokens"] = 25
        usage["processing_seconds"] = 20
        umn_ai._ai_usage_save(store)

        summary = umn_ai._ai_usage_summary("premium-account")
        self.assertTrue(summary["premium"]["active"])
        self.assertEqual(summary["premium"]["plan"], "annual")
        self.assertEqual(summary["premium"]["remaining"], {"tokens": 1000000, "messages": 10000, "processing_seconds": 600000})
        self.assertEqual(summary["limits"]["messages"], 10003)
        self.assertEqual(summary["limits"]["tokens"], 1000025)
        self.assertEqual(summary["limits"]["processing_seconds"], 600020)
        self.assertEqual(summary["remaining"]["messages"], 10000)
        self.assertEqual(summary["remaining"]["tokens"], 1000000)
        self.assertEqual(summary["remaining"]["processing_seconds"], 600000)

        context, error = umn_ai._ai_usage_begin(
            "premium-account", [{"role": "user", "content": "Salut"}], "local", 0)
        self.assertIsNone(error)
        self.assertEqual(context["premium_subscription_id"], "UMN-PREMIUM-TEST")

    def test_active_max_entitlement_exposes_and_enforces_maximum_quotas(self):
        bank_root = pathlib.Path(self.temp.name) / "max-finance-shop"
        bank_root.mkdir()
        bank_path = bank_root / "bank.sqlite3"
        connection = sqlite3.connect(str(bank_path))
        connection.execute("CREATE TABLE subscriptions(subscription_id TEXT PRIMARY KEY, owner TEXT, plan TEXT, status TEXT, period_end INTEGER, created_at INTEGER, allowance_tokens INTEGER, allowance_messages INTEGER, allowance_processing INTEGER, carry_tokens INTEGER, carry_messages INTEGER, carry_processing INTEGER, used_tokens INTEGER, used_messages INTEGER, used_processing INTEGER, updated_at INTEGER)")
        connection.execute("INSERT INTO subscriptions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("UMN-MAX-TEST", "max-owner", "max_annual", "ACTIVE", int(time.time()) + 86400,
             int(time.time()), 2000000, 100000, 6000000, 0, 0, 0, 0, 0, 0, int(time.time())))
        connection.commit()
        connection.close()
        os.environ["UMN_BANK_DATA"] = str(bank_root)
        umn_ai._AI_REGISTRY_LOADER = lambda: {"instances": {
            "umn-max-test": {"account_id": "max-account", "account_login": "max-owner"}
        }}
        summary = umn_ai._ai_usage_summary("max-account")
        self.assertTrue(summary["premium"]["active"])
        self.assertEqual(summary["premium"]["plan"], "max_annual")
        self.assertEqual(summary["premium"]["remaining"],
                         {"tokens": 2000000, "messages": 100000, "processing_seconds": 6000000})
        self.assertEqual(summary["limits"]["tokens"], 2000000)
        self.assertEqual(summary["limits"]["messages"], 100000)
        self.assertEqual(summary["limits"]["processing_seconds"], 6000000)

    def test_default_free_bundle_equivalent_tracks_new_paid_credit_rate(self):
        store = umn_ai._ai_usage_load()
        account, _, _ = umn_ai._ai_usage_account(store, "credits-default")
        umn_ai._ai_usage_save(store)
        summary = umn_ai._ai_usage_summary("credits-default")
        self.assertEqual(summary["free_limits"]["processing_seconds"], 12000)
        self.assertEqual(summary["credits"]["free_monthly_minor"], 2000)
        store = umn_ai._ai_usage_load()
        account = store["accounts"]["credits-default"]
        account["limits"] = {"tokens": 400000, "messages": 400, "processing_seconds": 24000}
        umn_ai._ai_usage_save(store)
        changed = umn_ai._ai_usage_summary("credits-default")
        self.assertEqual(changed["credits"]["free_monthly_minor"], 4000)

    def test_one_usd_paid_credit_adds_bundle_capacity_and_is_spent_after_free_quota(self):
        store = umn_ai._ai_usage_load()
        account = store.setdefault("accounts", {}).setdefault("paid-credit-test", {
            "limits": {"tokens": 0, "messages": 0, "processing_seconds": 0},
            "periods": {}, "paid_credits_minor": 100})
        account["paid_credits_minor"] = 100
        umn_ai._ai_usage_save(store)
        summary = umn_ai._ai_usage_summary("paid-credit-test")
        self.assertEqual(summary["limits"]["tokens"], 10000)
        self.assertEqual(summary["limits"]["messages"], 10)
        self.assertEqual(summary["limits"]["processing_seconds"], 600)
        self.assertEqual(summary["credits"]["purchased_balance_minor"], 100)
        self.assertEqual(umn_ai._ai_credit_cost_minor(10, 10000, 600,
                         {"messages": 0, "tokens": 0, "processing_seconds": 0}), 100)

    def test_unavailable_local_engine_is_not_mislabeled_as_cloud(self):
        context, error = umn_ai._ai_usage_begin(
            "account-1", [{"role": "user", "content": "Salut"}], "local", 0)
        self.assertIsNone(error)
        diagnostics = {"upstream_connect_seconds": 0.02, "first_token_seconds": 12.5}
        umn_ai._ai_usage_finish(context, "", "unavailable", False,
                                "llama.cpp exceeded the UMN AI request deadline.", diagnostics)
        event = umn_ai._ai_usage_summary("account-1")["events"][0]
        self.assertEqual(event["runner"], "Unavailable")
        self.assertEqual(event["inference_timings"]["first_token_seconds"], 12.5)
        self.assertEqual(event["inference_timings"]["upstream_connect_seconds"], 0.02)

    def test_cloud_failover_tries_selected_slot_then_all_other_configured_slots(self):
        providers = [
            {"slot": 1, "provider": "Gemini"},
            {"slot": 3, "provider": "Claude"},
            {"slot": 7, "provider": "ChatGPT"},
        ]
        with patch.object(umn_ai, "_provider_configs", return_value=providers):
            ordered = umn_ai._ordered_provider_configs("cloud", 3)
            self.assertEqual([item["slot"] for item in ordered], [3, 1, 7])
            self.assertEqual(umn_ai._ordered_provider_configs("local", 3), [])

    def test_llama_tool_template_support_is_detected_from_props_and_cached(self):
        class FakeProps:
            ok = True
            def json(self):
                return {"chat_template_tool_use": "{% if tools %}...{% endif %}"}
        with patch.object(umn_ai, "_ai_http_get", return_value=FakeProps()) as props_call:
            self.assertTrue(umn_ai._llama_tool_template_supported("http://worker-tool-check:11437"))
            self.assertTrue(umn_ai._llama_tool_template_supported("http://worker-tool-check:11437"))
        self.assertEqual(props_call.call_count, 1)

    def test_llama_tool_template_without_tools_is_rejected(self):
        class FakeProps:
            ok = True
            def json(self):
                return {"chat_template": "{% for message in messages %}{{ message.content }}{% endfor %}"}
        with patch.object(umn_ai, "_ai_http_get", return_value=FakeProps()):
            self.assertFalse(umn_ai._llama_tool_template_supported("http://worker-no-tools:11437"))

    def test_llama_cpp_tool_stream_is_parsed_as_native_tool_calls(self):
        class FakeResponse:
            ok = True
            status_code = 200
            encoding = "utf-8"
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def iter_lines(self, **kwargs):
                captured["iter_lines_kwargs"] = kwargs
                yield 'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call-1","type":"function","function":{"name":"server_status","arguments":"{}"}}]}}]}'
                yield "data: [DONE]"
        captured = {}
        def fake_post(url, **kwargs):
            captured["url"] = url
            captured["body"] = kwargs.get("json") or {}
            return FakeResponse()
        class FakeProps:
            ok = True
            def json(self):
                return {"chat_template_tool_use": "{% if tools %}...{% endif %}"}
        tools = [{"type": "function", "function": {"name": "server_status",
                  "description": "Read server status", "parameters": {"type": "object", "properties": {}}}}]
        with patch.object(umn_ai, "_ai_http_get", return_value=FakeProps()), \
             patch.object(umn_ai, "_ai_http_post", side_effect=fake_post):
            events = list(umn_ai._stream_llama_cpp("http://127.0.0.1:11434", "qwen3:4b",
                [{"role": "user", "content": "Check the server"}], time.monotonic() + 10, tools=tools))
        self.assertEqual(captured["iter_lines_kwargs"].get("chunk_size"), 4096)
        self.assertIn("tools", captured["body"])
        self.assertEqual(captured["body"]["tool_choice"], "auto")
        self.assertNotIn("response_format", captured["body"])
        tool_events = [value for kind, value in events if kind == "tool_calls"]
        self.assertEqual(tool_events[0][0]["function"]["name"], "server_status")
        self.assertEqual(tool_events[0][0]["function"]["arguments"], {})

    def test_local_inference_uses_only_admin_llama_cpp(self):
        calls = []

        def fake_stream(url, model, messages, deadline, num_threads=2, cancel_event=None, response_holder=None, diagnostics=None, api_key=None, system_prompt=None, tools=None):
            calls.append((url, model, num_threads))
            yield ("delta", '{"reply":"ok"}')

        with patch.object(umn_ai.os, "cpu_count", return_value=4), \
             patch.object(umn_ai, "_stream_llama_cpp", side_effect=fake_stream):
            events = list(umn_ai._stream_local_pool(
                [{"role": "user", "content": "Salut"}], time.monotonic() + 10, True))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "http://127.0.0.1:11434")
        self.assertEqual(calls[0][1], "qwen3:4b")
        self.assertEqual(calls[0][2], 4)
        self.assertEqual(sum(1 for kind, _, _ in events if kind == "delta"), 1)
        self.assertTrue(any(kind == "done" for kind, _, _ in events))

    def test_monthly_period_and_reset_date_roll_over(self):
        self.assertEqual(umn_ai._ai_usage_period(1798761600), "2027-01")
        self.assertEqual(umn_ai._ai_usage_reset_at("2026-12"), "2027-01-01T00:00:00Z")

    def test_successful_request_is_recorded_with_tokens_and_processing_time(self):
        context, error = umn_ai._ai_usage_begin(
            "account-1", [{"role": "user", "content": "Salut, pornește serverul"}], "local", 0)
        self.assertIsNone(error)
        umn_ai._ai_usage_finish(context, '{"reply":"Gata, am pregătit pornirea."}',
                                "llama.cpp (DASHBIRD Admin)", True)
        summary = umn_ai._ai_usage_summary("account-1")
        self.assertEqual(summary["used"]["messages"], 1)
        self.assertGreater(summary["used"]["input_tokens"], 0)
        self.assertGreater(summary["used"]["output_tokens"], 0)
        self.assertEqual(summary["events"][0]["status"], "completed")
        self.assertEqual(summary["events"][0]["provider"], "llama.cpp (DASHBIRD Admin)")

    def test_concurrent_requests_reserve_token_and_processing_budgets(self):
        first, error = umn_ai._ai_usage_begin("account-1", [{"content": "one"}], "local", 0)
        self.assertIsNone(error)
        second, error = umn_ai._ai_usage_begin("account-1", [{"content": "two"}], "local", 0)
        self.assertIsNone(error)
        summary = umn_ai._ai_usage_summary("account-1")
        self.assertEqual(summary["reserved"]["tokens"], first["reserved_output_tokens"] + second["reserved_output_tokens"])
        self.assertEqual(summary["reserved"]["processing_seconds"], 1200)
        umn_ai._ai_usage_finish(first, "ok", "Ollama", True)
        summary = umn_ai._ai_usage_summary("account-1")
        self.assertEqual(summary["reserved"]["processing_seconds"], 600)
        umn_ai._ai_usage_finish(second, "ok", "Ollama", True)
        summary = umn_ai._ai_usage_summary("account-1")
        self.assertEqual(summary["reserved"]["tokens"], 0)
        self.assertEqual(summary["reserved"]["processing_seconds"], 0)

    def test_first_exhausted_quota_blocks_the_next_request(self):
        store = umn_ai._ai_usage_load()
        account, period, usage = umn_ai._ai_usage_account(store, "account-1")
        account["limits"]["messages"] = 1
        umn_ai._ai_usage_save(store)
        context, error = umn_ai._ai_usage_begin("account-1", [{"content": "hello"}], "local", 0)
        self.assertIsNone(error)
        umn_ai._ai_usage_finish(context, "hello", "Ollama", True)
        blocked, error = umn_ai._ai_usage_begin("account-1", [{"content": "again"}], "local", 0)
        self.assertIsNone(blocked)
        self.assertIn("mesaje", error)

    def test_token_quota_is_independent_from_message_quota(self):
        store = umn_ai._ai_usage_load()
        account, period, usage = umn_ai._ai_usage_account(store, "account-1")
        account["limits"]["tokens"] = 1
        umn_ai._ai_usage_save(store)
        context, error = umn_ai._ai_usage_begin("account-1", [{"content": "this is too long"}], "local", 0)
        self.assertIsNone(context)
        self.assertIn("tokenuri", error)

    def test_processing_time_quota_blocks_when_exhausted(self):
        store = umn_ai._ai_usage_load()
        account, period, usage = umn_ai._ai_usage_account(store, "account-1")
        account["limits"]["processing_seconds"] = 0
        umn_ai._ai_usage_save(store)
        context, error = umn_ai._ai_usage_begin("account-1", [{"content": "hello"}], "local", 0)
        self.assertIsNone(context)
        self.assertIn("procesare", error)

    def test_ai_billing_handoff_checkout_and_purchase_are_idempotent(self):
        app = Flask(__name__)
        app.secret_key = "test-ai-billing"
        ledger = {"transactions": []}
        emails = []
        umn_ai.register_ai_routes(
            app,
            require_tag=lambda tag: "100.64.0.2",
            owner_mailbox_context=lambda instance, ip: "account-1",
            instance_id_re=re.compile(r"umn-[A-Za-z0-9-]{1,100}"),
            load_mailboxes=lambda: {"mailboxes": {"account-1": {"email": "owner@mail.umn.internal"}}},
            decrypt_mail_password=lambda value: value,
            load_registry=lambda: {"instances": {
                "umn-test-1": {"account_id": "account-1", "account_login": "owner"}
            }},
            load_finance_ledger=lambda: ledger,
            send_finance_email=lambda *args: emails.append(args),
        )
        client = app.test_client()
        issued = client.post("/api/v1/ai/billing/handoff/umn-test-1")
        self.assertEqual(issued.status_code, 200)
        page_url = issued.get_json()["url"]
        self.assertTrue(page_url.startswith("https://api.umn.internal:8443/account/ai/billing-and-usage/token?handoff="))
        token = page_url.split("handoff=", 1)[1]
        page = client.get("/account/ai/billing-and-usage/token?handoff=" + token)
        self.assertEqual(page.status_code, 303)
        self.assertEqual(page.headers["Location"], "/account/ai/billing-and-usage")
        page = client.get(page.headers["Location"])
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Billing", page.data)
        # Refreshing the clean page URL must not replay the one-use handoff token.
        refreshed = client.get("/account/ai/billing-and-usage")
        self.assertEqual(refreshed.status_code, 200)
        with client.session_transaction() as state:
            csrf = state["umn_ai_billing_csrf"]
        usage = client.get("/api/v1/ai/billing/usage")
        self.assertEqual(usage.status_code, 200)
        self.assertEqual(usage.get_json()["usage"]["credits"]["free_monthly_minor"], 2000)
        checkout = client.post("/api/v1/ai/billing/checkout", json={"credits_minor": 100},
                               headers={"X-UMN-AI-CSRF": csrf})
        self.assertEqual(checkout.status_code, 201)
        data = checkout.get_json()
        checkout_token = data["checkout_url"].rsplit("/", 1)[1]
        handoff = client.get("/api/v1/finance/umn-test-1/ai-credits/handoff/" + checkout_token)
        self.assertEqual(handoff.status_code, 200)
        self.assertEqual(handoff.get_json()["owner"], "owner")
        order = handoff.get_json()["order"]
        card_id = "UMN-CARD-" + "A" * 18
        debit_reference = "UMN-AI-CREDITS-" + order["order_id"]
        ledger["transactions"].append({
            "reference": debit_reference, "owner": "owner", "kind": "CARD_AI_CREDITS_PAYMENT",
            "instance_id": "umn-test-1", "card_id": card_id, "amount_minor": -500,
        })
        payload = {
            "owner": "owner", "order_id": order["order_id"], "invoice": order["invoice"],
            "credits_minor": 100, "charge_minor": 500, "debit_reference": debit_reference,
            "card_id": card_id,
            "billing_address": {"name": "Owner", "street": "Test 1", "city": "Piatra Neamt",
                                "region": "Neamt", "postal_code": "610000", "country": "Romania"},
        }
        purchase = client.post("/api/v1/finance/umn-test-1/ai-credits/purchase", json=payload)
        self.assertEqual(purchase.status_code, 200)
        self.assertEqual(purchase.get_json()["purchased_balance_minor"], 100)
        replay = client.post("/api/v1/finance/umn-test-1/ai-credits/purchase", json=payload)
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.get_json()["replayed"])
        self.assertEqual(umn_ai._ai_usage_summary("account-1")["credits"]["purchased_balance_minor"], 100)
        self.assertEqual(len(emails), 1)
        self.assertGreaterEqual(len(emails[0][3].splitlines()), 100)
        self.assertIn("UMN · SECURE FINANCE", emails[0][3])
        self.assertIn("UMN AI Credits", emails[0][3])

    def test_billing_usage_recovers_pending_order_with_verified_ai_card_debit(self):
        app = Flask(__name__)
        app.secret_key = "test-ai-billing-recovery"
        order_id = "UMN-AICREDIT-" + "A" * 20
        ledger = {"transactions": [{
            "reference": "UMN-AI-CREDITS-" + order_id,
            "owner": "owner", "kind": "CARD_AI_CREDITS_PAYMENT",
            "instance_id": "umn-test-1", "card_id": "UMN-CARD-" + "A" * 18,
            "amount_minor": -500,
        }]}
        umn_ai.register_ai_routes(
            app,
            require_tag=lambda tag: "100.64.0.2",
            owner_mailbox_context=lambda instance, ip: "account-1",
            instance_id_re=re.compile(r"umn-[A-Za-z0-9-]{1,100}"),
            load_mailboxes=lambda: {"mailboxes": {}},
            decrypt_mail_password=lambda value: value,
            load_registry=lambda: {"instances": {"umn-test-1": {"account_id": "account-1", "account_login": "owner"}}},
            load_finance_ledger=lambda: ledger,
            send_finance_email=lambda *args: None,
        )
        store = umn_ai._ai_usage_load()
        store.setdefault("credit_orders", {})[order_id] = {
            "order_id": order_id, "invoice": "UMN-AIINV-RECOVERY",
            "account_id": "account-1", "instance_id": "umn-test-1", "owner_login": "owner",
            "credits_minor": 100, "charge_minor": 500, "status": "PENDING",
            "created_at": int(time.time()) - 120, "expires": int(time.time()) - 30,
        }
        umn_ai._ai_usage_save(store)
        client = app.test_client()
        with client.session_transaction() as state:
            state["umn_ai_billing_account_id"] = "account-1"
            state["umn_ai_billing_instance_id"] = "umn-test-1"
            state["umn_ai_billing_owner"] = "owner"
            state["umn_ai_billing_expires"] = int(time.time()) + 3600
            state["umn_ai_billing_csrf"] = "csrf"
        recovered = client.get("/api/v1/ai/billing/usage")
        self.assertEqual(recovered.status_code, 200)
        self.assertEqual(recovered.get_json()["recovered_deliveries"][0]["order_id"], order_id)
        self.assertEqual(recovered.get_json()["usage"]["credits"]["purchased_balance_minor"], 100)
        replay = client.get("/api/v1/ai/billing/usage")
        self.assertEqual(replay.get_json()["recovered_deliveries"], [])
        self.assertEqual(replay.get_json()["usage"]["credits"]["purchased_balance_minor"], 100)

    def test_owner_usage_and_admin_limit_routes_are_connected(self):
        app = Flask(__name__)
        app.secret_key = "test-ai-usage"
        umn_ai.register_ai_routes(
            app,
            require_tag=lambda tag: "100.64.0.2",
            owner_mailbox_context=lambda instance, ip: "account-1",
            instance_id_re=re.compile(r"umn-[A-Za-z0-9-]{1,100}"),
            load_mailboxes=lambda: {"mailboxes": {"account-1": {"email": "owner@mail.umn.internal"}}},
            decrypt_mail_password=lambda value: value,
            dashboard_authenticated=lambda: True,
            dashboard_csrf_ok=lambda payload=None: True,
            load_registry=lambda: {"instances": {
                "umn-test-1": {"account_id": "account-1", "account_login": "owner"}
            }},
        )
        client = app.test_client()
        owner = client.get("/api/v1/ai/usage/umn-test-1")
        self.assertEqual(owner.status_code, 200)
        self.assertEqual(owner.get_json()["usage"]["limits"]["messages"], 200)
        accounts = client.get("/dashboard/ai-usage/accounts").get_json()["accounts"]
        self.assertEqual(accounts[0]["account_id"], "account-1")
        store = umn_ai._ai_usage_load()
        historical_account, historical_period, historical_usage = umn_ai._ai_usage_account(store, "account-1", "2026-11")
        historical_usage["messages"] = 4
        umn_ai._ai_usage_save(store)
        history = client.get("/dashboard/ai-usage/account/account-1?period=2026-11").get_json()["usage"]
        self.assertEqual(history["used"]["messages"], 4)
        self.assertIn("2026-11", history["available_periods"])
        page = client.get("/dashboard/ai-usage")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"AI Usage", page.data)
        self.assertIn(b'id="period"', page.data)
        self.assertIn(b'id="optimizers"', page.data)
        optimizer_status = client.get("/dashboard/ai-usage/optimizers")
        self.assertEqual(optimizer_status.status_code, 200)
        self.assertTrue(optimizer_status.get_json()["ok"])
        changed = client.post("/dashboard/ai-usage/account/account-1/limits", json={
            "messages": 450, "tokens": 350000, "processing_minutes": 150, "csrf": "test"
        })
        self.assertEqual(changed.status_code, 200)
        self.assertEqual(changed.get_json()["limits"]["messages"], 450)
        self.assertEqual(umn_ai._ai_usage_summary("account-1")["limits"]["processing_seconds"], 9000)


if __name__ == "__main__":
    unittest.main()
