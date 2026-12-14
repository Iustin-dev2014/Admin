import base64
import hashlib
import json
import re
import tempfile
import time
import unittest
import unittest.mock
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import umn_gpu_manager as gpu


class GpuTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        gpu._ROOT = Path(self.temp.name)
        gpu._PERSIST = None
        gpu._STATE = {"schema_version": 1, "devices": {}}
        gpu._PAIRING.clear()
        gpu._JOBS.clear()
        gpu._JOB_QUEUES.clear()
        code = "A1B2C3D4"
        gpu._PAIRING.update({
            "code_hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires_at": time.time() + 60,
            "replace_id": "",
            "used": False,
        })
        self.code = code
        self.client = gpu._ingress_app().test_client()

    def tearDown(self):
        self.temp.cleanup()

    @unittest.mock.patch.dict("os.environ", {
        "UMN_TS_ADMIN_CLIENT_ID": "client-id",
        "UMN_TS_ADMIN_CLIENT_SECRET": "client-secret",
        "UMN_GPU_TAILSCALE_OAUTH_TAG": "tag:umn-admin",
        "UMN_GPU_TAILSCALE_TAG": "tag:umn-gpu",
    })
    @unittest.mock.patch("umn_gpu_manager.requests.post")
    def test_authkey_uses_existing_oauth_tag_and_dedicated_gpu_tag(self, post):
        token = unittest.mock.Mock(ok=True)
        token.json.return_value = {"access_token": "tskey-api-token"}
        key_response = unittest.mock.Mock(ok=True)
        key_response.json.return_value = {"key": "tskey-auth-one-use"}
        post.side_effect = [token, key_response]

        key = gpu._make_tailscale_authkey("colab")

        self.assertEqual(key, "tskey-auth-one-use")
        token_call, key_call = post.call_args_list
        self.assertEqual(token_call.kwargs["data"]["scope"], "auth_keys")
        self.assertEqual(token_call.kwargs["data"]["tags"], "tag:umn-admin")
        self.assertEqual(key_call.kwargs["json"]["capabilities"]["devices"]["create"]["tags"], ["tag:umn-gpu"])
        self.assertEqual(key_call.kwargs["headers"]["Authorization"], "Bearer tskey-api-token")

    @unittest.mock.patch.dict("os.environ", {
        "UMN_TS_ADMIN_CLIENT_ID": "client-id",
        "UMN_TS_ADMIN_CLIENT_SECRET": "client-secret",
        "UMN_GPU_TAILSCALE_OAUTH_TAG": "tag:umn-admin",
        "UMN_GPU_TAILSCALE_TAG": "tag:umn-gpu",
    })
    @unittest.mock.patch("umn_gpu_manager.requests.post")
    def test_authkey_error_includes_tailscale_response_body(self, post):
        token = unittest.mock.Mock(ok=True)
        token.json.return_value = {"access_token": "tskey-api-token"}
        rejected = unittest.mock.Mock(ok=False, status_code=400, text='{"message":"tag not owned"}')
        post.side_effect = [token, rejected]

        with self.assertRaisesRegex(RuntimeError, "tag not owned"):
            gpu._make_tailscale_authkey("colab")

    def test_pair_and_authenticated_heartbeat(self):
        metrics = {
            "gpu_count": 1,
            "gpu_name": "Tesla T4",
            "driver_version": "550.54",
            "cuda_version": "12.4",
            "memory_total_mb": 15360,
            "memory_used_mb": 2048,
            "utilization_gpu_percent": 37,
            "temperature_c": 61,
        }
        paired = self.client.post("/pair", json={
            "pairing_code": self.code,
            "metrics": metrics,
        })
        self.assertEqual(paired.status_code, 200)
        body = paired.get_json()
        self.assertTrue(body["ok"])
        token = body["session_token"]
        device_id = body["device_id"]
        self.assertIn(device_id, gpu._STATE["devices"])
        self.assertNotIn("session_token", gpu._STATE["devices"][device_id])

        beat = self.client.post(
            "/heartbeat",
            headers={"Authorization": "Bearer " + token},
            json={"metrics": {**metrics, "utilization_gpu_percent": 82}},
        )
        self.assertEqual(beat.status_code, 200)
        self.assertEqual(gpu._STATE["devices"][device_id]["utilization_gpu_percent"], 82)

    def test_colab_shutdown_is_confirmed_and_revokes_session(self):
        paired = self.client.post("/pair", json={
            "pairing_code": self.code,
            "metrics": {"gpu_count": 1, "gpu_name": "Tesla T4"},
        })
        token = paired.get_json()["session_token"]
        device_id = paired.get_json()["device_id"]
        stopped = self.client.post(
            "/stop",
            headers={"Authorization": "Bearer " + token},
            json={"reason": "cell_interrupted"},
        )
        self.assertEqual(stopped.status_code, 200)
        self.assertTrue(stopped.get_json()["stopped"])
        record = gpu._STATE["devices"][device_id]
        self.assertFalse(record["session_active"])
        self.assertEqual(record["stop_reason"], "cell_interrupted")
        self.assertTrue(record["stopped_at"])
        self.assertEqual(record["token_hash"], "")
        heartbeat = self.client.post(
            "/heartbeat",
            headers={"Authorization": "Bearer " + token},
            json={"metrics": {"gpu_count": 1, "gpu_name": "Tesla T4"}},
        )
        self.assertEqual(heartbeat.status_code, 401)

    def test_pairing_code_is_single_use(self):
        first = self.client.post("/pair", json={"pairing_code": self.code, "metrics": {"gpu_count": 1, "gpu_name": "Tesla T4"}})
        self.assertEqual(first.status_code, 200)
        second = self.client.post("/pair", json={"pairing_code": self.code, "metrics": {"gpu_count": 1, "gpu_name": "Tesla T4"}})
        self.assertEqual(second.status_code, 403)

    def test_invalid_or_revoked_session_token_is_rejected(self):
        response = self.client.post(
            "/heartbeat",
            headers={"Authorization": "Bearer not-a-valid-session"},
            json={"metrics": {}},
        )
        self.assertEqual(response.status_code, 401)

    def test_metrics_are_bounded(self):
        data = gpu._metrics({
            "gpu_name": "X" * 300,
            "memory_total_mb": 99_000_000,
            "utilization_gpu_percent": 250,
            "temperature_c": -500,
        })
        self.assertEqual(len(data["gpu_name"]), 160)
        self.assertEqual(data["memory_total_mb"], 0)
        self.assertEqual(data["utilization_gpu_percent"], 0)
        self.assertEqual(data["temperature_c"], 0)

    def test_colab_snippet_embeds_private_inference_worker(self):
        worker_path = Path(self.temp.name) / "scripts" / "umn-colab-t4-worker.py"
        worker_path.parent.mkdir(parents=True, exist_ok=True)
        worker_path.write_text("def run_colab_worker(base_url, pairing_code): pass\n", encoding="utf-8")
        base_url = "https://api.umn.internal/GPU/colab"
        ca_pem = "-----BEGIN CERTIFICATE-----\nTEST-CA\n-----END CERTIFICATE-----\n"
        code = gpu._colab_snippet(
            base_url, self.code, "colab", "python3", "tskey-test", ca_pem
        )
        self.assertIn(base_url, code)
        self.assertIn("base64.b64decode", code)
        match = re.search(r"_umn_bootstrap = base64\.b64decode\((.+)\)", code)
        self.assertIsNotNone(match, "Python cell must contain its encoded private bootstrap.")
        bootstrap = base64.b64decode(json.loads(match.group(1))).decode("utf-8")
        self.assertIn("BASE_URL = " + json.dumps(base_url), bootstrap)
        self.assertIn("TAILSCALE_KEY = " + json.dumps("tskey-test"), bootstrap)
        self.assertIn("CA_PEM = " + json.dumps(ca_pem), bootstrap)
        self.assertIn("127.0.0.1:1055", bootstrap)
        self.assertIn("socks5h://127.0.0.1:1055", bootstrap)
        self.assertIn("tailscale", bootstrap.lower())
        self.assertNotIn("cloudflared", bootstrap.lower())

    def test_colab_gpu_is_listed_only_after_model_inference_verification(self):
        gpu._STATE["devices"]["gpu-test"] = {
            "account_id": "owner-account", "gpu_name": "Tesla T4",
            "last_seen": gpu._utc(), "session_active": True,
            "inference_verified": False, "models_supported": ["qwen3:4b"],
        }
        self.assertEqual(gpu.get_colab_gpu_workers("owner-account"), [])
        gpu._STATE["devices"]["gpu-test"]["inference_verified"] = True
        workers = gpu.get_colab_gpu_workers("owner-account")
        self.assertEqual(len(workers), 1)
        self.assertEqual(workers[0]["device_id"], "gpu-test")
        self.assertEqual(workers[0]["models"], ["qwen3:4b"])
        self.assertEqual(gpu.get_colab_gpu_workers("another-owner"), [])


    def test_colab_worker_pulls_and_returns_authenticated_inference_job(self):
        gpu._PAIRING["account_id"] = "owner-account"
        paired = self.client.post("/pair", json={
            "pairing_code": self.code,
            "metrics": {"gpu_count": 1, "gpu_name": "Tesla T4", "gpu_backend": "cuda"},
        })
        self.assertEqual(paired.status_code, 200)
        token = paired.get_json()["session_token"]
        device_id = paired.get_json()["device_id"]
        beat = self.client.post(
            "/heartbeat",
            headers={"Authorization": "Bearer " + token},
            json={"metrics": {
                "gpu_count": 1, "gpu_name": "Tesla T4", "gpu_backend": "cuda",
                "models_supported": ["qwen3:4b"], "inference_verified": True,
                "worker_state": "ready",
            }},
        )
        self.assertEqual(beat.status_code, 200)

        import threading
        result_holder = {}
        def submit():
            result_holder["result"] = gpu.submit_colab_inference(
                device_id, "owner-account", "qwen3:4b",
                {"model": "qwen3:4b", "messages": []}, timeout=10,
            )
        thread = threading.Thread(target=submit)
        thread.start()
        job_response = self.client.post(
            "/job/next",
            headers={"Authorization": "Bearer " + token},
            json={"wait_seconds": 2},
        )
        self.assertEqual(job_response.status_code, 200, job_response.get_json())
        job = job_response.get_json()["job"]
        self.assertEqual(job["payload"]["model"], "qwen3:4b")
        completed = self.client.post(
            "/job/result",
            headers={"Authorization": "Bearer " + token},
            json={"job_id": job["job_id"], "result": {
                "choices": [{"message": {"content": "verified"}}],
            }},
        )
        self.assertEqual(completed.status_code, 200, completed.get_json())
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result_holder["result"]["choices"][0]["message"]["content"], "verified")


    def test_inventory_keeps_offline_colab_gpu_visible_for_owner_status(self):
        gpu._STATE["devices"]["gpu-offline"] = {
            "account_id": "owner-account", "gpu_name": "Tesla T4",
            "last_seen": gpu._utc(), "session_active": False,
            "inference_verified": True, "models_supported": ["gemma4:e2b"],
            "worker_state": "ready", "gpu_backend": "cuda",
        }
        inventory = gpu.get_colab_gpu_inventory("owner-account")
        self.assertEqual(len(inventory), 1)
        self.assertFalse(inventory[0]["online"])
        self.assertFalse(inventory[0]["inference_ready"])
        self.assertEqual(inventory[0]["models"], ["gemma4:e2b"])


if __name__ == "__main__":
    unittest.main()
