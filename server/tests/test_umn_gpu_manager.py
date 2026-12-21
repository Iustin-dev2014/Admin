import base64
import hashlib
import json
import os
import re
import tempfile
import time
import unittest
from unittest import mock
import sys
from pathlib import Path
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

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


    def test_private_gpu_proxy_preserves_bearer_auth_for_concurrent_heartbeats(self):
        from concurrent.futures import ThreadPoolExecutor
        from flask import Flask
        import inspect

        app = Flask("gpu-proxy-concurrency-test")
        app.secret_key = "test-only"
        gpu.register_gpu_manager_routes(
            app, Path(self.temp.name), lambda: True, lambda payload: True,
            lambda paths, reason: None, owner_account_provider=lambda: "owner-account",
        )
        source = inspect.getsource(gpu.register_gpu_manager_routes)
        self.assertNotIn("ingress_client = ingress.test_client()", source)
        self.assertIn("ingress.test_client().open(", source)

        metrics = {
            "gpu_count": 1, "gpu_name": "Tesla T4",
            "runtime": "google colab", "gpu_backend": "cuda",
        }
        pair = app.test_client().post("/GPU/colab/pair", json={
            "pairing_code": self.code, "metrics": metrics,
        })
        self.assertEqual(pair.status_code, 200, pair.get_json())
        token = pair.get_json()["session_token"]

        def send_heartbeat(index):
            with app.test_client() as client:
                return client.post(
                    "/GPU/colab/heartbeat",
                    headers={"Authorization": "Bearer " + token},
                    json={"metrics": {**metrics, "cpu_percent": index}},
                )

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(send_heartbeat, range(24)))
        for response in responses:
            self.assertEqual(response.status_code, 200, response.get_json())
            self.assertTrue(response.get_json()["ok"])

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
        base_url = "https://api.umn.internal:8443/GPU/colab"
        ca_pem = "-----BEGIN CERTIFICATE-----\nTEST-CA\n-----END CERTIFICATE-----\n"
        code = gpu._colab_snippet(
            base_url, self.code, "colab", "python3", "tskey-test", ca_pem
        )
        self.assertIn(base_url, code)
        self.assertIn("base64.b64decode", code)
        match = re.search(r"_umn_bootstrap = base64\.b64decode\((.+)\)", code)
        self.assertIsNotNone(match, "Python cell must contain its encoded private bootstrap.")
        bootstrap = base64.b64decode(json.loads(match.group(1))).decode("utf-8")
        compile(bootstrap, "<generated-umn-gpu-bootstrap>", "exec")
        self.assertIn("BASE_URL = " + json.dumps(base_url), bootstrap)
        self.assertIn("TAILSCALE_KEY = " + json.dumps("tskey-test"), bootstrap)
        self.assertIn("CA_PEM = " + json.dumps(ca_pem), bootstrap)
        self.assertIn("127.0.0.1:1055", bootstrap)
        self.assertIn('"socks5://127.0.0.1:1055"', bootstrap)
        self.assertNotIn("socks5h://", bootstrap)
        self.assertIn("tag:umn-admin", bootstrap)
        self.assertIn("admin_ip", bootstrap)
        self.assertIn("_umn_local_private_dns", bootstrap)
        self.assertIn('"status", "--json"', bootstrap)
        self.assertIn('"ip", "-4"', bootstrap)
        self.assertIn("Private API tunnel verified", bootstrap)
        self.assertIn("peer routing, ACL/firewall, or Admin listener", bootstrap)
        self.assertIn("api.port != 8443", bootstrap)
        self.assertIn("session.verify = ca_path", bootstrap)
        self.assertIn("import certifi", bootstrap)
        self.assertIn("certifi.where()", bootstrap)
        self.assertIn("/tmp/umn-combined-ca.pem", bootstrap)
        self.assertIn('public_ca_pem.rstrip() + "\\n" + CA_PEM.lstrip()', bootstrap)
        self.assertIn("ssl.create_default_context(cafile=ca_path)", bootstrap)
        self.assertIn("REQUESTS_CA_BUNDLE", bootstrap)
        self.assertIn("CURL_CA_BUNDLE", bootstrap)
        self.assertIn("shutil.which", bootstrap)
        self.assertIn("/usr/sbin", bootstrap)
        self.assertIn("tailscaled_bin = _find_tailscale_binary", bootstrap)
        self.assertIn("subprocess.run([\"curl\", \"--cacert\", ca_path, \"-fsSL\", \"https://tailscale.com/install.sh\", \"-o\", installer], check=True)", bootstrap)
        self.assertIn("Tailscale installation completed but tailscaled/tailscale binaries were not found", bootstrap)
        self.assertIn("trust_env=False also disables REQUESTS_CA_BUNDLE", bootstrap)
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


    def _make_test_ca(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UMN Test Root CA")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    # Regression coverage for loading the existing public Root CA without exposing its private key.
    def test_gpu_ca_loads_from_persistent_admin_database_record(self):
        pem = self._make_test_ca()
        record_path = Path(self.temp.name) / "database" / "umn-root-ca.json"
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_text(json.dumps({
            "schema_version": 1,
            "state": "created",
            "certificate_pem": pem,
            "encrypted_private_key": {"algorithm": "AES-256-GCM + RSA-OAEP-SHA256"},
        }), encoding="utf-8")
        self.assertEqual(gpu._load_gpu_ca_certificate().strip(), pem.strip())

    def test_gpu_ca_rejects_non_ca_certificate(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Not a CA")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        with self.assertRaisesRegex(RuntimeError, "failed validation"):
            gpu._validate_gpu_ca_pem(cert.public_bytes(serialization.Encoding.PEM).decode("ascii"))

    def test_gpu_ca_missing_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "Root CA certificate is unavailable"):
            gpu._load_gpu_ca_certificate()



    def test_effective_gpu_pairing_route_loads_persistent_ca_without_env(self):
        pem = self._make_test_ca()
        root = Path(self.temp.name)
        record_path = root / "database" / "umn-root-ca.json"
        record_path.parent.mkdir(parents=True, exist_ok=True)
        record_path.write_text(json.dumps({
            "schema_version": 1,
            "state": "created",
            "certificate_pem": pem,
        }), encoding="utf-8")
        worker_path = root / "scripts" / "umn-colab-t4-worker.py"
        worker_path.parent.mkdir(parents=True, exist_ok=True)
        worker_path.write_text("def run_colab_worker(base_url, pairing_code): pass\\n", encoding="utf-8")
        from flask import Flask
        app = Flask("gpu-ca-route-test")
        app.secret_key = "test-only"
        gpu.register_gpu_manager_routes(
            app, root, lambda: True, lambda payload: True, lambda paths, reason: None,
            owner_account_provider=lambda: "owner-account",
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("UMN_GPU_CA_CERT_PEM", None)
            os.environ.pop("UMN_GPU_API_BASE_URL", None)
            with mock.patch.object(gpu, "_start_private_session", return_value=("tskey-test", "A1B2C3D4")):
                response = app.test_client().post(
                    "/dashboard/gpus/session/start",
                    json={"provider": "colab", "environment": "python3"},
                )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertTrue(response.get_json()["ok"])
        self.assertNotIn("UMN_GPU_CA_CERT_PEM is required", str(response.get_json()))
        self.assertIn("_umn_bootstrap", response.get_json()["code"])
        self.assertEqual(response.get_json()["private_api"], "https://api.umn.internal:8443/GPU/colab")



if __name__ == "__main__":
    unittest.main()
