"""Tests for safe Personal Runner SSH and ephemeral Tailscale lifecycle controls."""
import os
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from server import umn_personal_runner_admin as runners


class PersonalRunnerInventoryTests(unittest.TestCase):
    @patch.object(runners, "configured_personal_runner_repositories", return_value=[runners.REPOSITORY])
    @patch.object(runners.requests, "get")
    @patch.object(runners, "github_app_token", return_value="app-token")
    def test_personal_runner_repository_lookup_accepts_numeric_workflow_run_id(self, token, get, configured):
        get.return_value = SimpleNamespace(
            status_code=200,
            json=lambda: {"path": runners.WORKFLOW_PATH, "id": 12345678},
        )
        self.assertEqual(
            runners.find_personal_runner_repository("12345678"),
            runners.REPOSITORY,
        )
        get.assert_called_once()
        self.assertIn("/actions/runs/12345678", get.call_args.args[0])

    def test_inventory_accepts_only_exact_tagged_runner_hostname_and_tailnet_ip(self):
        snapshot = {"Peer": {
            "a": {"HostName": "umn-personal-runner-12345678", "Tags": ["tag:umn-instance"],
                  "TailscaleIPs": ["100.101.113.97"], "Online": True, "ID": "node-a"},
            "b": {"HostName": "umn-personal-runner-12345679", "Tags": ["tag:umn-gpu"],
                  "TailscaleIPs": ["100.101.113.98"], "Online": True},
            "c": {"HostName": "other-device", "Tags": ["tag:umn-instance"],
                  "TailscaleIPs": ["100.101.113.99"], "Online": True},
            "d": {"HostName": "umn-personal-runner-not-a-run-id", "Tags": ["tag:umn-instance"],
                  "TailscaleIPs": ["100.101.113.100"], "Online": True},
        }}
        result = runners.personal_runner_peers(snapshot)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["run_id"], "12345678")
        self.assertEqual(result[0]["ip"], "100.101.113.97")
        self.assertTrue(result[0]["online"])

    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "post")
    def test_start_dispatches_official_workflow_with_admin_ip_and_safe_defaults(self, post, token):
        post.return_value = SimpleNamespace(status_code=204, text="")
        with patch.object(runners, "_schedule_runner_key_delivery") as delivery:
            with patch.dict(os.environ, {}, clear=False):
                result = runners.start_personal_runner("100.99.238.119")
            delivery.assert_called_once_with("app-token", result["request_id"], runners.REPOSITORY)
        self.assertRegex(result["request_id"], r"^[a-f0-9]{16}$")
        self.assertEqual(result["key_delivery"], "pending")
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["inputs"]["admin_tailscale_ip"], "100.99.238.119")
        self.assertEqual(payload["inputs"]["run_minutes"], "340")
        self.assertEqual(payload["inputs"]["require_avx512"], "false")
        self.assertEqual(payload["inputs"]["require_amx"], "false")
        self.assertEqual(payload["inputs"]["avx512_retries_remaining"], "0")

    @patch.object(runners, "configured_personal_runner_repositories", return_value=[runners.REPOSITORY, "Iustin-dev2014/Runner-Pool"])
    @patch.object(runners, "_runner_repository_branch", return_value="develop")
    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "post")
    def test_start_dispatches_to_the_selected_configured_repository(self, post, token, branch, configured):
        post.return_value = SimpleNamespace(status_code=204, text="")
        with patch.object(runners, "_schedule_runner_key_delivery") as delivery:
            result = runners.start_personal_runner("100.99.238.119", repository="Iustin-dev2014/Runner-Pool")
        self.assertIn("/repos/Iustin-dev2014/Runner-Pool/actions/workflows/", post.call_args.args[0])
        self.assertEqual(post.call_args.kwargs["json"]["ref"], "develop")
        self.assertEqual(result["repository"], "Iustin-dev2014/Runner-Pool")
        delivery.assert_called_once_with("app-token", result["request_id"], "Iustin-dev2014/Runner-Pool")

    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "post")
    def test_start_passes_avx512_and_intel_amx_admission_options(self, post, token):
        post.return_value = SimpleNamespace(status_code=204, text="")
        with patch.object(runners, "_schedule_runner_key_delivery") as delivery:
            result = runners.start_personal_runner(
                "100.99.238.119", require_avx512=True, avx512_retries_remaining=3, require_amx=True
            )
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["inputs"]["require_avx512"], "true")
        self.assertEqual(payload["inputs"]["require_amx"], "true")
        self.assertEqual(payload["inputs"]["avx512_retries_remaining"], "3")
        delivery.assert_called_once_with("app-token", result["request_id"], runners.REPOSITORY)

    def test_start_rejects_non_tailnet_admin_address_before_dispatch(self):
        with patch.object(runners, "github_app_token") as token:
            with self.assertRaisesRegex(RuntimeError, "outside the Tailscale CGNAT range"):
                runners.start_personal_runner("192.168.1.10")
        token.assert_not_called()

    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "post")
    @patch.object(runners.subprocess, "run")
    @patch.object(runners, "_get_workflow_id", return_value=462857156)
    @patch.object(runners.requests, "get")
    def test_stop_signals_online_runner_and_cancels_its_workflow(self, get, workflow_id, run, post, token):
        get.return_value = SimpleNamespace(status_code=200, json=lambda: {"workflow_id": 462857156, "status": "in_progress"})
        run.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")
        post.return_value = SimpleNamespace(status_code=202, text="")
        snapshot = {"Peer": {"a": {
            "HostName": "umn-personal-runner-12345678", "Tags": ["tag:umn-instance"],
            "TailscaleIPs": ["100.101.113.97"], "Online": True,
        }}}
        result = runners.stop_personal_runner("12345678", snapshot)
        self.assertTrue(result["stop_signal_sent"])
        self.assertTrue(result["cancel_requested"])
        self.assertEqual(run.call_args.args[0], [
            "tailscale", "ssh", "root@100.101.113.97", "touch", "/run/umn-personal-runner.stop"
        ])
        self.assertIn("/actions/runs/12345678/cancel", post.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["timeout"], 5)


class PersonalRunnerLogTests(unittest.TestCase):
    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "get")
    def test_fetch_logs_returns_run_identity_jobs_and_recent_output(self, get, token):
        run = SimpleNamespace(status_code=200, json=lambda: {
            "id": 12345678, "path": ".github/workflows/umn-personal-runner.yml",
            "status": "in_progress", "conclusion": None, "html_url": "https://github.com/example/run/12345678",
        })
        jobs = SimpleNamespace(status_code=200, json=lambda: {"jobs": [
            {"id": 987654, "name": "Join Tailnet", "status": "in_progress", "conclusion": None}
        ]})
        logs = SimpleNamespace(status_code=200, content=b"runner is booting", text="runner is booting")
        get.side_effect = [run, jobs, logs]
        result = runners.fetch_github_run_logs(
            "Iustin-dev2014/Admin-Runners", "12345678", ".github/workflows/umn-personal-runner.yml"
        )
        self.assertEqual(result["path"], ".github/workflows/umn-personal-runner.yml")
        self.assertEqual(result["jobs"][0]["name"], "Join Tailnet")
        self.assertIn("runner is booting", result["logs"])
        self.assertEqual(get.call_count, 3)

    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "get")
    def test_fetch_logs_rejects_wrong_workflow_identity(self, get, token):
        get.return_value = SimpleNamespace(status_code=200, json=lambda: {
            "id": 12345678, "path": ".github/workflows/other.yml"
        })
        with self.assertRaisesRegex(ValueError, "expected UMN device workflow"):
            runners.fetch_github_run_logs(
                "Iustin-dev2014/Admin-Runners", "12345678", ".github/workflows/umn-personal-runner.yml"
            )
        self.assertEqual(get.call_count, 1)


class PersonalRunnerCleanupTests(unittest.TestCase):
    @patch.object(runners, "configured_personal_runner_repositories", return_value=[runners.REPOSITORY])
    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners, "_get_workflow_id", return_value=462857156)
    @patch.object(runners, "tailscale_peer_snapshot")
    @patch.object(runners.requests, "get")
    @patch.object(runners.requests, "delete")
    def test_cleanup_deletes_only_offline_tagged_devices_with_completed_official_workflow(
        self, delete, get, peer_snapshot, workflow_id, token, configured_repositories
    ):
        old = "2020-01-01T00:00:00Z"
        devices = [
            {"id": "device-stopped", "hostname": "umn-personal-runner-12345678",
             "tags": ["tag:umn-instance"], "lastSeen": old},
            {"id": "device-other-tag", "hostname": "umn-personal-runner-12345679",
             "tags": ["tag:umn-gpu"], "lastSeen": old},
            {"id": "device-active", "hostname": "umn-personal-runner-12345680",
             "tags": ["tag:umn-instance"], "lastSeen": old},
            {"id": "device-running", "hostname": "umn-personal-runner-12345681",
             "tags": ["tag:umn-instance"], "lastSeen": old},
        ]
        peer_snapshot.return_value = {"Peer": {
            "active": {"HostName": "umn-personal-runner-12345680", "Online": True}
        }}
        inventory_response = SimpleNamespace(status_code=200, json=lambda: {"devices": devices})
        completed = SimpleNamespace(status_code=200, json=lambda: {"workflow_id": 462857156, "status": "completed", "path": runners.WORKFLOW_PATH})
        in_progress = SimpleNamespace(status_code=200, json=lambda: {"workflow_id": 462857156, "status": "in_progress", "path": runners.WORKFLOW_PATH})
        get.side_effect = [inventory_response, completed, in_progress] * 2
        delete.return_value = SimpleNamespace(status_code=200)
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(runners, "RUNNER_LIFECYCLE_PATH", Path(directory) / "lifecycle.json"):
                with patch.dict(os.environ, {"UMN_TS_USER_API_KEY": "test-api-key"}, clear=False):
                    first = runners.cleanup_stopped_personal_runner_devices()
                    self.assertEqual(first, {"deleted": 0, "kept": 3})
                    state = runners.personal_runner_lifecycle()
                    self.assertEqual(state[0]["status"], "deleting")
                    lifecycle_state = runners._load_runner_lifecycle_state()
                    lifecycle_state["12345678"]["delete_after"] = 0
                    runners._save_runner_lifecycle_state(lifecycle_state)
                    second = runners.cleanup_stopped_personal_runner_devices()
                    self.assertEqual(second, {"deleted": 1, "kept": 2})
                    state = runners.personal_runner_lifecycle()
                    self.assertEqual(state[0]["status"], "deleted")
        delete.assert_called_once_with(
            "https://api.tailscale.com/api/v2/device/device-stopped",
            auth=("test-api-key", ""), timeout=20,
        )
        self.assertEqual(get.call_count, 6)

    @patch.object(runners, "github_app_token", return_value="app-token")
    @patch.object(runners.requests, "post")
    @patch.object(runners.subprocess, "run")
    @patch.object(runners, "_get_workflow_id", return_value=462857156)
    @patch.object(runners.requests, "get")
    def test_stop_refuses_to_cancel_non_personal_runner_workflow(self, get, workflow_id, run, post, token):
        get.return_value = SimpleNamespace(status_code=200, json=lambda: {"workflow_id": 999999, "status": "in_progress"})
        snapshot = {"Peer": {"a": {
            "HostName": "umn-personal-runner-12345678", "Tags": ["tag:umn-instance"],
            "TailscaleIPs": ["100.101.113.97"], "Online": True,
        }}}
        with self.assertRaisesRegex(ValueError, "official UMN Personal Runner workflow"):
            runners.stop_personal_runner("12345678", snapshot)
        run.assert_not_called()
        post.assert_not_called()

    def test_utc_parser_rejects_missing_timestamp(self):
        self.assertIsNone(runners._parse_utc(None))
        self.assertLess(runners._parse_utc("2020-01-01T00:00:00Z"), datetime.now(timezone.utc))


if __name__ == "__main__":
    unittest.main()
