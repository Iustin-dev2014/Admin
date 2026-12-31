from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from flask import Flask, session

from server import umn_critical_control as control
from server import umn_pc_portal as pc_portal
from server import umn_personal_runner_admin as runner_admin


class CriticalControlTests(unittest.TestCase):
    def setUp(self):
        control._CANCEL_EVENT.clear()
        with control._LOCK:
            control._GLOBAL_OPERATION_QUEUE.clear()
            control._GLOBAL_OPERATION_SITE_POLICIES.clear()
            control._GLOBAL_QUEUE_ACTIVE = False
            control._JOB.update(state="idle", action="", progress=0, completed=0, total=0, message="Ready.", steps=[])
        self.vault_sync = Mock()
        self.registry = {"instances": {}}
        self.app = Flask(__name__)
        self.app.secret_key = "test-only"
        self.app.config.update(TESTING=True)
        control.register_critical_control_routes(
            self.app,
            lambda: session.get("umn_dashboard_authenticated") is True,
            lambda payload=None: bool((payload or {}).get("csrf") == "test-csrf"),
            "rotating-admin-password",
            lambda: self.registry,
            lambda item: [],
            lambda item: {},
            lambda snapshot: [],
            lambda: {"Peer": {}},
            lambda run_id, snapshot=None: {"run_id": run_id},
            lambda: {"request_id": "test-runner"},
            lambda: [],
            self.vault_sync,
        )
        self.client = self.app.test_client()
        with self.client.session_transaction() as state:
            state["umn_dashboard_authenticated"] = True
            state["umn_dashboard_csrf"] = "test-csrf"

    def test_recovery_password_is_not_accepted_as_admin_password(self):
        response = self.client.post(
            "/dashboard/critical-control/reauth",
            json={"password": "recovery-password", "csrf": "test-csrf"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn("recovery password is not accepted", response.get_json()["error"])
        state = self.client.get("/dashboard/critical-control/state")
        self.assertEqual(state.status_code, 403)

    def test_elevation_survives_page_reload_and_state_refresh_for_ten_minutes(self):
        response = self.client.post(
            "/dashboard/critical-control/reauth",
            json={"password": "rotating-admin-password", "csrf": "test-csrf"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["expires_in"], 600)
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        with patch.object(control, "_unit_inventory", return_value=[]), \
             patch.object(control, "_container_inventory", return_value=[]), \
             patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}), \
             patch.object(control, "_host_metrics", return_value={}):
            self.assertEqual(self.client.get("/control-panel").status_code, 200)
            self.assertEqual(self.client.get("/dashboard/critical-control/state").status_code, 200)
            self.assertEqual(self.client.get("/control-panel").status_code, 200)

    def test_control_panel_inventory_exposes_starting_windows_pc_and_workflow(self):
        pc = {
            "id": "a" * 24,
            "display_name": "Admin Windows PC",
            "os": "windows",
            "memory_gib": 8,
            "vcpu": 2,
            "state": "starting",
            "workflow_run_id": 123456789,
            "request_id": "b" * 24,
            "username": "admin",
            "repository": "Iustin-dev2014/Admin",
            "workflow_status": "in_progress",
            "workflow_url": "https://github.com/Iustin-dev2014/Admin/actions/runs/123456789",
            "tailscale_ip": "",
            "updated_at": 1700000000,
            "error": "",
        }
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        with patch.object(control, "_unit_inventory", return_value=[]), \
             patch.object(control, "_container_inventory", return_value=[]), \
             patch.object(control, "_cached_runner_inventory", return_value={
                 "peers": [], "workflows": [], "runner_error": "", "workflow_error": "",
             }), \
             patch.object(control, "_host_metrics", return_value={}), \
             patch.object(pc_portal, "admin_inventory", return_value=[pc]):
            response = self.client.get("/dashboard/critical-control/state")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["windows_pcs"][0]["state"], "starting")
        self.assertEqual(payload["windows_pcs"][0]["workflow_run_id"], 123456789)
        self.assertEqual(payload["windows_pcs"][0]["workflow_status"], "in_progress")
        self.assertEqual(payload["windows_pcs"][0]["workflow_url"], pc["workflow_url"])
        self.assertEqual(payload["pc_error"], "")

    def test_rotating_admin_password_grants_short_lived_elevation(self):
        response = self.client.post(
            "/dashboard/critical-control/reauth",
            json={"password": "rotating-admin-password", "csrf": "test-csrf"},
        )
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as state:
            self.assertGreater(state["umn_critical_control_until"], 0)
            self.assertTrue(state["umn_critical_control_nonce"])

    def test_dashboard_auth_and_elevation_are_both_required(self):
        response = self.client.get("/dashboard/critical-control/state")
        self.assertEqual(response.status_code, 403)
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        with self.client.session_transaction() as state:
            state.pop("umn_dashboard_authenticated", None)
        response = self.client.get("/dashboard/critical-control/state")
        self.assertEqual(response.status_code, 401)

    def test_protected_system_units_cannot_be_stopped_without_manual_confirmation(self):
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        with patch.object(control, "_unit_inventory", return_value=[{
            "name": "docker.service", "state": "ACTIVE", "available": True,
            "manageable": False, "protected": True,
        }]), patch.object(control, "_sudo") as sudo:
            response = self.client.post(
                "/dashboard/critical-control/service",
                json={"type": "service", "name": "docker.service", "action": "stop", "csrf": "test-csrf"},
            )
        self.assertEqual(response.status_code, 428)
        self.assertTrue(response.get_json()["protected_confirmation_required"])
        sudo.assert_not_called()

    def test_systemd_inventory_batches_and_parses_multiple_services(self):
        listing = subprocess.CompletedProcess([], 0, "umn-nexora.service enabled\npostgresql.service enabled\n", "")
        details = subprocess.CompletedProcess(
            [], 0,
            "Id=umn-nexora.service\nActiveState=active\nSubState=running\nMainPID=123\nMemoryCurrent=4096\nCPUUsageNSec=1000000000\n"
            "Id=postgresql.service\nActiveState=inactive\nSubState=dead\nMainPID=0\nMemoryCurrent=0\nCPUUsageNSec=0\n",
            "",
        )
        loaded = subprocess.CompletedProcess([], 0, "", "")
        with patch.object(control, "_sudo", side_effect=[listing, loaded, details]) as sudo:
            items = control._unit_inventory()
        self.assertEqual([item["name"] for item in items], ["postgresql.service", "umn-nexora.service"])
        self.assertEqual(items[1]["state"], "ACTIVE")
        self.assertEqual(items[1]["pid"], 123)
        self.assertEqual(items[0]["state"], "INACTIVE")
        self.assertEqual(sudo.call_count, 3)

    def test_protected_components_are_never_global_managed_targets(self):
        for unit in control.PROTECTED_UNITS:
            self.assertFalse(control._is_managed_unit(unit), unit)
            self.assertTrue(control._is_protected_unit(unit), unit)
        for name in control.PROTECTED_CONTAINERS:
            self.assertFalse(control._is_managed_container(name), name)
            self.assertTrue(control._is_protected_container(name), name)
        self.assertTrue(control._is_recovery_critical_target("service", "nginx.service"))
        self.assertTrue(control._is_recovery_critical_target("container", "umn-coredns"))
        self.assertFalse(control._is_recovery_critical_target("service", "umn-nexora.service"))

    def test_protected_manual_stop_requires_exact_mega_warning_confirmation(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
             patch.object(control, "_unit_inventory", return_value=[{
                 "name": "docker.service", "state": "ACTIVE", "available": True,
                 "manageable": False, "protected": True,
             }]), \
             patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            blocked = self.client.post(
                "/dashboard/critical-control/service",
                json={"csrf":"test-csrf","type":"service","name":"docker.service","action":"stop"},
            )
            self.assertEqual(blocked.status_code, 428)
            self.assertTrue(blocked.get_json()["protected_confirmation_required"])
            thread_factory.assert_not_called()
            allowed = self.client.post(
                "/dashboard/critical-control/service",
                json={"csrf":"test-csrf","type":"service","name":"docker.service","action":"stop",
                      "protected_confirmation":control.PROTECTED_CONFIRMATION},
            )
            self.assertEqual(allowed.status_code, 200)
            thread_factory.assert_called_once()
            self.assertTrue(thread_factory.call_args.kwargs["args"][-1])
            thread_factory.return_value.start.assert_called_once()

    def test_every_read_only_inventory_service_and_container_is_manual_stop_only(self):
        live = {
            "services": [
                {"name": "vendor-agent.service", "state": "ACTIVE", "available": True, "manageable": False},
            ],
            "containers": [
                {"name": "umn-coredns", "state": "RUNNING", "available": True, "manageable": False},
            ],
        }
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
             patch.object(control, "_unit_inventory", side_effect=[
                 live["services"],
                 live["services"],
                 [{**live["services"][0], "state": "INACTIVE"}],
                 [{**live["services"][0], "state": "INACTIVE"}],
             ]), \
             patch.object(control, "_container_inventory", return_value=live["containers"]), \
             patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            for kind, name in (("service", "vendor-agent.service"), ("container", "umn-coredns")):
                blocked = self.client.post(
                    "/dashboard/critical-control/service",
                    json={"csrf": "test-csrf", "type": kind, "name": name, "action": "stop"},
                )
                self.assertEqual(blocked.status_code, 428, (kind, blocked.get_json()))
                self.assertTrue(blocked.get_json()["protected_confirmation_required"])
                allowed = self.client.post(
                    "/dashboard/critical-control/service",
                    json={
                        "csrf": "test-csrf", "type": kind, "name": name, "action": "stop",
                        "protected_confirmation": control.PROTECTED_CONFIRMATION,
                    },
                )
                self.assertEqual(allowed.status_code, 200, (kind, allowed.get_json()))
                self.assertTrue(thread_factory.call_args.kwargs["args"][-1])
                with control._LOCK:
                    control._JOB.update(state="idle", action="", progress=0, completed=0, total=0)
            denied_start = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "service", "name": "vendor-agent.service",
                    "action": "start",
                },
            )
            self.assertEqual(denied_start.status_code, 428)
            self.assertTrue(denied_start.get_json()["protected_confirmation_required"])
            allowed_start = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "service", "name": "vendor-agent.service",
                    "action": "start", "protected_confirmation": control.PROTECTED_START_CONFIRMATION,
                },
            )
            self.assertEqual(allowed_start.status_code, 200)
            self.assertTrue(thread_factory.call_args.kwargs["args"][-1])
            self.assertEqual(thread_factory.call_count, 3)

    def test_manual_protected_stop_dispatches_recovery_before_stop_command(self):
        events = []
        completed = subprocess.CompletedProcess([], 0, "", "")
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
             patch.object(control, "_unit_inventory", return_value=[{
                 "name": "nginx.service", "state": "ACTIVE", "available": True,
                 "manageable": False, "protected": True,
             }]), \
             patch.object(control, "_dispatch_admin_node_recovery", side_effect=lambda reason: events.append("dispatch") or {"accepted": True, "workflow": "umn-admin-node.yml"}), \
             patch.object(control, "_sudo", side_effect=lambda args, timeout=25: events.append("stop") or completed), \
             patch.object(control, "_wait_for_target_state"), \
             patch.object(control, "_write_maintenance_map"), \
             patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            response = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "service", "name": "nginx.service",
                    "action": "stop", "protected_confirmation": control.PROTECTED_CONFIRMATION,
                },
            )
            self.assertEqual(response.status_code, 200)
            target = thread_factory.call_args.kwargs["target"]
            args = thread_factory.call_args.kwargs["args"]
            target(*args)
        self.assertEqual(events, ["dispatch", "stop"])
        self.assertEqual(control._job_snapshot()["state"], "completed")

    def test_critical_protected_stop_dispatches_fresh_admin_node_workflow(self):
        response = types.SimpleNamespace(status_code=204, text="")
        with patch.object(runner_admin, "github_app_token", return_value="app-token") as token, \
             patch.object(runner_admin.requests, "post", return_value=response) as post:
            result = control._dispatch_admin_node_recovery("manual nginx stop")
        token.assert_called_once_with("Iustin-dev2014/Admin", {"actions": "write"})
        self.assertTrue(result["accepted"])
        self.assertEqual(result["workflow"], "umn-admin-node.yml")
        self.assertIn("/repos/Iustin-dev2014/Admin/actions/workflows/umn-admin-node.yml/dispatches", post.call_args.args[0])
        self.assertEqual(post.call_args.kwargs["json"], {"ref": "main"})

    def test_protected_start_requires_mega_warning_and_is_manual_only(self):
        live = [{
            "name": "nginx.service", "state": "INACTIVE", "available": True,
            "manageable": False, "protected": True,
        }]
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
             patch.object(control, "_unit_inventory", return_value=live), \
             patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            missing_confirmation = self.client.post(
                "/dashboard/critical-control/service",
                json={"csrf": "test-csrf", "type": "service", "name": "nginx.service", "action": "start"},
            )
            self.assertEqual(missing_confirmation.status_code, 428)
            self.assertIn("MEGA WARNING", missing_confirmation.get_json()["warning"])
            response = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "service", "name": "nginx.service", "action": "start",
                    "protected_confirmation": control.PROTECTED_START_CONFIRMATION,
                },
            )
            self.assertEqual(response.status_code, 200)
            thread_factory.assert_called_once()
            self.assertTrue(thread_factory.call_args.kwargs["args"][-1])

    def test_protected_container_start_requires_manual_confirmation_and_is_serialized(self):
        with patch.object(control, "_container_inventory", return_value=[{
            "name": "vendor-db", "state": "EXITED", "available": True,
            "manageable": False, "protected": True,
        }]), patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            missing = self.client.post(
                "/dashboard/critical-control/service",
                json={"csrf": "test-csrf", "type": "container", "name": "vendor-db", "action": "start"},
            )
            self.assertEqual(missing.status_code, 428)
            self.assertIn("MEGA WARNING", missing.get_json()["warning"])
            accepted = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "container", "name": "vendor-db", "action": "start",
                    "protected_confirmation": control.PROTECTED_START_CONFIRMATION,
                },
            )
            self.assertEqual(accepted.status_code, 200)
            thread_factory.assert_called_once()
            self.assertTrue(thread_factory.call_args.kwargs["args"][-1])

    def test_control_panel_exposes_manual_start_for_every_protected_or_read_only_row(self):
        html = (Path(__file__).resolve().parents[1] / "templates" / "control_panel.html").read_text(encoding="utf-8")
        self.assertIn("manualOnly=!!x.protected||x.manageable===false", html)
        self.assertIn("singleAction(\\'service\\'", html)
        self.assertIn("singleAction(\\'container\\'", html)
        self.assertIn("MANUAL ONLY · MEGA WARNING · START", html)
        self.assertIn("FULL START, START SERVICES and multi-select cannot start this component", html)

    def test_bulk_lifecycle_eligibility_rejects_all_protected_and_read_only_targets(self):
        self.assertFalse(control._bulk_lifecycle_eligible("service", {
            "name": "umn-custom.service", "available": True, "manageable": True, "protected": True,
        }))
        self.assertFalse(control._bulk_lifecycle_eligible("service", {
            "name": "umn-custom.service", "available": True, "manageable": False, "protected": False,
        }))
        self.assertFalse(control._bulk_lifecycle_eligible("container", {
            "name": "custom-container", "manageable": False, "protected": False,
        }))
        self.assertTrue(control._bulk_lifecycle_eligible("service", {
            "name": "umn-custom.service", "available": True, "manageable": True, "protected": False,
        }))

    def test_multi_select_rejects_managed_name_marked_protected_or_read_only(self):
        with patch.object(control, "_unit_inventory", return_value=[{
            "name": "umn-custom.service", "state": "ACTIVE", "available": True,
            "manageable": True, "protected": True,
        }]), \
             patch.object(control, "_container_inventory", return_value=[]), \
             patch.object(control, "_cached_runner_inventory", return_value={
                 "peers": [], "workflows": [], "runner_error": "", "workflow_error": ""
             }), \
             patch.object(control, "_host_metrics", return_value={}):
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            response = self.client.post(
                "/dashboard/critical-control/selection",
                json={"csrf": "test-csrf", "action": "stop",
                      "targets": [{"type": "service", "name": "umn-custom.service"}]},
            )
        self.assertEqual(response.status_code, 403)

    def test_every_valid_docker_container_is_exposed_except_recovery_critical_containers(self):
        self.assertTrue(control._is_managed_container("custom-third-party-app"))
        self.assertTrue(control._is_managed_container("redis-backup"))
        self.assertFalse(control._is_managed_container("umn-coredns"))
        self.assertFalse(control._is_managed_container("dashbird-admin"))
        self.assertFalse(control._is_managed_container("bad name"))

    def test_inventory_includes_all_systemd_units_but_marks_protected_and_unmanaged_read_only(self):
        listing = subprocess.CompletedProcess(
            [], 0,
            "umn-nexora.service enabled\npostgresql.service enabled\nnginx.service enabled\nrandom.service disabled\n",
            "",
        )
        details = subprocess.CompletedProcess(
            [], 0,
            "Id=umn-nexora.service\nActiveState=active\nSubState=running\n"
            "Id=postgresql.service\nActiveState=inactive\nSubState=dead\n"
            "Id=nginx.service\nActiveState=active\nSubState=running\n"
            "Id=random.service\nActiveState=inactive\nSubState=dead\n",
            "",
        )
        loaded = subprocess.CompletedProcess([], 0, "", "")
        with patch.object(control, "_sudo", side_effect=[listing, loaded, details]):
            items = control._unit_inventory()
        by_name = {item["name"]: item for item in items}
        self.assertEqual(set(by_name), {
            "umn-nexora.service", "postgresql.service", "nginx.service", "random.service"
        })
        self.assertTrue(by_name["umn-nexora.service"]["manageable"])
        self.assertTrue(by_name["postgresql.service"]["manageable"])
        self.assertFalse(by_name["nginx.service"]["manageable"])
        self.assertTrue(by_name["nginx.service"]["protected"])
        self.assertFalse(by_name["random.service"]["manageable"])

    def test_only_managed_application_units_are_exposed(self):
        self.assertTrue(control._is_managed_unit("umn-nexora.service"))
        self.assertTrue(control._is_managed_unit("postgresql.service"))
        self.assertTrue(control._is_managed_unit("stalwart.service"))
        self.assertTrue(control._is_managed_unit("apache2.service"))
        self.assertTrue(control._is_managed_unit("apache2@cloud.service"))
        self.assertFalse(control._is_managed_unit("apache2@.service"))
        self.assertFalse(control._is_managed_unit("nginx.service"))
        self.assertFalse(control._is_managed_unit("docker.service"))
        self.assertFalse(control._is_managed_unit("umn-admin-api.service"))
        self.assertFalse(control._is_managed_unit("random.service"))

    def test_full_stop_launches_background_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
                 patch.object(control.threading, "Thread") as thread_factory:
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post(
                    "/dashboard/critical-control/full-stop",
                    json={"csrf": "test-csrf"},
                )
                self.assertEqual(response.status_code, 202)
                self.assertTrue(response.get_json()["accepted"])
                thread_factory.assert_called_once()
                thread_factory.return_value.start.assert_called_once()

    def test_full_stop_with_existing_snapshot_is_not_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
                 patch.object(control.threading, "Thread") as thread_factory:
                control._save_state({"last_full_stop_snapshot": {"services": ["umn-nexora.service"]}, "full_stop_active": True})
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post("/dashboard/critical-control/full-stop", json={"csrf": "test-csrf"})
                self.assertEqual(response.status_code, 202)
                self.assertTrue(response.get_json()["accepted"])
                thread_factory.assert_called_once()
                thread_factory.return_value.start.assert_called_once()

    def test_stop_services_continues_when_full_stop_snapshot_exists(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
                 patch.object(control.threading, "Thread") as thread_factory:
                control._save_state({"last_full_stop_snapshot": {"services": ["umn-nexora.service"]}, "full_stop_active": True})
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post("/dashboard/critical-control/stop-services", json={"csrf": "test-csrf"})
                self.assertEqual(response.status_code, 202)
                self.assertTrue(response.get_json()["accepted"])
                thread_factory.assert_called_once()
                thread_factory.return_value.start.assert_called_once()

    def test_admin_virtual_host_remains_available_during_full_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"):
                control._save_state({"full_stop_active": True})
                response = self.client.get("/dashboard/data", headers={"Host": "admin.umn.internal"})
                self.assertNotEqual(response.status_code, 503)

    def test_inventory_exposes_active_runner_workflows_for_full_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
                 patch.object(control, "_unit_inventory", return_value=[]), \
                 patch.object(control, "_container_inventory", return_value=[]), \
                 patch.object(control, "_cached_runner_inventory", return_value={
                     "peers": [], "workflows": [{"run_id": "123456789", "status": "in_progress"}],
                     "runner_error": "", "workflow_error": "",
                 }):
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.get("/dashboard/critical-control/state")
                self.assertEqual(response.status_code, 200)
                data = response.get_json()
                self.assertEqual(data["personal_runner_workflows"][0]["run_id"], "123456789")
                self.assertEqual(data["runner_workflow_error"], "")

    def test_full_stop_returns_503_for_other_tabs_but_keeps_control_status(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"):
                control._save_state({"full_stop_active": True})
                blocked = self.client.get("/dashboard/data")
                self.assertEqual(blocked.status_code, 503)
                self.assertEqual(blocked.get_data(as_text=True), "503 SERVICE UNAVAILABLE")
                allowed = self.client.get("/dashboard/critical-control/lockdown-status")
                self.assertEqual(allowed.status_code, 200)
                self.assertTrue(allowed.get_json()["full_stop_active"])
                panel = self.client.get("/control-panel")
                self.assertEqual(panel.status_code, 200)
                self.assertIn("DASHBIRD", panel.get_data(as_text=True))

    def test_start_services_can_restore_individually_offline_services(self):
        offline_inventory = {
            "services": [{"name": "umn-nexora.service", "state": "INACTIVE", "available": True}],
            "containers": [], "personal_runners": [], "personal_runner_workflows": [],
            "minecraft_instances": [], "registry_error": "", "runner_workflow_error": "",
        }
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
                 patch.object(control, "_unit_inventory", return_value=offline_inventory["services"]), \
                 patch.object(control, "_container_inventory", return_value=[]), \
                 patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}), \
                 patch.object(control, "_host_metrics", return_value={}), \
                 patch.object(control.threading, "Thread") as thread_factory:
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post(
                    "/dashboard/critical-control/start-services",
                    json={"csrf": "test-csrf"},
                )
                self.assertEqual(response.status_code, 202)
                self.assertTrue(response.get_json()["accepted"])
                thread_factory.assert_called_once()
                thread_factory.return_value.start.assert_called_once()

    def test_oneshot_service_start_is_success_when_systemd_reports_success_and_inactive(self):
        completed = subprocess.CompletedProcess([], 0, "inactive", "")
        details = subprocess.CompletedProcess([], 0, "Type=oneshot\nResult=success\nExecMainStatus=0\n", "")
        with patch.object(control, "_sudo", side_effect=[completed, details]):
            self.assertEqual(control._wait_for_target_state("service", "phpsessionclean.service", "start", timeout=1), "completed (oneshot)")

    def test_cancel_endpoint_requests_cancellation_of_running_operation(self):
        with patch.object(control, "STATE_PATH", Path(tempfile.mkdtemp()) / "state.json"):
            with control._LOCK:
                control._JOB.update(state="running", action="full-stop")
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            response = self.client.post("/dashboard/critical-control/cancel", json={"csrf": "test-csrf"})
            self.assertEqual(response.status_code, 200)
            self.assertTrue(control._CANCEL_EVENT.is_set())
            control._CANCEL_EVENT.clear()
            with control._LOCK:
                control._JOB.update(state="idle")

    def test_live_gate_reconciliation_clears_stale_503_for_already_active_services(self):
        offline = {"umn-nexora.service", "umn-cloud.service", "umn-nextcloud"}
        services = [
            {"name": "umn-nexora.service", "state": "ACTIVE"},
            {"name": "umn-cloud.service", "state": "INACTIVE"},
        ]
        containers = [{"name": "umn-nextcloud", "state": "RUNNING"}]
        reconciled = control._reconcile_service_container_gate_set(offline, services, containers)
        self.assertNotIn("umn-nexora.service", reconciled)
        self.assertIn("umn-cloud.service", reconciled)
        self.assertNotIn("umn-nextcloud", reconciled)

    def test_personal_runner_logs_are_available_through_authenticated_github_bot_route(self):
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        expected = {"ok": True, "path": ".github/workflows/umn-personal-runner.yml", "logs": "boot log"}
        fake_module = types.ModuleType("server.umn_personal_runner_admin")
        fetch_logs = Mock(return_value=expected)
        fake_module.find_personal_runner_repository = Mock(return_value="Iustin-dev2014/Admin-Runners")
        fake_module.fetch_github_run_logs = fetch_logs
        with patch.object(runner_admin, "find_personal_runner_repository", return_value="Iustin-dev2014/Admin-Runners"), \
             patch.object(runner_admin, "fetch_github_run_logs", fetch_logs):
            response = self.client.get("/dashboard/critical-control/device-logs?kind=personal&run_id=12345678")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["logs"], "boot log")
        fetch_logs.assert_called_once_with("Iustin-dev2014/Admin-Runners", "12345678", ".github/workflows/umn-personal-runner.yml")

    def test_device_log_route_rejects_unapproved_workflow_identity(self):
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        expected = {"ok": True, "path": ".github/workflows/unrelated.yml", "logs": "not allowed"}
        fake_module = types.ModuleType("server.umn_personal_runner_admin")
        fake_module.find_personal_runner_repository = Mock(return_value="Iustin-dev2014/Admin-Runners")
        fake_module.fetch_github_run_logs = Mock(return_value=expected)
        with patch.object(runner_admin, "find_personal_runner_repository", return_value="Iustin-dev2014/Admin-Runners"), \
             patch.object(runner_admin, "fetch_github_run_logs", Mock(return_value=expected)):
            response = self.client.get("/dashboard/critical-control/device-logs?kind=personal&run_id=12345678")
        self.assertEqual(response.status_code, 403)

    def test_task_manager_refuses_pid_one_and_other_protected_process_ids(self):
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        response = self.client.post(
            "/dashboard/critical-control/task-manager/kill",
            json={"csrf": "test-csrf", "kind": "personal", "id": "12345678", "pid": 1},
        )
        self.assertEqual(response.status_code, 400)

    def test_task_manager_redacts_tokens_from_process_command_lines(self):
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        ps_output = (
            "PID PPID USER COMMAND %CPU %MEM RSS STAT ELAPSED ARGS\n"
            "222 1 root python 1.0 0.1 2048 S 00:01 python worker.py --token ghp_abcdefghijklmnopqrstuvwxyz123456\n"
        )
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "12345678"}, clear=False):
            with patch.object(control, "_sudo", return_value=subprocess.CompletedProcess(["ps"], 0, ps_output, "")):
                response = self.client.get("/dashboard/critical-control/task-manager?kind=admin&id=12345678")
        self.assertEqual(response.status_code, 200)
        command = response.get_json()["processes"][0]["command"]
        self.assertIn("[REDACTED]", command)
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz123456", command)

    def test_control_panel_exposes_device_logs_and_root_task_manager(self):
        response = self.client.get("/control-panel")
        body = response.get_data(as_text=True)
        self.assertIn("openDeviceLogs(kind,run_id,title,repository", body)
        self.assertIn("openTaskManager(kind,id,title)", body)
        self.assertIn("KILL SELECTED · SIGTERM", body)
        self.assertIn("VIEW LOGS & PROGRESS", body)
        self.assertIn("CONFIGURE NEW REPOSITORY", body)
        self.assertIn("runnerRepoWizardOverlay", body)
        self.assertIn("SCAN INSTALLED REPOSITORIES", body)
        self.assertIn("WRITE WORKFLOW + IDENTITY", body)
        self.assertIn("runnerRepository", body)

    def test_control_panel_global_actions_remain_enabled_during_jobs(self):
        response = self.client.get("/control-panel")
        body = response.get_data(as_text=True)
        self.assertIn("$('fullStop').disabled=false", body)
        self.assertIn("$('fullStart').disabled=false", body)
        self.assertIn("$('startServices').disabled=false", body)

    def test_control_panel_is_a_dedicated_authenticated_page(self):
        response = self.client.get("/control-panel")
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn("DASHBIRD · Critical Control", body)
        self.assertIn("Confirm your identity", body)
        self.assertIn("STOP SELECTED", body)
        self.assertIn("FULL STOP · ALL APPLICATIONS", body)
        self.assertIn("Incorrect Admin DASHBIRD password", body)
        self.assertIn("id=\"cancelOperation\"", body)
        self.assertIn("id=\"startServices\"", body)
        self.assertIn("id=\"stopServices\"", body)
        self.assertIn("async function siteAction(host,mode)", body)
        self.assertIn("fullStopSitesOverlay", body)
        self.assertIn("fullStartSitesOverlay", body)
        self.assertIn("START ALL SITES ONLINE", body)
        self.assertIn("CLOSE · 444", body)
        self.assertIn("id=\"pollToggle\"", body)
        self.assertIn("function togglePolling()", body)
        self.assertIn("function filterInventory()", body)
        self.assertIn("EXPORT FULL DIAGNOSTICS JSON", body)
        self.assertIn("function exportOperations()", body)
        self.assertIn("async()=>{const authenticated=await refresh(true);if(authenticated)startPolling();}", body)
        self.assertIn("class=\"overlay hidden\" id=\"authOverlay\"", body)
        self.assertNotIn("window.open('about:blank'", body)
        self.assertNotIn("await new Promise(resolve=>setTimeout(resolve,3000))", body)
        self.assertNotIn("confirm(", body)
        self.assertNotIn("prompt(", body)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'none'", response.headers.get("Content-Security-Policy", ""))

    def test_inventory_never_fakes_offline_before_a_target_really_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(control, "STATE_PATH", Path(directory) / "state.json"),
                patch.object(control, "_unit_inventory", return_value=[{"name": "umn-nexora.service", "state": "ACTIVE"}]),
                patch.object(control, "_container_inventory", return_value=[{"name": "umn-nexora-api", "state": "RUNNING"}]),
                patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}),
                patch.object(control, "_host_metrics", return_value={}),
            ):
                control._save_state({"offline_targets": ["umn-nexora.service", "umn-nexora-api"]})
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.get("/dashboard/critical-control/state")
                self.assertEqual(response.status_code, 200)
                data = response.get_json()
                self.assertEqual(data["services"][0]["state"], "ACTIVE")
                self.assertTrue(data["services"][0]["maintenance_gate"])
                self.assertEqual(data["containers"][0]["state"], "RUNNING")
                self.assertTrue(data["containers"][0]["maintenance_gate"])

    def test_minecraft_starting_instance_is_included_in_lifecycle_inventory(self):
        self.registry = {"instances": {"mc-1": {"repository": "Iustin-dev2014/Minecraft-Hosting", "status": "starting", "online": False, "run_id": "1234567890", "last_seen": "2000-01-01T00:00:00Z"}}}
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(control, "STATE_PATH", Path(directory) / "state.json"),
                patch.object(control, "_unit_inventory", return_value=[]),
                patch.object(control, "_container_inventory", return_value=[]),
                patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}),
                patch.object(control, "_host_metrics", return_value={}),
            ):
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.get("/dashboard/critical-control/state")
                self.assertEqual(response.status_code, 200)
                instance = response.get_json()["minecraft_instances"][0]
                self.assertFalse(instance["online"])
                self.assertTrue(instance["lifecycle_active"])
    def test_minecraft_tailscale_state_is_verified_before_lifecycle_success(self):
        snapshots = iter([
            {"Peer": {"minecraft": {"TailscaleIPs": ["100.64.0.10"], "Online": True}}},
            {"Peer": {"minecraft": {"TailscaleIPs": ["100.64.0.10"], "Online": False}}},
        ])
        with patch.object(control.time, "sleep"):
            control._wait_for_tailscale_ip_offline("100.64.0.10", lambda: next(snapshots), timeout=2)
            control._wait_for_tailscale_ip_online("100.64.0.10", lambda: {"Peer": {"minecraft": {"TailscaleIPs": ["100.64.0.10"], "Online": True}}}, timeout=1)
    def test_selection_endpoint_queues_only_the_chosen_online_service(self):
        inventory = {"services": [{"name": "umn-nexora.service", "state": "ACTIVE", "available": True, "manageable": True, "protected": False}, {"name": "umn-cloud.service", "state": "ACTIVE", "available": True, "manageable": True, "protected": False}], "containers": [], "personal_runners": [], "personal_runner_workflows": [], "minecraft_instances": [], "registry_error": "", "runner_workflow_error": ""}
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(control, "STATE_PATH", Path(directory) / "state.json"),
                patch.object(control, "_unit_inventory", return_value=inventory["services"]),
                patch.object(control, "_container_inventory", return_value=[]),
                patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}),
                patch.object(control, "_host_metrics", return_value={}),
                patch.object(control.threading, "Thread") as thread_factory,
            ):
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post("/dashboard/critical-control/selection", json={"csrf": "test-csrf", "action": "stop", "targets": [{"type": "service", "name": "umn-nexora.service"}]})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["target_count"], 1)
                self.assertEqual(thread_factory.call_args.kwargs["args"][1], [{"type": "service", "name": "umn-nexora.service"}])
    def test_full_stop_override_allows_explicit_single_and_selected_service_actions(self):
        inventory = {"services": [{"name": "umn-nexora.service", "state": "ACTIVE", "available": True, "manageable": True, "protected": False}], "containers": [], "personal_runners": [], "personal_runner_workflows": [], "minecraft_instances": [], "registry_error": "", "runner_workflow_error": ""}
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(control, "STATE_PATH", Path(directory) / "state.json"),
                patch.object(control, "_unit_inventory", return_value=inventory["services"]),
                patch.object(control, "_container_inventory", return_value=[]),
                patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}),
                patch.object(control, "_host_metrics", return_value={}),
                patch.object(control.threading, "Thread") as thread_factory,
            ):
                control._save_state({"full_stop_active": True, "last_full_stop_snapshot": {"services": ["umn-nexora.service"]}})
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                blocked = self.client.post("/dashboard/critical-control/selection", json={"csrf": "test-csrf", "action": "stop", "targets": [{"type": "service", "name": "umn-nexora.service"}]})
                self.assertEqual(blocked.status_code, 409)
                self.assertTrue(blocked.get_json()["override_available"])
                continued = self.client.post("/dashboard/critical-control/selection", json={"csrf": "test-csrf", "action": "stop", "override_full_stop": True, "targets": [{"type": "service", "name": "umn-nexora.service"}]})
                self.assertEqual(continued.status_code, 200)
                self.assertEqual(continued.get_json()["target_count"], 1)
                self.assertTrue(control._state_file()["full_stop_active"])
                thread_factory.assert_called_once()

                control._JOB.update(state="completed", action="", progress=100)
                single_blocked = self.client.post("/dashboard/critical-control/service", json={"csrf": "test-csrf", "type": "service", "name": "umn-nexora.service", "action": "stop"})
                self.assertEqual(single_blocked.status_code, 409)
                single_continued = self.client.post("/dashboard/critical-control/service", json={"csrf": "test-csrf", "type": "service", "name": "umn-nexora.service", "action": "stop", "override_full_stop": True})
                self.assertEqual(single_continued.status_code, 200)
                self.assertTrue(control._state_file()["full_stop_active"])
                self.assertEqual(thread_factory.call_count, 2)

    def test_stop_services_is_queued_and_available_as_a_global_action(self):
        with self.client.session_transaction() as state:
            state["umn_critical_control_until"] = 9999999999
        with patch.object(control.threading, "Thread") as thread_factory:
            response = self.client.post("/dashboard/critical-control/stop-services", json={"csrf": "test-csrf"})
        self.assertEqual(response.status_code, 202)
        self.assertTrue(response.get_json()["accepted"])
        thread_factory.assert_called_once()
        thread_factory.return_value.start.assert_called_once()
    def test_service_stop_is_queued_without_blocking_the_control_panel(self):
        with patch.object(control, "_unit_inventory", return_value=[{
            "name": "umn-nexora.service", "state": "ACTIVE", "available": True,
            "manageable": True, "protected": False,
        }]), patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            response = self.client.post(
                "/dashboard/critical-control/service",
                json={"type": "service", "name": "umn-nexora.service", "action": "stop", "csrf": "test-csrf"},
            )
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.get_json()["accepted"])
            thread_factory.assert_called_once()
            self.assertEqual(thread_factory.call_args.kwargs["args"], ("service", "umn-nexora.service", "stop", False))
            thread_factory.return_value.start.assert_called_once()

    def test_stopped_sites_receive_a_valid_html_503_with_control_panel_recovery_link(self):
        source = (Path(__file__).resolve().parents[2] / "scripts" / "umn-mail-service.py").read_text(encoding="utf-8")
        self.assertIn("default_type text/html;", source)
        self.assertIn("return 503 '<!doctype html>", source)
        self.assertIn("https://admin.umn.internal/control-panel", source)
        self.assertIn("map $host $umn_critical_mode", source)
        self.assertIn("return 444;", source)
        self.assertIn('all_site_hosts = {str(host) for host in site_modes if str(host) != "admin.umn.internal"}', source)
        self.assertNotIn("offline_hosts.update", source)
        self.assertIn('public_mode == "maintenance"', source)
        self.assertIn('public_mode == "closed"', source)
        self.assertIn('response == b""', source)

    def test_maintenance_hosts_are_mapped_by_service_identity(self):
        hosts = control._service_hosts({"umn-nexora.service", "umn-bulwark", "postgresql.service"})
        self.assertIn("nexora.umn.internal", hosts)
        self.assertIn("mail.umn.internal", hosts)
        self.assertIn("cloud.umn.internal", hosts)
        self.assertNotIn("admin.umn.internal", hosts)


    def test_admin_llama_cache_installs_concrete_openblas_runtime_provider(self):
        workflow = Path(".github/workflows/umn-admin-node.yml").read_text(encoding="utf-8")
        runtime_section = workflow[workflow.index("# Install the concrete OpenBLAS provider package"):workflow.index('BUILD_BINARY="$BUILD_DIR/bin/llama-server"')]
        self.assertIn("libopenblas-dev", runtime_section)
        self.assertIn("ldconfig -p", runtime_section)
        self.assertIn("sudo ldconfig", runtime_section)

    def test_admin_llama_cache_installs_runtime_dependencies_even_on_cache_hit(self):
        workflow = Path(".github/workflows/umn-admin-node.yml").read_text(encoding="utf-8")
        dependency_check = workflow.index("libopenblas-dev")
        cached_binary_check = workflow.index('if [ -x "$BUILD_BINARY" ]; then')
        self.assertLess(dependency_check, cached_binary_check)
        self.assertIn('export LD_LIBRARY_PATH="$GITHUB_WORKSPACE/$BUILD_DIR/bin:', workflow)
        self.assertIn('MISSING_LLAMA_LIBS="$(ldd /usr/local/bin/llama-server', workflow)
        self.assertGreaterEqual(workflow.count('--setenv="LD_LIBRARY_PATH=$LD_LIBRARY_PATH"'), 2)

    def test_online_site_action_persists_and_applies_nginx_online_override(self):
        with tempfile.TemporaryDirectory() as directory:
            map_path = Path(directory) / "critical-control.map"

            def sudo(args, timeout=25):
                if args[:2] == ["nginx", "-T"]:
                    return subprocess.CompletedProcess(args, 0, "server_name nexora.umn.internal;\\n", "")
                if args and args[0] == "install":
                    source, destination = Path(args[-2]), Path(args[-1])
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
                return subprocess.CompletedProcess(args, 0, "", "")

            with (
                patch.object(control, "STATE_PATH", Path(directory) / "state.json"),
                patch.object(control, "NGINX_MAP_PATH", str(map_path)),
                patch.object(control, "_sudo", side_effect=sudo),
                patch.object(control, "_unit_inventory", return_value=[{"name": "umn-nexora.service", "state": "INACTIVE"}]),
                patch.object(control, "_container_inventory", return_value=[]),
                patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}),
                patch.object(control, "_host_metrics", return_value={}),
            ):
                control._save_state({"site_modes": {"nexora.umn.internal": "closed"}, "offline_targets": []})
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post(
                    "/dashboard/critical-control/site",
                    json={"host": "nexora.umn.internal", "mode": "online", "csrf": "test-csrf"},
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["mode"], "online")
                saved = control._state_file()
                self.assertEqual(saved["site_modes"]["nexora.umn.internal"], "online")
                self.assertIn('"nexora.umn.internal" "online";', map_path.read_text(encoding="utf-8"))

    def test_full_stop_site_policy_is_queued_with_the_operation(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
                 patch.object(control.threading, "Thread") as thread_factory:
                with self.client.session_transaction() as state:
                    state["umn_critical_control_until"] = 9999999999
                response = self.client.post(
                    "/dashboard/critical-control/full-stop",
                    json={"csrf": "test-csrf", "site_policy": "closed"},
                )
                self.assertEqual(response.status_code, 202)
                self.assertEqual(response.get_json()["site_policy"], "closed")
                self.assertEqual(control._GLOBAL_OPERATION_SITE_POLICIES[-1], "closed")
                thread_factory.return_value.start.assert_called_once()

    def test_operator_selected_site_modes_persist_until_explicitly_changed(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"):
                control._save_state({"site_modes": {
                    "nexora.umn.internal": "maintenance",
                    "mail.umn.internal": "closed",
                    "cloud.umn.internal": "maintenance",
                }})
                control._clear_recovered_site_maintenance(set())
                modes = control._state_file()["site_modes"]
                self.assertEqual(modes["nexora.umn.internal"], "maintenance")
                self.assertEqual(modes["cloud.umn.internal"], "maintenance")
                self.assertEqual(modes["mail.umn.internal"], "closed")

    def test_backend_health_does_not_override_explicit_site_mode_or_create_maintenance(self):
        with tempfile.TemporaryDirectory() as directory:
            map_path = Path(directory) / "critical-control.map"
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"):
                with patch.object(control, "NGINX_MAP_PATH", str(map_path)):
                    control._save_state({"site_modes": {"nexora.umn.internal": "online"}})
                    commands = []
                    def sudo(args, timeout=25):
                        commands.append(list(args))
                        if args[0] == "install":
                            Path(args[-1]).write_text(Path(args[-2]).read_text(encoding="utf-8"), encoding="utf-8")
                        return subprocess.CompletedProcess(args, 0, "", "")
                    with patch.object(control, "_sudo", side_effect=sudo):
                        control._write_maintenance_map({"umn-nexora.service"})
                    self.assertIn(["systemctl", "is-active", "--quiet", "nginx"], commands)
                    self.assertIn(["systemctl", "reload", "nginx"], commands)
                    self.assertIn('"nexora.umn.internal" "online";', map_path.read_text(encoding="utf-8"))
                    control._save_state({"site_modes": {"nexora.umn.internal": "maintenance"}})
                    with patch.object(control, "_sudo", side_effect=sudo):
                        control._write_maintenance_map(set())
                    self.assertIn('"nexora.umn.internal" "maintenance";', map_path.read_text(encoding="utf-8"))

    def test_maintenance_map_does_not_reload_stopped_nginx(self):
        with tempfile.TemporaryDirectory() as directory:
            map_path = Path(directory) / "critical-control.map"
            with patch.object(control, "STATE_PATH", Path(directory) / "state.json"):
                with patch.object(control, "NGINX_MAP_PATH", str(map_path)):
                    control._save_state({"site_modes": {"nexora.umn.internal": "online"}})
                    commands = []
                    def sudo(args, timeout=25):
                        commands.append(list(args))
                        if args[0] == "install":
                            Path(args[-1]).write_text(Path(args[-2]).read_text(encoding="utf-8"), encoding="utf-8")
                        if args[:4] == ["systemctl", "is-active", "--quiet", "nginx"]:
                            return subprocess.CompletedProcess(args, 3, "", "inactive")
                        return subprocess.CompletedProcess(args, 0, "", "")
                    with patch.object(control, "_sudo", side_effect=sudo):
                        control._write_maintenance_map(set())
                    self.assertTrue(map_path.is_file())
                    self.assertIn(["nginx", "-t"], commands)
                    self.assertIn(["systemctl", "is-active", "--quiet", "nginx"], commands)
                    self.assertNotIn(["systemctl", "reload", "nginx"], commands)

    def test_site_inventory_keeps_registry_hostnames_visible_when_nginx_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hosts_file = root / "hosts.umn.internal"
            hosts_file.write_text("100.64.0.1 admin.umn.internal api.umn.internal\\n", encoding="utf-8")
            sites_file = root / "website-sites.json"
            sites_file.write_text(json.dumps({"sites": {
                "old-site": {"hostname": "old-site.umn.internal", "status": "deleted", "updated_at": 2},
                "draft-site": {"hostname": "draft-site.umn.internal", "status": "draft", "updated_at": 3},
            }}), encoding="utf-8")
            state_path = root / "state.json"
            state_path.write_text(json.dumps({"site_modes": {}}), encoding="utf-8")
            with patch.object(control, "UMN_HOSTS_FILE", hosts_file), patch.object(control, "UMN_WEBSITE_SITES_FILE", sites_file), patch.object(control, "STATE_PATH", state_path), patch.object(control, "_sudo", return_value=subprocess.CompletedProcess(["nginx", "-T"], 1, "", "temporarily unavailable")):
                app = Flask(__name__)
                app.secret_key = "test-only"
                app.config.update(TESTING=True)
                control.register_critical_control_routes(
                    app, lambda: True, lambda payload=None: True, "password",
                    lambda: {"instances": {}}, lambda item: [], lambda item: {},
                    lambda snapshot: [], lambda: {"Peer": {}},
                    lambda run_id, snapshot=None: {}, lambda: {},
                    lambda: [], lambda: None,
                )
                client = app.test_client()
                with client.session_transaction() as state:
                    state["umn_dashboard_authenticated"] = True
                    state["umn_critical_control_until"] = 9999999999
                with patch.object(control, "_unit_inventory", return_value=[]), patch.object(control, "_container_inventory", side_effect=RuntimeError("Docker daemon is stopped")), patch.object(control, "_cached_runner_inventory", return_value={"peers": [], "workflows": [], "runner_error": "", "workflow_error": ""}), patch.object(control, "_host_metrics", return_value={}):
                    response = client.get("/dashboard/critical-control/state")
                self.assertEqual(response.status_code, 200)
                self.assertIn("Docker daemon is stopped", response.get_json()["container_error"])
                rows = {item["host"]: item for item in response.get_json()["sites"]}
                self.assertIn("old-site.umn.internal", rows)
                self.assertIn("draft-site.umn.internal", rows)
                self.assertEqual(rows["old-site.umn.internal"]["mode"], "closed")
                self.assertEqual(rows["draft-site.umn.internal"]["mode"], "maintenance")

    def test_site_inventory_includes_every_hostname_from_canonical_umn_hosts_file(self):
        with tempfile.TemporaryDirectory() as directory:
            hosts_file = Path(directory) / "hosts.umn.internal"
            hosts_file.write_text(
                "# authoritative UMN DNS hosts\n"
                "100.64.0.1 admin.umn.internal api.umn.internal mail.umn.internal\n"
                "100.64.0.1 cloud.umn.internal nexora.umn.internal files.cloud.umn.internal\n"
                "100.64.0.1 custom.pages.umn.internal\n",
                encoding="utf-8",
            )
            with patch.object(control, "UMN_HOSTS_FILE", hosts_file), \
                 patch.object(control, "_sudo", return_value=subprocess.CompletedProcess(
                     ["nginx", "-T"], 0,
                     "server { server_name admin.umn.internal; }",
                     "",
                 )):
                state_path = Path(directory) / "state.json"
                state_path.write_text(json.dumps({"site_modes": {
                    "restored-site.umn.internal": "online",
                    "restored.pages.umn.internal": "online",
                }}), encoding="utf-8")
                with patch.object(control, "STATE_PATH", state_path):
                    app = Flask(__name__)
                    app.secret_key = "test-only"
                    app.config.update(TESTING=True)
                    control.register_critical_control_routes(
                        app, lambda: True, lambda payload=None: True, "password",
                        lambda: {"instances": {}}, lambda item: [], lambda item: {},
                        lambda snapshot: [], lambda: {"Peer": {}},
                        lambda run_id, snapshot=None: {}, lambda: {},
                        lambda: [], lambda: None,
                    )
                    client = app.test_client()
                    with client.session_transaction() as state:
                        state["umn_dashboard_authenticated"] = True
                        state["umn_critical_control_until"] = 9999999999
                    with patch.object(control, "_unit_inventory", return_value=[]), \
                         patch.object(control, "_container_inventory", return_value=[]), \
                         patch.object(control, "_cached_runner_inventory", return_value={
                             "peers": [], "workflows": [], "runner_error": "", "workflow_error": ""
                         }), \
                         patch.object(control, "_host_metrics", return_value={}):
                        response = client.get("/dashboard/critical-control/state")
                    self.assertEqual(response.status_code, 200)
                    found = {item["host"] for item in response.get_json()["sites"]}
                    self.assertTrue({
                        "admin.umn.internal", "api.umn.internal", "mail.umn.internal",
                        "cloud.umn.internal", "nexora.umn.internal",
                        "files.cloud.umn.internal", "custom.pages.umn.internal",
                        "restored-site.umn.internal", "restored.pages.umn.internal",
                    }.issubset(found))

    def test_protected_flag_is_honored_even_if_manageable_flag_is_true(self):
        live = [{
            "name": "custom-control.service", "state": "ACTIVE",
            "available": True, "manageable": True, "protected": True,
        }]
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(control, "STATE_PATH", Path(directory) / "state.json"), \
             patch.object(control, "_unit_inventory", return_value=live), \
             patch.object(control.threading, "Thread") as thread_factory:
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            blocked = self.client.post(
                "/dashboard/critical-control/service",
                json={"csrf": "test-csrf", "type": "service", "name": "custom-control.service", "action": "stop"},
            )
            self.assertEqual(blocked.status_code, 428)
            allowed = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "service", "name": "custom-control.service",
                    "action": "stop", "protected_confirmation": control.PROTECTED_CONFIRMATION,
                },
            )
            self.assertEqual(allowed.status_code, 200)
            self.assertTrue(thread_factory.call_args.kwargs["args"][-1])

    def test_manual_protected_stop_requires_target_to_be_online_and_present(self):
        with patch.object(control, "_unit_inventory", return_value=[
            {"name": "custom-control.service", "state": "INACTIVE", "manageable": False, "protected": True}
        ]):
            with self.client.session_transaction() as state:
                state["umn_critical_control_until"] = 9999999999
            response = self.client.post(
                "/dashboard/critical-control/service",
                json={
                    "csrf": "test-csrf", "type": "service", "name": "custom-control.service", "action": "stop",
                    "protected_confirmation": control.PROTECTED_CONFIRMATION,
                },
            )
        self.assertEqual(response.status_code, 409)

    def test_control_panel_renders_full_inventory_read_only_markers_and_site_filter(self):
        response = self.client.get("/control-panel")
        body = response.get_data(as_text=True)
        self.assertIn("VISIBLE · PROTECTED / READ-ONLY", body)
        self.assertIn("MEGA WARNING · STOP", body)
        self.assertIn("MANUAL ONLY · MEGA WARNING · START", body)
        self.assertIn("I UNDERSTAND THE CONTROL PLANE WILL BE INTERRUPTED", body)
        self.assertIn("I UNDERSTAND THIS PROTECTED COMPONENT WILL BE STARTED", body)
        self.assertIn("'siteRows'", body)

    def test_control_panel_live_refresh_is_not_blocked_by_an_action_submission(self):
        response = self.client.get("/control-panel")
        body = response.get_data(as_text=True)
        self.assertIn("let inventoryData=null, selected=new Map(), busy=false, refreshInFlight=false", body)
        self.assertIn("async function refresh(force){if(refreshInFlight)return false;", body)
        self.assertNotIn("async function refresh(force){if(busy)return false;", body)


if __name__ == "__main__":
    unittest.main()
