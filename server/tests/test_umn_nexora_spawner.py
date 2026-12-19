"""Regression tests for the JupyterHub NEXORA spawner lifecycle."""
import asyncio, io
import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

try:
    from server import umn_nexora_spawner as spawner_module
    UMNNexoraSpawner = spawner_module.UMNNexoraSpawner
except ImportError:
    spawner_module = None
    UMNNexoraSpawner = None


@unittest.skipIf(UMNNexoraSpawner is None, "NEXORA spawner tests require JupyterHub dependencies")
class NexoraSpawnerPortTests(unittest.TestCase):
    def test_new_spawner_keeps_integer_port_trait(self):
        spawner = UMNNexoraSpawner()
        self.assertIsInstance(spawner.port, int)
        self.assertEqual(spawner.port, 0)

    def test_legacy_null_port_state_is_normalized(self):
        spawner = UMNNexoraSpawner()
        spawner.load_state({"port": None})
        self.assertIsInstance(spawner.port, int)
        self.assertEqual(spawner.port, 0)

    def test_clear_state_resets_port_to_integer_sentinel(self):
        spawner = UMNNexoraSpawner()
        spawner.port = 8888
        spawner.clear_state()
        self.assertIsInstance(spawner.port, int)
        self.assertEqual(spawner.port, 0)

    def test_serialized_port_is_always_an_integer(self):
        spawner = UMNNexoraSpawner()
        state = spawner.get_state()
        self.assertIsInstance(state["port"], int)

    def test_root_mode_is_persisted_across_hub_state_reload_and_stop(self):
        spawner = UMNNexoraSpawner()
        self.assertFalse(spawner.root_mode)
        spawner.root_mode = True
        state = spawner.get_state()
        self.assertIs(state["root_mode"], True)
        restored = UMNNexoraSpawner()
        restored.load_state(state)
        self.assertTrue(restored.root_mode)
        restored.clear_state()
        self.assertTrue(restored.root_mode)



    def test_singleuser_service_url_and_private_hub_api_match_container_network(self):
        spawner = UMNNexoraSpawner()
        spawner.get_env = lambda: {
            "JUPYTERHUB_SERVICE_URL": "http://127.0.0.1:0",
            "JUPYTERHUB_API_TOKEN": "test-token",
        }
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            env = spawner_module.singleuser_environment(spawner)
        self.assertEqual(env["JUPYTERHUB_SERVICE_URL"], "http://0.0.0.0:8888")
        self.assertEqual(env["JUPYTERHUB_API_URL"], "http://100.99.238.119:8091/hub/api")
        self.assertIn("100.99.238.119", env["NO_PROXY"])
        self.assertEqual(env["JUPYTERHUB_API_TOKEN"], "test-token")

    @patch("server.umn_nexora_spawner.snapshot", return_value=True)
    @patch("server.umn_nexora_spawner.command")
    def test_stale_container_is_checkpointed_before_removal(self, mocked_command, mocked_snapshot):
        mocked_command.side_effect = [
            SimpleNamespace(returncode=0, stdout=b"iustin"),
            SimpleNamespace(returncode=0, stdout=b""),
        ]
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        mocked_snapshot.assert_called_once_with(runner, "umn-nexora-iustin", "iustin")
        self.assertEqual(mocked_command.call_count, 2)
        self.assertEqual(mocked_command.call_args.args[1][:3], ["docker", "rm", "-f"])

    @patch("server.umn_nexora_spawner.command")
    def test_container_owned_by_another_user_is_never_removed(self, mocked_command):
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"another-user")
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with self.assertRaisesRegex(RuntimeError, "owner label does not match"):
            spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        self.assertEqual(mocked_command.call_count, 1)

    @patch("server.umn_nexora_spawner.snapshot", return_value=False)
    @patch("server.umn_nexora_spawner.command")
    def test_stale_container_is_preserved_when_checkpoint_fails(self, mocked_command, mocked_snapshot):
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"iustin")
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with self.assertRaisesRegex(RuntimeError, "was preserved"):
            spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        mocked_snapshot.assert_called_once()
        self.assertEqual(mocked_command.call_count, 1)

    def test_spawn_progress_reports_active_runner_and_docker_confirmed_ram(self):
        spawner = UMNNexoraSpawner()
        spawner.runner = {"id": "runner-42", "kind": "minecraft"}
        spawner.allocated_memory_bytes = 8 * 1024 ** 3
        spawner.spawn_status = "Runner activ: runner-42 (Minecraft Hosting) | RAM alocată efectiv: 8.0 GiB"
        spawner.spawn_progress = 90
        async def collect():
            return [item async for item in spawner.progress()]
        messages = asyncio.run(collect())
        self.assertEqual(len(messages), 1)
        self.assertIn("runner-42", messages[0]["message"])
        self.assertIn("8.0 GiB", messages[0]["message"])
        self.assertEqual(messages[0]["progress"], 90)

    def test_root_toolbar_is_available_in_notebook_and_terminal_and_is_a_green_toggle(self):
        extension = Path(__file__).resolve().parents[2] / "nexora" / "root-control" / "src" / "index.js"
        source = extension.read_text(encoding="utf-8")
        self.assertNotIn("NotebookPanel", source)
        self.assertIn("app.shell.add(widget, 'top')", source)
        self.assertIn("umn-root-active", source)
        self.assertIn("root_mode: String(targetMode)", source)

    def test_root_toggle_waits_for_nonblocking_hub_health_check_instead_of_rejecting_409(self):
        root = Path(__file__).resolve().parents[2]
        handler = (root / "server" / "umn_nexora_hub.py").read_text(encoding="utf-8")
        self.assertIn('pending in ("spawn","stop")', handler)
        self.assertIn('pending!="check"', handler)
        self.assertIn("await asyncio.sleep(0.1)", handler)
        self.assertIn("_root_mode_change_lock", handler)
        self.assertIn("async def wait_for_server(require_container,timeout_seconds=300):", handler)
        self.assertIn("await wait_for_server(False)", handler)
        self.assertIn("await wait_for_server(True)", handler)
        self.assertIn("recovered user=", handler)
    def test_root_systemd_service_is_started_without_basic_target_dependency_and_logs_to_console(self):
        root = Path(__file__).resolve().parents[2]
        service = (root / "nexora" / "root-control" / "nexora-singleuser.service").read_text(encoding="utf-8")
        entrypoint = (root / "nexora" / "root-control" / "nexora-entrypoint").read_text(encoding="utf-8")
        dockerfile = (root / "nexora" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("DefaultDependencies=no", service)
        self.assertNotIn("After=basic.target", service)
        self.assertIn("WantedBy=default.target multi-user.target", service)
        self.assertIn("StandardOutput=journal+console", service)
        self.assertIn("StandardError=journal+console", service)
        self.assertIn("--log-target=console", entrypoint)
        self.assertIn("/etc/systemd/system/default.target.wants/nexora-singleuser.service", dockerfile)

    def test_spawn_progress_has_fourteen_real_provisioning_stages_and_minimum_display_window(self):
        root = Path(__file__).resolve().parents[2]
        source = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("def _publish_stage(self,stage,message,progress):", source)
        self.assertIn("if elapsed<12:time.sleep(min(0.9,12-elapsed))", source)
        self.assertIn('Etapa 1/14', source)
        self.assertIn('Etapa 14/14', source)
        self.assertIn('"progress":max(1,min(100,int(self.spawn_progress or 1)))', source)
        self.assertIn("RAM alocată efectiv: {allocated_gib:.1f} GiB", source)
        self.assertIn("RAM disponibilă înainte de lansare: {r.get", source)
    def test_root_image_uses_systemd_pid1_and_has_a_container_local_poweroff_service(self):
        root = Path(__file__).resolve().parents[2]
        dockerfile = (root / "nexora" / "Dockerfile").read_text(encoding="utf-8")
        service = (root / "nexora" / "root-control" / "nexora-singleuser.service").read_text(encoding="utf-8")
        entrypoint = (root / "nexora" / "root-control" / "nexora-entrypoint").read_text(encoding="utf-8")
        poweroff = (root / "nexora" / "root-control" / "nexora-checkpoint-before-poweroff").read_text(encoding="utf-8")
        hub_config = (root / "server" / "umn_nexora_config.py").read_text(encoding="utf-8")
        self.assertIn('CMD ["/sbin/init"]', dockerfile)
        self.assertIn("exec /sbin/init", entrypoint)
        self.assertIn("EnvironmentFile=-/run/umn-nexora.env", service)
        self.assertIn("ExecStart=/usr/local/bin/nexora-singleuser", service)
        self.assertIn("ExecStop=/usr/local/bin/nexora-checkpoint-before-poweroff", service)
        self.assertIn("TimeoutStopSec=30", service)
        self.assertIn("DELETE", poweroff)
        self.assertIn("delete:servers!server", hub_config)
        root_args = spawner_module.container_security_args(True)
        normal_args = spawner_module.container_security_args(False)
        self.assertIn("SYS_BOOT", [root_args[i + 1] for i, value in enumerate(root_args[:-1]) if value == "--cap-add"])
        self.assertNotIn("--cap-add", normal_args)
        self.assertNotIn("writable-cgroups=true", normal_args)

    def test_root_security_is_container_local_and_normal_mode_stays_read_only(self):
        root_args = spawner_module.container_security_args(True)
        normal_args = spawner_module.container_security_args(False)
        self.assertIn("--cap-drop=ALL", root_args)
        self.assertNotIn("--read-only", root_args)
        allowed = {root_args[i + 1] for i, value in enumerate(root_args[:-1]) if value == "--cap-add"}
        self.assertEqual(allowed, {"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE", "SYS_CHROOT", "AUDIT_WRITE", "SETFCAP", "SYS_ADMIN", "NET_ADMIN", "SYS_BOOT"})
        self.assertIn("writable-cgroups=true", root_args)
        self.assertFalse({"SYS_MODULE", "SYS_PTRACE", "NET_RAW", "MKNOD"} & allowed)
        self.assertIn("--cap-drop=ALL", normal_args)
        self.assertIn("--read-only", normal_args)
        self.assertNotIn("--cap-add", normal_args)

    @patch("server.umn_nexora_spawner.host")
    def test_runner_with_fewer_than_three_cpu_cores_is_rejected(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":2,"total_kib":16777216,"available_kib":12582912,"load1":0.1}')
        runner = {"id": "runner-small-cpu", "kind": "minecraft", "ip": "100.99.238.120"}
        self.assertEqual(spawner_module.capacity(runner), -1)
        self.assertIn("requires 3 vCPU", runner["capacity_error"])

    @patch("server.umn_nexora_spawner.host")
    def test_four_gib_available_allocates_one_and_preserves_three(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":4194304,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "1g")
        self.assertEqual(runner["available_memory_mib"] - 1024, 3 * 1024)

    @patch("server.umn_nexora_spawner.host")
    def test_ten_gib_available_allocates_seven_and_preserves_three(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":10485760,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "7g")
        self.assertEqual(runner["available_memory_mib"] - 7 * 1024, 3 * 1024)

    @patch("server.umn_nexora_spawner.host")
    def test_six_gib_available_allocates_three_not_twelve(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":6291456,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "3g")

    @patch("server.umn_nexora_spawner.host")
    def test_twelve_gib_is_only_allocated_when_free_ram_supports_it(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":16,"total_kib":16777216,"available_kib":15728640,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "12g")

    @patch("server.umn_nexora_spawner.host")
    def test_total_memory_also_caps_allocation_and_keeps_three_gib_host_reserve(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":8388608,"available_kib":5242880,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "2g")

    @patch("server.umn_nexora_spawner.host_popen")
    def test_streamed_checkpoint_restore_authenticates_chunks_and_uses_root_ownership(self, mocked_popen):
        class Capture:
            def __init__(self):
                self.data = bytearray()
                self.closed = False
            def write(self, value):
                self.data.extend(value)
            def close(self):
                self.closed = True
        capture = Capture()
        process = SimpleNamespace(stdin=capture, wait=lambda timeout: 0, kill=lambda: None)
        mocked_popen.return_value = process
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        plain = b"streamed tar payload"
        nonce = b"0123456789ab"
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)), patch.object(spawner_module, "GH_KEY", "x" * 64):
                base = Path(temp_dir) / "workspaces" / "iustin"
                base.parent.mkdir(parents=True)
                encrypted = nonce + spawner_module.AESGCM(spawner_module.key("iustin")).encrypt(nonce, plain, b"iustin")
                part = base.parent / "iustin.stream.000.part"
                part.write_bytes(encrypted)
                manifest = {"version": 2, "size": len(plain), "parts": [{"name": part.name, "size": len(plain), "sha256": __import__("hashlib").sha256(encrypted).hexdigest()}]}
                (base.parent / "iustin.json").write_text(__import__("json").dumps(manifest))
                spawner_module.restore(runner, "container-id", "iustin", root_mode=True)
        self.assertEqual(bytes(capture.data), plain)
        self.assertTrue(capture.closed)
        self.assertIn("--no-same-owner", mocked_popen.call_args.args[1])

    @patch("server.umn_nexora_spawner.unseal", return_value=b"archive")
    @patch("server.umn_nexora_spawner.run")
    def test_root_mode_restore_extracts_workspace_as_container_root(self, mocked_run, mocked_unseal):
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)):
                base = Path(temp_dir) / "workspaces" / "iustin"
                base.parent.mkdir(parents=True)
                payload = b"sealed-checkpoint"
                part = base.parent / "checkpoint.part"
                part.write_bytes(payload)
                import hashlib
                manifest = {"size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "parts": [part.name]}
                (base.parent / "iustin.json").write_text(__import__("json").dumps(manifest))
                spawner_module.restore(runner, "container-id", "iustin", root_mode=True)
        args = mocked_run.call_args.args[0]
        self.assertIn("--no-same-owner", args)
        self.assertEqual(args[:4], ["docker", "exec", "-i", "container-id"])

    @patch("server.umn_nexora_spawner.host_popen")
    def test_workspace_snapshot_retains_previous_generations(self, mocked_popen):
        def fake_process():
            return SimpleNamespace(stdout=io.BytesIO(b"workspace checkpoint"), wait=lambda timeout: 0, kill=lambda: None)
        mocked_popen.side_effect = lambda *args, **kwargs: fake_process()
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)), patch.object(spawner_module, "GH_KEY", "x" * 64):
                self.assertTrue(spawner_module.snapshot(runner, "container", "iustin"))
                self.assertTrue(spawner_module.snapshot(runner, "container", "iustin"))
                workspace_dir = Path(temp_dir) / "workspaces"
                parts = list(workspace_dir.glob("iustin.*.part"))
                manifests = list(workspace_dir.glob("iustin.*.json"))
                current = __import__("json").loads((workspace_dir / "iustin.json").read_text())
                self.assertEqual(len(parts), 2)
                self.assertEqual(len(manifests), 2)
                self.assertEqual(current["version"], 2)
                self.assertTrue((workspace_dir / "iustin.json").is_file())
                self.assertIn("docker cp", mocked_popen.call_args_list[0].args[1])

if __name__ == "__main__":
    unittest.main()
