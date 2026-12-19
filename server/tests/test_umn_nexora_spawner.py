"""Regression tests for the JupyterHub NEXORA spawner lifecycle."""
import asyncio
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
        async def collect():
            return [item async for item in spawner.progress()]
        messages = asyncio.run(collect())
        self.assertEqual(len(messages), 1)
        self.assertIn("runner-42", messages[0]["message"])
        self.assertIn("8.0 GiB", messages[0]["message"])
        self.assertEqual(messages[0]["progress"], 90)

    @patch("server.umn_nexora_spawner.host")
    def test_16_gib_runner_gets_12_gib_server_cap_even_with_only_four_gib_available(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":4194304,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "12g")
        self.assertEqual(runner["available_memory_mib"], 4096)

    @patch("server.umn_nexora_spawner.host")
    def test_16_gib_runner_gets_12_gib_server_cap_when_available_memory_is_six_gib(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":6291456,"load1":1.0}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "12g")
        self.assertEqual(runner["available_memory_mib"], 6144)

    @patch("server.umn_nexora_spawner.host")
    def test_capacity_caps_server_memory_at_twelve_gib_on_larger_runners(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":16,"total_kib":33554432,"available_kib":16777216,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "12g")

    @patch("server.umn_nexora_spawner.host")
    def test_15_gib_effective_runner_gets_full_12_gib_server_cap(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":15728640,"available_kib":3145728,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "12g")
        self.assertEqual(runner["available_memory_mib"], 3072)

    @patch("server.umn_nexora_spawner.host")
    def test_eight_gib_runner_reserves_three_gib_for_host(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":8388608,"available_kib":3145728,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "5g")

    @patch("server.umn_nexora_spawner.host")
    def test_capacity_rejects_less_than_three_gib_available_host_reserve(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":3145727,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertEqual(spawner_module.capacity(runner), -1)
        self.assertIn("3 GiB available host reserve", runner["capacity_error"])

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

    @patch("server.umn_nexora_spawner.host")
    def test_workspace_snapshot_retains_previous_generations(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(returncode=0, stdout=b"workspace checkpoint")
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)), patch.object(spawner_module, "GH_KEY", "x" * 64):
                self.assertTrue(spawner_module.snapshot(runner, "container", "iustin"))
                self.assertTrue(spawner_module.snapshot(runner, "container", "iustin"))
                workspace_dir = Path(temp_dir) / "workspaces"
                parts = list(workspace_dir.glob("iustin.*.part"))
                manifests = list(workspace_dir.glob("iustin.*.json"))
                self.assertEqual(len(parts), 2)
                self.assertEqual(len(manifests), 2)
                self.assertTrue((workspace_dir / "iustin.json").is_file())

if __name__ == "__main__":
    unittest.main()
