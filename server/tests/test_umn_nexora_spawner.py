"""Regression tests for the JupyterHub NEXORA spawner lifecycle."""
import unittest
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



    @patch("server.umn_nexora_spawner.host")
    def test_capacity_assigns_four_gib_at_minimum_eligible_free_ram(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":6291456,"load1":1.0}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        score = spawner_module.capacity(runner)
        self.assertGreaterEqual(score, 0)
        self.assertEqual(runner["memory_limit"], "4g")
        self.assertEqual(runner["available_memory_mib"], 6144)

    @patch("server.umn_nexora_spawner.host")
    def test_capacity_scales_to_twelve_gib_when_runner_is_very_free(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":16,"total_kib":33554432,"available_kib":16777216,"load1":0.2}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        score = spawner_module.capacity(runner)
        self.assertGreaterEqual(score, 0)
        self.assertEqual(runner["memory_limit"], "12g")

    @patch("server.umn_nexora_spawner.host")
    def test_capacity_rejects_runner_that_cannot_guarantee_four_gib_and_host_reserve(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":4194304,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertEqual(spawner_module.capacity(runner), -1)
        self.assertIn("6144 MiB", runner["capacity_error"])

if __name__ == "__main__":
    unittest.main()
