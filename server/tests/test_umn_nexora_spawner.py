"""Regression tests for the JupyterHub NEXORA spawner lifecycle."""
import unittest

try:
    from server.umn_nexora_spawner import UMNNexoraSpawner
except ImportError:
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


if __name__ == "__main__":
    unittest.main()
