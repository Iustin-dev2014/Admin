import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("umn_ai_performance_test", ROOT / "scripts" / "umn_ai_performance.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AIPerformanceReportTests(unittest.TestCase):
    def test_request_readiness_refresh_preserves_install_and_benchmark_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "performance.json"
            output.write_text(json.dumps({
                "generated_at": "2026-12-10T18:00:00Z",
                "openblas_package": {"status": "installed"},
                "ollama_benchmark": {"status": "passed", "tokens_per_second": 8.5},
            }), encoding="utf-8")

            def fake_inspect(state):
                state["onednn"] = {"status": "not detected", "library": None}
                state["openblas"] = {"status": "not detected", "library": None}

            with patch.object(MODULE, "OUT", output), \
                 patch.object(MODULE, "cpu_report", return_value={"logical_cpus": 4}), \
                 patch.object(MODULE, "inspect_components", side_effect=fake_inspect):
                MODULE.prepare_request("qwen3:4b")

            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["openblas_package"]["status"], "installed")
            self.assertEqual(report["ollama_benchmark"]["tokens_per_second"], 8.5)
            self.assertEqual(set(report["per_request_optimization"]["components"]),
                             {"oneDNN", "OpenBLAS", "Intel oneAPI", "OpenVINO", "Apache TVM"})


if __name__ == "__main__":
    unittest.main()
