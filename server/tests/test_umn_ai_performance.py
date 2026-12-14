import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
AI_SOURCE = (ROOT / "server" / "umn_ai.py").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
BENCHMARK_WORKFLOW = (ROOT / ".github" / "workflows" / "umn-ai-speed-benchmark.yml").read_text(encoding="utf-8")
SPEC = importlib.util.spec_from_file_location("umn_ai_performance_test", ROOT / "scripts" / "umn_ai_performance.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AIPerformanceReportTests(unittest.TestCase):
    def test_cold_prompt_context_and_history_are_bounded(self):
        self.assertIn('if mode == "local":', AI_SOURCE)
        self.assertIn("safe = safe[-2:]", AI_SOURCE)
        self.assertIn("1600 if item[\"role\"] == \"user\" else 450", AI_SOURCE)
        self.assertIn("safe_context = json.dumps(context, ensure_ascii=False)[:2500]", AI_SOURCE)
        self.assertIn("safe_context = json.dumps(context, ensure_ascii=False)[:12000]", AI_SOURCE)
        self.assertIn("threads = max(1, (cores * 80 + 99) // 100)", AI_SOURCE)

    def test_admin_runtime_splits_eighty_percent_cpu_between_two_models(self):
        self.assertIn('THREADS="$(( (CORES * 80 + 99) / 100 ))"', WORKFLOW)
        self.assertIn('CPU_LIMIT="$((CORES * 80))"', WORKFLOW)
        self.assertIn("80% total Admin capacity", WORKFLOW)
        self.assertIn("--port 11436", WORKFLOW)
        self.assertIn("--alias gemma4:e2b", WORKFLOW)
        self.assertIn("UMN_AI_GEMMA4_LOCAL_ENABLED", WORKFLOW)

    def test_temporary_benchmark_measures_generated_tokens_per_second_for_both_models(self):
        self.assertIn("llama-bench", BENCHMARK_WORKFLOW)
        self.assertIn("-p 0 -n 128", BENCHMARK_WORKFLOW)
        self.assertIn("-t 1,2,3,4,6,8 -r 3 -o csv", BENCHMARK_WORKFLOW)
        self.assertIn("30 actual generated tokens/s was not reached on both models", BENCHMARK_WORKFLOW)
        self.assertIn('generated_tokens = int(row.get("n_gen") or 0)', BENCHMARK_WORKFLOW)
        self.assertIn('"target_met": best["tokens_per_second"] >= 30.0', BENCHMARK_WORKFLOW)
        self.assertIn("Benchmark persistent full-response cache hits for both models", BENCHMARK_WORKFLOW)
        self.assertIn("benchmark-qwen3.csv", BENCHMARK_WORKFLOW)
        self.assertIn("benchmark-gemma4.csv", BENCHMARK_WORKFLOW)
        self.assertIn("8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52", BENCHMARK_WORKFLOW)

    def test_admin_startup_does_not_block_on_prompt_warmup(self):
        self.assertIn("umn_ai_performance.py --install --model qwen3:4b", WORKFLOW)
        self.assertIn("nohup env UMN_LLAMA_MODEL=qwen3:4b python scripts/umn_ai_performance.py --warmup --model qwen3:4b", WORKFLOW)
        self.assertNotIn("python scripts/umn_ai_performance.py --install --warmup", WORKFLOW)

    def test_admin_restart_cancels_the_previous_long_lived_run(self):
        self.assertIn("cancel_previous:", WORKFLOW)
        self.assertIn("needs: cancel_previous", WORKFLOW)
        self.assertIn("actions/runs/${run_id}/cancel", WORKFLOW)
        self.assertIn("format('umn-admin-node-{0}', github.run_id)", WORKFLOW)

    def test_admin_workflow_scans_for_gpu_and_keeps_cpu_fallback(self):
        self.assertIn("command -v nvidia-smi", WORKFLOW)
        self.assertIn("command -v nvcc", WORKFLOW)
        self.assertIn("command -v vulkaninfo", WORKFLOW)
        self.assertIn("GPU_LAYERS=99", WORKFLOW)
        self.assertIn("UMN_LLAMA_FORCE_CPU=1", WORKFLOW)
        self.assertIn('-DGGML_CUDA="$GGML_CUDA"', WORKFLOW)
        self.assertIn('-DGGML_VULKAN="$GGML_VULKAN"', WORKFLOW)
        self.assertIn("[UMN AI GPU] DETECTED:", WORKFLOW)
        self.assertIn("[UMN AI GPU] NOT DETECTED:", WORKFLOW)
        self.assertIn("[UMN AI GPU] ACTIVE:", WORKFLOW)
        self.assertIn("UMN_LLAMA_GPU_ACTIVE", WORKFLOW)
        self.assertIn("offloaded [1-9]", WORKFLOW)
        self.assertNotIn("SandLogicTechnologies", WORKFLOW)
        self.assertNotIn("--spec-draft-model", WORKFLOW)
        self.assertNotIn("SPEC_ARGS", WORKFLOW)

    def test_distributed_scheduler_prefers_gpu_workers_after_load(self):
        snapshot = AI_SOURCE.split("def _ai_worker_snapshot", 1)[1].split("def _stream_local_pool", 1)[0]
        self.assertIn('"gpu_backend") or "none"', snapshot)
        self.assertIn('{"cuda", "rocm", "vulkan", "sycl"}', snapshot)
        self.assertIn('int(item[1].get("active_requests", 0))', snapshot)
        self.assertLess(snapshot.index('int(item[1].get("active_requests", 0))'),
                        snapshot.index('"gpu_backend") or "none"'))

    def test_request_readiness_refresh_preserves_benchmark_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "performance.json"
            output.write_text(json.dumps({
                "generated_at": "2026-12-10T18:00:00Z",
                "primary_runtime": "llama.cpp",
                "benchmark": {"status": "passed", "elapsed_seconds": 4.2},
            }), encoding="utf-8")
            fake_response = type("Response", (), {"ok": True, "text": '{"status":"ok"}'})()
            with patch.object(MODULE, "OUT", output), \
                 patch.object(MODULE, "BASE_URL", "http://127.0.0.1:11434"), \
                 patch.object(MODULE, "cpu_report", return_value={"logical_cpus": 4, "cpu_flags": []}), \
                 patch.object(MODULE, "_binary_info", return_value=("/usr/local/bin/llama-server", "llama.cpp test build")), \
                 patch.object(MODULE, "_linked_libraries", return_value="libopenblas.so libgomp.so"), \
                 patch.object(MODULE.requests, "get", return_value=fake_response), \
                 patch.dict(MODULE.os.environ, {"UMN_LLAMA_GPU_BACKEND": "none",
                                                "UMN_LLAMA_GPU_LAYERS": "0",
                                                "UMN_LLAMA_GPU_NAME": ""}, clear=False):
                MODULE.prepare_request("qwen3:4b")
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["benchmark"]["elapsed_seconds"], 4.2)
            self.assertEqual(report["primary_runtime"], "llama.cpp")
            self.assertEqual(report["per_request_optimization"]["cpu_budget_percent"], 80)
            self.assertEqual(report["per_request_optimization"]["cpu_threads_target"], 4)
            self.assertEqual(report["per_request_optimization"]["cpu_budget_per_model_percent"], 80)
            self.assertEqual(report["per_request_optimization"]["remote_runner_cpu_percent"], 0)
            self.assertEqual(report["per_request_optimization"]["remote_runner_cpu_budget_percent"], 90)
            self.assertEqual(report["per_request_optimization"]["remote_runner_cpu_budget_per_model_percent"], 90)
            self.assertEqual(set(report["per_request_optimization"]["components"]),
                             {"GPU acceleration", "CPU execution", "Native CPU optimizations", "OpenMP", "OpenBLAS", "llama-server"})
            gpu = report["per_request_optimization"]["components"]["GPU acceleration"]
            self.assertEqual(gpu["status"], "not detected")
            self.assertFalse(gpu["detected"])
            self.assertFalse(gpu["active"])
            self.assertEqual(report["per_request_optimization"]["components"]["CPU execution"]["status"], "enabled")
            self.assertEqual(report["per_request_optimization"]["components"]["llama-server"]["status"], "ready")
            self.assertEqual(report["per_request_optimization"]["components"]["OpenBLAS"]["status"], "linked")



    def test_detected_gpu_without_confirmed_offload_is_reported_as_cpu_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            output = pathlib.Path(directory) / "performance.json"
            fake_response = type("Response", (), {"ok": True, "text": '{"status":"ok"}'})()
            env = {
                "UMN_LLAMA_GPU_BACKEND": "none",
                "UMN_LLAMA_GPU_LAYERS": "0",
                "UMN_LLAMA_GPU_NAME": "AMD Radeon test device",
                "UMN_LLAMA_GPU_DETECTED": "true",
                "UMN_LLAMA_GPU_ACTIVE": "false",
                "UMN_LLAMA_GPU_DETAIL": "GPU detected but no llama.cpp offload was confirmed.",
            }
            with patch.object(MODULE, "OUT", output), \
                 patch.object(MODULE, "BASE_URL", "http://127.0.0.1:11434"), \
                 patch.object(MODULE, "cpu_report", return_value={"logical_cpus": 4, "cpu_flags": []}), \
                 patch.object(MODULE, "_binary_info", return_value=("/usr/local/bin/llama-server", "llama.cpp test build")), \
                 patch.object(MODULE, "_linked_libraries", return_value="libopenblas.so libgomp.so"), \
                 patch.object(MODULE.requests, "get", return_value=fake_response), \
                 patch.dict(MODULE.os.environ, env, clear=False):
                MODULE.prepare_request("qwen3:4b")
            report = json.loads(output.read_text(encoding="utf-8"))
            gpu = report["per_request_optimization"]["components"]["GPU acceleration"]
            self.assertEqual(gpu["status"], "detected_not_used")
            self.assertTrue(gpu["detected"])
            self.assertFalse(gpu["active"])
            self.assertEqual(gpu["device"], "AMD Radeon test device")
            self.assertIn("no llama.cpp offload", gpu["detail"])


if __name__ == "__main__":
    unittest.main()
