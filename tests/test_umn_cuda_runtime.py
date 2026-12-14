import importlib.util
import os
import unittest
from pathlib import Path

WORKER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "umn-colab-t4-worker.py"
SPEC = importlib.util.spec_from_file_location("umn_colab_t4_worker", WORKER_PATH)
WORKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKER)


class CudaRuntimeTests(unittest.TestCase):
    def test_compat_path_detection_catches_directory_and_nested_library(self):
        self.assertTrue(WORKER._is_compat_path("/usr/local/cuda/compat"))
        self.assertTrue(WORKER._is_compat_path("/usr/local/cuda/compat/lib64"))
        self.assertFalse(WORKER._is_compat_path("/usr/lib/x86_64-linux-gnu"))

    def test_stale_compat_driver_is_removed_and_host_driver_is_first(self):
        value = WORKER.compose_cuda_library_path(
            ["/opt/nvidia/cublas/lib"],
            existing="/usr/local/cuda/compat:/usr/lib/python/site-packages",
            driver_dirs=["/usr/lib/x86_64-linux-gnu", "/usr/local/cuda/compat"],
        )
        self.assertEqual(
            value.split(os.pathsep),
            ["/usr/lib/x86_64-linux-gnu", "/opt/nvidia/cublas/lib",
             "/usr/lib/python/site-packages"],
        )

    def test_cuda_offload_and_model_buffer_confirm_gpu_use(self):
        evidence = WORKER.parse_cuda_offload_evidence(
            "llama_model_load: offloaded 33/33 layers to GPU. "
            "llama_model_load: CUDA0 model buffer size = 3156.25 MiB"
        )
        self.assertTrue(evidence["verified"])
        self.assertEqual(evidence["offloaded_layers"], 33)
        self.assertEqual(evidence["total_layers"], 33)
        self.assertEqual(evidence["cuda_buffer_mb"], 3156.25)

    def test_device_vram_delta_confirms_gpu_even_without_log_parser_evidence(self):
        evidence = WORKER.evaluate_cuda_usage_evidence(
            {"verified": False, "cuda_buffer_mb": 0},
            server_vram_mb=0,
            device_memory_delta_mb=3072,
        )
        self.assertTrue(evidence["verified"])
        self.assertEqual(evidence["method"], "device_memory_delta")
        self.assertEqual(evidence["verified_vram_mb"], 3072)

    def test_server_process_vram_confirms_gpu_without_log_parser_evidence(self):
        evidence = WORKER.evaluate_cuda_usage_evidence(
            {"verified": False},
            server_vram_mb=1766,
            device_memory_delta_mb=0,
        )
        self.assertTrue(evidence["verified"])
        self.assertEqual(evidence["method"], "process")
        self.assertEqual(evidence["verified_vram_mb"], 1766)

    def test_small_unrelated_memory_change_does_not_confirm_gpu(self):
        evidence = WORKER.evaluate_cuda_usage_evidence(
            {"verified": False},
            server_vram_mb=0,
            device_memory_delta_mb=64,
        )
        self.assertFalse(evidence["verified"])

    def test_response_without_cuda_evidence_does_not_pass(self):
        evidence = WORKER.parse_cuda_offload_evidence(
            "llama-server is healthy; response: UMN GPU READY"
        )
        self.assertFalse(evidence["verified"])
        self.assertEqual(evidence["offloaded_layers"], 0)
        self.assertEqual(evidence["cuda_buffer_mb"], 0)

    def test_zero_offloaded_layers_do_not_pass_even_with_cuda_buffer(self):
        evidence = WORKER.parse_cuda_offload_evidence(
            "offloaded 0/33 layers to GPU CUDA0 model buffer size = 1024 MiB"
        )
        self.assertFalse(evidence["verified"])

    def test_device_memory_delta_below_threshold_does_not_pass(self):
        evidence = WORKER.evaluate_cuda_usage_evidence(
            {"verified": False},
            server_vram_mb=0,
            device_memory_delta_mb=511,
        )
        self.assertFalse(evidence["verified"])


if __name__ == "__main__":
    unittest.main()
