import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from umn_cuda_runtime import compose_cuda_library_path, parse_cuda_offload_evidence


class CudaRuntimeTests(unittest.TestCase):
    def test_stale_compat_driver_is_removed_and_host_driver_is_first(self):
        value = compose_cuda_library_path(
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
        evidence = parse_cuda_offload_evidence(
            "llama_model_load: offloaded 33/33 layers to GPU.\\n"
            "llama_model_load: CUDA0 model buffer size = 3156.25 MiB"
        )
        self.assertTrue(evidence["verified"])
        self.assertEqual(evidence["offloaded_layers"], 33)
        self.assertEqual(evidence["total_layers"], 33)
        self.assertEqual(evidence["cuda_buffer_mb"], 3156.25)

    def test_response_without_cuda_evidence_does_not_pass(self):
        evidence = parse_cuda_offload_evidence(
            "llama-server is healthy; response: UMN GPU READY"
        )
        self.assertFalse(evidence["verified"])
        self.assertEqual(evidence["offloaded_layers"], 0)
        self.assertEqual(evidence["cuda_buffer_mb"], 0)

    def test_zero_offloaded_layers_do_not_pass_even_with_cuda_buffer(self):
        evidence = parse_cuda_offload_evidence(
            "offloaded 0/33 layers to GPU\\nCUDA0 model buffer size = 1024 MiB"
        )
        self.assertFalse(evidence["verified"])


if __name__ == "__main__":
    unittest.main()
