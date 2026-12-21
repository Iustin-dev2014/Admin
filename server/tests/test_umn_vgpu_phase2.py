import unittest
from unittest import mock
from server import umn_vgpu_runtime as rt
class RuntimeTests(unittest.TestCase):
    def test_cpu_count_never_zero(self):
        with mock.patch.object(rt.os,"sched_getaffinity",side_effect=OSError),mock.patch.object(rt.os,"cpu_count",return_value=None):self.assertEqual(rt.cpu_count(),1)
    def test_idle_governor_has_no_executor_or_spin(self):
        g=rt.AdaptiveGovernor(max_workers=2);s=g.snapshot()
        self.assertEqual(s["state"],"idle");self.assertFalse(s["busy_waiting"]);self.assertIsNone(g._executor);g.close()
    def test_governor_lazily_starts_and_finishes(self):
        g=rt.AdaptiveGovernor(max_workers=2);self.assertEqual(g.submit(lambda:42).result(timeout=3),42)
        self.assertEqual(g.snapshot()["active_tasks"],0);g.close()
    def test_capability_report_does_not_claim_hardware_gpu(self):
        c=rt.capabilities();self.assertEqual(c["execution_device"],"cpu");self.assertFalse(c["external_gpu_providers"])
        self.assertEqual(c["graphics"]["vulkan"],"not_claimed")
    def test_benchmark_is_not_llm_tokens(self):
        try:r=rt.benchmark_ai(32,1)
        except RuntimeError:return
        self.assertIsNone(r["llm_tokens_per_second"]);self.assertGreater(r["gflops"],0)
    def test_softmax_sums_to_one(self):
        try:import numpy as np
        except ImportError:self.skipTest("numpy optional")
        self.assertTrue(np.allclose(rt.softmax([[1,2,3]]).sum(axis=-1),1.0))
if __name__=="__main__":unittest.main()
