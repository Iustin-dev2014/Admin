import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"vgpu-driver"))
try:import numpy as np
except ImportError:np=None
from vgpu_driver import runtime
@unittest.skipIf(np is None,"numpy optional")
class DriverKernelTests(unittest.TestCase):
    def test_gemm_matches_numpy(self):
        a=np.array([[1,2],[3,4]],dtype=np.float32);b=np.array([[2,0],[1,2]],dtype=np.float32)
        self.assertTrue(np.allclose(runtime.gemm(a,b),a@b))
    def test_attention_shape_and_finite_values(self):
        q=np.ones((1,2,4),dtype=np.float32);k=np.ones((1,3,4),dtype=np.float32);v=np.ones((1,3,5),dtype=np.float32)
        out=runtime.attention(q,k,v)
        self.assertEqual(out.shape,(1,2,5));self.assertTrue(np.isfinite(out).all())
    def test_int8_quantization(self):
        q,scale=runtime.quantize_int8([-1.,0.,1.])
        self.assertEqual(q.dtype,np.int8);self.assertGreater(scale,0);self.assertLessEqual(int(np.max(np.abs(q))),127)
    def test_configure_respects_container_cpu_budget(self):
        result=runtime.configure()
        self.assertGreaterEqual(result["logical_cpus"],1);self.assertEqual(result["wait_policy"],"passive")
    def test_lazy_executor_runs_and_closes(self):
        pool=runtime.AdaptiveExecutor(workers=1)
        self.assertIsNone(pool._pool);self.assertEqual(pool.submit(lambda:7).result(timeout=3),7)
        pool.close()
if __name__=="__main__":unittest.main()
