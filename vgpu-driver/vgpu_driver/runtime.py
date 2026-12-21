"""Local CPU execution primitives shipped with the UMN VGPU driver."""
from __future__ import annotations
import os,platform,pathlib,time,concurrent.futures,threading
def cpu_features():
    flags=set()
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("flags","features")):flags.update(line.split(":",1)[1].lower().split())
    except OSError:pass
    return sorted(x for x in ("sse4_2","avx2","avx512f","avx_vnni","avx512_vnni","fma","neon","asimd","sve","sve2","amx_tile","amx_int8","amx_bf16") if x in flags)
def cpu_count():
    try:n=len(os.sched_getaffinity(0))
    except (AttributeError,OSError):n=os.cpu_count() or 1
    try:
        quota=pathlib.Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota[0]!="max":n=min(n,max(1,(int(quota[0])+int(quota[1])-1)//int(quota[1])))
    except (OSError,ValueError,IndexError,ZeroDivisionError):pass
    return max(1,n)
def configure():
    """Apply container-aware thread limits; worker pools remain passive while idle."""
    threads=cpu_count()
    for key in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS"):
        os.environ[key]=str(threads)
    limited=[]
    try:
        from threadpoolctl import threadpool_limits
        threadpool_limits(limits=threads);limited.append("threadpoolctl")
    except ImportError:pass
    try:
        import torch
        torch.set_num_threads(threads);limited.append("pytorch")
    except ImportError:pass
    return {"logical_cpus":threads,"thread_limits":limited,"wait_policy":"passive","idle_workers":0}
def _np():
    try:import numpy as np;return np
    except ImportError as e:raise RuntimeError("AI tensor kernels require numpy; install numpy in the same environment.") from e
def gemm(a,b,precision="fp32"):
    np=_np();dtype=np.float16 if precision=="fp16" else np.float32
    return np.matmul(np.asarray(a,dtype=dtype),np.asarray(b,dtype=dtype))
def softmax(x,axis=-1):
    np=_np();a=np.asarray(x,dtype=np.float32);e=np.exp(a-np.max(a,axis=axis,keepdims=True));return e/np.maximum(e.sum(axis=axis,keepdims=True),1e-30)
def attention(q,k,v,scale=None):
    np=_np();q=np.asarray(q,dtype=np.float32);k=np.asarray(k,dtype=np.float32);v=np.asarray(v,dtype=np.float32)
    return np.matmul(softmax(np.matmul(q,np.swapaxes(k,-1,-2))*float(scale or q.shape[-1]**-.5)),v)
def quantize_int8(x):
    np=_np();a=np.asarray(x,dtype=np.float32);s=max(float(np.max(np.abs(a))),1e-12)/127
    return np.clip(np.rint(a/s),-127,127).astype(np.int8),s
def benchmark_ai(size=256,repeats=5):
    np=_np();size=max(32,min(int(size),1024));repeats=max(1,min(int(repeats),30))
    rng=np.random.default_rng(20261221);a=rng.standard_normal((size,size),dtype=np.float32);b=rng.standard_normal((size,size),dtype=np.float32)
    gemm(a,b);start=time.perf_counter()
    for _ in range(repeats):c=gemm(a,b)
    elapsed=time.perf_counter()-start
    return {"benchmark":"vgpu-gemm-fp32","device":"local CPU","matrix":f"{size}x{size}","repeats":repeats,
      "seconds":round(elapsed,6),"gflops":round(2*size**3*repeats/max(elapsed,1e-12)/1e9,3),
      "max_abs_result":round(float(np.max(np.abs(c))),5),"simd_detected":cpu_features(),"cpu_config":configure(),
      "llm_tokens_per_second":None,"note":"Numerical GEMM microbenchmark, not an LLM inference result."}
class AdaptiveExecutor:
    """Lazy worker pool: no threads exist while idle; no spin-wait loops."""
    def __init__(self,workers=None):
        self.workers=max(1,min(int(workers or os.cpu_count() or 1),os.cpu_count() or 1));self._pool=None;self._lock=threading.Lock()
    def submit(self,fn,*a,**kw):
        with self._lock:
            if self._pool is None:self._pool=concurrent.futures.ThreadPoolExecutor(self.workers,thread_name_prefix="vgpu")
            pool=self._pool
        return pool.submit(fn,*a,**kw)
    def close(self):
        with self._lock:pool=self._pool;self._pool=None
        if pool:pool.shutdown(wait=True,cancel_futures=True)
