"""Local CPU execution primitives shipped with the UMN VGPU driver."""
from __future__ import annotations
from . import require_driver
require_driver()
import os,platform,pathlib,time,concurrent.futures,threading,contextlib,importlib.util
def cpu_features():
    flags=set()
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("flags","features")):flags.update(line.split(":",1)[1].lower().split())
    except OSError:pass
    return sorted(x for x in ("sse4_2","avx2","avx512f","avx_vnni","avx512_vnni","fma","neon","asimd","sve","sve2","amx_tile","amx_int8","amx_bf16") if x in flags)
def capabilities():
    """Report only software capabilities actually available in this container."""
    require_driver()
    return {"runtime":"umn-vgpu-software-v2.2","execution_device":"cpu",
        "virtual_device":{"vendor":"Iustin's Corporation","name":"vGPU MTX 2080","device_type":"software","api":"UMN VGPU Runtime","memory_bytes":int(os.environ.get("UMN_VGPU_MEMORY_BUDGET_BYTES","0") or 0),"physical_device":False,"pci_device":False,"cuda_compatible":False},
        "cpu":{"logical_cpus":cpu_count(),"simd":cpu_features(),"adaptive_threads":True},
        "profile":os.environ.get("UMN_VGPU_PROFILE","balanced"),
        "thread_budget":_thread_budget(),
        "memory_budget_bytes":int(os.environ.get("UMN_VGPU_MEMORY_BUDGET_BYTES","0") or 0),
        "precision_policy":os.environ.get("UMN_VGPU_PRECISION_POLICY","auto"),
        "ai":{"numpy":importlib.util.find_spec("numpy") is not None,
              "pytorch":__import__("importlib").util.find_spec("torch") is not None,
              "reference_kernels":["gemm","softmax","attention","int8-quantization"],"api_modules":["tensor","graphics","profiling","image","nn"]},
        "graphics":{"backend":"cpu-software-reference","hardware_acceleration":False},
        "physical_gpu":False,"note":"This package currently provides CPU software kernels; it does not install a kernel driver or expose a physical GPU."}
def cpu_pressure():
    try:
        for line in pathlib.Path("/proc/pressure/cpu").read_text().splitlines():
            if line.startswith("some "):return float(dict(x.split("=") for x in line.split()[1:])["avg10"])
    except (OSError,ValueError,KeyError):pass
    return 0.0
def _thread_budget():
    n=cpu_count()
    try:n=min(n,max(1,int(os.environ.get("OMP_NUM_THREADS",n))))
    except (ValueError,TypeError):pass
    if os.environ.get("UMN_VGPU_PRIORITY_POLICY","normal")=="low":n=max(1,n//2)
    return max(1,n//2) if cpu_pressure()>=20.0 else n
def _thread_context():
    try:
        from threadpoolctl import threadpool_limits
        return threadpool_limits(limits=_thread_budget())
    except ImportError:return contextlib.nullcontext()
def cpu_count():
    try:n=len(os.sched_getaffinity(0))
    except (AttributeError,OSError):n=os.cpu_count() or 1
    try:
        quota=pathlib.Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota[0]!="max":n=min(n,max(1,(int(quota[0])+int(quota[1])-1)//int(quota[1])))
    except (OSError,ValueError,IndexError,ZeroDivisionError):pass
    return max(1,n)
def configure():
    """Apply the selected profile's CPU budget without creating idle workers."""
    try:base_threads=min(cpu_count(),max(1,int(os.environ.get("OMP_NUM_THREADS",cpu_count()))))
    except (ValueError,TypeError):base_threads=cpu_count()
    threads=_thread_budget()
    for key in ("OMP_NUM_THREADS","MKL_NUM_THREADS","OPENBLAS_NUM_THREADS","NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS"):
        os.environ[key]=str(base_threads)
    limited=[]
    try:
        from threadpoolctl import threadpool_limits
        threadpool_limits(limits=threads);limited.append("threadpoolctl")
    except ImportError:pass
    try:
        import torch
        torch.set_num_threads(threads);limited.append("pytorch")
    except ImportError:pass
    return {"logical_cpus":cpu_count(),"configured_threads":base_threads,"effective_threads":threads,
            "profile":os.environ.get("UMN_VGPU_PROFILE","balanced"),"thread_limits":limited,
            "wait_policy":"passive","idle_workers":0}
def _np():
    try:import numpy as np;return np
    except ImportError as e:raise RuntimeError("AI tensor kernels require numpy; install numpy in the same environment.") from e
def gemm(a,b,precision="fp32"):
    np=_np();dtype=np.float16 if precision=="fp16" else np.float32
    with _thread_context():return np.matmul(np.asarray(a,dtype=dtype),np.asarray(b,dtype=dtype))
def softmax(x,axis=-1):
    np=_np();a=np.asarray(x,dtype=np.float32);e=np.exp(a-np.max(a,axis=axis,keepdims=True));return e/np.maximum(e.sum(axis=axis,keepdims=True),1e-30)
def attention(q,k,v,scale=None):
    np=_np();q=np.asarray(q,dtype=np.float32);k=np.asarray(k,dtype=np.float32);v=np.asarray(v,dtype=np.float32)
    with _thread_context():return np.matmul(softmax(np.matmul(q,np.swapaxes(k,-1,-2))*float(scale or q.shape[-1]**-.5)),v)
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
        self.workers=max(1,min(int(workers or cpu_count()),cpu_count()));self._pool=None
        self._lock=threading.RLock();self._condition=threading.Condition(self._lock);self._running=0;self._closed=False
    def _run(self,fn,args,kwargs):
        with self._condition:
            while not self._closed:
                if self._running<_thread_budget():self._running+=1;break
                self._condition.wait(timeout=.25)
            if self._closed:raise RuntimeError("VGPU executor is closed")
        try:return fn(*args,**kwargs)
        finally:
            with self._condition:self._running=max(0,self._running-1);self._condition.notify_all()
    def submit(self,fn,*a,**kw):
        with self._lock:
            if self._closed:raise RuntimeError("VGPU executor is closed")
            if self._pool is None:self._pool=concurrent.futures.ThreadPoolExecutor(self.workers,thread_name_prefix="vgpu")
            pool=self._pool
        return pool.submit(self._run,fn,a,kw)
    def close(self):
        with self._condition:self._closed=True;pool=self._pool;self._pool=None;self._condition.notify_all()
        if pool:pool.shutdown(wait=True,cancel_futures=True)
