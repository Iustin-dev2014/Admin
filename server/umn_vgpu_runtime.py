"""UMN VGPU Phase 2 software runtime: adaptive CPU scheduling and honest backend discovery."""
from __future__ import annotations
import concurrent.futures, importlib.util, os, pathlib, platform, threading, time
from dataclasses import dataclass

def _read(path):
    try:return pathlib.Path(path).read_text().strip()
    except (OSError,ValueError):return ""
def cpu_features():
    flags=set()
    for line in _read("/proc/cpuinfo").splitlines():
        if line.lower().startswith(("flags","features")):flags.update(line.split(":",1)[1].lower().split())
    return sorted(x for x in ("sse4_2","avx2","avx512f","avx_vnni","avx512_vnni","fma","neon","asimd","sve","sve2","amx_tile","amx_int8","amx_bf16") if x in flags)
def cpu_count():
    try:n=len(os.sched_getaffinity(0))
    except (AttributeError,OSError):n=os.cpu_count() or 1
    quota=_read("/sys/fs/cgroup/cpu.max")
    if quota and quota!="max":
        try:q,p=map(int,quota.split()[:2]);n=min(n,max(1,(q+p-1)//p))
        except (ValueError,ZeroDivisionError):pass
    return max(1,n)
def memory_limit():
    for p in ("/sys/fs/cgroup/memory.max","/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        v=_read(p)
        if v and v!="max":
            try:
                n=int(v)
                if 0<n<2**60:return n
            except ValueError:pass
    return 0
def cpu_pressure():
    for line in _read("/proc/pressure/cpu").splitlines():
        if line.startswith("some "):
            try:return float(dict(x.split("=") for x in line.split()[1:])["avg10"])
            except (ValueError,KeyError):pass
    return 0.0
@dataclass(frozen=True)
class RuntimeProfile:
    threads:int
    memory_budget_bytes:int
    simd:tuple[str,...]
    precision:str
    profile:str
    governor:str="adaptive-headroom-throughput"
class AdaptiveGovernor:
    """Lazily creates workers; scales down under CPU pressure and yields to host services."""
    def __init__(self,max_workers=None,headroom=0.10):
        self.available=cpu_count();self.max_workers=max(1,min(int(max_workers or self.available),self.available))
        self.headroom=max(0.0,min(float(headroom),0.75));self._lock=threading.RLock()
        self._executor=None;self._closed=False;self._state="idle";self._active=0;self._running=0
        self._condition=threading.Condition(self._lock)
    @property
    def state(self):
        with self._lock:return self._state
    def snapshot(self):
        pressure=cpu_pressure()
        with self._lock:
            if self._closed:state="closed"
            elif self._active==0:state="idle"
            elif pressure>=20.0:state="system_protection"
            elif self._active<2:state="balanced"
            else:state="throughput_boost"
            self._state=state
            workers=1 if state in ("idle","balanced") else (max(1,int(self.max_workers*.5)) if state=="system_protection" else self.max_workers)
            return {"state":state,"active_tasks":self._active,"worker_budget":workers,"available_cpus":self.available,
                    "cpu_pressure_avg10":pressure,"headroom_target":self.headroom,"busy_waiting":False}
    def submit(self,fn,*args,**kwargs):
        with self._lock:
            if self._closed:raise RuntimeError("VGPU governor is closed")
            if self._executor is None:self._executor=concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers,thread_name_prefix="umn-vgpu")
            self._active+=1;future=self._executor.submit(self._run,fn,args,kwargs)
        def done(_):
            with self._lock:self._active=max(0,self._active-1)
        future.add_done_callback(done);return future
    def _run(self,fn,args,kwargs):
        with self._condition:
            while not self._closed:
                pressure=cpu_pressure()
                budget=max(1,int(self.max_workers*.5)) if pressure>=20.0 else self.max_workers
                if self._running<budget:
                    self._running+=1;break
                self._condition.wait(timeout=0.25)
            if self._closed:raise RuntimeError("VGPU governor is closed")
        try:return fn(*args,**kwargs)
        finally:
            with self._condition:
                self._running=max(0,self._running-1);self._condition.notify_all()
    def close(self,wait=True):
        with self._condition:self._closed=True;ex=self._executor;self._executor=None;self._condition.notify_all()
        if ex:ex.shutdown(wait=wait,cancel_futures=not wait)
def profile_from_environment():
    n=cpu_count()
    try:requested=int(os.environ.get("UMN_VGPU_THREADS","0"))
    except ValueError:requested=0
    threads=max(1,min(requested or n,n));mem=memory_limit()
    try:fraction=float(os.environ.get("UMN_VGPU_MEMORY_FRACTION","0.80"))
    except ValueError:fraction=.80
    fraction=max(.10,min(.90,fraction))
    return RuntimeProfile(threads,int(mem*fraction) if mem else 0,tuple(cpu_features()),
        os.environ.get("UMN_VGPU_PRECISION_POLICY","auto"),os.environ.get("UMN_VGPU_PROFILE","balanced"))
def capabilities():
    has=lambda name:importlib.util.find_spec(name) is not None
    numpy=has("numpy")
    return {"runtime":"umn-vgpu-software-v2","execution_device":"cpu",
      "cpu":{"logical_cpus":cpu_count(),"simd":cpu_features(),"adaptive_governor":True},
      "ai":{"numpy_gemm":numpy,"pytorch_adapter":has("torch"),"onnx_runtime_adapter":has("onnxruntime"),
            "attention_kernel":"numpy-reference" if numpy else "unavailable","quantization":["int8","int4-reference"]},
      "graphics":{"software_rasterizer":"reference","image_processing":has("PIL") or has("cv2"),
                  "vulkan":"not_claimed","opencl":"not_claimed","webgpu":"not_claimed"},
      "compiler":{"jit":"not_implemented","llvm":"not_detected","mlir":"not_detected"},
      "external_gpu_providers":False,"note":"Only detected implementations are reported; no physical GPU is emulated."}
def _numpy():
    try:import numpy as np;return np
    except ImportError as exc:raise RuntimeError("Install numpy to use VGPU tensor kernels") from exc
def quantize_int8(values):
    np=_numpy();a=np.asarray(values,dtype=np.float32);scale=float(max(abs(float(a.max())),abs(float(a.min())),1e-12)/127)
    return np.clip(np.rint(a/scale),-127,127).astype(np.int8),scale
def gemm(a,b,precision="auto"):
    np=_numpy();dtype=np.float16 if precision=="fp16" else np.float32
    return np.matmul(np.asarray(a,dtype=dtype),np.asarray(b,dtype=dtype))
def softmax(x,axis=-1):
    np=_numpy();a=np.asarray(x,dtype=np.float32);z=a-np.max(a,axis=axis,keepdims=True)
    e=np.exp(z);return e/np.maximum(e.sum(axis=axis,keepdims=True),1e-30)
def attention(q,k,v,scale=None):
    np=_numpy();q=np.asarray(q,dtype=np.float32);k=np.asarray(k,dtype=np.float32);v=np.asarray(v,dtype=np.float32)
    factor=float(scale if scale is not None else q.shape[-1]**-.5)
    return np.matmul(softmax(np.matmul(q,np.swapaxes(k,-1,-2))*factor),v)
def benchmark_ai(size=256,repeats=5):
    """Deterministic GEMM microbenchmark; not an LLM tokens/sec claim."""
    np=_numpy();size=max(32,min(int(size),1024));repeats=max(1,min(int(repeats),30))
    rng=np.random.default_rng(20261221);a=rng.standard_normal((size,size),dtype=np.float32);b=rng.standard_normal((size,size),dtype=np.float32)
    gemm(a,b);start=time.perf_counter()
    for _ in range(repeats):c=gemm(a,b)
    elapsed=time.perf_counter()-start;gflops=(2*size**3*repeats)/max(elapsed,1e-12)/1e9
    return {"benchmark":"umn-vgpu-gemm-fp32","device":"CPU software runtime","matrix":f"{size}x{size}",
      "repeats":repeats,"seconds":round(elapsed,6),"gflops":round(gflops,3),
      "max_abs_result":round(float(np.max(np.abs(c))),5),"threads":profile_from_environment().threads,
      "simd":cpu_features(),"llm_tokens_per_second":None,"note":"GEMM microbenchmark only; not a language-model inference benchmark."}
