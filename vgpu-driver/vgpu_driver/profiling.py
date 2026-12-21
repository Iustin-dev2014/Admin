"""Profiling and resource inspection helpers for UMN VGPU workloads."""
from __future__ import annotations
import os,time,tracemalloc
from . import require_driver
require_driver()

def memory_bytes(value):
    """Estimate ndarray-like resident payload bytes without copying it."""
    size=getattr(value,"nbytes",None)
    if size is not None:return int(size)
    if isinstance(value,(bytes,bytearray,memoryview)):return len(value)
    if isinstance(value,(list,tuple)):return sum(memory_bytes(x) for x in value)
    return 0

def profile(fn,*args,repeats=5,warmup=1,**kwargs):
    """Run a callable repeatedly and report stable wall-clock timing."""
    repeats=max(1,min(int(repeats),1000));warmup=max(0,min(int(warmup),100))
    for _ in range(warmup):fn(*args,**kwargs)
    timings=[]
    for _ in range(repeats):
        start=time.perf_counter();fn(*args,**kwargs);timings.append(time.perf_counter()-start)
    ordered=sorted(timings)
    return {"runs":repeats,"seconds_min":ordered[0],"seconds_median":ordered[len(ordered)//2],
            "seconds_mean":sum(timings)/len(timings),"seconds_max":ordered[-1],
            "cpu_count":len(os.sched_getaffinity(0)) if hasattr(os,"sched_getaffinity") else os.cpu_count() or 1,
            "backend":"cpu-software"}

def trace_memory(fn,*args,**kwargs):
    """Measure Python-tracked peak allocations while executing a callable."""
    tracemalloc.start()
    try:
        result=fn(*args,**kwargs);current,peak=tracemalloc.get_traced_memory()
        return result,{"current_bytes":current,"peak_bytes":peak}
    finally:tracemalloc.stop()
