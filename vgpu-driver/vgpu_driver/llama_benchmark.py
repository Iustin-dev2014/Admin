"""Real llama.cpp CPU inference benchmark managed by the UMN VGPU runtime."""
from __future__ import annotations
import os,pathlib,re,shutil,subprocess,time,urllib.request,hashlib,tempfile,sys,fcntl
from .runtime import configure,cpu_count,capabilities
LLAMA_REPO="https://github.com/ggml-org/llama.cpp.git"
MODEL_URL=("https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/"
 "qwen2.5-1.5b-instruct-q4_k_m.gguf")
MODEL_NAME="Qwen2.5-1.5B-Instruct Q4_K_M"
MODEL_SHA256="6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e"
DEFAULT_PROMPT="Explain briefly how a software virtual compute device schedules CPU tensor operations safely and accurately."
def _run(command,cwd=None,timeout=3600):
 try:
  return subprocess.run(command,cwd=str(cwd) if cwd else None,check=True,text=True,
   stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout,
   env={**os.environ,"CMAKE_BUILD_PARALLEL_LEVEL":str(max(1,min(cpu_count(),4)))})
 except subprocess.CalledProcessError as exc:
  details=exc.stdout or exc.output or ""
  if details:print("[UMN VGPU] Command failed; captured build output follows:\\n"+details[-24000:],file=sys.stderr,flush=True)
  raise
def _sha256(path):
 digest=hashlib.sha256()
 with path.open("rb") as stream:
  for block in iter(lambda:stream.read(8*1024*1024),b""):digest.update(block)
 return digest.hexdigest()
def _run_inference(command,timeout=900):
 print("[UMN VGPU] Running real Qwen inference on the VGPU-managed CPU backend...",file=sys.stderr,flush=True)
 started=time.perf_counter();peak_kib=0
 with tempfile.TemporaryFile(mode="w+t",encoding="utf-8") as output:
  process=subprocess.Popen(command,stdout=output,stderr=subprocess.STDOUT,text=True)
  deadline=time.monotonic()+timeout
  while process.poll() is None:
   try:
    for line in pathlib.Path(f"/proc/{process.pid}/status").read_text().splitlines():
     if line.startswith("VmHWM:"):
      peak_kib=max(peak_kib,int(line.split()[1]));break
   except (OSError,ValueError,IndexError):pass
   if time.monotonic()>=deadline:
    process.kill();process.wait()
    raise subprocess.TimeoutExpired(command,timeout)
   time.sleep(.1)
  output.seek(0);stdout=output.read()
  if process.returncode:
   raise subprocess.CalledProcessError(process.returncode,command,output=stdout)
 return stdout,time.perf_counter()-started,round(peak_kib/1024,1) if peak_kib else None
def _download(url,destination):
 destination.parent.mkdir(parents=True,exist_ok=True)
 if destination.is_file() and destination.stat().st_size>100_000_000:
  digest=_sha256(destination)
  if digest==MODEL_SHA256:return
  destination.unlink()
 temporary=destination.with_suffix(destination.suffix+".partial")
 request=urllib.request.Request(url,headers={"User-Agent":"UMN-VGPU-Benchmark/2"})
 try:
  with urllib.request.urlopen(request,timeout=60) as response,temporary.open("wb") as out:
   total=int(response.headers.get("Content-Length","0") or 0);written=0
   while True:
    block=response.read(8*1024*1024)
    if not block:break
    out.write(block);written+=len(block)
    if total and written>total+1024*1024:raise RuntimeError("Model download exceeded advertised content length.")
  if temporary.stat().st_size<100_000_000:raise RuntimeError("Downloaded GGUF file is unexpectedly small.")
  digest=_sha256(temporary)
  if digest!=MODEL_SHA256:raise RuntimeError("Downloaded Qwen GGUF SHA-256 does not match the pinned official model file.")
  temporary.replace(destination)
 except Exception:
  temporary.unlink(missing_ok=True);raise
def _prepare(cache):
 source=cache/"llama.cpp";model=cache/"models"/"qwen2.5-1.5b-instruct-q4_k_m.gguf"
 build=source/"build";binary=None;started=time.perf_counter()
 if not source.is_dir():
  missing=[x for x in ("git","cmake","c++") if not shutil.which(x)]
  if missing:raise RuntimeError("Missing benchmark build tools: "+", ".join(missing)+". Install them and retry.")
  source.parent.mkdir(parents=True,exist_ok=True)
  print("[UMN VGPU] Downloading llama.cpp source...",file=sys.stderr,flush=True)
  _run(["git","clone","--depth","1",LLAMA_REPO,str(source)],timeout=900)
 if (build/"bin"/"llama").is_file():binary=build/"bin"/"llama"
 elif (build/"bin"/"llama-cli").is_file():binary=build/"bin"/"llama-cli"
 if binary is None:
  print("[UMN VGPU] Building the llama.cpp CPU backend; first run can take several minutes...",file=sys.stderr,flush=True)
  missing=[x for x in ("git","cmake","c++") if not shutil.which(x)]
  if missing:raise RuntimeError("Missing benchmark build tools: "+", ".join(missing)+". Install them and retry.")
  _run(["cmake","-S",str(source),"-B",str(build),"-DGGML_NATIVE=ON","-DGGML_OPENMP=ON",
   "-DGGML_BLAS=ON","-DGGML_BLAS_VENDOR=OpenBLAS","-DGGML_CUDA=OFF","-DGGML_VULKAN=OFF","-DGGML_OPENCL=OFF","-DLLAMA_CURL=OFF","-DLLAMA_BUILD_TESTS=OFF",
   "-DLLAMA_BUILD_EXAMPLES=ON","-DLLAMA_BUILD_SERVER=ON"],timeout=900)
  target_help=_run(["cmake","--build",str(build),"--target","help"],timeout=60).stdout or ""
  if re.search(r"\\bllama-app\\b",target_help):target="llama-app"
  elif re.search(r"\\bllama-cli\\b",target_help):target="llama-cli"
  else:raise RuntimeError("The checked-out llama.cpp source exposes neither llama-app nor llama-cli build target.")
  _run(["cmake","--build",str(build),"-j",str(max(1,min(cpu_count(),4))),"--target",target],timeout=2400)
  if (build/"bin"/"llama").is_file():binary=build/"bin"/"llama"
  elif (build/"bin"/"llama-cli").is_file():binary=build/"bin"/"llama-cli"
  if binary is None:raise RuntimeError("llama.cpp build produced neither build/bin/llama nor build/bin/llama-cli.")
 commit=_run(["git","rev-parse","HEAD"],cwd=source,timeout=30).stdout.strip()
 build_seconds=time.perf_counter()-started;download_started=time.perf_counter()
 if model.is_file() and model.stat().st_size>100_000_000:
  print("[UMN VGPU] Verifying cached Qwen GGUF model...",file=sys.stderr,flush=True)
 else:
  print("[UMN VGPU] Downloading official Qwen2.5-1.5B Q4_K_M model (about 1.12 GB)...",file=sys.stderr,flush=True)
 _download(MODEL_URL,model);download_seconds=time.perf_counter()-download_started
 return binary,model,build_seconds,download_seconds,commit
def benchmark_llama(tokens=64,prompt=DEFAULT_PROMPT,cache_dir=None):
 tokens=max(16,min(int(tokens),256));runtime=configure()
 root=pathlib.Path(cache_dir or os.environ.get("UMN_VGPU_CACHE_DIR",str(pathlib.Path("/workspace/.cache/umn-vgpu") if pathlib.Path("/workspace").is_dir() else pathlib.Path.home()/".cache"/"umn-vgpu"))).expanduser()
 root.mkdir(parents=True,exist_ok=True)
 with (root/".benchmark-ai.prepare.lock").open("a",encoding="utf-8") as lock:
  fcntl.flock(lock.fileno(),fcntl.LOCK_EX)
  binary,model,build_seconds,download_seconds,llama_commit=_prepare(root)
  fcntl.flock(lock.fileno(),fcntl.LOCK_UN)
 threads=max(1,min(int(runtime["effective_threads"]),cpu_count()))
 command=[str(binary)]+(["cli"] if binary.name=="llama" else [])+["-m",str(model),"-p",prompt,"-n",str(tokens),"-t",str(threads),
  "-ngl","0","-c","1024","--temp","0","--simple-io","--no-display-prompt"]
 output,elapsed,peak_rss_mib=_run_inference(command,timeout=900)
 eval_match=re.search(r"eval time\s*=\s*([0-9.]+)\s*ms\s*/\s*(\d+)\s*runs?\s*\(\s*([0-9.]+)\s*ms per token,\s*([0-9.]+)\s*tokens per second",output,re.I)
 load_match=re.search(r"load time\s*=\s*([0-9.]+)\s*ms",output,re.I)
 return {"benchmark":"umn-vgpu-llama.cpp-real-inference","device":"Iustin's Corporation vGPU MTX 2080",
  "device_type":"software-virtual-device","execution_backend":"llama.cpp CPU (VGPU-managed CPU budget)",
  "physical_gpu":False,"model":MODEL_NAME,"model_file":model.name,"model_bytes":model.stat().st_size,"llama_cpp_commit":llama_commit,
  "requested_generation_tokens":tokens,"measured_generation_tokens":int(eval_match.group(2)) if eval_match else None,
  "generation_tokens_per_second":float(eval_match.group(4)) if eval_match else None,
  "generation_ms_per_token":float(eval_match.group(3)) if eval_match else None,
  "model_load_ms":float(load_match.group(1)) if load_match else None,"wall_seconds":round(elapsed,3),
  "llama_cpp_build_seconds":round(build_seconds,3),"model_download_seconds":round(download_seconds,3),
  "peak_process_rss_mib":peak_rss_mib,"threads":threads,"runtime":runtime,
  "api_support":capabilities()["device"]["api_support"],
  "raw_performance_lines":[x.strip() for x in output.splitlines() if "load time" in x.lower() or "eval time" in x.lower()],
  "success":bool(eval_match and int(eval_match.group(2))>0),
  "note":"Real GGUF inference with llama.cpp CPU backend. UMN VGPU applies its CPU thread budget; not CUDA, Vulkan, OpenCL or physical-GPU acceleration."}
