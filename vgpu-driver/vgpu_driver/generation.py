"""CPU-only generative image/video API backed by stable-diffusion.cpp + GGML."""
from __future__ import annotations
import glob,importlib.util,json,os,pathlib,re,shutil,subprocess,uuid
from . import require_driver
from .profiles import current_model,require_mtx3060
from .backend import cpu_count
require_driver()
_MAX_IMAGE_PIXELS=8_388_608
_MAX_VIDEO_PIXELS=1_000_000
_MOUNTED_MODEL_ROOT=pathlib.Path("/opt/umn-vgpu/models")
def _root():
 configured=os.environ.get("UMN_VGPU_MODELS_DIR")
 if configured:
  return pathlib.Path(configured).expanduser().resolve()
 # NEXORA mounts the runner-owned, checksum-verified model/engine cache here.
 # Fall back to the per-user cache only outside a managed MTX 3060 container.
 if _MOUNTED_MODEL_ROOT.is_dir():
  return _MOUNTED_MODEL_ROOT.resolve()
 return (pathlib.Path.home()/".cache"/"umn-vgpu"/"models").expanduser().resolve()
def _output():
 p=pathlib.Path(os.environ.get("UMN_VGPU_OUTPUT_DIR",pathlib.Path.home()/".umn-vgpu"/"generated")).expanduser().resolve()
 p.mkdir(parents=True,exist_ok=True,mode=0o700)
 try:os.chmod(p,0o700)
 except OSError:pass
 return p
def _binary():
 configured=os.environ.get("UMN_VGPU_SD_CLI")
 # Prefer the runner-owned prebuilt engine and its adjacent shared library;
 # the image binary remains a portable fallback.
 candidates=([configured] if configured else [])+[str(_root()/"engine"/"sd-cli"),shutil.which("sd-cli"),"/usr/local/bin/sd-cli"]
 for candidate in candidates:
  if candidate:
   path=pathlib.Path(candidate).expanduser()
   if path.is_file() and os.access(path,os.X_OK):return str(path.resolve())
 raise RuntimeError("stable-diffusion.cpp CPU engine is missing from the verified MTX 3060 runner cache. Re-run Admin-managed model/engine provisioning; expected /opt/umn-vgpu/models/engine/sd-cli.")
def _models():
 root=_root()
 return {
  "image":pathlib.Path(os.environ.get("UMN_VGPU_IMAGE_MODEL",root/"image/realvisxl-v5.0-lightning-Q4_K.gguf")).expanduser().resolve(),
  "video_diffusion":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_DIFFUSION_MODEL",root/"video/fastwan_ti2v_5b_q6_k.gguf")).expanduser().resolve(),
  "video_text":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_TEXT_ENCODER",root/"video/umt5-xxl-encoder-Q4_K_M.gguf")).expanduser().resolve(),
  "video_vae":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_VAE",root/"video/wan2.2_vae.safetensors")).expanduser().resolve(),
 }
def _memory_limit_gib():
 for name in ("/sys/fs/cgroup/memory.max","/sys/fs/cgroup/memory/memory.limit_in_bytes"):
  try:
   raw=pathlib.Path(name).read_text().strip()
   if raw!="max":
    value=int(raw)
    if 0<value<2**60:return value/(1024**3)
  except (OSError,ValueError):pass
 try:
  for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
   if line.startswith("MemAvailable:"):return int(line.split()[1])/(1024**2)
 except (OSError,ValueError):pass
 return 0.0
def generation_capabilities():
 require_driver()
 model=current_model()=="mtx3060";configured=os.environ.get("UMN_VGPU_SD_CLI")
 candidates=([configured] if configured else [])+[str(_root()/"engine"/"sd-cli"),shutil.which("sd-cli"),"/usr/local/bin/sd-cli"]
 binary=next((str(pathlib.Path(x).expanduser()) for x in candidates if x and pathlib.Path(x).is_file() and os.access(x,os.X_OK)),"/usr/local/bin/sd-cli")
 installed=pathlib.Path(binary).is_file() and os.access(binary,os.X_OK)
 if pathlib.Path(binary).resolve().parent == (_root()/"engine").resolve():
  if installed:
  try:
   probe=subprocess.run([binary,"-h"],env=_environment(),capture_output=True,text=True,timeout=12)
   installed=probe.returncode==0
  except (OSError,subprocess.SubprocessError):
   installed=False
 files=_models();video_keys=("video_diffusion","video_text","video_vae")
 video_files=all(files[k].is_file() for k in video_keys)
 template_dir=pathlib.Path(__file__).with_name("dgl_templates")
 video_templates=all((template_dir/name).is_file() for name in (
  "wan2-2-ti2v-5b-fastwan-txt2video.dgl","wan2-2-ti2v-5b-fastwan-img2video.dgl"))
 min_video=float(os.environ.get("UMN_VGPU_VIDEO_MIN_MEMORY_GIB","16"))
 memory=_memory_limit_gib()
 return {"enabled":model,"execution_device":"CPU","physical_gpu":False,"runtime":"stable-diffusion.cpp / GGML native CPU",
  "runtime_installed":installed,"cpu_memory_limit_gib":round(memory,2),
  "image":{"available":model and installed and files["image"].is_file(),"model":str(files["image"])},
  "video":{"available":model and installed and video_files and video_templates and memory>=min_video,"model":str(files["video_diffusion"]),
           "model_files_present":video_files,"templates_present":video_templates,"minimum_memory_gib":min_video,"memory_sufficient":memory>=min_video},
  "engine_binary":binary,"engine_loader_verified":bool(installed),"model_root":str(_root()),"note":"Prebuilt CPU runtime; RealVisXL Lightning Q4 image model and FastWan 2.2 TI2V 5B Q6 three-step video model. No physical GPU backend is used."}
def _prompt(value):
 if not isinstance(value,str) or not value.strip() or len(value)>8000:raise ValueError("prompt must contain 1–8000 characters")
 return value.strip()
def _environment():
 env=os.environ.copy()
 engine_dir=_root()/"engine"
 if engine_dir.is_dir():
  current_library_path=env.get("LD_LIBRARY_PATH","")
  engine_library_dirs=[str(engine_dir),str(engine_dir/"lib")]
  env["LD_LIBRARY_PATH"]=os.pathsep.join(engine_library_dirs+([current_library_path] if current_library_path else []))
 for key in ("CUDA_VISIBLE_DEVICES","HIP_VISIBLE_DEVICES","ROCR_VISIBLE_DEVICES","GGML_VK_VISIBLE_DEVICES"):env[key]=""
 from .runtime import _thread_budget
 threads=max(1,min(int(_thread_budget()),int(cpu_count())))
 env["OMP_NUM_THREADS"]=str(threads);env["OPENBLAS_NUM_THREADS"]=str(threads);env["OMP_PROC_BIND"]="close";env["OMP_PLACES"]="cores"
 env["OMP_DYNAMIC"]="FALSE";env["OMP_MAX_ACTIVE_LEVELS"]="1"
 try:
  import imageio_ffmpeg
  env["SD_FFMPEG_PATH"]=imageio_ffmpeg.get_ffmpeg_exe()
 except ImportError:pass
 return env
def _run(args,output,*,timeout=None):
 result=subprocess.run([_binary(),*map(str,args)],cwd=str(_root()),env=_environment(),capture_output=True,text=True,
  timeout=timeout or int(os.environ.get("UMN_VGPU_GENERATION_TIMEOUT_SECONDS","7200")))
 if result.returncode:
  detail=(result.stderr or result.stdout or "no diagnostic output")[-5000:]
  raise RuntimeError(f"stable-diffusion.cpp CPU generation failed (exit {result.returncode}): {detail}")
 target=pathlib.Path(output)
 if not target.is_file():raise RuntimeError("stable-diffusion.cpp returned success but did not create the requested output.")
 return str(target.resolve())
def _dgl_value(value):
 return json.dumps(value,ensure_ascii=False) if isinstance(value,str) else str(value)
def _render_dgl(template_name,values):
 template=pathlib.Path(__file__).with_name("dgl_templates")/template_name
 if not template.is_file():raise RuntimeError(f"Bundled DGL template is missing: {template_name}")
 source=template.read_text()
 for key,value in values.items():
  pattern=re.compile(rf"(^\s*{re.escape(key)}\s*=\s*).*$",re.MULTILINE)
  source,count=pattern.subn(lambda m:m.group(1)+_dgl_value(value),source,count=1)
  if count!=1:raise RuntimeError(f"Could not configure DGL template variable: {key}")
 return source
def _run_video_template(template_name,values,output_pattern):
 script=_output()/f"umn-vgpu-{uuid.uuid4().hex}.dgl"
 try:
  script.write_text(_render_dgl(template_name,values))
  result=subprocess.run([_binary(),"-M","dgl","--script",str(script)],cwd=str(_root()),env=_environment(),capture_output=True,text=True,
   timeout=int(os.environ.get("UMN_VGPU_VIDEO_TIMEOUT_SECONDS","14400")))
  if result.returncode:
   detail=(result.stderr or result.stdout or "no diagnostic output")[-5000:]
   raise RuntimeError(f"FastWan CPU video generation failed (exit {result.returncode}): {detail}")
  pattern=str(output_pattern).replace("%05d","*")
  matches=sorted(glob.glob(pattern))
  if not matches and pathlib.Path(output_pattern).is_file():matches=[str(output_pattern)]
  if not matches:
   detail=(result.stdout or result.stderr or "no output file reported")[-2500:]
   raise RuntimeError(f"FastWan completed without a matching video file: {detail}")
  return str(pathlib.Path(matches[-1]).resolve())
 finally:
  try:script.unlink(missing_ok=True)
  except OSError:pass
def _require_video_memory():
 minimum=float(os.environ.get("UMN_VGPU_VIDEO_MIN_MEMORY_GIB","16"));actual=_memory_limit_gib()
 if actual<minimum:raise RuntimeError(f"FastWan CPU video generation requires at least {minimum:.0f} GiB available to the NEXORA container; detected limit/available memory is {actual:.1f} GiB.")
def umn_image_generate(prompt,*,width=1024,height=1024,steps=6,guidance_scale=1.5,seed=42):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 width,height,steps=map(int,(width,height,steps))
 if min(width,height)<256 or max(width,height)>4096 or width*height>_MAX_IMAGE_PIXELS:raise ValueError("image dimensions must be >=256, <=4096 and <=8.39 megapixels")
 if not 1<=steps<=30:raise ValueError("steps must be between 1 and 30")
 if not 0<=float(guidance_scale)<=20:raise ValueError("guidance_scale must be between 0 and 20")
 model=_models()["image"]
 if not model.is_file():raise RuntimeError(f"RealVisXL Lightning model is missing: {model}. The Admin-managed MTX 3060 model cache must be provisioned on this runner before generation can start.")
 out=_output()/f"umn-image-{uuid.uuid4().hex}.png"
 return _run(["-M","img_gen","-m",model,"-p",prompt,"-W",width,"-H",height,"--steps",steps,
  "--cfg-scale",guidance_scale,"--sampling-method","euler","--seed",seed,"-o",out],out)
def umn_image_upscale(image_path,*,scale=2):
 """High-quality Lanczos resize; this is deterministic resampling, not AI super-resolution."""
 require_driver();require_mtx3060()
 if int(scale) not in (2,3,4):raise ValueError("scale must be 2, 3 or 4")
 try:from PIL import Image
 except ImportError as e:raise RuntimeError("Install Pillow for image resizing.") from e
 source=pathlib.Path(image_path).expanduser().resolve()
 if not source.is_file():raise FileNotFoundError(source)
 out=_output()/f"umn-image-upscale-{uuid.uuid4().hex}.png"
 with Image.open(source) as im:
  w,h=im.size
  if w*h*int(scale)**2>_MAX_IMAGE_PIXELS:raise ValueError("upscaled image exceeds 8.39 megapixel safety limit")
  im.resize((w*int(scale),h*int(scale)),Image.Resampling.LANCZOS).save(out,"PNG")
 return str(out)
def _video_model_values(prompt,width,height,frames,fps,seed,output_pattern,first_frame=None):
 m=_models()
 missing=[str(m[k]) for k in ("video_diffusion","video_text","video_vae") if not m[k].is_file()]
 if missing:raise RuntimeError("FastWan model files are missing: "+", ".join(missing)+". The Admin-managed MTX 3060 model cache must be provisioned on this runner before generation can start.")
 values={"model_path":str(m["video_diffusion"]),"text_path":str(m["video_text"]),"vae_path":str(m["video_vae"]),
  "output_path":str(output_pattern),"prompt":prompt,"seed":int(seed),"rng_type":"cpu",
  "width":int(width),"height":int(height),"frames":int(frames),"fps":int(fps)}
 if first_frame is not None:values["first_frame_path"]=str(first_frame)
 return values
def _validate_video(width,height,frames,fps):
 width,height,frames,fps=map(int,(width,height,frames,fps))
 if min(width,height)<256 or max(width,height)>1280 or width*height>_MAX_VIDEO_PIXELS:raise ValueError("video dimensions must be >=256, <=1280 and <=1 megapixel")
 if width%16 or height%16:raise ValueError("FastWan width and height must be multiples of 16")
 if frames<17 or frames>81 or (frames-1)%4:raise ValueError("FastWan frames must be 17–81 and satisfy (frames - 1) % 4 == 0")
 if not 8<=fps<=30:raise ValueError("fps must be 8–30")
 return width,height,frames,fps
def umn_video_generate(prompt,*,width=832,height=480,frames=81,fps=16,seed=1024):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 width,height,frames,fps=_validate_video(width,height,frames,fps);_require_video_memory()
 out=_output()/f"umn-video-{uuid.uuid4().hex}_%05d.avi"
 values=_video_model_values(prompt,width,height,frames,fps,seed,out)
 return _run_video_template("wan2-2-ti2v-5b-fastwan-txt2video.dgl",values,out)
def umn_video_from_image(image_path,prompt,*,width=832,height=480,frames=81,fps=16,seed=1024):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 source=pathlib.Path(image_path).expanduser().resolve()
 if not source.is_file():raise FileNotFoundError(source)
 width,height,frames,fps=_validate_video(width,height,frames,fps);_require_video_memory()
 out=_output()/f"umn-image-video-{uuid.uuid4().hex}_%05d.avi"
 values=_video_model_values(prompt,width,height,frames,fps,seed,out,source)
 return _run_video_template("wan2-2-ti2v-5b-fastwan-img2video.dgl",values,out)
def _media():
 try:import numpy as np;from PIL import Image;return np,Image
 except ImportError as e:raise RuntimeError("Install vgpu-driver[generative] (NumPy and Pillow).") from e
def umn_video_extend(video_path,prompt,*,width=832,height=480,frames=81,fps=16,seed=1024):
 require_driver();require_mtx3060()
 try:import imageio.v3 as iio
 except ImportError as e:raise RuntimeError("Install imageio-ffmpeg to extend video.") from e
 np,Image=_media();source=pathlib.Path(video_path).expanduser().resolve()
 if not source.is_file():raise FileNotFoundError(source)
 original=iio.imread(source,index=None)
 if original.ndim!=4 or len(original)<1:raise ValueError("input must be a readable video")
 anchor=_output()/f"umn-video-anchor-{uuid.uuid4().hex}.png"
 try:
  Image.fromarray(np.asarray(original[-1],dtype=np.uint8)).save(anchor)
  segment=iio.imread(umn_video_from_image(anchor,prompt,width=width,height=height,frames=frames,fps=fps,seed=seed),index=None)
  out=_output()/f"umn-video-extended-{uuid.uuid4().hex}.mp4"
  iio.imwrite(out,np.concatenate((original,segment[1:]),axis=0),fps=int(fps),codec="libx264",pixelformat="yuv420p")
  return str(out)
 finally:
  try:anchor.unlink(missing_ok=True)
  except OSError:pass
def umn_video_upscale(video_path,*,scale=2,fps=16):
 """CPU Lanczos frame resize; audio is not preserved."""
 require_driver();require_mtx3060()
 if int(scale) not in (2,3,4):raise ValueError("scale must be 2, 3 or 4")
 try:import imageio.v3 as iio
 except ImportError as e:raise RuntimeError("Install imageio-ffmpeg to process video.") from e
 np,Image=_media();source=pathlib.Path(video_path).expanduser().resolve()
 if not source.is_file():raise FileNotFoundError(source)
 frames=iio.imread(source,index=None)
 if frames.ndim!=4:raise ValueError("input must be a readable video")
 h,w=frames.shape[1:3]
 if h*w*int(scale)**2>_MAX_VIDEO_PIXELS:raise ValueError("upscaled video exceeds 1 megapixel per frame")
 resized=np.stack([np.asarray(Image.fromarray(f).resize((w*int(scale),h*int(scale)),Image.Resampling.LANCZOS),dtype=np.uint8) for f in frames])
 out=_output()/f"umn-video-upscale-{uuid.uuid4().hex}.mp4"
 iio.imwrite(out,resized,fps=int(fps),codec="libx264",pixelformat="yuv420p")
 return str(out)
