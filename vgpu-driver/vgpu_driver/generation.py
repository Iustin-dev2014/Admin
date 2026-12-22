"""CPU-only generative image/video API backed by stable-diffusion.cpp."""
from __future__ import annotations
import importlib.util,os,pathlib,shutil,subprocess,uuid
from . import require_driver
from .profiles import current_model,require_mtx3060
require_driver()
_MAX_IMAGE_PIXELS=8_388_608
_MAX_VIDEO_PIXELS=1_048_576
_MAX_VIDEO_FRAMES=121
def _root():
 return pathlib.Path(os.environ.get("UMN_VGPU_MODELS_DIR",pathlib.Path.home()/".cache"/"umn-vgpu"/"models")).expanduser().resolve()
def _output():
 p=pathlib.Path(os.environ.get("UMN_VGPU_OUTPUT_DIR",pathlib.Path.home()/".umn-vgpu"/"generated")).expanduser().resolve()
 p.mkdir(parents=True,exist_ok=True,mode=0o700)
 try: os.chmod(p,0o700)
 except OSError: pass
 return p
def _binary():
 configured=os.environ.get("UMN_VGPU_SD_CLI")
 path=pathlib.Path(configured).expanduser() if configured else pathlib.Path(shutil.which("sd-cli") or "/usr/local/bin/sd-cli")
 if not path.is_file() or not os.access(path,os.X_OK):
  raise RuntimeError("stable-diffusion.cpp CPU engine is not installed. Rebuild the NEXORA image with the UMN vGPU CPU engine layer.")
 return str(path.resolve())
def _models():
 root=_root()
 return {
  "image":pathlib.Path(os.environ.get("UMN_VGPU_IMAGE_MODEL",root/"image/sdxl-turbo.safetensors")).expanduser().resolve(),
  "video_diffusion":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_DIFFUSION_MODEL",root/"video/ltx-2.3-22b-dev-UD-Q4_K_M.gguf")).expanduser().resolve(),
  "video_llm":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_LLM",root/"video/gemma-3-12b-it-qat-UD-Q4_K_XL.gguf")).expanduser().resolve(),
  "video_connectors":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_CONNECTORS",root/"video/ltx-2.3-22b-dev_embeddings_connectors.safetensors")).expanduser().resolve(),
  "video_vae":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_VAE",root/"video/ltx-2.3-22b-dev_video_vae.safetensors")).expanduser().resolve(),
  "video_audio_vae":pathlib.Path(os.environ.get("UMN_VGPU_VIDEO_AUDIO_VAE",root/"video/ltx-2.3-22b-dev_audio_vae.safetensors")).expanduser().resolve(),
 }
def _memory_limit_gib():
 for name in ("/sys/fs/cgroup/memory.max","/sys/fs/cgroup/memory/memory.limit_in_bytes"):
  try:
   raw=pathlib.Path(name).read_text().strip()
   if raw!="max":
    value=int(raw)
    if value>0 and value<2**60:return value/(1024**3)
  except (OSError,ValueError): pass
 try:
  for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
   if line.startswith("MemAvailable:"):return int(line.split()[1])/(1024**2)
 except (OSError,ValueError): pass
 return 0.0
def generation_capabilities():
 require_driver()
 model=current_model()=="mtx3060"; binary=shutil.which("sd-cli") or os.environ.get("UMN_VGPU_SD_CLI","/usr/local/bin/sd-cli")
 installed=pathlib.Path(binary).is_file() and os.access(binary,os.X_OK)
 files=_models(); image_ok=files["image"].is_file()
 video_keys=("video_diffusion","video_llm","video_connectors","video_vae","video_audio_vae")
 video_files=all(files[k].is_file() for k in video_keys)
 min_video=float(os.environ.get("UMN_VGPU_VIDEO_MIN_MEMORY_GIB","24"))
 memory=_memory_limit_gib()
 return {"enabled":model,"execution_device":"CPU","physical_gpu":False,"runtime":"stable-diffusion.cpp / GGML CPU",
  "runtime_installed":installed,"cpu_memory_limit_gib":round(memory,2),
  "image":{"available":model and installed and image_ok,"model":str(files["image"])},
  "video":{"available":model and installed and video_files and memory>=min_video,"model":str(files["video_diffusion"]),
           "model_files_present":video_files,"minimum_memory_gib":min_video,"memory_sufficient":memory>=min_video},
  "model_root":str(_root()),"note":"CPU-only build with native CPU dispatch; image/video model weights are provisioned separately. No physical GPU backend is compiled."}
def _prompt(value):
 if not isinstance(value,str) or not value.strip() or len(value)>8000:raise ValueError("prompt must contain 1–8000 characters")
 return value.strip()
def _environment():
 env=os.environ.copy()
 env["CUDA_VISIBLE_DEVICES"]="";env["HIP_VISIBLE_DEVICES"]="";env["ROCR_VISIBLE_DEVICES"]="";env["GGML_VK_VISIBLE_DEVICES"]=""
 threads=max(1,int(env.get("UMN_VGPU_THREADS",os.cpu_count() or 1)))
 env["OMP_NUM_THREADS"]=str(threads);env["OPENBLAS_NUM_THREADS"]=str(threads);env["OMP_PROC_BIND"]="close";env["OMP_PLACES"]="cores"
 try:
  import imageio_ffmpeg
  env["SD_FFMPEG_PATH"]=imageio_ffmpeg.get_ffmpeg_exe()
 except ImportError:pass
 return env
def _run(args,output,*,timeout=None):
 cmd=[_binary(),*map(str,args)]
 result=subprocess.run(cmd,cwd=str(_root()),env=_environment(),capture_output=True,text=True,
  timeout=timeout or int(os.environ.get("UMN_VGPU_GENERATION_TIMEOUT_SECONDS","7200")))
 if result.returncode:
  detail=(result.stderr or result.stdout or "no diagnostic output")[-5000:]
  raise RuntimeError(f"stable-diffusion.cpp CPU generation failed (exit {result.returncode}): {detail}")
 if not pathlib.Path(output).is_file():
  raise RuntimeError("stable-diffusion.cpp returned success but did not create the requested output file.")
 return str(pathlib.Path(output).resolve())
def _require_video_memory():
 minimum=float(os.environ.get("UMN_VGPU_VIDEO_MIN_MEMORY_GIB","24")); actual=_memory_limit_gib()
 if actual<minimum:raise RuntimeError(f"LTX-2.3 CPU video generation requires at least {minimum:.0f} GiB available to the NEXORA container; detected limit/available memory is {actual:.1f} GiB. Use a larger runner or a smaller quantized video model.")
def umn_image_generate(prompt,*,width=1024,height=1024,steps=4,guidance_scale=0.0,seed=42):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 width,height,steps=map(int,(width,height,steps))
 if min(width,height)<256 or max(width,height)>4096 or width*height>_MAX_IMAGE_PIXELS:raise ValueError("image dimensions must be >=256, <=4096 and <=8.39 megapixels")
 if not 1<=steps<=100:raise ValueError("steps must be between 1 and 100")
 if not 0<=float(guidance_scale)<=20:raise ValueError("guidance_scale must be between 0 and 20")
 model=_models()["image"]
 if not model.is_file():raise RuntimeError(f"Image model is missing: {model}. Run scripts/prepare-vgpu-generative-models.sh and configure UMN_VGPU_IMAGE_MODEL.")
 out=_output()/f"umn-image-{uuid.uuid4().hex}.png"
 args=["-m",model,"-p",prompt,"-W",width,"-H",height,"--steps",steps,"--cfg-scale",guidance_scale,
       "--sampling-method","euler_a","--scheduler","discrete","--seed",seed,"--attn-type","auto","-o",out]
 if width>1024 or height>1024:args.append("--vae-tiling")
 return _run(args,out)
def umn_image_edit(image_path,prompt,*,strength=.55):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 strength=float(strength)
 if not .05<=strength<=.95:raise ValueError("strength must be between 0.05 and 0.95")
 model=_models()["image"];source=pathlib.Path(image_path).expanduser().resolve()
 if not model.is_file():raise RuntimeError(f"Image model is missing: {model}")
 if not source.is_file():raise FileNotFoundError(source)
 out=_output()/f"umn-image-edit-{uuid.uuid4().hex}.png"
 return _run(["-m",model,"-i",source,"-p",prompt,"--strength",strength,"-o",out],out)
def umn_image_refine(image_path,prompt="Photorealistic, preserve composition and identity, restore fine details.",*,strength=.25):
 return umn_image_edit(image_path,prompt,strength=strength)
def umn_image_upscale(image_path,*,scale=2):
 """High-quality Lanczos resize; not a learned super-resolution model."""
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
def _video_args(prompt,width,height,frames,fps,seed,cfg_scale,output,image=None):
 m=_models()
 required=("video_diffusion","video_llm","video_connectors","video_vae","video_audio_vae")
 missing=[str(m[k]) for k in required if not m[k].is_file()]
 if missing:raise RuntimeError("LTX-2.3 model files are missing: "+", ".join(missing))
 args=["-M","vid_gen","--diffusion-model",m["video_diffusion"],"--vae",m["video_vae"],
  "--audio-vae",m["video_audio_vae"],"--llm",m["video_llm"],"--embeddings-connectors",m["video_connectors"],
  "-p",prompt,"-n","worst quality, low quality, blurry, distorted, artifacts","--cfg-scale",cfg_scale,
  "--sampling-method","euler","--seed",seed,"-W",width,"-H",height,"--video-frames",frames,"--fps",fps,
  "--offload-to-cpu","-v","-o",output]
 if image is not None:args.extend(["-i",image])
 return args
def umn_video_generate(prompt,*,width=512,height=512,frames=33,fps=24,seed=42,guidance_scale=6.0):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 width,height,frames,fps=map(int,(width,height,frames,fps))
 if min(width,height)<256 or max(width,height)>1280 or width*height>_MAX_VIDEO_PIXELS:raise ValueError("video dimensions must be >=256, <=1280 and <=1 megapixel")
 if frames<9 or frames>_MAX_VIDEO_FRAMES or (frames-1)%8:raise ValueError("LTX frames must be 9–121 and satisfy (frames - 1) % 8 == 0")
 if not 8<=fps<=60:raise ValueError("fps must be 8–60")
 _require_video_memory()
 out=_output()/f"umn-video-{uuid.uuid4().hex}.webm"
 args=_video_args(prompt,width,height,frames,fps,seed,guidance_scale,out)
 return _run(args,out)
def umn_video_from_image(image_path,prompt,*,width=512,height=512,frames=33,fps=24,seed=42,guidance_scale=6.0):
 require_driver();require_mtx3060();prompt=_prompt(prompt)
 source=pathlib.Path(image_path).expanduser().resolve()
 if not source.is_file():raise FileNotFoundError(source)
 width,height,frames,fps=map(int,(width,height,frames,fps))
 if frames<9 or frames>_MAX_VIDEO_FRAMES or (frames-1)%8:raise ValueError("LTX frames must be 9–121 and satisfy (frames - 1) % 8 == 0")
 _require_video_memory()
 out=_output()/f"umn-image-video-{uuid.uuid4().hex}.webm"
 return _run(_video_args(prompt,width,height,frames,fps,seed,guidance_scale,out,source),out)
def umn_video_extend(video_path,prompt,*,fps=24,frames=33):
 require_driver();require_mtx3060()
 try:import imageio.v3 as iio
 except ImportError as e:raise RuntimeError("Install imageio-ffmpeg to extend video.") from e
 np,Image=_media()
 source=pathlib.Path(video_path).expanduser().resolve()
 if not source.is_file():raise FileNotFoundError(source)
 original=iio.imread(source,index=None)
 if original.ndim!=4 or len(original)<1:raise ValueError("input must be a readable video")
 anchor=_output()/f"umn-video-anchor-{uuid.uuid4().hex}.png"
 try:
  Image.fromarray(np.asarray(original[-1],dtype=np.uint8)).save(anchor)
  segment=iio.imread(umn_video_from_image(anchor,prompt,width=original.shape[2],height=original.shape[1],frames=frames,fps=fps),index=None)
  out=_output()/f"umn-video-extended-{uuid.uuid4().hex}.mp4"
  iio.imwrite(out,np.concatenate((original,segment[1:]),axis=0),fps=int(fps),codec="libx264",pixelformat="yuv420p")
  return str(out)
 finally:
  try:anchor.unlink(missing_ok=True)
  except OSError:pass
def _media():
 try:import numpy as np;from PIL import Image;return np,Image
 except ImportError as e:raise RuntimeError("Install vgpu-driver[generative] (NumPy and Pillow).") from e
def umn_video_upscale(video_path,*,scale=2,fps=24):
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
