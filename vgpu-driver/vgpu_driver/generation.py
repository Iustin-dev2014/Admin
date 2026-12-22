"""Real CPU-only image/video generation through OpenVINO GenAI on MTX 3060."""
from __future__ import annotations
import importlib.util,os,pathlib,threading,uuid
from functools import lru_cache
from . import require_driver
from .profiles import current_model,require_mtx3060
require_driver()
_LOCK=threading.RLock()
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
def _model(kind):
 env,rel={"image":("UMN_VGPU_IMAGE_MODEL_DIR","image/sdxl-int4"),"video":("UMN_VGPU_VIDEO_MODEL_DIR","video/ltx-video-int8"),"video_i2v":("UMN_VGPU_VIDEO_I2V_MODEL_DIR","video/ltx-video-i2v-int8")}[kind]
 p=pathlib.Path(os.environ.get(env,_root()/rel)).expanduser().resolve()
 if not p.is_dir(): raise RuntimeError(f"UMN vGPU {kind} model missing at {p}. Run scripts/prepare-vgpu-generative-models.sh or set {env}.")
 return p
def _genai():
 try: import openvino_genai; return openvino_genai
 except ImportError as e: raise RuntimeError("OpenVINO GenAI CPU runtime missing. Install vgpu-driver[generative].") from e
@lru_cache(maxsize=2)
def _t2i(p): return _genai().Text2ImagePipeline(p,"CPU")
@lru_cache(maxsize=2)
def _i2i(p): return _genai().Image2ImagePipeline(p,"CPU")
@lru_cache(maxsize=2)
def _t2v(p): return _genai().Text2VideoPipeline(p,"CPU")
@lru_cache(maxsize=2)
def _i2v(p): return _genai().Image2VideoPipeline(p,"CPU")
def _prompt(s):
 if not isinstance(s,str) or not s.strip() or len(s)>8000: raise ValueError("prompt must contain 1–8000 characters")
 return s.strip()
def _out(prefix,suffix): return _output()/f"{prefix}-{uuid.uuid4().hex}{suffix}"
def _media():
 try: import numpy as np; from PIL import Image; return np,Image
 except ImportError as e: raise RuntimeError("Install vgpu-driver[generative] (NumPy, Pillow and OpenVINO GenAI).") from e
def generation_capabilities():
 require_driver(); root=_root(); enabled=current_model()=="mtx3060"; installed=importlib.util.find_spec("openvino_genai") is not None
 paths={k:pathlib.Path(os.environ.get(env,root/rel)).expanduser() for k,env,rel in [
 ("image","UMN_VGPU_IMAGE_MODEL_DIR","image/sdxl-int4"),("video","UMN_VGPU_VIDEO_MODEL_DIR","video/ltx-video-int8"),("video_i2v","UMN_VGPU_VIDEO_I2V_MODEL_DIR","video/ltx-video-i2v-int8")]}
 return {"enabled":enabled,"execution_device":"CPU","physical_gpu":False,"runtime":"OpenVINO GenAI CPU","runtime_installed":installed,
 "image":{"available":enabled and installed and paths["image"].is_dir(),"model":"Stable Diffusion XL INT4 OpenVINO"},
 "video":{"available":enabled and installed and paths["video"].is_dir(),"model":"LTX-Video INT8 OpenVINO"},
 "image_to_video":{"available":enabled and installed and paths["video_i2v"].is_dir()},
 "model_root":str(root),"note":"Converted model weights are provisioned separately; every pipeline is explicitly bound to CPU."}
def umn_image_generate(prompt,*,width=1024,height=1024,steps=20,guidance_scale=6.0,seed=42):
 require_driver(); require_mtx3060(); prompt=_prompt(prompt); width,height,steps=int(width),int(height),int(steps)
 if min(width,height)<256 or max(width,height)>4096 or width*height>_MAX_IMAGE_PIXELS: raise ValueError("image dimensions must be >=256, <=4096 and <=8.39 megapixels")
 if not 1<=steps<=80: raise ValueError("steps must be between 1 and 80")
 if not 0<=float(guidance_scale)<=20: raise ValueError("guidance_scale must be between 0 and 20")
 np,Image=_media(); model=_model("image"); out=_out("umn-image",".png")
 with _LOCK:
  result=_t2i(str(model)).generate(prompt,width=width,height=height,num_images_per_prompt=1,num_inference_steps=steps,guidance_scale=float(guidance_scale),rng_seed=int(seed))
  Image.fromarray(np.asarray(result.data[0],dtype=np.uint8)).save(out,"PNG")
 return str(out)
def umn_image_edit(image_path,prompt,*,strength=.55):
 require_driver(); require_mtx3060(); prompt=_prompt(prompt); strength=float(strength)
 if not .05<=strength<=.95: raise ValueError("strength must be between 0.05 and 0.95")
 np,Image=_media(); src=pathlib.Path(image_path).expanduser().resolve()
 if not src.is_file(): raise FileNotFoundError(src)
 model=_model("image"); out=_out("umn-image-edit",".png")
 try: import openvino as ov
 except ImportError as e: raise RuntimeError("OpenVINO Runtime required for image-to-image generation.") from e
 with Image.open(src) as im: rgb=np.asarray(im.convert("RGB"),dtype=np.uint8)[None,...]
 with _LOCK:
  result=_i2i(str(model)).generate(prompt,image=ov.Tensor(rgb),strength=strength)
  Image.fromarray(np.asarray(result.data[0],dtype=np.uint8)).save(out,"PNG")
 return str(out)
def umn_image_refine(image_path,prompt="Photorealistic, preserve composition and identity, restore fine details.",*,strength=.25):
 return umn_image_edit(image_path,prompt,strength=strength)
def umn_image_upscale(image_path,*,scale=2):
 """Deterministic Lanczos resize, explicitly not AI super-resolution."""
 require_driver(); require_mtx3060()
 if int(scale) not in (2,3,4): raise ValueError("scale must be 2, 3 or 4")
 _,Image=_media(); src=pathlib.Path(image_path).expanduser().resolve()
 if not src.is_file(): raise FileNotFoundError(src)
 out=_out("umn-image-upscale",".png")
 with Image.open(src) as im:
  w,h=im.size
  if w*h*int(scale)**2>_MAX_IMAGE_PIXELS: raise ValueError("upscaled image exceeds 8.39 megapixel safety limit")
  im.resize((w*int(scale),h*int(scale)),Image.Resampling.LANCZOS).save(out,"PNG")
 return str(out)
def _save_video(frames,fps,prefix):
 try: import imageio.v3 as iio
 except ImportError as e: raise RuntimeError("Install imageio and imageio-ffmpeg to encode MP4.") from e
 out=_out(prefix,".mp4"); iio.imwrite(out,frames,fps=int(fps),codec="libx264",pixelformat="yuv420p",quality=8); return str(out)
def umn_video_generate(prompt,*,width=512,height=512,frames=49,fps=24,steps=20,guidance_scale=4.0):
 require_driver(); require_mtx3060(); prompt=_prompt(prompt); width,height,frames,fps,steps=map(int,(width,height,frames,fps,steps))
 if min(width,height)<256 or max(width,height)>1280 or width*height>_MAX_VIDEO_PIXELS: raise ValueError("video dimensions must be >=256, <=1280 and <=1 megapixel")
 if frames<9 or frames>_MAX_VIDEO_FRAMES or (frames-1)%8: raise ValueError("frames must be 9–121 and satisfy (frames - 1) % 8 == 0")
 if not 8<=fps<=60 or not 1<=steps<=60: raise ValueError("fps must be 8–60 and steps 1–60")
 np,_=_media(); model=_model("video")
 with _LOCK:
  result=_t2v(str(model)).generate(prompt,width=width,height=height,num_frames=frames,num_inference_steps=steps,guidance_scale=float(guidance_scale),frame_rate=fps)
  return _save_video(np.asarray(result.video.data[0],dtype=np.uint8),fps,"umn-video")
def umn_video_from_image(image_path,prompt,*,fps=24):
 require_driver(); require_mtx3060(); prompt=_prompt(prompt); np,Image=_media()
 src=pathlib.Path(image_path).expanduser().resolve()
 if not src.is_file(): raise FileNotFoundError(src)
 model=_model("video_i2v")
 try: import openvino as ov
 except ImportError as e: raise RuntimeError("OpenVINO Runtime required for image-to-video generation.") from e
 with Image.open(src) as im: rgb=np.asarray(im.convert("RGB"),dtype=np.uint8)[None,...]
 with _LOCK:
  result=_i2v(str(model)).generate(ov.Tensor(rgb),prompt)
  return _save_video(np.asarray(result.video.data[0],dtype=np.uint8),int(fps),"umn-image-video")
def umn_video_extend(video_path,prompt,*,fps=24):
 require_driver(); require_mtx3060(); prompt=_prompt(prompt)
 try: import imageio.v3 as iio
 except ImportError as e: raise RuntimeError("Install imageio and imageio-ffmpeg to extend video.") from e
 np,Image=_media(); src=pathlib.Path(video_path).expanduser().resolve()
 if not src.is_file(): raise FileNotFoundError(src)
 original=iio.imread(src,index=None)
 if original.ndim!=4 or len(original)<1: raise ValueError("input must be a readable video")
 anchor=_out("umn-video-anchor",".png")
 try:
  Image.fromarray(np.asarray(original[-1],dtype=np.uint8)).save(anchor)
  segment=iio.imread(umn_video_from_image(str(anchor),prompt,fps=fps),index=None)
  return _save_video(np.concatenate((original,segment[1:]),axis=0),int(fps),"umn-video-extended")
 finally:
  try: anchor.unlink(missing_ok=True)
  except OSError: pass
def umn_video_upscale(video_path,*,scale=2,fps=24):
 """CPU Lanczos frame resize; source audio is not preserved."""
 require_driver(); require_mtx3060()
 if int(scale) not in (2,3,4): raise ValueError("scale must be 2, 3 or 4")
 try: import imageio.v3 as iio
 except ImportError as e: raise RuntimeError("Install imageio and imageio-ffmpeg to process video.") from e
 np,Image=_media(); src=pathlib.Path(video_path).expanduser().resolve()
 if not src.is_file(): raise FileNotFoundError(src)
 frames=iio.imread(src,index=None)
 if frames.ndim!=4: raise ValueError("input must be a readable video")
 h,w=frames.shape[1:3]
 if h*w*int(scale)**2>_MAX_VIDEO_PIXELS: raise ValueError("upscaled video exceeds 1 megapixel per frame")
 out=np.stack([np.asarray(Image.fromarray(f).resize((w*int(scale),h*int(scale)),Image.Resampling.LANCZOS),dtype=np.uint8) for f in frames])
 return _save_video(out,int(fps),"umn-video-upscale")
