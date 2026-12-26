import os,sys
from pathlib import Path
os.environ.setdefault("UMN_VGPU_MODE","vgpu")
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import pytest
from vgpu_driver.profiles import current_model,profile_info
from vgpu_driver.generation import generation_capabilities,umn_image_generate,umn_video_generate
import vgpu_driver.generation as generation
def test_virtual_skus_are_distinct_and_cpu_only(monkeypatch):
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx2080");a=profile_info()
 assert a["name"]=="UMN vGPU MTX 2080" and not a["physical_gpu"] and not a["generation"]
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx3060");b=profile_info()
 assert b["name"]=="UMN vGPU MTX 3060" and not b["physical_gpu"] and b["generation"] and b["execution_backend"]=="cpu-native"
def test_invalid_sku_fails_closed(monkeypatch):
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx9999")
 with pytest.raises(RuntimeError,match="Unknown UMN vGPU model"):current_model()
def test_generation_is_exclusive_to_mtx3060(monkeypatch):
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx2080")
 with pytest.raises(RuntimeError,match="requires UMN vGPU MTX 3060"):umn_image_generate("photorealistic landscape")
 with pytest.raises(RuntimeError,match="requires UMN vGPU MTX 3060"):umn_video_generate("cinematic landscape")
def test_generation_status_is_truthful_and_cpu_only(monkeypatch,tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx3060");monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 d=generation_capabilities()
 assert d["enabled"] and d["execution_device"]=="CPU" and not d["physical_gpu"]
 assert not d["image"]["available"] and not d["video"]["available"]
def test_generation_bounds_are_checked_before_model_load(monkeypatch):
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx3060")
 with pytest.raises(ValueError,match="dimensions"):umn_image_generate("test",width=8192,height=8192)
 with pytest.raises(ValueError,match="frames"):umn_video_generate("test",frames=10)
 monkeypatch.setattr(generation,"_memory_limit_gib",lambda:0.5)
 with pytest.raises(RuntimeError,match="requires at least"):umn_video_generate("valid prompt")

def test_fastwan_templates_are_cpu_only_and_three_step(monkeypatch,tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODEL","mtx3060")
 values={"model_path":str(tmp_path/"fastwan.gguf"),"text_path":str(tmp_path/"umt5.gguf"),
  "vae_path":str(tmp_path/"wan-vae.safetensors"),"output_path":str(tmp_path/"clip_%05d.avi"),
  "prompt":"A photorealistic test","seed":7,"rng_type":"cpu","width":832,"height":480,"frames":81,"fps":16}
 source=generation._render_dgl("wan2-2-ti2v-5b-fastwan-txt2video.dgl",values)
 assert 'rng_type = "cpu"' in source
 assert 'params_backend = "cpu"' in source
 assert 'method = "lcm"' in source
 assert '[1.0, 0.757, 0.522, 0.0]' in source
 assert "832" in source and "480" in source


def test_model_defaults_use_fast_quantized_cpu_weights(monkeypatch, tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 files=generation._models()
 assert files["image"].name=="realvisxl-v5.0-lightning-Q4_K.gguf"
 assert files["video_diffusion"].name=="fastwan_ti2v_5b_q6_k.gguf"


def test_generation_thread_budget_is_clamped_to_cgroup_cpu_quota(monkeypatch):
 monkeypatch.setenv("UMN_VGPU_THREADS","99")
 monkeypatch.setattr(generation,"cpu_count",lambda:3)
 env=generation._environment()
 assert env["OMP_NUM_THREADS"]=="3"
 assert env["OPENBLAS_NUM_THREADS"]=="3"
 assert env["OMP_MAX_ACTIVE_LEVELS"]=="1"
 assert env["OMP_DYNAMIC"]=="FALSE"


def test_root_prefers_admin_mounted_model_cache(monkeypatch,tmp_path):
 monkeypatch.delenv("UMN_VGPU_MODELS_DIR",raising=False)
 mounted=tmp_path/"mounted-models";mounted.mkdir()
 monkeypatch.setattr(generation,"_MOUNTED_MODEL_ROOT",mounted)
 assert generation._root()==mounted.resolve()

def test_generation_prefers_runner_native_engine(monkeypatch,tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 monkeypatch.delenv("UMN_VGPU_SD_CLI",raising=False)
 native=tmp_path/"engine"/"sd-cli";native.parent.mkdir();native.write_text("#!/bin/sh\nexit 0\n");native.chmod(0o755)
 monkeypatch.setattr(generation.shutil,"which",lambda name:"/usr/local/bin/sd-cli")
 assert generation._binary()==str(native.resolve())

def test_missing_configured_engine_falls_back_to_image_binary(monkeypatch,tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path/"models"))
 monkeypatch.setenv("UMN_VGPU_SD_CLI",str(tmp_path/"missing"/"sd-cli"))
 monkeypatch.setattr(generation,"_root",lambda:tmp_path/"models")
 monkeypatch.setattr(generation.shutil,"which",lambda name:None)
 fallback=tmp_path/"sd-cli";fallback.write_text("#!/bin/sh\\nexit 0\\n");fallback.chmod(0o755)
 monkeypatch.setattr(generation.shutil,"which",lambda name:str(fallback))
 assert generation._binary()==str(fallback.resolve())

def test_nexora_image_uses_runner_cache_for_native_sd_cli():
 dockerfile=(Path(__file__).resolve().parents[2]/"nexora"/"Dockerfile").read_text(encoding="utf-8")
 assert "runner-cache-sha256-verified" in dockerfile
 assert "/opt/umn-vgpu/models/engine" in dockerfile
 assert "build-sd-engine.sh" not in dockerfile

def test_model_preparation_builds_cpu_signature_matched_engine():
 script=(Path(__file__).resolve().parents[1]/"prepare-vgpu-generative-models.sh").read_text(encoding="utf-8")
 helper=(Path(__file__).resolve().parents[1]/"build-vgpu-engine-cache.sh").read_text(encoding="utf-8")
 build=(Path(__file__).resolve().parents[1]/"build-sd-engine.sh").read_text(encoding="utf-8")
 matrix=Path(__file__).resolve().parents[1]/"benchmark-sd-engine-builds.sh"
 assert ".engine-build-src" in script
 assert "build-vgpu-engine-cache.sh" in script
 assert 'FROM ubuntu:22.04' in helper
 assert 'ENGINE_COMMIT="5078b7a7198698c28189be1b0ac6f83f1c8c1cc6"' in helper
 assert "UMN_VGPU_CPU_BUILD_SIGNATURE" in helper
 assert "cpu_signature=" in matrix.read_text(encoding="utf-8")
 assert "for compiler in gcc clang" in matrix.read_text(encoding="utf-8")
 assert "UMN_VGPU_COMPILER" in build and "UMN_VGPU_PGO_MODE" in build
 assert "sd-master-43c763e-bin-Linux-Ubuntu-24.04-x86_64.zip" not in script
 assert "libc.so.6" not in helper
 assert "ld-linux-x86-64.so.2" not in helper


def test_prebuilt_engine_library_directory_is_first_in_runtime_search_path(tmp_path,monkeypatch):
 (tmp_path/"engine").mkdir()
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 monkeypatch.setenv("LD_LIBRARY_PATH","/usr/lib")
 value=generation._environment()["LD_LIBRARY_PATH"].split(os.pathsep)
 assert value[:3]==[str(tmp_path/"engine"),str(tmp_path/"engine"/"lib"),"/usr/lib"]

def test_runtime_capability_probes_actual_engine_loader(tmp_path,monkeypatch):
 engine=tmp_path/"engine";engine.mkdir()
 binary=engine/"sd-cli";binary.write_text("#!/bin/sh\nexit 0\n");binary.chmod(0o755)
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 monkeypatch.setenv("UMN_VGPU_SD_CLI",str(binary))
 monkeypatch.setattr(generation.subprocess,"run",lambda *args,**kwargs:__import__("types").SimpleNamespace(returncode=0))
 status=generation_capabilities()
 assert status["runtime_installed"] is True
 assert status["engine_loader_verified"] is True
