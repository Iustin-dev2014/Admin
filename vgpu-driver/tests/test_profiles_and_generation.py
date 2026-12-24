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


def test_generation_prefers_runner_native_engine(monkeypatch,tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 monkeypatch.delenv("UMN_VGPU_SD_CLI",raising=False)
 native=tmp_path/"engine"/"sd-cli";native.parent.mkdir();native.write_text("#!/bin/sh\nexit 0\n");native.chmod(0o755)
 monkeypatch.setattr(generation.shutil,"which",lambda name:"/usr/local/bin/sd-cli")
 assert generation._binary()==str(native.resolve())

def test_missing_configured_engine_falls_back_to_image_binary(monkeypatch,tmp_path):
 monkeypatch.setenv("UMN_VGPU_MODELS_DIR",str(tmp_path))
 monkeypatch.setenv("UMN_VGPU_SD_CLI",str(tmp_path/"missing"/"sd-cli"))
 monkeypatch.setattr(generation.shutil,"which",lambda name:None)
 fallback=tmp_path/"usr-local-sd-cli";fallback.write_text("#!/bin/sh\\nexit 0\\n");fallback.chmod(0o755)
 monkeypatch.setattr(generation,"_root",lambda:tmp_path/"models")
 monkeypatch.setattr(generation.pathlib,"Path",generation.pathlib.Path)
 monkeypatch.setattr(generation,"_output",lambda:tmp_path)
 monkeypatch.setattr(generation,"_models",lambda:{})
 monkeypatch.setattr(generation,"_memory_limit_gib",lambda:32)
 monkeypatch.setattr(generation,"current_model",lambda:"mtx3060")
 monkeypatch.setattr(generation.pathlib,"Path",lambda p: __import__("pathlib").Path(fallback) if p=="/usr/local/bin/sd-cli" else __import__("pathlib").Path(p))
 assert generation._binary()==str(fallback.resolve())

def test_nexora_image_builds_and_verifies_sd_cli_engine():
 dockerfile=(Path(__file__).resolve().parents[2]/"nexora"/"Dockerfile").read_text(encoding="utf-8")
 assert "/opt/umn-vgpu-driver/build-sd-engine.sh" in dockerfile
 assert "test -x /usr/local/bin/sd-cli" in dockerfile
 assert "/usr/local/bin/sd-cli -h" in dockerfile
 assert "grep -q \"not found\"" in dockerfile
 assert "UMN_VGPU_CPU_BUILD_SIGNATURE=generic" in dockerfile

def test_native_engine_build_enables_openblas_and_disables_physical_gpu_backends():
 script=(Path(__file__).resolve().parents[1]/"build-sd-engine.sh").read_text(encoding="utf-8")
 assert "-DGGML_BLAS=ON" in script
 assert "-DGGML_BLAS_VENDOR=OpenBLAS" in script
 assert "GGML_OPENBLAS" not in script
 assert "-DGGML_CUDA=OFF" in script and "-DGGML_VULKAN=OFF" in script
 assert '-DGGML_NATIVE="$NATIVE_FLAG"' in script
 assert "NATIVE_FLAG=ON" in script and "NATIVE_FLAG=OFF" in script
 assert 'CPU_PROFILE="${UMN_VGPU_CPU_BUILD_SIGNATURE:-native}"' in script
 assert 'SOURCE="$WORK/source"' in script
 assert 'git -C "$SOURCE" fetch --no-tags --depth 1 origin "$COMMIT"' in script
 assert '-S "$SOURCE" -B "$WORK/build"' in script
 assert '[[ -n "$(find "$SOURCE" -mindepth 1 -maxdepth 1 -print -quit)" ]]' in script
 assert 'if [[ "$CPU_PROFILE" != "generic" && "$CPU_PROFILE" != *"-generic" ]]; then' in script and "--check" in script
