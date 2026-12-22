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
