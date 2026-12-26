from __future__ import annotations
import hashlib, json, hmac, subprocess
import pytest
from pathlib import Path
from server import umn_vgpu as vgpu

@pytest.fixture
def service(tmp_path, monkeypatch):
    monkeypatch.setattr(vgpu, "DB", tmp_path / "vgpu.sqlite3")
    sent = {}
    monkeypatch.setattr(vgpu, "send_code", lambda email, code: sent.update(email=email, code=code))
    vgpu.init_db()
    return sent

def verified_user(service):
    vgpu.create_pending("phase1_user", "phase1@example.net", "correct-horse-battery")
    vgpu.verify_signup(service["email"], service["code"])
    return "phase1_user"

def test_signup_verification_and_password_hashing(service):
    verified_user(service)
    assert vgpu.authenticate("phase1_user", "correct-horse-battery") == "phase1_user"
    assert vgpu.authenticate("phase1@example.net", "wrong-password") is None
    with vgpu.db_connect() as db:
        row = db.execute("SELECT salt,pwhash FROM accounts WHERE username=?", ("phase1_user",)).fetchone()
    assert len(row["salt"]) == 16 and len(row["pwhash"]) == 32
    assert b"correct-horse-battery" not in bytes(row["pwhash"])

def test_verification_attempt_limit_is_persistent(service):
    vgpu.create_pending("phase1_user", "phase1@example.net", "correct-horse-battery")
    for _ in range(5):
        with pytest.raises(ValueError):
            vgpu.verify_signup(service["email"], "wrong-code")
    with pytest.raises(ValueError, match="invalid|expirat|nouă"):
        vgpu.verify_signup(service["email"], service["code"])

def test_configuration_is_validated_and_providerless():
    config = vgpu.clean_config({
        "profile": "ai", "purposes": ["ai", "python"],
        "precision": "int8", "priority": "high", "threads": "8"
    })
    assert config["profile"] == "ai"
    assert config["threads"] == 8
    assert config["external_gpu_providers"] is False
    assert config["driver_required"] is True
    assert config["driver_protocol"] == "umn-vgpu/1"
    assert config["accelerator_model"] == "mtx2080"
    with pytest.raises(ValueError, match="MTX 3060"):
        vgpu.clean_config({"accelerator_model":"mtx2080","purposes":["image"]})
    assert vgpu.clean_config({"accelerator_model":"mtx3060","purposes":["image","video"]})["accelerator_model"] == "mtx3060"
    with pytest.raises(ValueError):
        vgpu.clean_config({"profile": "cuda-provider", "purposes": ["ai"]})
    with pytest.raises(ValueError):
        vgpu.clean_config({"profile": "ai", "purposes": ["unknown"]})

def test_instance_enrollment_is_single_use(service):
    user = verified_user(service)
    instance_id, token, config = vgpu.create_instance(user, {
        "profile": "graphics", "accelerator_model": "mtx3060", "purposes": ["graphics", "image"],
        "precision": "fp32", "priority": "normal", "threads": "4"
    })
    machine = {
        "python": "3.12", "platform": "Linux", "architecture": "x86_64",
        "cpu": "test-cpu", "logical_cpus": 8, "memory_bytes": 8 * 1024**3,
        "simd": "avx2 fma", "container": "nexora-notebook"
    }
    nonce = "A" * 32
    version = "3.0.0"
    proof = hmac.new(token.encode(), f"UMN-VGPU-HANDSHAKE|1|{version}|{nonce}".encode(), hashlib.sha256).hexdigest()
    driver = {"protocol":"umn-vgpu/1","protocol_version":1,"driver_version":version,"nonce":nonce,"proof":proof}
    result = vgpu.enroll(token, machine, driver)
    assert result["instance_id"] == instance_id
    assert result["state"] == "online"
    assert result["config"] == config
    assert result["machine"]["logical_cpus"] == 8
    with pytest.raises(ValueError, match="VGPU_DRIVER_MISSING"):
        vgpu.enroll("another-token", {"logical_cpus": 2})
    with pytest.raises(ValueError, match="invalid|expirat|utilizat"):
        vgpu.enroll(token, {"logical_cpus": 2}, driver)
    with vgpu.db_connect() as db:
        row = db.execute("SELECT state,last_seen FROM instances WHERE id=?", (instance_id,)).fetchone()
    assert row["state"] == "online" and row["last_seen"] > 0

def test_sessions_store_only_token_digest_and_csrf_digest(service):
    user = verified_user(service)
    token, csrf = vgpu.create_session(user)
    assert vgpu.session_data(token)[0] == user
    with vgpu.db_connect() as db:
        row = db.execute("SELECT tokenhash,csrfhash FROM sessions").fetchone()
    assert row["tokenhash"] == hashlib.sha256(token.encode()).hexdigest()
    assert row["csrfhash"] == hashlib.sha256(csrf.encode()).hexdigest()
    assert token not in row["tokenhash"] and csrf not in row["csrfhash"]

def test_generated_notebook_script_is_valid_python(tmp_path, monkeypatch):
    monkeypatch.setattr(vgpu, "ROOT", tmp_path)
    ca = tmp_path / "runtime" / "umn-root-ca.crt"
    ca.parent.mkdir()
    ca.write_text("-----BEGIN CERTIFICATE-----"+chr(10)+"TEST-ROOT"+chr(10)+"-----END CERTIFICATE-----"+chr(10))
    script = vgpu.enrollment_script("single-use-placeholder")
    compile(script, "umn_vgpu_enrollment.py", "exec")
    assert "https://signup.api.umn.internal/vgpu/api/enroll" in script
    assert "UMN_VGPU_MEMORY_BUDGET_BYTES" in script
    assert "UMN_VGPU_MODEL" in script
    assert "UMN_ROOT_CA_PEM" in script
    assert "create_default_context(cadata=UMN_ROOT_CA_PEM)" in script
    assert "urllib.request.ProxyHandler({})" in script
    assert "opener.open(request,timeout=20)" in script
    assert "urllib.request.urlopen(request" not in script
    assert "hashlib,hmac,secrets" in script
    assert "UMN-VGPU-HANDSHAKE|1|" in script
    assert '"driver":driver' in script
    assert "import vgpu_driver" not in script
    assert "vgpu_driver.require_driver()" not in script
    assert "TOKEN=None" in script

def test_public_vgpu_presentation_is_long_and_uses_vgpu_branding():
    content = vgpu.landing_content()
    assert len(content) >= 4500
    assert content.count('class=button') == 1
    assert 'href=https://nexora.umn.internal/hub/login' in content
    assert 'Explorează modelele' not in content
    assert 'NEW IDENTITY' not in content
    assert "UMN VGPU" in content
    assert "NEXORA" in content
    assert "resursele CPU" in content
    assert "nu reprezintă plăci video fizice" in content
    assert "Fire CPU" not in content
    assert "vCPU" not in content


def test_mtx3060_model_cache_downloader_handles_unbound_target_and_recovers():
    script = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "prepare-vgpu-generative-models.sh").read_text(encoding="utf-8")
    script_path = Path(__file__).resolve().parents[2] / "vgpu-driver" / "prepare-vgpu-generative-models.sh"
    subprocess.run(["bash", "-n", str(script_path)], check=True)
    assert 'local url="$1" target="$2" expected="$3"' in script
    assert 'local part actual rc attempt' in script
    assert 'part="${target}.part"' in script
    assert 'for attempt in 1 2; do' in script
    assert 'SHA-256 mismatch' in script
    assert 'rm -f -- "$part"' not in script
    assert 'preserving partial' in script
    assert 'Existing checksum-invalid cache file is preserved' in script
    assert 'rm -rf' not in script and 'rm -f' not in script
    assert 'curl "${base_args[@]}" --continue-at - "$url" --output "$part"' in script
    assert 'mv -f -- "$part" "$target"' in script
    assert 'chmod 0444 "$target"' in script


def test_nexora_accelerator_ui_has_independent_cpu_and_vgpu_actions():
    source = (Path(__file__).resolve().parents[2] / "nexora" / "root-control" / "src" / "index.js").read_text(encoding="utf-8")
    assert 'id="nx-acc-cpu"' in source
    assert 'id="nx-acc-vgpu"' in source
    assert "applyMode('cpu')" in source
    assert "applyMode('vgpu')" in source
    assert "selected==='cpu'" in source
    assert "selected==='vgpu'" in source
    assert "||!state?.driver?.ok" in source
    assert "q('nx-acc-select')" not in source


def test_vgpu_cache_host_mount_prepares_writable_model_directories():
    source = (Path(__file__).resolve().parents[1] / "umn_nexora_spawner.py").read_text(encoding="utf-8")
    assert 'mkdir -p /run/lock' in source
    assert 'chmod 0755 "$ROOT" "$ROOT/image" "$ROOT/video"' in source
    assert 'target=/opt/umn-vgpu/models,readonly' in source
    assert 'host(admin,prepare,timeout=4*60*60,check=False)' in source
    assert 'subprocess.Popen(' in source
    assert 'sha256sum -c .umn-vgpu-engine.sha256' in source
    assert 'matrix=compiler-lto-pgo-v1' in source
    assert 'cpu_signature=' in source
    assert 'build-vgpu-engine-cache.sh' in source
    assert '.umn-build-source.sha256' in source
    assert 'timeout=90,check=False' in source
    assert 'timeout=120,check=False' in source
    assert 'destination.communicate(timeout=4*60*60)' in source
    assert 'source.stdout.close()' in source
    assert 'remote_check=host(r,verify,timeout=120,check=False)' in source
    downloader = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "prepare-vgpu-generative-models.sh").read_text(encoding="utf-8")
    assert 'mkdir -p "$ROOT/image" "$ROOT/video"' in downloader
    assert '--retry 20 --retry-all-errors' in downloader
    assert '--speed-time 180 --speed-limit 16384 --max-time 0' in downloader
    helper = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "build-vgpu-engine-cache.sh").read_text(encoding="utf-8")
    assert '.engine-build-src' in downloader
    assert 'build-vgpu-engine-cache.sh' in downloader
    assert 'FROM ubuntu:22.04' in helper
    assert 'UMN_VGPU_CPU_BUILD_SIGNATURE' in helper
    assert 'matrix=compiler-lto-pgo-v1' in helper
    assert 'libc.so.6' not in helper
    assert 'ld-linux-x86-64.so.2' not in helper
    build_script = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "build-sd-engine.sh").read_text(encoding="utf-8")
    matrix_script = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "benchmark-sd-engine-builds.sh").read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(Path(__file__).resolve().parents[2] / "vgpu-driver" / "build-vgpu-engine-cache.sh")], check=True)
    subprocess.run(["bash", "-n", str(Path(__file__).resolve().parents[2] / "vgpu-driver" / "build-sd-engine.sh")], check=True)
    subprocess.run(["bash", "-n", str(Path(__file__).resolve().parents[2] / "vgpu-driver" / "benchmark-sd-engine-builds.sh")], check=True)
    assert 'UMN_VGPU_COMPILER' in build_script and 'UMN_VGPU_PGO_MODE' in build_script
    assert 'for compiler in gcc clang' in matrix_script
    assert 'LTO' in matrix_script and 'pgo' in matrix_script
