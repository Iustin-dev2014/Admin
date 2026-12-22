#!/usr/bin/env python3
"""Build and atomically publish the UMN VGPU driver to the private PEP 503 index."""
from __future__ import annotations
import hashlib, html, os, shutil, subprocess, sys, tempfile, tomllib, zipfile
from pathlib import Path
from urllib.parse import quote

ROOT=Path(__file__).resolve().parents[1]
PROJECT=ROOT/"vgpu-driver"
DEST=Path(os.environ.get("UMN_NEXORA_PYPI_ROOT","/var/lib/umn-pypi"))
PACKAGES=DEST/"packages"
INDEX=DEST/"simple"/"vgpu-driver"/"index.html"

def main():
    meta=tomllib.loads((PROJECT/"pyproject.toml").read_text(encoding="utf-8"))
    name=str(meta["project"]["name"]).lower().replace("_","-")
    version=str(meta["project"]["version"])
    if name!="vgpu-driver" or not version:
        raise SystemExit("Unexpected VGPU driver package metadata; refusing to publish.")
    PACKAGES.mkdir(parents=True,exist_ok=True)
    INDEX.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="umn-vgpu-wheel-") as tmp:
        src=Path(tmp)/"source"; dist=Path(tmp)/"dist"; dist.mkdir()
        shutil.copytree(PROJECT,src,ignore=shutil.ignore_patterns("__pycache__","*.egg-info","build","dist",".pytest_cache"))
        # copytree preserves source modes. Normalize the isolated build tree and
        # run pip from inside it so an old root-owned ./build directory in the
        # Admin checkout can never poison setuptools' relative build/lib path.
        for item in (src,*src.rglob("*")):
            if item.is_dir():
                item.chmod(0o755)
            elif item.is_file():
                item.chmod(item.stat().st_mode | 0o200)
        build_env={**os.environ,"TMPDIR":tmp,"TMP":tmp,"TEMP":tmp}
        subprocess.run([sys.executable,"-m","pip","wheel","--disable-pip-version-check","--no-deps","--wheel-dir",str(dist),str(src)],check=True,cwd=src,env=build_env)
        wheels=sorted(dist.glob("vgpu_driver-*.whl"))
        if len(wheels)!=1: raise RuntimeError(f"Expected one VGPU driver wheel, got {len(wheels)}.")
        wheel=wheels[0]
        if not wheel.name.lower().startswith(f"vgpu_driver-{version.lower().replace('-','_')}-"):
            raise RuntimeError("Built VGPU wheel version does not match pyproject metadata.")
        package_dir=src/"vgpu_driver"
        if not (package_dir/"backend.py").is_file():
            raise RuntimeError("VGPU source package is incomplete: vgpu_driver/backend.py is missing before wheel build.")
        expected={f"vgpu_driver/{item.name}" for item in package_dir.glob("*.py") if item.is_file()}
        with zipfile.ZipFile(wheel) as archive:
            actual=set(archive.namelist())
        missing=sorted(expected-actual)
        if missing:
            raise RuntimeError("Refusing to publish incomplete VGPU wheel; missing modules: "+", ".join(missing))
        if "vgpu_driver/backend.py" not in actual:
            raise RuntimeError("Refusing to publish VGPU wheel without vgpu_driver/backend.py.")
        required_data = {
            "vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-txt2video.dgl",
            "vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-img2video.dgl",
        }
        missing_data = sorted(required_data - actual)
        if missing_data:
            raise RuntimeError("Refusing to publish VGPU wheel without bundled FastWan DGL templates: " + ", ".join(missing_data))
        staged=PACKAGES/(wheel.name+".tmp")
        shutil.copyfile(wheel,staged); os.chmod(staged,0o644); os.replace(staged,PACKAGES/wheel.name)
    entries=[]
    for wheel in sorted(PACKAGES.glob("vgpu_driver-*.whl")):
        if wheel.is_symlink() or not wheel.is_file(): continue
        digest=hashlib.sha256(wheel.read_bytes()).hexdigest()
        href="/packages/"+quote(wheel.name)
        entries.append(f'<a href="{html.escape(href,quote=True)}#sha256={digest}">{html.escape(wheel.name)}</a>')
    if not entries: raise RuntimeError("Refusing to publish an empty VGPU driver index.")
    page="<!doctype html><html><head><meta charset=\"utf-8\"><title>UMN VGPU driver index</title></head><body>\n"+"\n".join(entries)+"\n</body></html>\n"
    tmp_index=INDEX.with_suffix(".html.tmp"); tmp_index.write_text(page,encoding="utf-8"); os.chmod(tmp_index,0o644); os.replace(tmp_index,INDEX)
    print(f"[UMN PyPI] Published {wheel.name}; VGPU index contains {len(entries)} wheel(s).")
if __name__=="__main__": main()
