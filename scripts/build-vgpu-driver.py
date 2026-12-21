#!/usr/bin/env python3
"""Build standalone UMN VGPU driver wheel without modifying the checkout."""
import os,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];PROJECT=ROOT/"vgpu-driver"
def main():
    with tempfile.TemporaryDirectory(prefix="umn-vgpu-wheel-") as tmp:
        source=Path(tmp)/"source";dist=Path(tmp)/"dist";dist.mkdir()
        shutil.copytree(PROJECT,source,ignore=shutil.ignore_patterns("__pycache__","*.egg-info","build","dist"))
        subprocess.run([sys.executable,"-m","pip","wheel","--disable-pip-version-check","--no-deps","--wheel-dir",str(dist),str(source)],check=True)
        wheels=list(dist.glob("vgpu_driver-*.whl"))
        if len(wheels)!=1:raise RuntimeError(f"Expected one VGPU driver wheel, got {len(wheels)}")
        out=Path(os.environ.get("UMN_VGPU_WHEEL_OUTPUT",ROOT/"dist"/"vgpu-driver"));out.mkdir(parents=True,exist_ok=True)
        target=out/wheels[0].name;shutil.copyfile(wheels[0],target);print("Built",target)
if __name__=="__main__":main()
