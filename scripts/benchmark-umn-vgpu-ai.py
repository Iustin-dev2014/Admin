#!/usr/bin/env python3
"""Run the UMN VGPU AI GEMM microbenchmark."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from server.umn_vgpu_runtime import benchmark_ai,capabilities,profile_from_environment
def main():
    p=argparse.ArgumentParser();p.add_argument("--size",type=int,default=256);p.add_argument("--repeats",type=int,default=5);a=p.parse_args()
    profile=profile_from_environment()
    print(json.dumps({"runtime":"UMN VGPU Phase 2","profile":profile.__dict__ | {"simd":list(profile.simd)},
      "capabilities":capabilities(),"benchmark":benchmark_ai(a.size,a.repeats)},indent=2))
if __name__=="__main__":main()
