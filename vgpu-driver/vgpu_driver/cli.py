"""Honest command-line diagnostics for the UMN VGPU software runtime."""
from __future__ import annotations
import argparse,json
from . import __version__
from .runtime import capabilities,benchmark_ai

def main():
    parser=argparse.ArgumentParser(prog="vgpu",description="UMN VGPU software runtime diagnostics")
    parser.add_argument("--version",action="version",version="%(prog)s "+__version__)
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("info",help="show detected runtime capabilities")
    bench=sub.add_parser("benchmark-ai",help="run a CPU GEMM microbenchmark (not GPU inference)")
    bench.add_argument("--size",type=int,default=256)
    bench.add_argument("--repeats",type=int,default=5)
    args=parser.parse_args()
    if args.command=="info":
        print(json.dumps(capabilities(),indent=2))
    elif args.command=="benchmark-ai":
        print(json.dumps(benchmark_ai(args.size,args.repeats),indent=2))
if __name__=="__main__":main()
