"""UMN VGPU command-line tools."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__, require_driver
from .device import device_info
from .runtime import capabilities, benchmark_ai


def main():
    parser = argparse.ArgumentParser(prog="vgpu", description="UMN hybrid virtual accelerator")
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="show virtual accelerator and detected native compute backends")
    bench = sub.add_parser("benchmark-ai", help="build llama.cpp and run a real Qwen CPU inference benchmark")
    bench.add_argument("--tokens", type=int, default=64, help="generated tokens (16-256)")
    bench.add_argument("--prompt", default=None, help="custom benchmark prompt")
    bench.add_argument("--cache-dir", default=None, help="persistent cache directory")
    micro = sub.add_parser("benchmark-kernels", help="run a native CPU/BLAS tensor microbenchmark")
    micro.add_argument("--size", type=int, default=256)
    micro.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if args.command == "info":
        print(json.dumps({**capabilities(), "device": device_info()}, indent=2))
        return
    if os.environ.get("UMN_VGPU_MODE", "cpu").strip().lower() != "vgpu":
        print("UMN VGPU is not active in this notebook (current mode: CPU).", file=sys.stderr)
        print("Open JupyterLab > Settings > Accelerator, select a virtual MTX model and profile, then apply it. NEXORA will restart the notebook automatically.", file=sys.stderr)
        raise SystemExit(3)
    require_driver()
    if args.command == "benchmark-kernels":
        print(json.dumps(benchmark_ai(args.size, args.repeats), indent=2))
        return
    from .llama_benchmark import benchmark_llama
    result = benchmark_llama(
        tokens=args.tokens,
        prompt=args.prompt or "Explain how UMN VGPU schedules native CPU tensor operations safely and efficiently.",
        cache_dir=args.cache_dir,
    )
    print(json.dumps(result, indent=2))
    if not result.get("success"):
        raise SystemExit("llama.cpp ran but did not expose a parseable measured generation throughput.")


if __name__ == "__main__":
    main()
