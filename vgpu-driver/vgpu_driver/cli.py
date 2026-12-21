"""UMN VGPU command-line interface."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .runtime import capabilities, benchmark_ai
from .benchmark import benchmark_llama, VGPUModeRequired


def main():
    parser = argparse.ArgumentParser(
        prog="vgpu",
        description="Iustin's Corporation vGPU MTX 2080 software accelerator",
    )
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("info", help="show the virtual device identity and real capabilities")

    bench = sub.add_parser(
        "benchmark-ai",
        help="build llama.cpp, download Qwen 1.5B GGUF and run measured inference",
    )
    bench.add_argument("--tokens", type=int, default=64)
    bench.add_argument("--context", type=int, default=2048)
    bench.add_argument("--rebuild", action="store_true", help="force a clean llama.cpp rebuild")
    bench.add_argument("--cache-dir", default=None)

    kernels = sub.add_parser(
        "benchmark-kernels",
        help="run the smaller numerical GEMM kernel benchmark",
    )
    kernels.add_argument("--size", type=int, default=256)
    kernels.add_argument("--repeats", type=int, default=5)

    args = parser.parse_args()
    if args.command == "info":
        print(json.dumps(capabilities(), indent=2))
    elif args.command == "benchmark-ai":
        try:
            result = benchmark_llama(
                tokens=args.tokens,
                context=args.context,
                rebuild=args.rebuild,
                cache_dir=args.cache_dir,
            )
        except VGPUModeRequired as exc:
            print("\n[VGPU] ACCELERATOR SELECTION REQUIRED\n" + str(exc), file=sys.stderr)
            raise SystemExit(3)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif args.command == "benchmark-kernels":
        print(json.dumps(benchmark_ai(args.size, args.repeats), indent=2))


if __name__ == "__main__":
    main()
