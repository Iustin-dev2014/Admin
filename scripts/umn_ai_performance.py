#!/usr/bin/env python3
"""UMN llama.cpp CPU performance and readiness reporter.

The inference process is llama-server, built for the detected CPU with OpenMP
and OpenBLAS. Optional frameworks that are not linked into llama.cpp are not
installed or reported as active accelerators.
"""
from __future__ import annotations

import argparse
import ctypes.util
import json
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "runtime" / "umn-ai-performance.json"
BASE_URL = os.environ.get("UMN_LLAMA_CPP_URL", "http://127.0.0.1:11434")
MODEL = os.environ.get("UMN_LLAMA_MODEL", "qwen3:4b")


def cpu_report() -> dict:
    cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace") if Path("/proc/cpuinfo").exists() else ""
    flags = set()
    for line in cpuinfo.splitlines():
        if line.startswith(("flags", "Features")):
            flags.update(line.split(":", 1)[-1].split())
            break
    mem_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass
    vendor = "Intel" if "GenuineIntel" in cpuinfo else "AMD" if "AuthenticAMD" in cpuinfo else platform.processor() or "unknown"
    return {
        "architecture": platform.machine(),
        "cpu_vendor": vendor,
        "cpu_model": next((x.split(":", 1)[1].strip() for x in cpuinfo.splitlines() if x.startswith("model name")), platform.processor() or "unknown"),
        "logical_cpus": os.cpu_count() or 1,
        "memory_total_mb": mem_kb // 1024,
        "cpu_flags": sorted(flags),
        "free_disk_gb": round(shutil.disk_usage("/").free / (1024 ** 3), 2),
    }


def _binary_info() -> tuple[str | None, str]:
    binary = shutil.which("llama-server")
    if not binary:
        return None, "llama-server executable not found"
    try:
        result = subprocess.run([binary, "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=10, check=False)
        version = (result.stdout or "").strip()[-500:]
        return binary, version or ("exit " + str(result.returncode))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return binary, type(exc).__name__ + ": " + str(exc)[:240]


def _linked_libraries(binary: str | None) -> str:
    if not binary or not shutil.which("ldd"):
        return ""
    try:
        result = subprocess.run(["ldd", binary], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=10, check=False)
        return result.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def prepare_request(model: str) -> None:
    report = cpu_report()
    binary, version = _binary_info()
    linked = _linked_libraries(binary)
    try:
        health = requests.get(BASE_URL + "/health", timeout=(1, 2))
        server_ready = health.ok
        health_detail = health.text[:300]
    except requests.RequestException as exc:
        server_ready = False
        health_detail = type(exc).__name__ + ": " + str(exc)[:220]

    features = {
        "CPU-only execution": {
            "status": "enabled",
            "gpu_layers": 0,
            "detail": "llama-server is launched with --n-gpu-layers 0; no GPU backend is enabled.",
        },
        "Native CPU optimizations": {
            "status": "enabled" if binary else "pending",
            "architecture": report.get("architecture", "unknown"),
            "cpu_flags": [x for x in report.get("cpu_flags", []) if x in {"avx", "avx2", "avx512f", "fma", "f16c", "bmi2", "vnni", "neon", "asimd"}],
            "detail": "Build uses GGML_NATIVE=ON for the Admin runner CPU feature set.",
        },
        "OpenMP": {
            "status": "linked" if "libgomp" in linked or "libomp" in linked else ("pending" if not binary else "not detected"),
            "detail": "OpenMP is enabled in the llama.cpp CPU build.",
        },
        "OpenBLAS": {
            "status": "linked" if "openblas" in linked.lower() else ("pending" if not binary else "not linked"),
            "library": ctypes.util.find_library("openblas"),
            "detail": "OpenBLAS is linked into llama.cpp for supported prompt/batch matrix operations; it does not accelerate token generation by itself.",
        },
        "llama-server": {
            "status": "ready" if server_ready else ("installed, not ready" if binary else "pending"),
            "binary": binary,
            "version": version,
            "health": health_detail,
        },
    }
    initialized = sum(1 for value in features.values() if value.get("status") in {"enabled", "linked", "ready"})
    try:
        state = json.loads(OUT.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            state = {}
    except (OSError, ValueError, TypeError):
        state = {}
    state.update({
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "primary_runtime": "llama.cpp",
        "runtime_policy": "Admin-only llama-server; CPU-only execution; no GPU offload and no remote RPC workers.",
        "hardware": report,
        "per_request_optimization": {
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "model": model,
            "hardware": report,
            "components": features,
            "component_count": len(features),
            "initialized_count": initialized,
            "cpu_budget_percent": 80,
            "remote_runner_cpu_percent": 0,
            "policy": "Each local request is served by the central Admin llama-server process, capped at 80% of Admin CPU capacity. Hosting runner CPU is not pooled; the upstream llama.cpp RPC backend is intentionally disabled because it is documented as fragile and insecure.",
        },
    })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    temporary = OUT.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(OUT)
    print("[UMN AI Performance] CPU-only llama.cpp readiness report saved.")


def benchmark(model: str) -> None:
    started = time.monotonic()
    response = requests.post(BASE_URL + "/v1/chat/completions", json={
        "model": model,
        "messages": [{"role": "user", "content": 'Return only JSON: {"ready":true}'}],
        "temperature": 0,
        "max_tokens": 24,
        "response_format": {"type": "json_object"},
    }, timeout=(3, 180))
    response.raise_for_status()
    data = response.json()
    elapsed = time.monotonic() - started
    usage = data.get("usage") or {}
    result = {
        "status": "passed",
        "model": model,
        "elapsed_seconds": round(elapsed, 2),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }
    try:
        state = json.loads(OUT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    state["benchmark"] = result
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    print("[UMN AI Performance] llama.cpp smoke benchmark passed in " + str(result["elapsed_seconds"]) + "s")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true", help="validate installed CPU runtime")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--prepare-request", action="store_true")
    parser.add_argument("--model", default=MODEL)
    args = parser.parse_args()
    prepare_request(args.model)
    if args.install:
        binary, version = _binary_info()
        if not binary:
            raise SystemExit("llama-server is not installed")
        print("[UMN AI Performance] " + version)
    if args.benchmark:
        benchmark(args.model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
