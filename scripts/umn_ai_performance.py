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
import sys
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

    gpu_backend = os.environ.get("UMN_LLAMA_GPU_BACKEND", "none").strip().lower()
    gpu_layers = max(0, int(os.environ.get("UMN_LLAMA_GPU_LAYERS", "0") or 0))
    gpu_name = os.environ.get("UMN_LLAMA_GPU_NAME", "").strip()
    gpu_detected = os.environ.get("UMN_LLAMA_GPU_DETECTED", "").strip().lower() == "true"
    gpu_active = os.environ.get("UMN_LLAMA_GPU_ACTIVE", "").strip().lower() == "true"
    gpu_detail = os.environ.get("UMN_LLAMA_GPU_DETAIL", "").strip()
    if gpu_backend not in {"none", "cuda", "rocm", "vulkan", "sycl"}:
        gpu_backend, gpu_layers, gpu_active = "none", 0, False
    if gpu_backend != "none" and gpu_name:
        gpu_detected = True
    if not gpu_detected:
        gpu_active = False
    if not gpu_active:
        gpu_layers = 0
    gpu_status = "active" if gpu_active else "detected_not_used" if gpu_detected else "not detected"
    if not gpu_detail:
        gpu_detail = ("GPU detected and llama.cpp confirmed GPU layer offload." if gpu_active else
                      "GPU hardware detected, but llama.cpp is not using it; inference is running on CPU." if gpu_detected else
                      "No supported GPU device was detected; inference is running on CPU.")
    features = {
        "GPU acceleration": {
            "status": gpu_status,
            "detected": gpu_detected,
            "active": gpu_active,
            "backend": gpu_backend,
            "device": gpu_name or None,
            "gpu_layers": gpu_layers,
            "detail": gpu_detail,
        },
        "CPU execution": {
            "status": "enabled",
            "cpu_budget_percent": 80,
            "detail": "Qwen3 and Gemma share one 80% aggregate Admin CPU slice; the selected model can use the full slice.",
        },
        "Native CPU optimizations": {
            "status": "enabled" if binary else "pending",
            "architecture": report.get("architecture", "unknown"),
            "cpu_flags": [x for x in report.get("cpu_flags", []) if x in {"avx", "avx2", "avx512f", "fma", "f16c", "bmi2", "vnni", "neon", "asimd"}],
            "detail": "Build uses GGML_NATIVE=ON; both local model services have independent 40% CPU quotas.",
        },
        "OpenMP": {
            "status": "linked" if "libgomp" in linked or "libomp" in linked else ("pending" if not binary else "not detected"),
            "detail": "OpenMP is enabled in the llama.cpp CPU execution path.",
        },
        "OpenBLAS": {
            "status": "linked" if "openblas" in linked.lower() else ("pending" if not binary else "not linked"),
            "library": ctypes.util.find_library("openblas"),
            "detail": "OpenBLAS accelerates supported prompt/batch matrix operations; it does not accelerate token generation by itself.",
        },
        "llama-server": {
            "status": "ready" if server_ready else ("installed, not ready" if binary else "pending"),
            "binary": binary,
            "version": version,
            "health": health_detail,
        },
    }
    initialized = sum(1 for value in features.values() if value.get("status") in {"enabled", "linked", "ready"})
    cpu_threads_target = max(1, (int(report.get("logical_cpus", 1) or 1) * 80 + 99) // 100)
    try:
        state = json.loads(OUT.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            state = {}
    except (OSError, ValueError, TypeError):
        state = {}
    state.update({
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "primary_runtime": "llama.cpp",
        "runtime_policy": "Admin AI uses 80% total CPU split 40%/40% across Qwen3-4B and Gemma 4 E2B; each active Hosting runner uses 50% total split 25%/25%. Requests are routed only to the selected model.",
        "hardware": report,
        "per_request_optimization": {
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "model": model,
            "hardware": report,
            "components": features,
            "component_count": len(features),
            "initialized_count": initialized,
            "cpu_budget_percent": 80,
            "cpu_budget_per_model_percent": 80,
            "cpu_threads_target": cpu_threads_target,
            "batch_threads_target": cpu_threads_target,
            "thread_budget_policy": "Each model may use up to 80% of Admin logical CPU threads; a parent systemd slice caps the combined Admin AI services at 80% total capacity.",
            "model_thread_targets": {"qwen3:4b": cpu_threads_target, "gemma4:e2b": cpu_threads_target},
            "remote_runner_cpu_percent": 0,
        "remote_runner_cpu_budget_percent": 90,
            "remote_runner_cpu_budget_per_model_percent": 90,
            "policy": "Admin local models share an 80% aggregate CPU slice. Each active authenticated Hosting runner adapts its shared AI slice between 75% under load and 90% when idle. Workers currently execute whole requests; experimental unauthenticated RPC tensor sharding is deliberately not enabled.",
        },
    })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    temporary = OUT.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(OUT)
    print("[UMN AI Performance] llama.cpp hardware readiness report saved.")
    if gpu_detected:
        print("[UMN AI GPU] DETECTED: " + (gpu_name or "device name unavailable") + "; backend=" + gpu_backend)
    else:
        print("[UMN AI GPU] NOT DETECTED: no supported GPU device is visible to this runner.")
    if gpu_active:
        print("[UMN AI GPU] ACTIVE: llama.cpp confirmed GPU layer offload; layers=" + str(gpu_layers))
    else:
        print("[UMN AI GPU] NOT IN USE: inference is running on CPU. " + gpu_detail)


def benchmark(model: str) -> None:
    """Measure realistic prompt prefill and first-token latency on the actual Admin CPU."""
    prompt = ("UMN interactive assistant benchmark context. Minecraft server status, "
              "configuration, account features, plugins, backups, networking and runtime details. ") * 80
    started = time.monotonic()
    response = requests.post(BASE_URL + "/v1/chat/completions", json={
        "model": model,
        "messages": [{"role": "user", "content": prompt + '\nReturn only JSON: {"ready":true}'}],
        "temperature": 0,
        "max_tokens": 8,
        "stream": True,
        "return_progress": True,
        "timings_per_token": True,
        "response_format": {"type": "json_object"},
    }, timeout=(3, 600), stream=True)
    response.raise_for_status()
    response.encoding = "utf-8"
    first_event = None
    first_token = None
    progress = {}
    timings = {}
    output_tokens = 0
    for line in response.iter_lines(chunk_size=1, decode_unicode=True):
        if not line or not line.startswith("data:"):
            continue
        now = time.monotonic()
        if first_event is None:
            first_event = now
        value = line[5:].strip()
        if value == "[DONE]":
            break
        try:
            packet = json.loads(value)
        except ValueError:
            continue
        if isinstance(packet.get("prompt_progress"), dict):
            progress = packet["prompt_progress"]
        if isinstance(packet.get("timings"), dict):
            timings = packet["timings"]
        choices = packet.get("choices") or []
        delta = (choices[0].get("delta") or {}).get("content") if choices else ""
        if delta:
            output_tokens += 1
            if first_token is None:
                first_token = now
    elapsed = time.monotonic() - started
    response.close()
    result = {
        "status": "passed",
        "model": model,
        "prompt_characters": len(prompt),
        "time_to_first_event_seconds": round((first_event - started), 3) if first_event else None,
        "time_to_first_token_seconds": round((first_token - started), 3) if first_token else None,
        "elapsed_seconds": round(elapsed, 3),
        "output_chunks": output_tokens,
        "prompt_progress": progress,
        "llama_timings": timings,
    }
    try:
        state = json.loads(OUT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    state["benchmark"] = result
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    print("[UMN AI Performance] Realistic CPU benchmark: " + json.dumps(result, ensure_ascii=False, sort_keys=True))




def warmup(model: str) -> None:
    """Prime the exact stable system-prompt prefix used by the UMN AI gateway."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    try:
        from server.umn_ai import _SYSTEM_PROMPT
    except Exception as exc:
        raise SystemExit("Could not load the canonical UMN AI system prompt: " + type(exc).__name__) from exc
    started = time.monotonic()
    response = requests.post(BASE_URL + "/v1/chat/completions", json={
        "model": model,
        "messages": [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": "Warm-up only. Reply OK."},
        ],
        "temperature": 0,
        "max_tokens": 1,
        "stream": False,
        "cache_prompt": True,
    }, timeout=(3, 180))
    response.raise_for_status()
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    timings = payload.get("timings", {}) if isinstance(payload, dict) else {}
    print("[UMN AI Performance] Stable system-prompt prefix warmed; elapsed_seconds="
          + str(round(time.monotonic() - started, 3))
          + "; prompt_tokens=" + str(timings.get("prompt_n", "unknown"))
          + "; prompt_ms=" + str(timings.get("prompt_ms", "unknown")))



def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true", help="validate installed CPU runtime")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--warmup", action="store_true", help="prime the canonical UMN system-prompt cache")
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
    if args.warmup:
        warmup(args.model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
