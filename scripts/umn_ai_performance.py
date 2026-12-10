#!/usr/bin/env python3
"""UMN AI Performance Engine: detect, provision and benchmark compatible CPU backends.

Ollama remains the default inference runtime. oneDNN/OpenBLAS/oneAPI are installed
or detected as native optimization components; OpenVINO and TVM are optional
alternative backends and require a compatible exported/compiled model.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import importlib.util
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "runtime" / "umn-ai-performance.json"


def run_step(name: str, command: list[str], timeout: int, state: dict) -> bool:
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, timeout=timeout, check=False)
        ok = result.returncode == 0
        state[name] = {"status": "installed" if ok else "unavailable",
                       "returncode": result.returncode,
                       "detail": (result.stdout or "")[-1200:].strip()}
        print("[UMN AI Performance] " + name + ": " + state[name]["status"])
        return ok
    except (OSError, subprocess.TimeoutExpired) as exc:
        state[name] = {"status": "unavailable", "detail": type(exc).__name__ + ": " + str(exc)[:400]}
        print("[UMN AI Performance] " + name + ": unavailable (" + type(exc).__name__ + ")")
        return False


def cpu_report() -> dict:
    cpuinfo = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace") if Path("/proc/cpuinfo").exists() else ""
    vendor = "Intel" if "GenuineIntel" in cpuinfo else "AMD" if "AuthenticAMD" in cpuinfo else platform.processor() or "unknown"
    mem_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass
    return {"architecture": platform.machine(), "cpu_vendor": vendor,
            "cpu_model": next((x.split(":", 1)[1].strip() for x in cpuinfo.splitlines()
                               if x.startswith("model name")), platform.processor() or "unknown"),
            "logical_cpus": os.cpu_count() or 1, "memory_total_mb": mem_kb // 1024,
            "free_disk_gb": round(shutil.disk_usage("/").free / (1024 ** 3), 2)}


def install_components(state: dict, report: dict) -> None:
    if shutil.which("apt-get"):
        run_step("openblas_package", ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "libopenblas-dev"], 240, state)
        run_step("onednn_package", ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "libdnnl-dev"], 240, state)
    else:
        state["openblas_package"] = {"status": "unsupported package manager"}
        state["onednn_package"] = {"status": "unsupported package manager"}

    if report["cpu_vendor"] == "Intel" and report["free_disk_gb"] >= 12 and shutil.which("apt-get"):
        setup = (
            "set -euo pipefail; "
            "wget -qO- https://apt.repos.intel.com/intel-gpg-keys/GPG-PUB-KEY-INTEL-SW-PRODUCTS.PUB "
            "| sudo gpg --dearmor -o /usr/share/keyrings/oneapi-archive-keyring.gpg; "
            "echo 'deb [signed-by=/usr/share/keyrings/oneapi-archive-keyring.gpg] https://apt.repos.intel.com/oneapi all main' "
            "| sudo tee /etc/apt/sources.list.d/oneAPI.list >/dev/null; "
            "sudo apt-get update"
        )
        if run_step("oneapi_repository", ["bash", "-lc", setup], 240, state):
            run_step("oneapi_toolkit", ["sudo", "apt-get", "install", "-y", "--no-install-recommends", "intel-oneapi-toolkit"], 420, state)
        else:
            state["oneapi_toolkit"] = {"status": "unavailable", "detail": "Intel APT repository setup failed"}
    elif report["cpu_vendor"] != "Intel":
        state["oneapi_toolkit"] = {"status": "not-applicable", "detail": "Intel CPU optimizations are only provisioned on detected Intel hosts."}
    else:
        state["oneapi_toolkit"] = {"status": "deferred", "detail": "Less than 12 GB free disk; preserving the UMN runner's service headroom."}

    for package, import_name in (("openvino", "openvino"), ("openvino-genai", "openvino_genai"), ("apache-tvm", "tvm")):
        run_step("python_" + package.replace("-", "_"),
                 [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir", package],
                 420, state)


def inspect_components(state: dict) -> None:
    state["openblas"] = {"status": "available" if ctypes.util.find_library("openblas") else "not detected",
                         "library": ctypes.util.find_library("openblas")}
    state["onednn"] = {"status": "available" if ctypes.util.find_library("dnnl") else "not detected",
                       "library": ctypes.util.find_library("dnnl")}
    for name, module in (("openvino", "openvino"), ("openvino_genai", "openvino_genai"), ("tvm", "tvm")):
        available = importlib.util.find_spec(module) is not None
        state[name] = {"status": "available" if available else state.get("python_" + name, {}).get("status", "not detected"),
                       "importable": available}
    state["oneapi"] = {"status": "available" if Path("/opt/intel/oneapi").exists() else state.get("oneapi_toolkit", {}).get("status", "not detected"),
                       "root": "/opt/intel/oneapi" if Path("/opt/intel/oneapi").exists() else None}


def benchmark_ollama(report: dict, state: dict) -> None:
    model = os.environ.get("UMN_OLLAMA_MODEL", "qwen3:4b")
    try:
        import requests
        started = time.monotonic()
        response = requests.post("http://127.0.0.1:11434/api/chat", json={
            "model": model, "stream": False, "format": "json",
            "messages": [{"role": "user", "content": 'Return only JSON: {"ready":true}'}],
            "options": {"temperature": 0, "num_ctx": 512, "num_predict": 32,
                        "num_thread": max(1, min(2, report["logical_cpus"] - 1))}
        }, timeout=(3, 70))
        elapsed = time.monotonic() - started
        data = response.json()
        if not response.ok:
            raise RuntimeError(str(data.get("error") or response.status_code))
        eval_count = int(data.get("eval_count") or 0)
        eval_duration = int(data.get("eval_duration") or 0)
        state["ollama_benchmark"] = {
            "status": "passed", "model": model, "elapsed_seconds": round(elapsed, 2),
            "tokens_per_second": round(eval_count / (eval_duration / 1e9), 2) if eval_duration > 0 else None,
            "prompt_eval_count": int(data.get("prompt_eval_count") or 0),
            "eval_count": eval_count,
        }
    except Exception as exc:
        state["ollama_benchmark"] = {"status": "unavailable", "model": model,
                                     "detail": type(exc).__name__ + ": " + str(exc)[:500]}


def prepare_request(model: str) -> None:
    """Probe and initialize every available UMN optimization component per local inference request."""
    report = cpu_report()
    state = {}
    inspect_components(state)
    components = {}

    for name, library_key in (("oneDNN", "onednn"), ("OpenBLAS", "openblas")):
        library = state.get(library_key, {}).get("library")
        if library:
            try:
                ctypes.CDLL(library)
                components[name] = {"status": "initialized", "library": library}
            except OSError as exc:
                components[name] = {"status": "unavailable", "detail": str(exc)[:240]}
        else:
            components[name] = {"status": "not-installed", "detail": "Native library not detected on this runner."}

    oneapi_root = Path("/opt/intel/oneapi")
    components["Intel oneAPI"] = {
        "status": "detected" if oneapi_root.exists() else "not-applicable",
        "root": str(oneapi_root) if oneapi_root.exists() else None,
        "detail": "Toolchain readiness checked; Ollama can use it only through a compatible linked backend."
    }

    try:
        if importlib.util.find_spec("openvino") is None:
            raise ImportError("OpenVINO Python runtime is not installed.")
        import openvino as ov
        core = ov.Core()
        components["OpenVINO"] = {"status": "initialized", "devices": list(core.available_devices)}
    except Exception as exc:
        components["OpenVINO"] = {"status": "unavailable", "detail": type(exc).__name__ + ": " + str(exc)[:220]}

    try:
        if importlib.util.find_spec("tvm") is None:
            raise ImportError("Apache TVM runtime is not installed.")
        import tvm
        target = tvm.target.Target("llvm -mcpu=native")
        components["Apache TVM"] = {"status": "initialized", "cpu_target": str(target)}
    except Exception as exc:
        components["Apache TVM"] = {"status": "unavailable", "detail": type(exc).__name__ + ": " + str(exc)[:220]}

    state["per_request_optimization"] = {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": model, "hardware": report, "components": components,
        "inference_runtime": "Ollama",
        "policy": "All five components are checked on every local request. Libraries and runtimes are initialized when present; actual inference acceleration is enabled only by a compatible backend/model integration."
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    temporary = OUT.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(OUT)
    print("[UMN AI Performance] Per-request optimizer preparation completed for " + model)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--install", action="store_true")
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--prepare-request", action="store_true")
    parser.add_argument("--model", default=os.environ.get("UMN_OLLAMA_MODEL", "qwen3:4b"))
    args = parser.parse_args()
    if args.prepare_request:
        prepare_request(args.model)
        return 0
    report = cpu_report()
    state = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "hardware": report, "primary_runtime": "Ollama",
             "runtime_policy": "Ollama is primary; compatible alternatives are selected only after model conversion and benchmark."}
    if args.install:
        install_components(state, report)
    inspect_components(state)
    state["backend_policy"] = {
        "ollama": "primary",
        "onednn": "native kernel library; active only in a backend linked against oneDNN",
        "openblas": "BLAS/LAPACK library; active only in a backend linked against OpenBLAS",
        "oneapi": "Intel toolchain and optimized libraries; activated only by compatible builds",
        "openvino": "alternative CPU LLM backend; requires a model exported to OpenVINO IR or supported GGUF",
        "tvm": "alternative compiled backend; requires supported model export and a compatible TVM build",
    }
    if args.benchmark:
        benchmark_ollama(report, state)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    temporary = OUT.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(OUT)
    print("[UMN AI Performance] profile saved to " + str(OUT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
