#!/usr/bin/env python3
"""Syntax-check the critical Admin shell steps that start and supervise UMN Cloud."""
from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "umn-admin-node.yml"
REQUIRED = {
    "Install and start Nextcloud with the shared UMN identity database and UMN WebDAV files",
    "Verify UMN Mail and shared HTTPS ingress after Nextcloud",
    "Finalize Nextcloud HTTPS sessions and authenticated password-reset email",
    "Keep UMN Admin services available",
    "Flush all queued UMN Cloud file writes to Admin-Vault",
    "Run all Admin, Cloud and NEXORA regression tests after every service is started",
}

data = yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
steps = data["jobs"]["admin-node"]["steps"]
by_name = {step.get("name"): step for step in steps}
# Service startup is deliberately isolated: a NEXORA failure must not
# short-circuit independent Cloud services or the final full regression suite.
expected_conditions = {
    "Install and start Nextcloud with the shared UMN identity database and UMN WebDAV files":
        "${{ !cancelled() && steps.umn-admin-private-dns.outcome == 'success' }}",
    "Verify UMN Mail and shared HTTPS ingress after Nextcloud":
        "${{ !cancelled() && steps.umn-mail-service.outcome == 'success' && steps.umn-nextcloud-service.outcome == 'success' }}",
    "Run all Admin, Cloud and NEXORA regression tests after every service is started":
        "${{ always() && !cancelled() }}",
    "Verify UMN NEXORA public HTTPS endpoint":
        "${{ !cancelled() && steps.umn-admin-private-dns.outcome == 'success' }}",
}
for name, condition in expected_conditions.items():
    actual = by_name[name].get("if", "")
    if actual != condition:
        raise SystemExit(
            "Independent service/test stage has an unsafe condition: "
            + repr(name) + " expected " + repr(condition) + " got " + repr(actual)
        )

missing = REQUIRED - set(by_name)
if missing:
    raise SystemExit("Admin workflow is missing required UMN Cloud steps: " + repr(sorted(missing)))

# Every reusable runner/service cache is fresh, month-scoped, and has no restore fallback.
import re

cache_steps = [step for step in steps if str(step.get("uses", "")).startswith("actions/cache")]
cache_keys = [step.get("with", {}).get("key", "") for step in cache_steps]
for key in cache_keys:
    normalized_key = str(key)
    expected_buildx_key = "${{ steps.nexora-buildx-fingerprint.outputs.cache_key }}"
    if not re.fullmatch(r"cache-[a-z0-9-]+-2027-01", normalized_key) and normalized_key != expected_buildx_key:
        raise SystemExit("Non-standard Admin cache key remains: " + repr(key))
for workflow_path in (
    ROOT / ".github" / "workflows" / "umn-vgpu-cache-keepalive.yml",
    ROOT / ".github" / "workflows" / "umn-nexora-ci.yml",
):
    external = yaml.load(workflow_path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    external_steps = external["jobs"][next(iter(external["jobs"]))]["steps"]
    for step in external_steps:
        if str(step.get("uses", "")).startswith("actions/cache"):
            key = step.get("with", {}).get("key", "")
            if not re.fullmatch(r"cache-[a-z0-9-]+-2027-01", str(key)):
                raise SystemExit("Non-standard cache key in " + str(workflow_path) + ": " + repr(key))
for path in (
    WORKFLOW,
    ROOT / ".github" / "workflows" / "umn-vgpu-cache-keepalive.yml",
    ROOT / ".github" / "workflows" / "umn-nexora-ci.yml",
):
    source = path.read_text(encoding="utf-8")
    if path == WORKFLOW:
        if source.count("restore-keys:") != 1 or "restore-keys: |\n            cache-nexora-buildx-2027-01-" not in source:
            raise SystemExit("Only the bounded, content-addressed BuildKit cache may use a restore prefix.")
    elif "restore-keys:" in source:
        raise SystemExit("Cache fallback restore-keys remain in " + str(path))
ai_memory_source = (ROOT / ".github" / "scripts" / "umn-ai-memory-cache.sh").read_text(encoding="utf-8")
if 'BRANCH="cache-ai-memory-2027-01"' not in ai_memory_source:
    raise SystemExit("AI memory must use only the fresh 2027-01 branch.")
if re.search(r"cache-[a-z0-9-]+-2026", ai_memory_source) or "LEGACY_BRANCH" in ai_memory_source:
    raise SystemExit("AI memory must never read or migrate an older branch.")
if "--cache-from type=gha" in WORKFLOW.read_text(encoding="utf-8") or "--cache-to type=gha" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("NEXORA BuildKit must not bypass the repository-wide 9 GB cache budget.")
cache_budget_source = (ROOT / "scripts" / "umn-actions-cache-budget.py").read_text(encoding="utf-8")
if "TOTAL_BUDGET_BYTES = 9_000_000_000" not in cache_budget_source:
    raise SystemExit("Actions cache policy must enforce a strict 9 GB repository ceiling.")
if "SAFETY_RESERVE_BYTES = 128 * 1024 * 1024" not in cache_budget_source:
    raise SystemExit("Actions cache policy must retain a safety margin below the free 10 GB limit.")
if "cache-mtx3060-models-" not in cache_budget_source or "nexora-image" not in cache_budget_source:
    raise SystemExit("The cache policy must remove the oversized MTX and obsolete NEXORA image caches.")
if "umn-actions-cache-budget.py prune" not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Admin workflow must reconcile disposable caches before any cache restore.")
if "cache-mtx3060-models-2027-01" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("The 12 GiB MTX bundle must never be stored in GitHub Actions Cache.")
if "uses: actions/cache@v4" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Implicit post-job cache saves are forbidden; every save must be explicitly budget-gated.")
fingerprint_step = by_name["Compute NEXORA BuildKit cache fingerprint"]
fingerprint_run = fingerprint_step.get("run", "")
if "git rev-parse HEAD:nexora" not in fingerprint_run or "git rev-parse HEAD:vgpu-driver" not in fingerprint_run:
    raise SystemExit("BuildKit cache key must fingerprint both NEXORA and vGPU source trees.")
if "steps.nexora-buildx-fingerprint.outputs.cache_key" not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("BuildKit restore, preflight and save must share the same source-derived cache key.")
budget_steps = [step for step in steps if str(step.get("id", "")).endswith("cache-budget")]
if len(budget_steps) != 7 or any(step.get("continue-on-error") != "true" for step in budget_steps):
    raise SystemExit("All optional cache budget API checks must fail closed without blocking Admin services.")
prune_step = by_name["Enforce 9 GB free-tier Actions cache budget and remove oversized disposable caches"]
if prune_step.get("continue-on-error") != "true":
    raise SystemExit("Cache inventory cleanup must not prevent protected Admin services from starting.")
save_steps = [step for step in steps if str(step.get("uses", "")).startswith("actions/cache/save@")]
if len(save_steps) != 7 or any("outputs.allowed == 'true'" not in step.get("if", "") for step in save_steps):
    raise SystemExit("Every Admin workflow cache save must be explicitly gated by the 9 GB preflight.")
if "--cache-from type=gha" in WORKFLOW.read_text(encoding="utf-8") or "--cache-to type=gha" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Unbounded BuildKit GHA cache export/import must remain disabled.")
llama_save = by_name["Save fresh permanent llama.cpp binary, source and Qwen3 model immediately after verification"]
llama_condition = llama_save.get("if", "")
if "steps.llama-runtime.outcome == 'success'" not in llama_condition or "steps.llama-health-check.outcome == 'success'" not in llama_condition or "steps.llama-cache-budget.outputs.allowed == 'true'" not in llama_condition:
    raise SystemExit("llama.cpp cache must require a successful runtime, health check and 9 GB budget preflight.")
gemma_save = by_name["Save fresh permanent Gemma 4 E2B model cache"]
gemma_condition = gemma_save.get("if", "")
if "always()" in gemma_condition or "UMN_AI_GEMMA4_LOCAL_ENABLED == 'true'" not in gemma_condition or "steps.gemma-cache-budget.outputs.allowed == 'true'" not in gemma_condition:
    raise SystemExit("Gemma cache must require its verified startup and the 9 GB budget preflight.")
# The explicit Cancel Previous coordinator is intentionally restored. It cancels
# older Admin runs, then waits for their admin-node jobs to exit before proceeding.
admin_workflow = WORKFLOW.read_text(encoding="utf-8")
if "cancel_previous:" not in admin_workflow or "needs: cancel_previous" not in admin_workflow:
    raise SystemExit("Admin workflow must retain the Cancel Previous coordinator.")
if admin_workflow.count("\n  admin-node:") != 1 or admin_workflow.count("\n  cancel_previous:") != 1:
    raise SystemExit("Admin workflow must contain exactly one Admin Node job and one Cancel Previous coordinator.")
if "Cancel older Admin node runs before starting the replacement" not in admin_workflow:
    raise SystemExit("The Cancel Previous step is missing.")
if 'gh api -X POST "repos/${GITHUB_REPOSITORY}/actions/runs/${run_id}/cancel"' not in admin_workflow:
    raise SystemExit("Cancel Previous must cancel older Admin workflow runs explicitly.")
if "cancel-in-progress: true" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Admin workflow must not auto-cancel another run.")
for workflow_file in (ROOT / ".github" / "workflows").glob("*.yml"):
    # The PC Runner has a separate, explicit one-session-per-repository cancel
    # policy. Admin Node itself must continue using its wait-and-cancel coordinator.
    if workflow_file.name == "umn-pc-runner.yml":
        continue
    if "cancel-in-progress: true" in workflow_file.read_text(encoding="utf-8"):
        raise SystemExit("Automatic workflow cancellation is forbidden: " + str(workflow_file))


for forbidden in (
    "rm -rf .umn-ollama-cache",
    "rm -rf .umn-llama.cpp",
    "rm -rf .umn-llama.cpp/build",
    'rm -rf -- "$CACHE_DIR"',
    'rm -rf -- "$CACHE_DIR/engine"',
    'rm -rf "$APT_CACHE/partial"',
    'rm -f "$GEMMA_FILE"',
    'rm -f "$GITHUB_WORKSPACE/.umn-ai-models/Qwen3-0.6B-Q4_K_M.gguf"',
):
    if forbidden in WORKFLOW.read_text(encoding="utf-8"):
        raise SystemExit("Persistent cache deletion command remains: " + forbidden)
for workflow_path in (
    ROOT / ".github" / "workflows" / "umn-vgpu-cache-keepalive.yml",
    ROOT / ".github" / "workflows" / "umn-nexora-ci.yml",
):
    external = yaml.load(workflow_path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    external_steps = external["jobs"][next(iter(external["jobs"]))]["steps"]
    for step in external_steps:
        if str(step.get("uses", "")).startswith("actions/cache"):
            key = step.get("with", {}).get("key", "")
            if not re.fullmatch(r"cache-[a-z0-9-]+-2027-01", str(key)):
                raise SystemExit("Non-standard cache key in " + str(workflow_path) + ": " + repr(key))
boot_recovery = (ROOT / "scripts" / "umn-admin-boot-recovery.py").read_text(encoding="utf-8")
if 'for unit in ("containerd.service","docker.service","tailscaled.service"' in boot_recovery.replace(" ", ""):
    raise SystemExit("Boot recovery must not auto-start protected infrastructure.")
if "control._is_protected_unit(name)" not in boot_recovery or "control._is_protected_container(name)" not in boot_recovery:
    raise SystemExit("Boot recovery must identify protected services and containers explicitly.")
if 'not item.get("manageable", False)' not in boot_recovery:
    raise SystemExit("Boot recovery must treat every read-only inventory row as manual-only.")
if 'state.pop("last_full_stop_snapshot"' in boot_recovery or 'state.pop("service_only_snapshot"' in boot_recovery:
    raise SystemExit("Boot recovery must preserve existing lifecycle recovery snapshots.")
if 'state["offline_targets"] = []' in boot_recovery:
    raise SystemExit("Boot recovery must preserve manual-only offline target gates.")
if 'MANUAL ONLY' not in boot_recovery:
    raise SystemExit("Boot recovery must report protected/read-only components left for manual actions.")
hybrid_ci = (ROOT / ".github" / "workflows" / "umn-vgpu-hybrid-ci.yml").read_text(encoding="utf-8")
if "cache: pip" in hybrid_ci:
    raise SystemExit("setup-python generated a non-standard cache key in vGPU CI.")
print("PASS: every reusable Actions cache is subject to the strict 9 GB repository budget.")
print("PASS: oversized MTX and unbounded BuildKit caches are excluded; Cloud Vault remains authoritative.")

names = [step.get("name") for step in steps]
if names.index("One-time recovery START for the offline Minecraft Hosting runner") >= names.index("Verify UMN NEXORA public HTTPS endpoint"):
    raise SystemExit("The last Admin runner startup must finish before the NEXORA E2E check.")
if names.index("Verify UMN NEXORA public HTTPS endpoint") >= names.index("Run all Admin, Cloud and NEXORA regression tests after every service is started"):
    raise SystemExit("NEXORA real-spawn E2E must run before the single final regression stage.")
if names.index("Run all Admin, Cloud and NEXORA regression tests after every service is started") >= names.index("Keep UMN Admin services available"):
    raise SystemExit("The complete regression stage must run after startup and before the long-lived service loop.")

for name in sorted(REQUIRED):
    source = by_name[name].get("run")
    if not source:
        raise SystemExit("Required Admin step has no shell script: " + name)
    result = subprocess.run(
        ["bash", "-n"], input=source, text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise SystemExit(
            "Bash syntax validation failed for Admin step "
            + repr(name)
            + ":\n"
            + (result.stderr or result.stdout)
        )
    print("PASS: bash -n " + name)
