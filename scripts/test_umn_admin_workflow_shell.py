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
    if not re.fullmatch(r"cache-[a-z0-9-]+-2027-01", str(key)):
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
    if "restore-keys:" in source:
        raise SystemExit("Cache fallback restore-keys remain in " + str(path))
ai_memory_source = (ROOT / ".github" / "scripts" / "umn-ai-memory-cache.sh").read_text(encoding="utf-8")
if 'BRANCH="cache-ai-memory-2027-01"' not in ai_memory_source:
    raise SystemExit("AI memory must use only the fresh 2027-01 branch.")
if re.search(r"cache-[a-z0-9-]+-2026", ai_memory_source) or "LEGACY_BRANCH" in ai_memory_source:
    raise SystemExit("AI memory must never read or migrate an older branch.")
if "--cache-from type=gha,scope=cache-nexora-image-2027-01" not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("NEXORA BuildKit must use the new 2027-01 scope.")
if re.search(r"--cache-from type=gha,scope=cache-[a-z0-9-]+-2026", WORKFLOW.read_text(encoding="utf-8")):
    raise SystemExit("NEXORA BuildKit must not read an older scope.")
reset_steps = [step for step in steps if step.get("name") == "Reset all legacy reusable service caches once (2027-01 fresh start)"]
if len(reset_steps) != 1 or ".github/scripts/umn-reset-service-caches.sh" not in reset_steps[0].get("run", ""):
    raise SystemExit("A single cache-reset helper must run before any reusable cache restore.")
reset_helper = (ROOT / ".github" / "scripts" / "umn-reset-service-caches.sh").read_text(encoding="utf-8")
if "actions/caches" not in reset_helper or "cache-reset-2027-01.done" not in reset_helper:
    raise SystemExit("The reset helper must delete old reusable caches and write its one-time completion marker.")
if "while IFS=$(printf '\\011') read -r cache_id cache_key" not in reset_helper:
    raise SystemExit("The cache reset helper must split cache IDs and keys using a real TAB delimiter.")
if '[[ ! "$cache_id" =~ ^[0-9]+$ ]]' not in reset_helper:
    raise SystemExit("The cache reset helper must validate numeric cache IDs before constructing DELETE URLs.")
if "actions/cache/restore" in reset_helper or "restore-keys:" in reset_helper or "git fetch" in reset_helper:
    raise SystemExit("The reset helper must delete old cache entries only; it must never restore or migrate them.")

llama_save = by_name["Save fresh permanent llama.cpp binary, source and Qwen3 model immediately after verification"]
if llama_save.get("if") != "${{ success() && steps.llama-runtime.outcome == 'success' && steps.llama-health-check.outcome == 'success' }}":
    raise SystemExit("llama.cpp cache must only be saved after a successful runtime and health verification.")
gemma_save = by_name["Save fresh permanent Gemma 4 E2B model cache"]
if "always()" in gemma_save.get("if", "") or "UMN_AI_GEMMA4_LOCAL_ENABLED == 'true'" not in gemma_save.get("if", ""):
    raise SystemExit("Gemma cache must only be saved after its verified model startup.")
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
hybrid_ci = (ROOT / ".github" / "workflows" / "umn-vgpu-hybrid-ci.yml").read_text(encoding="utf-8")
if "cache: pip" in hybrid_ci:
    raise SystemExit("setup-python generated a non-standard cache key in vGPU CI.")
print("PASS: all reusable runner/service cache keys use the fresh cache-product-2027-01 namespace with no legacy fallbacks.")
print("PASS: legacy reusable service caches are reset once; user-data object snapshots remain isolated.")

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

\\\\t' read -r cache_id cache_key" in reset_helper:
    raise SystemExit("The cache reset helper must use a real TAB delimiter, not a literal backslash-t.")
if "while IFS=if "actions/cache/restore" in reset_helper or "restore-keys:" in reset_helper or "git fetch" in reset_helper:
    raise SystemExit("The reset helper must delete old cache entries only; it must never restore or migrate them.")

llama_save = by_name["Save fresh permanent llama.cpp binary, source and Qwen3 model immediately after verification"]
if llama_save.get("if") != "${{ success() && steps.llama-runtime.outcome == 'success' && steps.llama-health-check.outcome == 'success' }}":
    raise SystemExit("llama.cpp cache must only be saved after a successful runtime and health verification.")
gemma_save = by_name["Save fresh permanent Gemma 4 E2B model cache"]
if "always()" in gemma_save.get("if", "") or "UMN_AI_GEMMA4_LOCAL_ENABLED == 'true'" not in gemma_save.get("if", ""):
    raise SystemExit("Gemma cache must only be saved after its verified model startup.")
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
hybrid_ci = (ROOT / ".github" / "workflows" / "umn-vgpu-hybrid-ci.yml").read_text(encoding="utf-8")
if "cache: pip" in hybrid_ci:
    raise SystemExit("setup-python generated a non-standard cache key in vGPU CI.")
print("PASS: all reusable runner/service cache keys use the fresh cache-product-2027-01 namespace with no legacy fallbacks.")
print("PASS: legacy reusable service caches are reset once; user-data object snapshots remain isolated.")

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

\\t' read -r cache_id cache_key" not in reset_helper:
    raise SystemExit("The cache reset helper must parse the cache ID and key as TAB-separated fields.")
if '[[ ! "$cache_id" =~ ^[0-9]+$ ]]' not in reset_helper:
    raise SystemExit("The cache reset helper must validate numeric cache IDs before constructing DELETE URLs.")
if "actions/cache/restore" in reset_helper or "restore-keys:" in reset_helper or "git fetch" in reset_helper:
    raise SystemExit("The reset helper must delete old cache entries only; it must never restore or migrate them.")

llama_save = by_name["Save fresh permanent llama.cpp binary, source and Qwen3 model immediately after verification"]
if llama_save.get("if") != "${{ success() && steps.llama-runtime.outcome == 'success' && steps.llama-health-check.outcome == 'success' }}":
    raise SystemExit("llama.cpp cache must only be saved after a successful runtime and health verification.")
gemma_save = by_name["Save fresh permanent Gemma 4 E2B model cache"]
if "always()" in gemma_save.get("if", "") or "UMN_AI_GEMMA4_LOCAL_ENABLED == 'true'" not in gemma_save.get("if", ""):
    raise SystemExit("Gemma cache must only be saved after its verified model startup.")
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
hybrid_ci = (ROOT / ".github" / "workflows" / "umn-vgpu-hybrid-ci.yml").read_text(encoding="utf-8")
if "cache: pip" in hybrid_ci:
    raise SystemExit("setup-python generated a non-standard cache key in vGPU CI.")
print("PASS: all reusable runner/service cache keys use the fresh cache-product-2027-01 namespace with no legacy fallbacks.")
print("PASS: legacy reusable service caches are reset once; user-data object snapshots remain isolated.")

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

