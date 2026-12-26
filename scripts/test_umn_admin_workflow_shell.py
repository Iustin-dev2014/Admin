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

# No Admin workflow stage may delete GitHub Actions cache entries. Cache
# namespaces are retained; invalid local material may be rebuilt without
# deleting immutable remote cache keys.
for step in steps:
    script = step.get("run", "")
    if "gh api -X DELETE" in script and "actions/caches" in script:
        raise SystemExit("Admin workflow must never automatically delete GitHub Actions cache keys.")
    if "gh cache delete" in script:
        raise SystemExit("Admin workflow must never run gh cache delete.")
if any("Purge legacy AI caches" in (step.get("name") or "") for step in steps):
    raise SystemExit("Automatic AI cache purge must be removed.")
if any("Retire legacy UMN service cache keys" in (step.get("name") or "") for step in steps):
    raise SystemExit("Automatic legacy cache retirement must be removed.")
if any("migration marker" in (step.get("name") or "").lower() for step in steps):
    raise SystemExit("Cache deletion migration markers are no longer required.")
# Every reusable runner/service cache has one stable product/service-year key.
import re

cache_steps = [step for step in steps if str(step.get("uses", "")).startswith("actions/cache")]
cache_keys = [step.get("with", {}).get("key", "") for step in cache_steps]
for key in cache_keys:
    if not re.fullmatch(r"cache-[a-z0-9-]+-2027", str(key)):
        raise SystemExit("Non-standard or mutable Admin cache key remains: " + repr(key))
if any("umn-permanent-" in str(key) or "github.run_id" in str(key) for key in cache_keys):
    raise SystemExit("Legacy date/run-ID cache namespace remains in the Admin workflow.")

ai_memory_script = ROOT / ".github" / "scripts" / "umn-ai-memory-cache.sh"
vgpu_model_script = ROOT / "vgpu-driver" / "prepare-vgpu-generative-models.sh"
for script_path in (ai_memory_script, vgpu_model_script):
    result = subprocess.run(["bash", "-n", str(script_path)], text=True, capture_output=True)
    if result.returncode:
        raise SystemExit("Bash syntax validation failed for " + str(script_path) + ": " + result.stderr)
    script = script_path.read_text(encoding="utf-8")
    if "rm -rf" in script or "rm -f" in script:
        raise SystemExit("Persistent cache cleanup is forbidden in " + str(script_path))
if "bash .github/scripts/umn-ai-memory-cache.sh restore" not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("AI memory must restore from its stable persistent branch.")
if "bash .github/scripts/umn-ai-memory-cache.sh save" not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("AI memory must save checkpoints to its stable persistent branch.")
if "cache-ai-memory-2027.migrated-v2" not in ai_memory_script.read_text(encoding="utf-8"):
    raise SystemExit("AI memory branch must retain a one-time migration marker.")
if 'UMN_AI_MEMORY_MIGRATION_CONFIRMED:-false' not in ai_memory_script.read_text(encoding="utf-8"):
    raise SystemExit("AI memory migration marker must only be written after explicit migration confirmation.")
if 'UMN_AI_MEMORY_MIGRATION_CONFIRMED=true' not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Workflow must explicitly confirm legacy memory migration before writing the marker.")

if "outputs.migrated != 'true'" not in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Legacy AI memory restore must run until the permanent branch migration marker exists.")

llama_save = by_name["Save fresh permanent llama.cpp binary, source and Qwen3 model immediately after verification"]
if llama_save.get("if") != "${{ success() && steps.llama-runtime.outcome == 'success' && steps.llama-health-check.outcome == 'success' }}":
    raise SystemExit("llama.cpp cache must only be saved after a successful runtime and health verification.")
gemma_save = by_name["Save fresh permanent Gemma 4 E2B model cache"]
if "always()" in gemma_save.get("if", "") or "UMN_AI_GEMMA4_LOCAL_ENABLED == 'true'" not in gemma_save.get("if", ""):
    raise SystemExit("Gemma cache must only be saved after its verified model startup.")
if "gh api -X POST" in WORKFLOW.read_text(encoding="utf-8") or "Cancelling previous run" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Admin workflow must wait for previous runs and never cancel them.")
if "cancel-in-progress: true" in WORKFLOW.read_text(encoding="utf-8"):
    raise SystemExit("Admin workflow must not auto-cancel another run.")
for workflow_file in (ROOT / ".github" / "workflows").glob("*.yml"):
    if "cancel-in-progress: true" in workflow_file.read_text(encoding="utf-8"):
        raise SystemExit("Automatic workflow cancellation is forbidden: " + str(workflow_file))

if 'LEGACY_BRANCH="cache-ai-memory-2026"' not in ai_memory_script.read_text(encoding="utf-8"):
    raise SystemExit("AI memory must migrate the existing 2026 branch into the new 2027 branch.")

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
            if not re.fullmatch(r"cache-[a-z0-9-]+-2027", str(key)):
                raise SystemExit("Non-standard cache key in " + str(workflow_path) + ": " + repr(key))
hybrid_ci = (ROOT / ".github" / "workflows" / "umn-vgpu-hybrid-ci.yml").read_text(encoding="utf-8")
if "cache: pip" in hybrid_ci:
    raise SystemExit("setup-python generated a non-standard cache key in vGPU CI.")
print("PASS: all Admin runner cache keys use cache-product-2027; persistent AI/vGPU caches are never purged.")
print("PASS: Admin workflow preserves all GitHub Actions cache keys; no automatic deletion stages remain.")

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

