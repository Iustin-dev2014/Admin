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

# Cache cleanup is a one-time migration, never a per-restart action. The
# permanent runtime/model/memory namespaces must survive every Admin restart.
cache_marker = by_name.get("Restore one-time legacy cache migration marker")
cache_purge = by_name.get("Purge legacy AI caches once before first permanent restore")
cache_marker_save = by_name.get("Save one-time legacy cache migration marker")
legacy_retire = by_name.get("Retire legacy UMN service cache keys once after migration")
memory_restore = by_name.get("Restore persistent UMN AI memory and response cache")
memory_save = by_name.get("Persist permanent UMN AI memory cache between Admin workflow runs")
memory_checkpoint = by_name.get("Save permanent UMN AI memory checkpoint before long-lived service loop")
if not all((cache_marker, cache_purge, cache_marker_save, legacy_retire, memory_restore, memory_save, memory_checkpoint)):
    raise SystemExit("Admin workflow is missing the one-time permanent cache migration stages.")
if cache_purge.get("if") != "steps.ai-cache-migration-marker.outputs.cache-hit != 'true'":
    raise SystemExit("Legacy AI cache purge must run only when the permanent migration marker is absent.")
if cache_marker_save.get("if") != "steps.ai-cache-migration-marker.outputs.cache-hit != 'true'":
    raise SystemExit("The one-time migration marker must be saved only after the migration completes.")
cache_step_order = [step.get("name") for step in steps]
if cache_step_order.index("Save permanent UMN AI memory checkpoint before long-lived service loop") >= cache_step_order.index("Retire legacy UMN service cache keys once after migration"):
    raise SystemExit("The permanent AI memory checkpoint must be saved before retiring its legacy source.")
if cache_step_order.index("Retire legacy UMN service cache keys once after migration") >= cache_step_order.index("Save one-time legacy cache migration marker"):
    raise SystemExit("The migration marker must be saved only after legacy retirement has completed.")
if cache_step_order.index("Save one-time legacy cache migration marker") >= cache_step_order.index("Keep UMN Admin services available"):
    raise SystemExit("One-time cache migration must complete before the long-lived service loop begins.")
if cache_step_order.index("Save permanent UMN AI memory checkpoint before long-lived service loop") >= cache_step_order.index("Keep UMN Admin services available"):
    raise SystemExit("AI memory checkpoint must be saved before the long-lived service loop begins.")
if cache_step_order.index("Persist permanent UMN AI memory cache between Admin workflow runs") <= cache_step_order.index("Keep UMN Admin services available"):
    raise SystemExit("The final AI memory snapshot must follow the long-lived service loop.")
if legacy_retire.get("if") != "${{ always() && steps.ai-cache-migration-marker.outputs.cache-hit != 'true' }}":
    raise SystemExit("Legacy cache retirement must run only once, after migration.")
purge_script = cache_purge.get("run", "")
if "umn-permanent-20261225-ai-runtime-" in purge_script or "umn-permanent-20261225-ai-gemma-" in purge_script:
    raise SystemExit("The one-time purge must never delete active permanent runtime or Gemma caches.")
if "umn-permanent-20261225-ai-memory-" in purge_script or "umn-permanent-20261219-ai-memory-" in purge_script:
    raise SystemExit("AI memory must be restored and migrated before any legacy memory cache is retired.")
if "umn-nexora-" in purge_script or "umn-admin-pip-" in purge_script:
    raise SystemExit("The one-time AI migration must not delete reusable NEXORA or pip caches.")
memory_key = memory_save.get("with", {}).get("key", "")
if "umn-permanent-20261225-ai-memory-v3-" not in memory_key or "-final-" not in memory_key or "${{ github.run_id }}" not in memory_key or "${{ github.run_attempt }}" not in memory_key:
    raise SystemExit("Final AI memory must use a versioned permanent snapshot key per run and attempt.")
checkpoint_key = memory_checkpoint.get("with", {}).get("key", "")
if "-checkpoint-" not in checkpoint_key or "${{ github.run_id }}" not in checkpoint_key or "${{ github.run_attempt }}" not in checkpoint_key:
    raise SystemExit("AI memory must be checkpointed before the long-lived service loop.")
restore_keys = memory_restore.get("with", {}).get("restore-keys", "")
if "-final-" not in restore_keys or "-checkpoint-" not in restore_keys:
    raise SystemExit("Each Admin restart must restore the latest final or checkpoint AI memory snapshot.")
if "umn-permanent-20261219-ai-memory-" not in restore_keys:
    raise SystemExit("The first migration must restore the previous permanent memory cache before retiring it.")
print("PASS: one-time cache migration marker protects permanent AI, NEXORA and Cloud caches.")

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

