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

