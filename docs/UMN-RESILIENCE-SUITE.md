# UMN Resilience Suite — implementation plan and safety contract

This document records the first isolated implementation stage for Disaster Recovery,
User Portal, and Self-Healing. It is intentionally additive: existing mail, DNS,
Tailscale, Minecraft, credential, and persistence paths are not migrated or reset.

## Current verified architecture

- Admin Node is a Tailscale-only control plane and currently runs on an ephemeral
  GitHub-hosted runner in chained sessions.
- The Admin workflow already persists its registry and Tailscale identity and runs
  an encrypted, signed PostgreSQL snapshot for UMN Mail every 60 seconds, mirrored
  to Admin-Vault.
- The mail backup contains the PostgreSQL dump and selected Stalwart configuration
  and CA state. It is not a complete backup of all Admin registry and Hosting data.
- The Admin service loop currently exits when the API, state bridge, or CoreDNS fails.
  Stalwart is deliberately stopped if its health check or signed backup fails.
- The Admin API currently has an administrator dashboard session, not a complete
  end-user identity and account portal.

## 1. UMN Self-Healing prototype

The new scripts/umn-self-healing.py implements a bounded MAPE-style control loop:
monitor -> analyze -> plan -> execute -> verify -> audit.

### Automatic actions (strict allowlist)

1. Relaunch the Admin API only if its recorded PID is confirmed dead. It reuses the
   current runner environment and exact Admin API entrypoint.
2. Start the existing umn-coredns Docker container only if Docker confirms that the
   container exists but is stopped. It never creates or replaces the container.

Each action is limited to two attempts per 15-minute window. The controller records
JSONL audit events and atomically persists its cooldown state. The default mode is
observe-only; --apply is required for the two actions.

### Explicitly excluded from automatic repair

- PostgreSQL, Stalwart, mailboxes, messages, mail credentials, CA private keys.
- Tailscale device identity, auth keys, ACLs, DNS records, GitHub secrets or policy.
- Minecraft worlds, server files, user passwords, registry data and backup branches.
- Any destructive reset, deletion, recreation, policy rollback, or unverified deployment.

A failed mail backup remains a stop-and-escalate condition; Self-Healing must not
restart Stalwart against an unverified backup. The encrypted state bridge is monitored
but not automatically relaunched until its token/identity contract is separately
reviewed.

### Validation and activation

Run python3 -m py_compile scripts/umn-self-healing.py and
python3 scripts/umn-self-healing.py --once in the Admin runner. The latter is
observe-only. This first stage does not silently change the existing service loop.
Production activation must call it from the Admin service loop with --apply only
after a staged run and log review.

## 2. UMN Disaster Recovery — next implementation slice

The existing mail snapshot is not the whole-platform recovery plan. The next slice
must add a separately encrypted, signed, versioned infrastructure snapshot in
Admin-Vault with a strict allowlist and manifest. Include:
- Admin registry JSON and DNS host records;
- non-secret service configuration and deployment metadata;
- encrypted Tailscale identity/state artifacts only as opaque ciphertext;
- Hosting persistent user/server metadata and Minecraft world backups through the
  existing Hosting backup path;
- references and checksums for the existing UMN Mail snapshot, not duplicate plaintext.

Never include repository secrets, GitHub tokens, private keys in plaintext, mailbox
passwords, raw session cookies, or public user data without encryption. Restore must
verify signature, schema, hashes, age, and target identity, then restore to a staging
directory first. A production restore must require an explicit operator approval,
pre-restore snapshot, and post-restore health checks. Schedule restore drills and
measure RPO/RTO; backup creation alone is not proof of recoverability.

## 3. UMN User Portal — next implementation slice

The current Admin login is an administrator control-plane session, not a user identity
system. Do not expose it to regular users or reuse its password.

Build a separate portal origin and isolated session namespace. Before implementation,
define the user identity source (prefer a dedicated OIDC provider or a separately
managed identity service), account lifecycle, password/passkey recovery, and role
mapping. Enforce server-side authorization on every endpoint, CSRF protection,
secure HttpOnly/SameSite cookies, session rotation and expiry, rate limits, audit
events, and least-privilege APIs. User access must never expose admin controls,
other users' mail, secrets, or infrastructure diagnostics. Link to existing UMN Mail
and Minecraft services without proxying their credentials.

## Rollout sequence

1. Review and test the Self-Healing prototype in isolation (observe-only first).
2. Implement the full encrypted Admin-Vault infrastructure backup and restore drill.
3. Define identity provider and roles, then implement the isolated User Portal.
4. Only after tests and explicit operator approval, integrate safe healing actions
   into the Admin service loop. Keep the existing mail backup/stop safety gate intact.

## Design references

- Microsoft Azure Well-Architected: self-preservation, health-based recovery,
  bounded remediation, logging and graceful degradation.
- AWS Well-Architected REL11-BP03: automate healing across layers, but preserve
  statelessness and isolate failure domains.
- Azure Circuit Breaker: avoid retry storms and expose breaker state/telemetry.
- OWASP Developer Guide / ASVS: secure session identifiers, logout, rotation,
  timeout, and server-side session controls.
