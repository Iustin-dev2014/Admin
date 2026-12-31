UMN Admin V-2.0 redeployment request
Deploy lossless Finance card-key v2 to v3 migration, verify persistent encryption root at startup, and publish Shop DNS/TLS only from the canonical Minecraft-Hosting runner.

AI quota, five optimizer readiness checks, local multi-runner inference and regression-test redeployment 2026-12-10T17:59Z

Reload Admin state bridge retry handling and post-install optimizer readiness report 2026-12-10T18:10Z

UMN Shop database restore isolation, SQLite commit/WAL persistence fix, and secure legacy Owner checkout session recovery; deploy validated Admin main + umn-runtime 2026-12-12T09:54Z

UMN Shop Vault binary SQLite snapshot/restore fix and schema-init persistence correction; redeploy Admin 2026-12-12T10:04Z

UMN Shop private Vault binary SQLite support validated; restart Admin on corrected runtime 2026-12-12T10:06Z

UMN Shop public tokenless entry, same-origin Shop and AI-credit checkout, signed Owner reauthentication mapping, native Shop login, and explicitly shared/revocable UMN cards; CI + runtime sync passed 2026-12-12T10:26Z
Admin restart after canonical AI-credit owner identity fix 2026-12-12T10:43Z
Deploy UMN AI Credits Finance debit reference validation, idempotent retry handling, and verified api.umn.internal TLS return via port 8443 2026-12-12T11:02Z
Repair AI Credits delivery verification: accept the Admin's CARD_AI_CREDITS_PAYMENT ledger type (retain verified legacy pending orders), and issue the shared multi-SAN TLS leaf with api.umn.internal as its primary certificate identity; deploy and sync to umn-runtime 2026-12-12T11:14Z
UMN AI Credits: add automatic idempotent recovery for pending orders with a verified durable card debit; update Billing and Usage recovery notice; regenerate API-primary multi-SAN certificate 2026-12-12T11:17Z
Deploy revised AI credit economics, detailed AI/Shop receipts, dynamic 80% Admin CPU allocation and background prompt warmup 2026-12-12T12:05Z
Deploy fully tested 10x AI credit economics, premium 100+ line AI/Shop email templates, 80% dynamic Admin CPU threads, async prompt-cache warmup; runtime sync and AI CI passed 2026-12-12T12:20Z

Deploy GPU-aware distributed AI worker scheduling and complete-response UMN chat integration 2026-12-12T13:02Z

UMN AI: repair CPU readiness assertion; report detected/active GPU separately; remove Qwen3-0.6B draft model and all speculative decoding; keep Qwen3-4B only; redeploy Admin and sync umn-runtime 2026-12-12T13:18Z
Deploy dual-model local AI (Qwen3-4B + Gemma 4 E2B), 80% Admin CPU split 40/40, GPU readiness diagnostics and selected-model routing; CI and runtime sync verified 2026-12-12T14:03Z

Deploy five-layer UMN AI caching: Q8 KV cache, prompt/prefix reuse, persistent context/history, exact full-response cache, and privacy-filtered SQLite token/conversation memory restored and saved through GitHub Actions cache. Deploy Qwen3-4B + Gemma 4 E2B and validate cold-vs-cached 30 tok/s benchmark 2026-12-12T14:50Z

Deploy verified synchronous context-cache restore, full-length response retention, private SQLite file permissions, and startup cache-database initialization. The next Admin run must wait for the previous run's always()-guarded checkpoint and GitHub Actions cache save before restoring.

Deploy live five-cache runtime metrics in UMN Hosting chat, cross-chat memory retrieval, stable exact-response hits, and Q8 KV/prefix cache reporting; restart Admin after CI + runtime sync 2026-12-12T15:52Z

Restart Admin for live AI stream telemetry, prompt-cache progress, stable persistent memory keying, and Qwen/Gemma fallback fixes 2026-12-12T16:11Z

Restart Admin with the final streamed prompt progress, live heartbeat, cache token metrics, and scoped memory fix 2026-12-12T16:14Z

Restart Admin with stable Qwen3 and Gemma systemd service startup (CPUQuota only), live AI stream telemetry and persistent memory cache fixes 2026-12-12T16:16Z

Final safety guard: do not fall back to another inference engine after partial streamed output; keep per-model stream isolation 2026-12-12T16:17Z
Deploy UMN MAX Priority Engine, AES-GCM Memory Vault, checkpointed Automation Core, Secret Chat Mode, and sixth normalized response cache; Admin CI and runtime sync verified 2026-12-13T11:35Z
Restart Admin on the workflow that now restores/checkpoints/saves the encrypted UMN MAX Memory Vault database and key alongside the AI cache 2026-12-13T11:36Z
Deploy final MAX Memory Vault recall, sixth normalized response cache and passing 65+10 AI regression tests; preserve encrypted vault state across restarts 2026-12-13T11:41Z
Restart Admin to load MAX central entitlement validator (UMN-MAX IDs, max_monthly/max_annual, 2M tokens/100K messages/100K minutes), enable Billing & Usage and expose MAX Studio 2026-12-13T11:58Z
Restart Admin to load native Secret Chat tool calling, the 52-action UMN capability registry, Qwen3.5 prefill tuning, and prompt timing diagnostics; preserve encrypted MAX Vault/cache state. 2026-12-13T13:22Z
Final Admin restart: load the bounded Secret Chat native-tool context (maximum 6 selected tools, compact history, 10k prompt cap), 52-tool registry and tool-call streaming; preserve MAX Vault and AI cache. 2026-12-13T13:34Z
Deploy final runtime-verified llama.cpp /props compatibility gating for Qwen3, Gemma4 and Qwen3.5; load the 52-action Secret Chat registry and bounded six-tool prompt path. Preserve MAX Vault, caches and user data. 2026-12-13T13:40Z
Deploy Qwen3.5 normal-Assistant prefill compression: compact last two turns, smaller context and three shorter memory records; preserve Qwen3/Gemma settings and MAX Vault/cache data. 2026-12-13T13:42Z
Restart Admin with the shared 80% aggregate CPU slice (Qwen3/Gemma), 80% inference threads, 4KB SSE reads, and adaptive KV defragmentation; preserve MAX Vault and AI cache. 2026-12-13T14:00Z
Deploy DASHBIRD Update Center: verified ZIP manifests and SHA-256, atomic file replacement, durable pre-update backups, persistent full-screen progress, HTML warning confirmations, safe downgrade, and service-specific restart orchestration; Admin API will re-exec only when its files change. CI + runtime sync verified 2026-12-14T13:28Z
Final DASHBIRD Update Center activation: preserve executable permissions in rollback archives, enforce semantic release versions, validate real ZIP builder output and inline dashboard JavaScript; final live reload 2026-12-14T13:32Z
Deploy NEXORA r23 with Mesa lavapipe + UMN Vulkan virtual GPU identity layer, prewarm Vulkan compute-device verification under gVisor, and NEXORA premature-session-stop diagnostics 2026-12-21T14:12Z
Redeploy with corrected Vulkan loader instance-link negotiation after CI compile finding; run latest NEXORA r23 prewarm and gVisor Vulkan smoke test 2026-12-21T14:15Z

Repair Vulkan implicit-layer manifest: provide required UMN_VGPU_DISABLE variable; rebuild NEXORA image and rerun Vulkan discovery + gVisor prewarm smoke checks 2026-12-21T14:26Z

Deploy corrected XDG_RUNTIME_DIR and Vulkan layer manifest; verify Vulkan discovery and compute queue under gVisor 2026-12-21T14:32Z

Deploy XDG Vulkan runtime and bounded prewarm Vulkan smoke with loader diagnostics 2026-12-21T14:35Z
NEXORA Vulkan loader manifest exports, permanent source-context cache, parallel downloads and BuildKit package caches 2026-12-21T17:05+02:00
NEXORA runtime tmpfs XDG_RUNTIME_DIR ownership/mode verification and Vulkan prewarm through actual container entrypoint 2026-12-21T17:10+02:00
NEXORA Debian Vulkan loader pre-instance enumeration trampolines, strict symbol checks and clean loader log prewarm verification 2026-12-21T17:18+02:00
BuildKit GHA runtime token exposure, shared permanent NEXORA image cache scope and source-cache regression path fix 2026-12-21T17:25+02:00
Preserve fixed umn-nexora-image BuildKit cache; remove prewarm cache deletion that could erase reusable layers 2026-12-21T17:28+02:00
Dump full Vulkan loader diagnostics on failed vulkaninfo prewarm; correct NEXORA source-cache regression assertion 2026-12-21T17:34+02:00
Restore explicit Vulkan loader negotiation, add gated layer dispatch tracing and rebuild NEXORA image r27 2026-12-21T17:42+02:00
Persist BuildKit apt/pip/Yarn cache mounts through GitHub Actions cache-dance for both CI and Admin prewarm 2026-12-21T17:48+02:00
Cache next-layer Vulkan dispatch pointers during vkCreateInstance/vkCreateDevice to prevent recursive GIPA lookup 2026-12-21T17:58+02:00
Fix NEXORA spawn 500: resolve persistent image cache home when systemd omits HOME; regression-test bash nounset 2026-12-21T18:05+02:00
Deploy NEXORA HOME-unset cache-root fix and run full authenticated JupyterHub spawn E2E 2026-12-21T18:12+02:00
Deploy Admin-owned ephemeral Tailscale auth-key issuer; RSA-encrypted Personal Runner handoff; remove all runner-side Tailscale secrets and OIDC; persist OAuth credentials only in root-only NEXORA service environment; CI + 114 NEXORA tests passed 2026-12-22

Repair NEXORA spawn recovery: serialize per-user Docker bridge creation, reuse validated existing isolated networks after concurrent requests, and extend Personal Runner admission wait to 60 minutes with a 90-minute runner boot window. Add regression tests. 2026-12-22T08:XX+02:00


NEXORA urgent recovery: restore Tailscale SSH root identity for Personal/Minecraft runners; failed spawn returns retryable HTTP 503 instead of unhandled 500; deploy latest main and restart Admin 2026-12-22T10:2x+02:00

Deploy Windows PC SSH key format compatibility, strict RSA artifact parsing, early workflow-run persistence, and live Admin Control Panel PC status/Actions links. Dedicated Windows PC and Critical Control CI passed.
