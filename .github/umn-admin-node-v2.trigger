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

Repair Nextcloud UMN native login HTTP 500: provision per-user files root before completing authentication; stop attempting to set unverified Nextcloud primary email. Deploy Admin only, preserve all persistent Nextcloud/UMN Cloud data. 2026-12-18T12:02Z

Fix native Nextcloud email login alias resolution in UMN user backend. 2026-12-18T12:15Z

Nextcloud 32+ email login now resolves the supplied email to canonical UMN username through IGetUserNameFromLoginNameBackend. 2026-12-18T12:19Z

Redeploy after PHP syntax correction for Nextcloud email login resolver. 2026-12-18T12:23Z

Restore the last known working UMN shared-identity Nextcloud login backend; deploy Admin only and preserve all user data. 2026-12-18T12:26Z

Restore the confirmed working 2026-12-17 17:02 UTC UMN Shared Identity Nextcloud bootstrap (Application.php); preserve all Nextcloud and UMN Cloud user/file data; deploy Admin only; do not touch Minecraft Hosting. 2026-12-18T13:00Z
Restore the exact first-confirmed working 2026-12-17 17:02 Europe/Bucharest classic Nextcloud login: native umn_auth backend registered at bootstrap, shared UMN SQLite accounts DB mounted read-write, PBKDF2 email/username password authentication, and global /UMN Cloud WebDAV mount using logincredentials. Keep user_oidc and umn_cloud_sso disabled and absent. Preserve all accounts, passwords, Nextcloud metadata, and Cloud files. Deploy Admin only after Cloud CI passes; do not touch Minecraft Hosting. 2026-12-18T13:01Z
Deploy the CI-verified classic UMN Shared Identity backend plus canonical UMN Cloud root WebDAV mount at / (logincredentials); enable sharing, writable access and filesystem_check_changes=1; keep OIDC absent; preserve all accounts and files; Admin only, do not touch Minecraft Hosting. 2026-12-18T13:10Z
Deploy the CI-verified classic UMN password backend and UMN Cloud root mount. Keep OIDC absent. Use Nextcloud's native lazy home-folder initialization with an empty skeleton directory so first login does not copy broken template files; preserve all account and Cloud data. Admin only; do not touch Minecraft Hosting. 2026-12-18T13:20Z
