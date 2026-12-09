UMN Admin AI gateway deployment trigger
Updated: 2026-12-09
Includes optional provider validation, private AI gateway, owner-approved UMN Mail sending, and sanitized DASHBIRD context.

Redeploy after Python 3.12 runtime pin and current provider adapter models.
Verified API models: GPT-6.2 Sol, Gemini 3.8 Flash, Claude Haiku 5.5, Grok 4.6.

Restart after enabling unprivileged port 80 for the Admin browser gateway.

Restart with the Minecraft HTTP landing gateway on 18080 behind Tailscale port-80 NAT redirect; avoids privileged Python socket binding.

Restart after correcting GitHub App JWT issuer types for PyJWT 2.10 in the Admin API and encrypted state bridge.

Restart with resilient managed-Root-CA fallback and automatic repair of incomplete Mail CA pairs for Outlook-compatible TLS.

Restart after correcting the final PyJWT issuer in the UMN Mail signed-backup publisher; the prior run verified IMAPS/SMTPS certificates and then stopped Stalwart only because backup JWT signing failed.

Restart after replacing Gemini startup generation probe with the official model-metadata GET, short bounded timeouts, one retry, and transient-network fail-open so Admin startup cannot disable configured AI.

Restart after fixing the GITHUB_ENV newline export so UMN_AI_ENABLED=true reaches the Admin server process and the AI gateway accepts Hosting requests.
