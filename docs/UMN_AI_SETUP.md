# UMN AI provider configuration

The optional AI integration is configured only on the Admin repository. Provider
keys remain exclusively in Admin GitHub Actions secrets and the Admin process.

## Cloud provider secrets

Create these repository secrets in **Iustin-dev2014/Admin → Settings → Secrets
and variables → Actions**:

- `UMN_AI_API_PROVIDER`: one of `ChatGPT`, `Gemini`, `Claude`, or `Grok`.
- `UMN_AI_API_KEY`: the matching provider API key.
- Optional `UMN_AI_PROVIDERS_JSON`: an ordered array of up to ten provider
  entries for failover.

The gateway tries the selected provider first and can fall back to the central
local model. In Local mode, cloud providers are never attempted. Keys are never
sent to Minecraft Hosting.

## Central local inference: llama.cpp

Admin is the only machine that installs or runs a local inference runtime.
The primary local runtime is **llama.cpp / llama-server**, built from the
official `ggml-org/llama.cpp` source repository.

- Model: `Qwen3-4B-Q4_K_M.gguf` from `ggml-org/Qwen3-4B-GGUF`.
- API alias: `qwen3:4b`.
- Model file: `.umn-ai-models/Qwen3-4B-Q4_K_M.gguf`.
- API: `http://127.0.0.1:11434`, loopback only.
- Health: `GET /health`.
- Chat: OpenAI-compatible `POST /v1/chat/completions`.
- Streaming is enabled for user-facing chat.
- The model is quantized to Q4_K_M (approximately 2.5 GB on disk).
- The server is CPU-only: `--n-gpu-layers 0`; CUDA, Vulkan, SYCL and Metal
  backends are disabled in the Admin build.
- The server is configured for one active inference slot to avoid oversubscribing
  the small Admin runner.

The model is downloaded into the Actions cache and reused across Admin sessions.
The llama.cpp source is built on the active runner so `GGML_NATIVE=ON` can
optimize for that runner's detected CPU instruction set. The build enables
OpenMP and OpenBLAS. OpenBLAS can improve supported prompt/batch matrix
operations; it does not automatically accelerate token-by-token generation.
The build uses Release mode.

## CPU budget and tuning

The llama-server systemd service is capped at **80% of the Admin runner's total
logical CPU capacity**. For a runner with N logical CPUs, systemd receives
`CPUQuota=N*80%`. The generation and batch thread counts are selected from the
same 80% budget, capped at four threads. The service runs at a lower scheduling
priority (`Nice=5`) so other Admin services retain responsiveness.

The runtime enables:
- CPU-native compilation based on detected CPU features.
- OpenMP.
- OpenBLAS where linked by the build.
- CPU-only execution, with zero GPU layers.
- A bounded context (3072 tokens), batch size (256), and micro-batch size (128).
- One parallel model slot, Q8 KV cache, Jinja chat templates, and reasoning
  disabled for the normal short-form Hosting assistant.
- Loopback-only binding and health/API smoke tests.

oneDNN, OpenVINO, Apache TVM and Intel oneAPI are not blindly installed or
reported as active accelerators. They are separate libraries/toolchains or
alternative inference backends; installing them alongside llama.cpp does not
make llama.cpp use them. The performance report distinguishes actual linked
libraries and active runtime features from unavailable or inapplicable ones.

## Hosting integration

Minecraft Hosting is an authenticated API client only. It does not install
Ollama, llama.cpp, GGUF models, or any local AI worker. Hosting sends one-use,
short-lived authenticated streaming requests to the Admin gateway over private
Tailscale. The Admin gateway alone generates local answers. Hosting now uses `/api/ai/llama/token`. The legacy
`/api/ai/ollama/token` route remains temporarily available as a backwards-
compatible alias for older Hosting releases.

The model receives sanitized technical documentation and the current
instance's non-secret context, not credentials, cookies, tokens, private keys,
or other users' private data. Mutating operations still require the explicit
per-action confirmation displayed in Hosting. Role permissions remain enforced
by the Hosting application.

## Distributed CPU capacity and security

Hosting runner CPU is **not pooled** into the Admin model. The llama.cpp RPC
backend can expose remote CPU devices, but the upstream project explicitly
describes it as proof-of-concept, fragile and insecure, and says never to run it
in a sensitive environment. UMN contains private Admin, mail, account and
infrastructure services, so this RPC service is intentionally not built,
started, or exposed on Tailscale.

Consequently:
- Admin local inference is capped at 80% of Admin CPU capacity.
- Hosting runner contribution is 0%; Hosting remains an API client.
- No separate per-runner models are installed.
- No unprotected RPC ports are opened.
- A future distributed-inference design must provide authenticated transport,
  worker isolation, resource limits, authorization, health checks and security
  testing before any runner is allowed to contribute compute.

## Monitoring and usage limits

The performance report is written to `runtime/umn-ai-performance.json`. It
records CPU model/features, runtime version, CPU-only policy, OpenMP/OpenBLAS
link status, llama-server health, benchmark results, and the 80% CPU budget.
It does not claim that a library accelerates inference unless the active
llama.cpp binary actually links to it.

Monthly account quotas remain independent:
- 200 AI messages.
- 200,000 estimated input/output tokens.
- 100 minutes of AI processing time.

The UTC monthly reset, account usage ledger, audit trail and Admin quota
controls remain unchanged.

## Local/cloud selection

Minecraft Hosting Need Help continues to expose two explicit modes: local
llama.cpp on DASHBIRD Admin, or one configured cloud provider slot. The UI
lists configured provider names only; API credentials never leave Admin. Local
mode requires the in-page UMN warning acknowledgement. The legacy token route
name is retained to avoid breaking older Hosting releases.
