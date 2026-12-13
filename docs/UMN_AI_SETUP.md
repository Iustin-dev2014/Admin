# UMN AI and Distributed AI Center

The UMN AI gateway is coordinated by Admin. Provider credentials and the
per-account AI ledger remain exclusively on Admin. Minecraft Hosting is an
authenticated client and, when its runner is active, may also host an isolated
llama.cpp inference worker for the same UMN account.

## Cloud provider secrets

Create these repository secrets in **Iustin-dev2014/Admin → Settings → Secrets
and variables → Actions**:

- `UMN_AI_API_PROVIDER`: one of `ChatGPT`, `Gemini`, `Claude`, or `Grok`.
- `UMN_AI_API_KEY`: the matching provider API key.
- Optional `UMN_AI_PROVIDERS_JSON`: an ordered array of up to ten provider
  entries for failover.

In Cloud mode, configured providers are tried in the selected order. In Local
mode, cloud providers are never attempted. Provider keys are never sent to
Minecraft Hosting or to an inference worker.

## Model and Admin runtime

- Runtime: official `ggml-org/llama.cpp` / `llama-server`.
- Target model: `Qwen3-4B-Q4_K_M.gguf` from `ggml-org/Qwen3-4B-GGUF`.
- API alias: `qwen3:4b`.
- Admin endpoint: `http://127.0.0.1:11434` (loopback only).
- Health: `GET /health`.
- Chat: OpenAI-compatible `POST /v1/chat/completions`.
- Model weights and the compiled llama.cpp tree are cached between compatible
  GitHub Actions runs; a cold runner may need to download the model and compile
  the runtime before it can serve requests.
- A Qwen3-0.6B Q4_K_M draft model is downloaded when available and checksum
  verified. Speculative decoding is enabled only when the installed
  `llama-server` advertises the required flags; otherwise the stable
  target-only path is used.

Admin retains an **80% total CPU capacity budget**. For N logical CPUs, the
systemd CPU quota is N×80%, and inference/prompt threads are derived from that
same budget without the old four-thread cap. The runtime enables Release mode,
`GGML_NATIVE`, OpenMP and OpenBLAS where linked. Prompt caching and cache
reuse are enabled; the exact shared UMN system prompt is warmed asynchronously.
The runtime uses an 8192-token context, 2048 batch size, 1024 micro-batch,
one inference slot, Q8 KV cache, Jinja templates, and reasoning disabled for
the normal short-form Hosting assistant. Flash Attention and speculative
decoding are enabled only when the built binary supports them.

## Automatic GPU detection

Both the Admin workflow and the Minecraft Hosting worker workflow scan the
actual runner before building llama.cpp. A compatible detected GPU backend is
used when its driver and compiler/toolchain are present:

- NVIDIA CUDA: `nvidia-smi` and `nvcc`.
- AMD ROCm: `rocminfo` and `hipcc`.
- Intel SYCL: `sycl-ls` and `icx`.
- Vulkan: `vulkaninfo`, `glslc`, and a physical integrated/discrete GPU.

The model is offloaded to GPU layers when that backend is successfully built.
If the GPU build or runtime fails, the node retries on CPU. If no supported GPU
is detected, it runs CPU-only. GPU presence is not inferred from a generic
virtual display or a software Vulkan device. The performance report records
the detected backend and active layer count; it does not claim GPU acceleration
when the runtime has fallen back to CPU.

## Distributed AI Center

When a Minecraft Hosting session is active, its runner can start a private
Qwen3 llama.cpp worker on port 11435. The model and runtime are restored from
the Hosting repository's Actions cache when available. The worker is bound to
its Tailscale IPv4 address, not a public interface, and requires a randomly
generated per-run API key. That key is held only in runner memory/runtime files
and Admin's process memory; it is not written to Git or logged.

The worker sends an authenticated heartbeat to Admin every 15 seconds. Admin
issues a 45-second in-memory lease, removes workers whose heartbeat expires,
and only schedules a request to a worker registered under the same UMN
account. Workers from different accounts are never pooled. A worker is
considered available only after its local llama-server health check succeeds.

Scheduling behavior:

1. Admin sorts the current account's healthy workers by active request count,
   CPU load, and available memory.
2. One complete inference request is assigned to an available worker. A worker
   handles at most one active request at a time and has a **50% total CPU
   capacity budget** (N logical CPUs → N×50% systemd CPU quota).
3. Concurrent requests can be spread across different active Hosting runners.
4. If no worker is healthy or all workers are busy, Admin's local llama.cpp
   process handles the request using its 80% CPU budget.
5. If a worker drops during generation, its partial output is discarded and
   Admin retries the request rather than mixing two partial answers.
6. If Admin restarts, workers re-register on their next heartbeat. If a runner
   stops, its lease expires automatically.

This is **distributed request scheduling**, not model tensor sharding: one
message is executed completely by one worker or by Admin. We deliberately do
not expose llama.cpp RPC or allow a request to be split across untrusted
runner processes. The upstream RPC backend is experimental and documented as
fragile/insecure for sensitive environments. This design increases concurrent
capacity and provides automatic worker failover; it does not make one
individual model computation mathematically instantaneous or guarantee that
every runner contributes to every single message.

The assistant's Local mode buffers the final answer and sends it to the UI only
when generation is complete. While waiting, Hosting displays an animated
three-dot typing bubble in the assistant's chat stream. Cloud mode retains its
existing live token display.

## Latency and practical limits

UMN removes avoidable waits: model processes stay warm during their runner
session, shared prompts are prewarmed, prompt/KV cache reuse is enabled,
speculative decoding is used when supported, and concurrent requests can be
distributed. Model inference still requires actual compute; no implementation
can guarantee zero milliseconds for every prompt. The first cold start on a
new runner is slower because model weights and the runtime may need to be
downloaded/built. Later compatible runs can reuse the Actions cache.

## Security and data boundaries

- Worker registration is restricted to the private Tailscale instance tag and
  the instance's validated Owner/account context.
- Worker API keys are per-run, sent only over the encrypted Tailscale network,
  and are not exposed to the browser.
- Only workers belonging to the requesting UMN account can receive that
  account's prompt.
- No worker receives cloud provider API keys, Owner passwords, session
  cookies, private keys, or another account's conversation history.
- The model receives sanitized technical documentation and the current
  instance's non-secret context. Mutating operations still require the
  explicit per-action confirmation displayed in Hosting; Hosting role
  permissions remain enforced by the application.
- Hosting's worker service is stopped at the end of its session. Admin removes
  stale workers automatically after missed heartbeats.

## Monitoring and usage limits

The performance report is written to `runtime/umn-ai-performance.json`. It
records CPU features, detected GPU backend/device/layer count, runtime version,
OpenMP/OpenBLAS linkage, llama-server health, and resource budgets. It
distinguishes the current measured remote-runner CPU usage from the configured
50% per-runner cap.

Monthly account quotas remain independent:

- 200 AI messages.
- 200,000 estimated input/output tokens.
- 100 minutes of AI processing time.

The UTC monthly reset, account usage ledger, audit trail and Admin quota
controls remain unchanged.

## Local/cloud selection

Minecraft Hosting Need Help exposes two explicit modes: Local (Distributed AI
Center first, Admin local fallback) or one configured cloud provider slot.
Local mode requires the in-page UMN warning acknowledgement. The UI shows the
number of active workers and how many report a supported GPU, without exposing
worker IP addresses or API keys. The legacy `/api/ai/ollama/token` route
remains temporarily available as a backwards-compatible alias for older
Hosting releases.


## DASHBIRD Colab Tesla T4 worker

DASHBIRD GPU Manager can pair an owner-controlled Google Colab Tesla T4 as a
private pull worker. See [COLAB-T4-INFERENCE-WORKER.md](COLAB-T4-INFERENCE-WORKER.md)
for setup and operational details.

Unlike the earlier telemetry-only integration, the worker now builds CUDA
llama.cpp inside Colab, downloads and individually tests Qwen3-4B, Gemma 4 E2B,
and Qwen3.5-4B Vision, then reports only successfully tested model aliases.
It loads one model at a time and switches models between requests.

Colab makes outbound authenticated job-pull requests to DASHBIRD. The model
server remains bound to loopback inside Colab; no public Colab inference API,
SSH endpoint, or remote shell is exposed. Pairing is bound to the single
verified Owner account on the Admin control plane. Need Help and MAX Secret
Chat receive the verified device/model inventory from Admin and refresh it
every ten seconds.

A Colab GPU is not selectable merely because pairing or telemetry succeeded.
Admin requires a real inference response and a positive NVIDIA process-memory
report for the llama-server process before marking a model supported.
Explicit GPU requests never silently fall back to CPU; Auto may use the
existing UMN worker/Admin CPU route if the Colab worker is unavailable.

The Python implementation uses standard notebook-compatible Python and
system tools, not a Colab Pro-only SDK. The distributed worker still requires
an eligible paid Colab runtime with positive Compute Units. Runtime lifetime,
GPU assignment and performance are variable and not guaranteed. The worker
is restricted to the verified Owner; it must not be offered as a compute
service to other users.

The Qwen3.5 model weights include the official vision projector, but the
current UMN chat request schema accepts text-only message content. Image
upload/forwarding through Need Help and Secret Chat remains a separate
integration task.
