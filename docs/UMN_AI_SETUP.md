# UMN AI provider configuration

The optional AI integration is configured only on the Admin repository. The
provider key is never copied to Minecraft Hosting and is never returned by the
Admin API.

## Add the two repository secrets

In GitHub, open **Iustin-dev2014/Admin → Settings → Secrets and variables →
Actions → New repository secret** and create both:

- `UMN_AI_API_PROVIDER`: exactly one of `ChatGPT`, `Gemini`, `Claude`, or `Grok`.
- `UMN_AI_API_KEY`: the API key created in that provider's developer console.

These legacy values remain supported as a single-provider fallback. For multiple providers, configure the JSON secret below. The assistant uses external providers in order, then falls back to local Ollama on Admin.

After adding or changing either secret, rerun **UMN Admin Node V-2.0** (or push
the Admin deployment trigger) so the Admin process receives the new environment.

## Provider model defaults

- ChatGPT: `gpt-6.2-sol`
- Gemini: `gemini-3.8-flash`
- Claude: `claude-haiku-5-5`
- Grok: `grok-4.6`

## Security boundaries

- Secrets are read only by the Admin workflow and Admin API process.
- Minecraft Hosting sends authenticated chat requests to the private Admin
  Tailscale API. It never receives either provider secret.
- The model receives sanitized technical documentation and the current
  instance's non-secret context, not credentials, cookies, tokens, private keys,
  or other users' private data.
- Any mutating action is presented in the Hosting UI and requires an explicit
  per-action **Allow** confirmation. Email sending is limited to the Owner's
  active UMN Mailbox and the full recipients, subject, and body are shown before
  confirmation.


## Multi-provider failover (up to 10 keys)

Create the optional repository secret `UMN_AI_PROVIDERS_JSON` in the same
Admin Actions secrets page. Use a JSON array, ordered by preferred provider:

```json
[
  {"provider": "Gemini", "api_key": "KEY_1"},
  {"provider": "ChatGPT", "api_key": "KEY_2"},
  {"provider": "Claude", "api_key": "KEY_3", "model": "claude-haiku-5-5"},
  {"provider": "Grok", "api_key": "KEY_4"}
]
```

The list accepts at most ten entries. `provider` must be exactly `ChatGPT`,
`Gemini`, `Claude`, or `Grok`; `api_key` is required; `model` is optional and
otherwise uses the Admin's configured default. A legacy provider/key pair is
also accepted as a final compatibility entry when fewer than ten JSON entries
are present. Keep the whole JSON value in the GitHub secret; never commit keys
to a repository file. The Admin gateway redacts keys from errors and tries the
next provider only before sending the first streamed token, avoiding duplicate
or partially repeated AI actions.

## Local Ollama fallback

Admin installs Ollama in its active runner and pulls `qwen3:4b`. The API
listens only on `127.0.0.1:11434`. In Cloud mode, all configured cloud slots
are attempted in priority order and then the gateway can fall back to local
Ollama. In Local mode, cloud providers are never attempted. GitHub-hosted
runner storage is temporary, so the workflow restores Ollama and its model
from the persistent Actions cache for each new Admin session.

## UMN AI Performance Engine

Admin installs or probes all five requested CPU optimization components:

- **oneDNN** (`libdnnl-dev`): optimized neural-network primitives; only active
  when an inference backend is linked against it.
- **OpenBLAS** (`libopenblas-dev`): optimized BLAS/LAPACK routines; only active
  in backends that link to OpenBLAS.
- **Intel oneAPI Toolkit**: provisioned on detected Intel CPU runners when disk
  headroom permits; its libraries and compiler are used only by compatible builds.
- **OpenVINO GenAI**: an alternative CPU inference path. A model must first be
  exported/converted to a compatible OpenVINO format.
- **Apache TVM**: an alternative compilation path. It requires a supported
  model export and compatible compiled backend.

Ollama remains the primary runtime. Installing these packages does not
magically accelerate a prebuilt Ollama model: the engine records hardware,
availability, backend requirements and Ollama benchmark data in
`runtime/umn-ai-performance.json`. It does not switch inference to OpenVINO or
TVM until a compatible model build has been verified.

## Minecraft Hosting runner workers

An active authenticated Hosting runner can expose a small Ollama worker only
on its Tailscale IPv4 address. The runner firewall accepts port `11434` only
from the Admin Tailscale IP. The worker sends a 25-second resource heartbeat;
Admin accepts it only from an authenticated UMN Tailscale peer and expires it
after 90 seconds. Capacity is advertised only when CPU and free RAM headroom
remain. Workers run one inference at a time with the configured `qwen3:4b` model and
are capped at 50% of runner CPU capacity. Admin Ollama is capped at 80% of
Admin CPU capacity. The worker runs at low OS scheduling priority, and
Minecraft remains the priority workload.
For each local request, Admin and every currently healthy Hosting worker
can receive the same prompt concurrently; the first backend to produce a token
wins and its stream continues while the other in-flight requests are cancelled. This uses the configured 80% Admin
and 50% per-worker CPU budgets without pretending to shard a single model
across separate machines. When Hosting ends, its worker naturally disappears
and Admin removes the stale heartbeat.

## Security and operations

External provider keys remain exclusively in Admin GitHub Actions secrets and
the Admin process environment. Hosting receives only generated AI answers and
its own worker heartbeat configuration; it never receives external provider
keys. Model-generated operations remain subject to Hosting's independent role
checks and explicit per-action Owner/role approval. Ollama is bound to loopback
on Admin and to a private, firewall-restricted Tailscale address on Hosting.


## Local/cloud selection and tokenized Admin gateway

Minecraft Hosting Need Help exposes two explicit modes: local Ollama on DASHBIRD Admin, or one configured cloud provider slot. The UI lists all ten slots but exposes only configured provider names; API credentials never leave Admin. A local-mode selection requires the in-page UMN warning acknowledgement.

Hosting resolves `api.umn.internal` to the Admin Tailscale address and uses the private Admin API on port `8787`. Before each chat request it obtains a one-use, 180-second bearer token from `/api/ai/ollama/token`, bound to the instance, selected mode, and cloud slot. The token is consumed by the corresponding chat endpoint and cannot be replayed.

Ollama itself remains bound to `127.0.0.1:11434` on Admin. That loopback address is intentionally used only by the Admin process; Hosting never connects to Ollama directly. Model load/read timeouts allow up to three minutes, and the model is kept warm for 30 minutes.

Before every local inference, the UMN AI Performance Engine checks and initializes the available oneDNN, OpenBLAS, Intel oneAPI, OpenVINO, and Apache TVM components. A component is used for inference acceleration only when the installed backend and model format are compatible; Intel-only or alternate-runtime components may be reported as not applicable rather than falsely claimed as active.


## Monthly AI usage quotas and monitoring

Each UMN account starts with three independent monthly free quotas:

- 200 AI messages.
- 200,000 estimated tokens (input plus output).
- 100 minutes of AI processing time.

The first exhausted quota blocks further AI generation for that account until
the UTC monthly reset or an Admin changes the limit. The usage ledger is
account-scoped, persisted in `database/ai-usage.json`, and includes message
counts, estimated input/output tokens, processing time, gateway CPU time,
daily totals, gateway CPU seconds, gateway peak RSS, runner contribution and recent provider/request events. Token usage is explicitly an
estimate based on UTF-8 input/output size, not a provider's billable tokenizer
count.

Need Help displays the account's monthly usage bars, remaining allowances,
reset date and a link to request additional quota. DASHBIRD Admin exposes
**AI Usage** in the navigation. The same page shows the latest five-component
CPU optimizer readiness report. Master Admin can select a registered account,
inspect its daily charts and request history, and change all three quotas.
Changes are written immediately and audited.

Local inference checks the five optimization components on every local request.
The per-request report distinguishes initialized runtimes from unavailable or
not-applicable components; it never claims that an unlinked library is
accelerating Ollama.
