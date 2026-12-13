# UMN DASHBIRD — Google Colab Tesla T4 inference worker

## Purpose

This worker connects a Google Colab Tesla T4 to the private UMN DASHBIRD
control plane. It performs real \`llama.cpp\` CUDA inference and makes the GPU
selectable in Minecraft Hosting only after model-specific verification.

## Connect the GPU

1. Open Admin → DASHBIRD → GPU Manager.
2. Choose **Connect New GPU** and copy the generated Python cell.
3. In Google Colab, select a Tesla T4 GPU runtime and run the cell.
4. Keep the notebook cell running while the GPU should remain available.
5. DASHBIRD first shows the session as **Verifying AI**. It becomes
   **AI Operational** only after \`llama-server\` has answered an inference
   probe and \`nvidia-smi\` confirms GPU memory use by that exact process.

The worker uses standard Python, \`requests\`, \`subprocess\`, \`cmake\`, and
\`llama.cpp\`; it does not depend on a Colab Pro-only Python SDK. Colab runtime
eligibility and resource limits still apply. The distributed worker flow
requires an eligible paid Colab runtime with a positive Compute Units balance.
It does not bypass Free-tier limits.

## Model handling

The worker verifies these model aliases individually:

- \`qwen3:4b\` — Qwen3-4B Q4_K_M.
- \`gemma4:e2b\` — Gemma 4 E2B instruction-tuned Q4_0.
- \`qwen35:4b\` — Qwen3.5-4B Q4_K_M plus its official vision projector.

Models are loaded one at a time to fit the Tesla T4's VRAM. The notebook
downloads and caches model files in its current runtime, tests each model,
then keeps the worker online. When a job selects a different model, the worker
stops the current local process and starts the requested verified model.

A model appears in Minecraft Hosting only if that specific model passed the
startup inference probe. The GPU itself may be online while one model is
unavailable.

## Private job transport

- The Colab worker makes outbound HTTPS requests to the temporary DASHBIRD
  pairing tunnel and pulls authenticated jobs.
- \`llama-server\` binds only to \`127.0.0.1\` inside Colab.
- Colab does not expose a public inference endpoint, SSH server, shell, or
  general-purpose web service.
- Each pairing uses a random session token. Admin stores only its hash.
- Pairing is restricted to the single verified Owner account on this Admin
  control plane. Jobs are checked against that account and the selected model.
- The worker accepts only bounded OpenAI-compatible inference payloads and
  returns the complete response to Admin.

## Routing and availability

Admin merges verified Colab devices into \`/api/ai/providers\`. Minecraft Hosting
Need Help and MAX Secret Chat refresh this inventory every 10 seconds.

- **GPU** sends the request only to the selected verified GPU. If that GPU
  fails, Admin returns an error instead of silently switching to CPU.
- **Auto** prefers an eligible GPU worker and can continue through the existing
  UMN worker/Admin CPU routing if the Colab worker is unavailable.
- **CPU** does not use a Colab GPU.
- A missed heartbeat expires the device lease; it disappears from the
  selectable online GPU list. A stopped/restarted Admin revokes old pairing
  tokens and requires a fresh association.

Colab GPU execution is owner-only. Do not expose the Colab runtime or use it
as a compute service for other users. Colab availability, GPU assignment,
runtime lifetime, and performance remain controlled by Google and are not
guaranteed.
