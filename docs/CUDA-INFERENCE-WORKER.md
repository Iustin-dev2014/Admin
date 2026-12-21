# UMN private CUDA inference worker

This package turns an owner-controlled NVIDIA GPU host into a real llama.cpp inference worker for DASHBIRD Admin. It is not a telemetry agent: it starts `llama-server`, waits for its health endpoint, then registers that exact model/GPU with Admin and renews the lease every 20 seconds.

## Requirements

- Linux host with an NVIDIA GPU and working NVIDIA driver (`nvidia-smi`).
- CUDA-enabled llama.cpp build with `llama-server` available.
- Host enrolled in the UMN private Tailscale network and tagged `tag:umn-instance`; the Admin ACL must permit it to reach the Admin API and the worker port.
- The instance identity must already be known to Admin's owner/instance registry.
- A GGUF file compatible with the selected model.

## Install

Copy `scripts/umn-inference-worker.py` to `/opt/umn-ai/umn-inference-worker.py` and make it executable. Install `systemd/umn-inference-worker@.service` as `/etc/systemd/system/umn-inference-worker@.service`.

Build llama.cpp with CUDA, for example:

```bash
cmake -S . -B build -DGGML_CUDA=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release -j
```

Create one environment file per model at `/etc/umn-ai/worker-qwen3.env` or `worker-gemma4.env`. Example:

```ini
UMN_INSTANCE_ID=YOUR_REGISTERED_INSTANCE_ID
UMN_ADMIN_URL=http://admin.umn.internal:8787
UMN_WORKER_MODEL=qwen3:4b
UMN_MODEL_PATH=/var/lib/umn-ai/models/qwen3-4b-instruct-q4_k_m.gguf
UMN_WORKER_TOKEN=GENERATE_A_RANDOM_48_BYTE_URLSAFE_TOKEN
LLAMA_SERVER_BIN=/opt/llama.cpp/build/bin/llama-server
UMN_CONTEXT_SIZE=8192
UMN_GPU_LAYERS=99
```

For Gemma, use `UMN_WORKER_MODEL=gemma4:e2b`, the matching GGUF, and `worker-gemma4.env`. The service derives the model's registered port (Qwen 11435, Gemma 11436, Qwen3.5 11437); override only if Admin's model configuration is changed in lockstep.

Protect the env file (`chmod 600`) and start the chosen model:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now umn-inference-worker@qwen3
```

Use `@gemma4` for the Gemma env file named `worker-gemma4.env`. Check `journalctl -u umn-inference-worker@qwen3 -f` and `/var/log/umn-llama-server.log`.

## Safety and verification

- The worker advertises CUDA only after `nvidia-smi` sees an NVIDIA GPU and llama.cpp reports CUDA in `--version`. If your build omits the backend string, verify the binary/build yourself before setting `UMN_LLAMA_CUDA_VERIFIED=1`.
- The registration request is authenticated by Admin's existing Tailscale tag and owner/instance checks. The random worker token protects the llama.cpp OpenAI-compatible endpoint.
- Admin expires workers after 45 seconds without a successful heartbeat. The agent renews every 20 seconds and sends an offline state on clean shutdown.
- The Admin endpoint is per registered instance. The worker must be reachable over the private tailnet at its configured model port.
- Do not expose the worker port to the public internet.
- A successful lease proves connectivity; perform a real chat with compute target GPU to verify inference.
