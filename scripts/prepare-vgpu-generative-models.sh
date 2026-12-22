#!/usr/bin/env bash
set -euo pipefail
ROOT="${UMN_VGPU_MODELS_DIR:-/workspace/.umn-vgpu/models}"
mkdir -p "$ROOT/image" "$ROOT/video"
chmod 700 "$ROOT" "$ROOT/image" "$ROOT/video"

download_if_configured() {
  local url_var="$1" file="$2"
  local url="${!url_var:-}"
  if [[ -z "$url" ]]; then
    echo "SKIP $file (set $url_var to download this model asset)"
    return
  fi
  local args=(--fail --location --show-error --retry 4 --retry-delay 2 --continue-at -)
  if [[ -n "${HF_TOKEN:-}" ]]; then args+=(--header "Authorization: Bearer $HF_TOKEN"); fi
  curl "${args[@]}" "$url" --output "$file"
}

download_if_configured UMN_VGPU_IMAGE_MODEL_URL "$ROOT/image/sdxl-turbo.safetensors"
download_if_configured UMN_VGPU_VIDEO_DIFFUSION_MODEL_URL "$ROOT/video/ltx-2.3-22b-dev-UD-Q4_K_M.gguf"
download_if_configured UMN_VGPU_VIDEO_LLM_URL "$ROOT/video/gemma-3-12b-it-qat-UD-Q4_K_XL.gguf"
download_if_configured UMN_VGPU_VIDEO_CONNECTORS_URL "$ROOT/video/ltx-2.3-22b-dev_embeddings_connectors.safetensors"
download_if_configured UMN_VGPU_VIDEO_VAE_URL "$ROOT/video/ltx-2.3-22b-dev_video_vae.safetensors"
download_if_configured UMN_VGPU_VIDEO_AUDIO_VAE_URL "$ROOT/video/ltx-2.3-22b-dev_audio_vae.safetensors"

echo "Expected UMN vGPU model assets:"
find "$ROOT" -maxdepth 2 -type f -printf '%p (%s bytes)\n' | sort
echo "No weights are downloaded unless the matching *_URL environment variable is provided."
