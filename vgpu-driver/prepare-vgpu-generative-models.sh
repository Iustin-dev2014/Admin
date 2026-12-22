#!/usr/bin/env bash
set -euo pipefail
ROOT="${UMN_VGPU_MODELS_DIR:-/workspace/.umn-vgpu/models}"
IMAGE="$ROOT/image/realvisxl-v5.0-lightning-Q8_0.gguf"
VIDEO_SOURCE="$ROOT/video/fastwan_ti2v_5b_source.safetensors"
VIDEO="$ROOT/video/fastwan_ti2v_5b_q8_0.gguf"
TEXT="$ROOT/video/umt5-xxl-encoder-Q4_K_M.gguf"
VAE="$ROOT/video/wan2.2_vae.safetensors"
mkdir -p "$ROOT/image" "$ROOT/video"
chmod 700 "$ROOT" "$ROOT/image" "$ROOT/video"

if [[ "${UMN_VGPU_DOWNLOAD_MODELS:-0}" != "1" ]]; then
  cat <<'EOF'
UMN vGPU MTX 3060 model assets are not downloaded automatically.
To provision the open model set (about 25 GiB peak free disk, about 20 GiB network):
  export UMN_VGPU_DOWNLOAD_MODELS=1
  bash /usr/local/bin/umn-vgpu-prepare-models
Optional: set HF_TOKEN for Hugging Face model access.
EOF
  exit 0
fi

available_kib="$(df -Pk "$ROOT" | awk 'NR==2 {print $4}')"
if [[ -z "$available_kib" || "$available_kib" -lt 26000000 ]]; then
  echo "At least 25 GiB free disk space is required for download + Q8 conversion; available KiB: ${available_kib:-unknown}" >&2
  exit 2
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required." >&2; exit 2; }
command -v sd-cli >/dev/null 2>&1 || { echo "sd-cli is missing; rebuild the NEXORA image first." >&2; exit 2; }

download() {
  local url="$1" target="$2"
  if [[ -s "$target" ]]; then echo "KEEP $target"; return; fi
  local args=(--fail --location --show-error --retry 5 --retry-delay 2 --continue-at -)
  if [[ -n "${HF_TOKEN:-}" ]]; then args+=(--header "Authorization: Bearer $HF_TOKEN"); fi
  echo "DOWNLOAD $target"
  curl "${args[@]}" "$url" --output "$target"
  test -s "$target"
}

IMAGE_URL="${UMN_VGPU_IMAGE_MODEL_URL:-https://huggingface.co/off-grid-ai/realvisxl-v5.0-lightning-GGUF/resolve/main/realvisxl-v5.0-lightning-Q8_0.gguf}"
VIDEO_SOURCE_URL="${UMN_VGPU_VIDEO_DIFFUSION_SOURCE_URL:-https://huggingface.co/FastVideo/FastWan2.2-TI2V-5B-FullAttn-Diffusers/resolve/main/transformer/diffusion_pytorch_model.safetensors}"
TEXT_URL="${UMN_VGPU_VIDEO_TEXT_ENCODER_URL:-https://huggingface.co/city96/umt5-xxl-encoder-gguf/resolve/main/umt5-xxl-encoder-Q4_K_M.gguf}"
VAE_URL="${UMN_VGPU_VIDEO_VAE_URL:-https://huggingface.co/Comfy-Org/Wan2.2_ComfyUI_Repackaged/resolve/main/split_files/vae/wan2.2_vae.safetensors}"

download "$IMAGE_URL" "$IMAGE"
download "$TEXT_URL" "$TEXT"
download "$VAE_URL" "$VAE"
if [[ ! -s "$VIDEO" ]]; then
  download "$VIDEO_SOURCE_URL" "$VIDEO_SOURCE"
  echo "QUANTIZE FastWan 2.2 TI2V 5B -> Q8_0 (CPU)"
  sd-cli -M convert --diffusion-model "$VIDEO_SOURCE" --type q8_0 -o "$VIDEO"
  test -s "$VIDEO"
  rm -f "$VIDEO_SOURCE"
fi

echo "UMN vGPU model assets ready:"
find "$ROOT" -maxdepth 2 -type f -printf '%p (%s bytes)\\n' | sort
