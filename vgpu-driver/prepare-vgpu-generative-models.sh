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
  local url="$1" target="$2" expected_sha="$3"
  if [[ -s "$target" ]]; then
    set -- $(sha256sum "$target")
    if [[ -z "$expected_sha" || "$1" == "$expected_sha" ]]; then echo "KEEP $target"; return; fi
    rm -f "$target"
  fi
  local args=(--fail --location --show-error --retry 5 --retry-delay 2 --continue-at -)
  if [[ -n "${HF_TOKEN:-}" ]]; then args+=(--header "Authorization: Bearer $HF_TOKEN"); fi
  echo "DOWNLOAD $target"
  curl "${args[@]}" "$url" --output "$target"
  test -s "$target"
  if [[ -n "$expected_sha" ]]; then
    local actual_sha
    set -- $(sha256sum "$target")
    actual_sha="$1"
    if [[ "$actual_sha" != "$expected_sha" ]]; then rm -f "$target"; echo "SHA-256 mismatch for $target" >&2; exit 3; fi
  fi
}

IMAGE_URL="${UMN_VGPU_IMAGE_MODEL_URL:-https://huggingface.co/off-grid-ai/realvisxl-v5.0-lightning-GGUF/resolve/main/realvisxl-v5.0-lightning-Q8_0.gguf}"
VIDEO_SOURCE_URL="${UMN_VGPU_VIDEO_DIFFUSION_SOURCE_URL:-https://huggingface.co/FastVideo/FastWan2.2-TI2V-5B-FullAttn-Diffusers/resolve/main/transformer/diffusion_pytorch_model.safetensors}"
TEXT_URL="${UMN_VGPU_VIDEO_TEXT_ENCODER_URL:-https://huggingface.co/city96/umt5-xxl-encoder-gguf/resolve/main/umt5-xxl-encoder-Q4_K_M.gguf}"
VAE_URL="${UMN_VGPU_VIDEO_VAE_URL:-https://huggingface.co/Comfy-Org/Wan-2.2/resolve/main/split_files/vae/wan2.2_vae.safetensors}"

download "$IMAGE_URL" "$IMAGE" "394933bd1db6b2c7792d4a3db05583d571d296b61a6bd6987f1d7d9ae2971c98"
download "$TEXT_URL" "$TEXT" "17cf97a5bbbc60a646d6105b832b6f657ce904a8a1ad970e4b59df0c67584a40"
download "$VAE_URL" "$VAE" "e40321bd36b9709991dae2530eb4ac303dd168276980d3e9bc4b6e2b75fed156"
if [[ ! -s "$VIDEO" ]]; then
  download "$VIDEO_SOURCE_URL" "$VIDEO_SOURCE" "a1cf4acd5d0242ca0cad68e115064f4ac7e748686c9cf0da050ce87decc6b9bf"
  echo "QUANTIZE FastWan 2.2 TI2V 5B -> Q8_0 (CPU)"
  sd-cli -M convert --diffusion-model "$VIDEO_SOURCE" --type q8_0 -o "$VIDEO"
  test -s "$VIDEO"
  rm -f "$VIDEO_SOURCE"
fi

echo "UMN vGPU model assets ready:"
find "$ROOT" -maxdepth 2 -type f -printf '%p (%s bytes)\\n' | sort
