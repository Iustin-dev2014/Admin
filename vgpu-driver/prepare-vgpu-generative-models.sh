#!/usr/bin/env bash
set -Eeuo pipefail
umask 022
if [[ "${UMN_VGPU_DOWNLOAD_MODELS:-0}" != "1" ]]; then
  echo "UMN vGPU models are provisioned by the NEXORA runner into a persistent read-only host cache. This helper is Admin-only."
  exit 0
fi
if [[ "$(id -u)" != "0" ]]; then
  echo "The MTX 3060 model cache can only be prepared by the runner's privileged provisioning task." >&2
  exit 2
fi
ROOT="${UMN_VGPU_MODELS_DIR:-/models}"
[[ "$ROOT" = /* ]] || { echo "UMN_VGPU_MODELS_DIR must be absolute." >&2; exit 2; }
[[ ! -L "$ROOT" ]] || { echo "Refusing symlink model-cache root: $ROOT" >&2; exit 2; }
mkdir -p "$ROOT/image" "$ROOT/video"
touch "$ROOT/.umn-vgpu-write-test"
rm -f "$ROOT/.umn-vgpu-write-test"
chmod 0755 "$ROOT" "$ROOT/image" "$ROOT/video"
MIN_FREE_KIB=15000000
available_kib="$(df -Pk "$ROOT" | awk 'NR==2 {print $4}')"
if [[ -z "$available_kib" || "$available_kib" -lt "$MIN_FREE_KIB" ]]; then
  echo "MTX 3060 needs at least 15 GiB persistent runner disk; available KiB: ${available_kib:-unknown}" >&2
  exit 42
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required." >&2; exit 2; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required." >&2; exit 2; }
if [[ -n "${UMN_ROOT_CA_B64:-}" ]]; then
  printf '%s' "$UMN_ROOT_CA_B64" | base64 -d > /tmp/umn-root-ca.crt
  cat /etc/ssl/certs/ca-certificates.crt /tmp/umn-root-ca.crt > /tmp/umn-ca-bundle.crt
  export CURL_CA_BUNDLE=/tmp/umn-ca-bundle.crt
fi
IMAGE="$ROOT/image/realvisxl-v5.0-lightning-Q4_K.gguf"
VIDEO="$ROOT/video/fastwan_ti2v_5b_q6_k.gguf"
TEXT="$ROOT/video/umt5-xxl-encoder-Q4_K_M.gguf"
VAE="$ROOT/video/wan2.2_vae.safetensors"
IMAGE_URL="${UMN_VGPU_IMAGE_MODEL_URL:-https://huggingface.co/off-grid-ai/realvisxl-v5.0-lightning-GGUF/resolve/main/realvisxl-v5.0-lightning-Q4_K.gguf}"
VIDEO_URL="${UMN_VGPU_VIDEO_MODEL_URL:-https://huggingface.co/PatiPix/FastWan2.2-TI2V-5B-GGUF/resolve/main/FastWan2.2-TI2V-5B-Q6_K.gguf}"
TEXT_URL="${UMN_VGPU_VIDEO_TEXT_ENCODER_URL:-https://huggingface.co/city96/umt5-xxl-encoder-gguf/resolve/0e9a7657447c3a2215edf3a7c5a081633102d19c/umt5-xxl-encoder-Q4_K_M.gguf}"
VAE_URL="${UMN_VGPU_VIDEO_VAE_URL:-https://huggingface.co/Comfy-Org/Wan_2.2_ComfyUI_Repackaged/resolve/01e115b6804843dee9c3c36e079ab0d172070a5f/vae/wan2.2_vae.safetensors}"
IMAGE_SHA="2c821ab5b61c572b7085d7951e5247a05688e5f77c64d84724073235cb90875e"
VIDEO_SHA="219b7707993aab360e4b187e2a652a67831bab396f4c6e053a0dfaf40cce172f"
TEXT_SHA="17cf97a5bbbc60a646d6105b832b6f657ce904a8a1ad970e4b59df0c67584a40"
VAE_SHA="e40321bd36b9709991dae2530eb4ac303dd168276980d3e9bc4b6e2b75fed156"
download() {
  local url="$1" target="$2" expected="$3" part="${target}.part" actual rc
  if [[ -s "$target" ]]; then
    actual="$(sha256sum "$target" | awk '{print $1}')"
    if [[ "$actual" == "$expected" ]]; then echo "VERIFIED $target"; return; fi
    rm -f "$target"
  fi
  local base_args=(--fail --location --show-error --retry 8 --retry-all-errors --retry-delay 2 --connect-timeout 20)
  local resume_args=("${base_args[@]}" --continue-at -)
  if [[ -n "${HF_TOKEN:-}" ]]; then
    base_args+=(--header "Authorization: Bearer $HF_TOKEN")
    resume_args+=(--header "Authorization: Bearer $HF_TOKEN")
  fi
  echo "DOWNLOAD $target"
  if curl "${resume_args[@]}" "$url" --output "$part"; then
    :
  else
    rc=$?
    if [[ "$rc" == "33" ]]; then
      rm -f "$part"
      curl "${base_args[@]}" "$url" --output "$part"
    else
      return "$rc"
    fi
  fi
  test -s "$part"
  actual="$(sha256sum "$part" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$part"
    echo "SHA-256 mismatch for $target (expected $expected, got $actual)" >&2
    exit 3
  fi
  mv "$part" "$target"
  chmod 0444 "$target"
}
download "$IMAGE_URL" "$IMAGE" "$IMAGE_SHA"
download "$VIDEO_URL" "$VIDEO" "$VIDEO_SHA"
download "$TEXT_URL" "$TEXT" "$TEXT_SHA"
download "$VAE_URL" "$VAE" "$VAE_SHA"
manifest_tmp="$ROOT/.umn-vgpu-models.sha256.tmp"
cat > "$manifest_tmp" <<EOF
$IMAGE_SHA  image/realvisxl-v5.0-lightning-Q4_K.gguf
$VIDEO_SHA  video/fastwan_ti2v_5b_q6_k.gguf
$TEXT_SHA  video/umt5-xxl-encoder-Q4_K_M.gguf
$VAE_SHA  video/wan2.2_vae.safetensors
EOF
mv "$manifest_tmp" "$ROOT/.umn-vgpu-models.sha256"
(cd "$ROOT" && sha256sum -c .umn-vgpu-models.sha256)
chmod 0755 "$ROOT" "$ROOT/image" "$ROOT/video"
chmod 0444 "$ROOT/.umn-vgpu-models.sha256" "$IMAGE" "$VIDEO" "$TEXT" "$VAE"
echo "UMN vGPU MTX 3060 CPU-only model cache ready (RealVisXL Q4_K + FastWan Q6_K, UMT5 Q4_K_M, Wan 2.2 VAE)."
