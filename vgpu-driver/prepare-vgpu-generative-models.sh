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
DRIVER_ROOT="${UMN_VGPU_DRIVER_ROOT:-/opt/umn-vgpu-driver}"
[[ -d "$DRIVER_ROOT" ]] || { echo "UMN_VGPU_DRIVER_ROOT is missing: $DRIVER_ROOT" >&2; exit 2; }
[[ "$ROOT" = /* ]] || { echo "UMN_VGPU_MODELS_DIR must be absolute." >&2; exit 2; }
[[ ! -L "$ROOT" ]] || { echo "Refusing symlink model-cache root: $ROOT" >&2; exit 2; }
mkdir -p "$ROOT/image" "$ROOT/video"
WRITE_TEST="${RUNNER_TEMP:-/tmp}/umn-vgpu-write-test-$"
touch "$WRITE_TEST"
chmod 0755 "$ROOT" "$ROOT/image" "$ROOT/video"
# A first provisioning needs room for the full model set; with valid model
# weights, only the small prebuilt runtime archive and extraction space are needed.
MIN_FREE_KIB=15000000
if [[ -s "$ROOT/.umn-vgpu-models.sha256" ]] && (cd "$ROOT" && sha256sum -c .umn-vgpu-models.sha256 >/dev/null 2>&1); then
  MIN_FREE_KIB=512000
fi
available_kib="$(df -Pk "$ROOT" | awk 'NR==2 {print $4}')"
if [[ -z "$available_kib" || "$available_kib" -lt "$MIN_FREE_KIB" ]]; then
  echo "MTX 3060 needs at least $((MIN_FREE_KIB/1024/1024)) GiB persistent runner disk for this provisioning stage; available KiB: ${available_kib:-unknown}" >&2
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
  local url="$1" target="$2" expected="$3"
  local part actual rc attempt
  part="${target}.part"
  if [[ -s "$target" ]]; then
    actual="$(sha256sum "$target" | awk '{print $1}')"
    if [[ "$actual" == "$expected" ]]; then echo "VERIFIED $target"; return 0; fi
    echo "Existing checksum-invalid cache file is preserved until its verified replacement is ready: $target" >&2
    part="${target}.repair.part"
  fi
  local base_args=(--fail --location --silent --show-error --retry 20 --retry-all-errors --retry-delay 3 --connect-timeout 60 --keepalive-time 30 --speed-time 180 --speed-limit 16384 --max-time 0)
  if [[ -n "${HF_TOKEN:-}" ]]; then
    base_args+=(--header "Authorization: Bearer $HF_TOKEN")
  fi
  for attempt in 1 2; do
    echo "DOWNLOAD attempt $attempt/2: $target"
    if [[ -s "$part" && "$attempt" -eq 1 ]]; then
      if curl "${base_args[@]}" --continue-at - "$url" --output "$part"; then
        rc=0
      else
        rc=$?
      fi
      if [[ "$rc" -eq 33 ]]; then
        part="${target}.retry-${attempt}.part"
        if curl "${base_args[@]}" "$url" --output "$part"; then rc=0; else rc=$?; fi
      fi
    else
      if [[ -s "$part" ]]; then part="${target}.retry-${attempt}.part"; fi
      if curl "${base_args[@]}" "$url" --output "$part"; then rc=0; else rc=$?; fi
    fi
    if [[ "$rc" -ne 0 ]]; then
      echo "Download failed for $target (curl exit $rc); partial data is retained for safe resume on the next spawn." >&2
      return "$rc"
    fi
    if [[ ! -s "$part" ]]; then
      echo "Download produced an empty file for $target." >&2
      part="${target}.retry-${attempt}.part"
      continue
    fi
    actual="$(sha256sum "$part" | awk '{print $1}')"
    if [[ "$actual" == "$expected" ]]; then
      mv -f -- "$part" "$target"
      chmod 0444 "$target"
      echo "VERIFIED $target"
      return 0
    fi
    echo "SHA-256 mismatch for $target (expected $expected, got $actual); preserving partial and retrying at a new path." >&2
    part="${target}.retry-${attempt}.part"
  done
  echo "Unable to prepare a verified model file after retry; all existing cache data remains preserved: $target" >&2
  return 3
}
# The verified model weights are provisioned on Admin Node. The native engine
# is built after the weights arrive, and its CPU signature is recorded so a
# Personal Runner with a different ISA can rebuild its own local engine cache.
mkdir -p "$ROOT/.download-logs"
download "$IMAGE_URL" "$IMAGE" "$IMAGE_SHA" >"$ROOT/.download-logs/image.log" 2>&1 & PID_IMAGE=$!
download "$VIDEO_URL" "$VIDEO" "$VIDEO_SHA" >"$ROOT/.download-logs/video.log" 2>&1 & PID_VIDEO=$!
download "$TEXT_URL" "$TEXT" "$TEXT_SHA" >"$ROOT/.download-logs/text.log" 2>&1 & PID_TEXT=$!
download "$VAE_URL" "$VAE" "$VAE_SHA" >"$ROOT/.download-logs/vae.log" 2>&1 & PID_VAE=$!
(
  while kill -0 "$PID_IMAGE" 2>/dev/null || kill -0 "$PID_VIDEO" 2>/dev/null || kill -0 "$PID_TEXT" 2>/dev/null || kill -0 "$PID_VAE" 2>/dev/null; do
    for name in image video text vae; do
      case "$name" in
        image) file="$IMAGE" ;;
        video) file="$VIDEO" ;;
        text) file="$TEXT" ;;
        vae) file="$VAE" ;;
      esac
      bytes=0
      [[ -f "$file.part" ]] && bytes="$(stat -c %s "$file.part" 2>/dev/null || echo 0)"
      [[ -f "$file" ]] && bytes="$(stat -c %s "$file" 2>/dev/null || echo 0)"
      echo "[UMN vGPU download] $name: $bytes bytes received"
    done
    sleep 15
  done
) &
DOWNLOAD_MONITOR_PID=$!
download_rc=0
wait "$PID_IMAGE" || download_rc=$?
wait "$PID_VIDEO" || download_rc=$?
wait "$PID_TEXT" || download_rc=$?
wait "$PID_VAE" || download_rc=$?
kill "$DOWNLOAD_MONITOR_PID" 2>/dev/null || true
if [[ "$download_rc" -ne 0 ]]; then
  echo "One or more parallel model downloads failed; diagnostics follow:" >&2
  for log in "$ROOT"/.download-logs/*.log; do echo "===== $log =====" >&2; tail -n 80 "$log" >&2 || true; done
  exit "$download_rc"
fi

manifest_tmp="$ROOT/.umn-vgpu-models.sha256.tmp"
cat > "$manifest_tmp" <<EOF
$IMAGE_SHA  image/realvisxl-v5.0-lightning-Q4_K.gguf
$VIDEO_SHA  video/fastwan_ti2v_5b_q6_k.gguf
$TEXT_SHA  video/umt5-xxl-encoder-Q4_K_M.gguf
$VAE_SHA  video/wan2.2_vae.safetensors
EOF
mv "$manifest_tmp" "$ROOT/.umn-vgpu-models.sha256"
(cd "$ROOT" && sha256sum -c .umn-vgpu-models.sha256)

# Stage the small build toolchain and DGL templates in the persistent
# cache. Personal Runners can use this to build a CPU-signature-matched engine
# locally after receiving the already-verified model weights.
BUILD_SOURCE="$ROOT/.engine-build-src"
mkdir -p "$BUILD_SOURCE/vgpu_driver/dgl_templates"
install -m 0555 "$DRIVER_ROOT/build-sd-engine.sh" "$BUILD_SOURCE/build-sd-engine.sh"
install -m 0555 "$DRIVER_ROOT/benchmark-sd-engine-builds.sh" "$BUILD_SOURCE/benchmark-sd-engine-builds.sh"
install -m 0555 "$DRIVER_ROOT/build-vgpu-engine-cache.sh" "$BUILD_SOURCE/build-vgpu-engine-cache.sh"
cp -a "$DRIVER_ROOT/vgpu_driver/dgl_templates/." "$BUILD_SOURCE/vgpu_driver/dgl_templates/"
find "$BUILD_SOURCE" -type f -exec chmod 0444 {} +
chmod 0555 "$BUILD_SOURCE" "$BUILD_SOURCE/vgpu_driver" "$BUILD_SOURCE/vgpu_driver/dgl_templates"
UMN_VGPU_MODELS_DIR="$ROOT" UMN_VGPU_DRIVER_ROOT="$DRIVER_ROOT" \
  bash "$DRIVER_ROOT/build-vgpu-engine-cache.sh"
(cd "$ROOT" && sha256sum -c .umn-vgpu-engine.sha256); then
    find "$ROOT/engine" -mindepth 1 -delete
    rmdir "$ROOT/engine"
    [[ ! -d "$ROOT/engine.previous.$$" ]] || mv "$ROOT/engine.previous.$$" "$ROOT/engine"
    exit 7
  fi
  find "$ROOT/engine.previous.$$" -mindepth 1 -delete
  rmdir "$ROOT/engine.previous.$$"
  chmod 0555 "$ROOT/engine" "$ROOT/engine/sd-cli" "$ROOT/engine/bin" "$ROOT/engine/lib"
  find "$ROOT/engine/lib" -type f -exec chmod 0444 {} +
  chmod 0444 "$ROOT/engine/.umn-engine-build" "$ROOT/engine/.umn-engine-matrix-report.json" "$ENGINE_MANIFEST"
  echo "[UMN vGPU] Compiler matrix selected: $(grep '^winner=' "$ROOT/engine/.umn-engine-build" | cut -d= -f2-)"
fi
(cd "$ROOT" && sha256sum -c .umn-vgpu-engine.sha256)
chmod 0755 "$ROOT" "$ROOT/image" "$ROOT/video"
chmod 0444 "$ROOT/.umn-vgpu-models.sha256" "$IMAGE" "$VIDEO" "$TEXT" "$VAE"
echo "UMN vGPU MTX 3060 CPU-only model cache ready (RealVisXL Q4_K + FastWan Q6_K, UMT5 Q4_K_M, Wan 2.2 VAE)."
