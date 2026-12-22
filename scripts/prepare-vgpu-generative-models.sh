#!/usr/bin/env bash
set -euo pipefail
ROOT="${UMN_VGPU_MODELS_DIR:-$HOME/.cache/umn-vgpu/models}"
IMAGE_DIR="$ROOT/image/sdxl-int4"
VIDEO_DIR="$ROOT/video/ltx-video-int8"
I2V_DIR="$ROOT/video/ltx-video-i2v-fp32"
command -v optimum-cli >/dev/null 2>&1 || { echo "Install optimum-intel and ensure optimum-cli is on PATH." >&2; exit 2; }
mkdir -p "$IMAGE_DIR" "$VIDEO_DIR" "$I2V_DIR"
chmod 700 "$ROOT" "$ROOT/image" "$ROOT/video"
if [[ ! -s "$IMAGE_DIR/model_index.json" ]]; then
 optimum-cli export openvino --model stabilityai/stable-diffusion-xl-base-1.0 --weight-format int4 --trust-remote-code "$IMAGE_DIR"
fi
if [[ ! -s "$VIDEO_DIR/model_index.json" ]]; then
 optimum-cli export openvino --model Lightricks/LTX-Video --weight-format int8 --task text-to-video --trust-remote-code "$VIDEO_DIR"
fi
if [[ ! -s "$I2V_DIR/model_index.json" ]]; then
 optimum-cli export openvino --model Lightricks/LTX-Video --weight-format fp32 --task image-to-video --trust-remote-code "$I2V_DIR"
fi
test -s "$IMAGE_DIR/model_index.json" && test -s "$VIDEO_DIR/model_index.json" && test -s "$I2V_DIR/model_index.json"
echo "Prepared UMN vGPU CPU generative models under $ROOT"
