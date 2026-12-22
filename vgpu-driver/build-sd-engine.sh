#!/usr/bin/env bash
set -euo pipefail
PREFIX="${UMN_VGPU_ENGINE_PREFIX:-/usr/local}"
WORK="${UMN_VGPU_ENGINE_BUILD_DIR:-/tmp/umn-stable-diffusion.cpp}"
COMMIT="5078b7a7198698c28189be1b0ac6f83f1c8c1cc6"
command -v cmake >/dev/null 2>&1 || { echo "CMake is required to build the CPU generative engine." >&2; exit 2; }
command -v git >/dev/null 2>&1 || { echo "Git is required to fetch the pinned CPU engine source." >&2; exit 2; }
if [[ ! -d "$WORK/.git" ]]; then
  git clone --recursive --depth 1 https://github.com/leejet/stable-diffusion.cpp "$WORK"
fi
git -C "$WORK" fetch --depth 1 origin "$COMMIT"
git -C "$WORK" checkout --detach "$COMMIT"
git -C "$WORK" submodule update --init --recursive
cmake -S "$WORK" -B "$WORK/build" -DCMAKE_BUILD_TYPE=Release \
  -DGGML_NATIVE=ON -DGGML_OPENBLAS=ON -DSD_BUILD_EXAMPLES=ON -DSD_WEBM=OFF -DSD_WEBP=OFF
cmake --build "$WORK/build" --config Release --target sd-cli --parallel "${UMN_VGPU_BUILD_JOBS:-4}"
install -d "$PREFIX/bin"
install -m 0755 "$WORK/build/bin/sd-cli" "$PREFIX/bin/sd-cli"
"$PREFIX/bin/sd-cli" -h >/dev/null 2>&1
