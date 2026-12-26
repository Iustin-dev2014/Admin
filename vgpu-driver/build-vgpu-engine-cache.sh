#!/usr/bin/env bash
set -Eeuo pipefail
umask 022

ROOT="${UMN_VGPU_MODELS_DIR:-/models}"
DRIVER_ROOT="${UMN_VGPU_DRIVER_ROOT:-/opt/umn-vgpu-driver}"
ENGINE_COMMIT="5078b7a7198698c28189be1b0ac6f83f1c8c1cc6"
BUILDER_TAG=""
[[ "$(id -u)" == "0" ]] || { echo "Native engine cache builder must run as root." >&2; exit 2; }
[[ "$ROOT" = /* && ! -L "$ROOT" ]] || { echo "Refusing invalid or symlink model-cache root." >&2; exit 2; }
[[ -s "$ROOT/.umn-vgpu-models.sha256" ]] || { echo "Verified model manifest is missing." >&2; exit 2; }
(cd "$ROOT" && sha256sum -c .umn-vgpu-models.sha256)
BUILD_SOURCE="$ROOT/.engine-build-src"
[[ -s "$BUILD_SOURCE/.umn-build-source.sha256" ]] || { echo "Pinned engine builder source manifest is missing." >&2; exit 2; }
(cd "$BUILD_SOURCE" && sha256sum -c .umn-build-source.sha256)
for file in build-sd-engine.sh benchmark-sd-engine-builds.sh; do
  [[ -s "$BUILD_SOURCE/$file" ]] || { echo "Missing native engine builder source: $BUILD_SOURCE/$file" >&2; exit 2; }
done
[[ -s "$BUILD_SOURCE/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-txt2video.dgl" ]] || exit 2
[[ -s "$BUILD_SOURCE/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-img2video.dgl" ]] || exit 2
command -v git >/dev/null 2>&1 || { echo "Git is required to prepare the pinned stable-diffusion source cache." >&2; exit 2; }
SOURCE="$BUILD_SOURCE/stable-diffusion.cpp"
if [[ ! -d "$SOURCE/.git" ]]; then
  git clone --no-checkout --no-recurse-submodules --depth 1 https://github.com/leejet/stable-diffusion.cpp.git "$SOURCE"
fi
if [[ "$(git -C "$SOURCE" rev-parse HEAD 2>/dev/null || true)" != "$ENGINE_COMMIT" ]]; then
  git -C "$SOURCE" fetch --depth 1 origin "$ENGINE_COMMIT"
  git -C "$SOURCE" checkout --detach "$ENGINE_COMMIT"
fi
git -C "$SOURCE" submodule sync -- ggml
if ! git -C "$SOURCE" submodule status -- ggml | grep -q '^ '; then
  git -C "$SOURCE" submodule update --init --depth 1 ggml
fi
[[ -f "$SOURCE/ggml/CMakeLists.txt" ]] || { echo "Pinned ggml submodule is missing from source cache." >&2; exit 3; }

cpu_model="$(awk -F: '/^model name[[:space:]]*:/ {gsub(/^[[:space:]]+/, "", $2); print $2; exit}' /proc/cpuinfo)"
cpu_flags="$(awk '/^flags[[:space:]]*:/ {print $2; exit}' /proc/cpuinfo | tr ' ' '\n' | sort -u | paste -sd, -)"
cpu_signature="$(printf '%s|%s' "$cpu_model" "$cpu_flags" | sha256sum | awk '{print $1}')"
ENGINE="$ROOT/engine/sd-cli"
ENGINE_MANIFEST="$ROOT/.umn-vgpu-engine.sha256"
if [[ -x "$ENGINE" ]] && grep -Fxq "abi=ubuntu-22.04" "$ROOT/engine/.umn-engine-build" 2>/dev/null \
  && grep -Fxq "commit=$ENGINE_COMMIT" "$ROOT/engine/.umn-engine-build" 2>/dev/null \
  && grep -Fxq "matrix=compiler-lto-pgo-v1" "$ROOT/engine/.umn-engine-build" 2>/dev/null \
  && grep -Fxq "cpu_signature=$cpu_signature" "$ROOT/engine/.umn-engine-build" 2>/dev/null \
  && [[ -s "$ENGINE_MANIFEST" ]] && (cd "$ROOT" && sha256sum -c .umn-vgpu-engine.sha256 >/dev/null 2>&1) \
  && LD_LIBRARY_PATH="$ROOT/engine/lib:$ROOT/engine" "$ENGINE" -h >/dev/null 2>&1; then
  echo "[UMN vGPU] Native engine cache matches this runner CPU signature ($cpu_signature); reusing verified winner."
  exit 0
fi

command -v docker >/dev/null 2>&1 || { echo "Docker is required for the ABI-pinned engine builder." >&2; exit 2; }
docker_root="$(docker info --format '{{.DockerRootDir}}')"
docker_free_kib="$(df -Pk "$docker_root" | awk 'NR==2 {print $4}')"
if [[ -z "$docker_free_kib" || "$docker_free_kib" -lt 5000000 ]]; then
  echo "Native GCC/Clang/LTO/PGO matrix needs at least 5,000,000 KiB free on Docker storage; available: ${docker_free_kib:-unknown} KiB." >&2
  exit 42
fi

BUILD_CONTEXT="${RUNNER_TEMP:-/tmp}/umn-vgpu-sd-builder-context-$$"
ENGINE_MATRIX="$ROOT/engine.matrix.$$"
mkdir -p "$BUILD_CONTEXT" "$ENGINE_MATRIX"
cp "$BUILD_SOURCE/build-sd-engine.sh" "$BUILD_CONTEXT/build-sd-engine.sh"
cp "$BUILD_SOURCE/benchmark-sd-engine-builds.sh" "$BUILD_CONTEXT/benchmark-sd-engine-builds.sh"
cat > "$BUILD_CONTEXT/Dockerfile" <<'DOCKERFILE'
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git clang llvm llvm-dev lld python3 ca-certificates pkg-config libopenblas-dev libgomp1 libssl-dev \
    && find /var/lib/apt/lists -mindepth 1 -delete
COPY build-sd-engine.sh /usr/local/bin/umn-vgpu-build-sd-engine
COPY benchmark-sd-engine-builds.sh /usr/local/bin/umn-vgpu-benchmark-sd-engine-builds
RUN chmod 0755 /usr/local/bin/umn-vgpu-build-sd-engine /usr/local/bin/umn-vgpu-benchmark-sd-engine-builds
DOCKERFILE
BUILDER_HASH="$(cat "$BUILD_CONTEXT/Dockerfile" "$BUILD_SOURCE/build-sd-engine.sh" "$BUILD_SOURCE/benchmark-sd-engine-builds.sh" | sha256sum | awk '{print substr($1,1,16)}')"
BUILDER_TAG="umn-vgpu-sd-builder:ubuntu-22.04-$BUILDER_HASH"
BUILDER_ARCHIVE="$BUILD_SOURCE/.umn-vgpu-sd-builder-$BUILDER_HASH.tar"
BUILDER_CHECKSUM="$BUILDER_ARCHIVE.sha256"
if ! docker image inspect "$BUILDER_TAG" >/dev/null 2>&1; then
  if [[ -s "$BUILDER_ARCHIVE" && -s "$BUILDER_CHECKSUM" ]] && (cd "$BUILD_SOURCE" && sha256sum -c "$(basename "$BUILDER_CHECKSUM")" >/dev/null 2>&1); then
    docker load --input "$BUILDER_ARCHIVE"
  fi
fi
if ! docker image inspect "$BUILDER_TAG" >/dev/null 2>&1; then
  docker build --pull=false --tag "$BUILDER_TAG" "$BUILD_CONTEXT"
fi
if [[ ! -s "$BUILDER_ARCHIVE" ]] || ! (cd "$BUILD_SOURCE" && sha256sum -c "$(basename "$BUILDER_CHECKSUM")" >/dev/null 2>&1); then
  docker save "$BUILDER_TAG" --output "$BUILDER_ARCHIVE.tmp"
  mv -f "$BUILDER_ARCHIVE.tmp" "$BUILDER_ARCHIVE"
  (cd "$BUILD_SOURCE" && sha256sum "$(basename "$BUILDER_ARCHIVE")" > "$(basename "$BUILDER_CHECKSUM")")
fi
find "$BUILD_CONTEXT" -mindepth 1 -delete
rmdir "$BUILD_CONTEXT"
BUILD_JOBS="${UMN_VGPU_BUILD_JOBS:-$(nproc)}"
if ! docker run --rm --network bridge --cpus "$BUILD_JOBS" \
  --mount "type=bind,src=$BUILD_SOURCE,dst=/opt/umn-vgpu-driver,readonly" \
  --mount "type=bind,src=$ROOT/image,dst=/models/image,readonly" \
  --mount "type=bind,src=$ENGINE_MATRIX,dst=/out" \
  --env UMN_VGPU_DRIVER_ROOT=/opt/umn-vgpu-driver \
  --env UMN_VGPU_IMAGE_MODEL=/models/image/realvisxl-v5.0-lightning-Q4_K.gguf \
  --env UMN_VGPU_MATRIX_WORKDIR=/tmp/umn-vgpu-engine-matrix \
  --env UMN_VGPU_MATRIX_OUTPUT=/out \
  --env UMN_VGPU_CPU_BUILD_SIGNATURE="$cpu_signature" \
  --env UMN_VGPU_SD_SOURCE_DIR=/opt/umn-vgpu-driver/stable-diffusion.cpp \
  "$BUILDER_TAG" bash /usr/local/bin/umn-vgpu-benchmark-sd-engine-builds; then
  echo "GCC/Clang/LTO/PGO engine comparison failed; the previous native engine is preserved." >&2
  find "$ENGINE_MATRIX" -mindepth 1 -delete
  rmdir "$ENGINE_MATRIX"
  exit 5
fi
[[ -x "$ENGINE_MATRIX/sd-cli" && -s "$ENGINE_MATRIX/.umn-engine-build" ]] || { echo "Compiler matrix did not produce a verified winner." >&2; exit 6; }
grep -Fxq "abi=ubuntu-22.04" "$ENGINE_MATRIX/.umn-engine-build"
grep -Fxq "cpu_signature=$cpu_signature" "$ENGINE_MATRIX/.umn-engine-build"
export LD_LIBRARY_PATH="$ENGINE_MATRIX/lib"
"$ENGINE_MATRIX/sd-cli" -h >/dev/null
if [[ -d "$ROOT/engine" ]]; then mv "$ROOT/engine" "$ROOT/engine.previous.$$"; fi
mv "$ENGINE_MATRIX" "$ROOT/engine"
manifest_tmp="$ROOT/.umn-vgpu-engine.sha256.tmp"
(cd "$ROOT" && find engine \( -type f -o -type l \) -print0 | sort -z | xargs -0 sha256sum > "$manifest_tmp")
mv -f "$manifest_tmp" "$ENGINE_MANIFEST"
if ! (cd "$ROOT" && sha256sum -c .umn-vgpu-engine.sha256); then
  find "$ROOT/engine" -mindepth 1 -delete
  rmdir "$ROOT/engine"
  [[ ! -d "$ROOT/engine.previous.$$" ]] || mv "$ROOT/engine.previous.$$" "$ROOT/engine"
  exit 7
fi
if [[ -d "$ROOT/engine.previous.$$" ]]; then
  find "$ROOT/engine.previous.$$" -mindepth 1 -delete
  rmdir "$ROOT/engine.previous.$$"
fi
chmod 0555 "$ROOT/engine" "$ROOT/engine/sd-cli" "$ROOT/engine/bin" "$ROOT/engine/lib"
find "$ROOT/engine/lib" -type f -exec chmod 0444 {} +
chmod 0444 "$ROOT/engine/.umn-engine-build" "$ROOT/engine/.umn-engine-matrix-report.json" "$ENGINE_MANIFEST"
echo "[UMN vGPU] Native engine winner $(grep '^winner=' "$ROOT/engine/.umn-engine-build" | cut -d= -f2-) built for CPU signature $cpu_signature."
