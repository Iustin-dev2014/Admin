#!/usr/bin/env bash
set -Eeuo pipefail
REPOSITORY="https://github.com/leejet/stable-diffusion.cpp"
COMMIT="5078b7a7198698c28189be1b0ac6f83f1c8c1cc6"
WORK="${UMN_VGPU_SD_WORKDIR:-/tmp/umn-stable-diffusion.cpp}"
PREFIX="${UMN_VGPU_PREFIX:-/usr/local}"
BUILD_JOBS="${UMN_VGPU_BUILD_JOBS:-$(nproc)}"
CMAKE_LTO="${UMN_VGPU_CMAKE_LTO:-ON}"
TEMPLATE_DIR="${UMN_VGPU_DGL_TEMPLATE_DIR:-/opt/umn-vgpu-driver/vgpu_driver/dgl_templates}"
command -v git >/dev/null 2>&1
command -v cmake >/dev/null 2>&1
COMPILER="${UMN_VGPU_COMPILER:-gcc}"
PGO_MODE="${UMN_VGPU_PGO_MODE:-off}"
case "$COMPILER" in
  gcc) export CC="${CC:-gcc}" CXX="${CXX:-g++}" ;;
  clang) export CC="${CC:-clang}" CXX="${CXX:-clang++}" ;;
  *) echo "Unsupported UMN_VGPU_COMPILER: $COMPILER (use gcc or clang)." >&2; exit 2 ;;
esac
command -v "$CC" >/dev/null 2>&1
command -v "$CXX" >/dev/null 2>&1
if [[ -L "$WORK" ]]; then echo "Refusing symlink engine cache: $WORK" >&2; exit 1; fi
mkdir -p "$WORK"
SOURCE="${UMN_VGPU_SD_SOURCE_DIR:-$WORK/source}"
if [[ -L "$SOURCE" ]]; then echo "Refusing symlink engine source: $SOURCE" >&2; exit 1; fi
if [[ -e "$SOURCE" ]] && { [[ ! -d "$SOURCE/.git" ]] || ! git -C "$SOURCE" rev-parse --git-dir >/dev/null 2>&1; }; then
  quarantine="$WORK/source.quarantine.$(date +%s).$$"
  mv -- "$SOURCE" "$quarantine"
  echo "[UMN vGPU] Preserved stale engine source cache at $quarantine; cloning a clean pinned checkout." >&2
fi
if [[ ! -d "$SOURCE/.git" ]]; then
  mkdir -p "$(dirname "$SOURCE")"
  git clone --no-checkout --no-recurse-submodules --depth 1 "$REPOSITORY" "$SOURCE"
fi
CURRENT_COMMIT="$(git -C "$SOURCE" rev-parse HEAD 2>/dev/null || true)"
if [[ "$CURRENT_COMMIT" != "$COMMIT" ]]; then
  git -C "$SOURCE" fetch --no-tags --depth 1 origin "$COMMIT"
  git -C "$SOURCE" checkout --force --detach "$COMMIT"
fi
if ! git -C "$SOURCE" submodule status -- ggml | grep -q '^ '; then
  git -C "$SOURCE" submodule sync -- ggml
  git -C "$SOURCE" submodule update --init --depth 1 ggml
fi
[[ -f "$SOURCE/ggml/CMakeLists.txt" ]] || { echo "Pinned ggml submodule is missing." >&2; exit 3; }
CPU_FLAGS="$(awk '/^flags[[:space:]]*:/ { print; exit }' /proc/cpuinfo | tr ' ' '\n')"
has_flag() { grep -Fxq "$1" <<<"$CPU_FLAGS"; }
CPU_PROFILE="${UMN_VGPU_CPU_BUILD_SIGNATURE:-native}"
if [[ "$CPU_PROFILE" == "generic" || "$CPU_PROFILE" == *"-generic" ]]; then
  # Portable baseline: no compile-time host ISA assumptions. OpenBLAS keeps
  # runtime CPU dispatch for optimized matrix kernels.
  NATIVE_FLAG=OFF
else
  NATIVE_FLAG=ON
fi
PGO_FLAGS=""
case "$PGO_MODE" in
  off) ;;
  generate)
    mkdir -p "$WORK/pgo"
    if [[ "$COMPILER" == "gcc" ]]; then PGO_FLAGS="-fprofile-generate=$WORK/pgo"
    else PGO_FLAGS="-fprofile-instr-generate=$WORK/pgo.profraw"; fi
    ;;
  use)
    if [[ "$COMPILER" == "gcc" ]]; then
      find "$WORK/pgo" -type f -name '*.gcda' -print -quit | grep -q . || { echo "GCC PGO profile data is missing from $WORK/pgo." >&2; exit 3; }
      PGO_FLAGS="-fprofile-use=$WORK/pgo -fprofile-correction"
    else
      command -v llvm-profdata >/dev/null 2>&1 || { echo "llvm-profdata is required for Clang PGO." >&2; exit 3; }
      find "$WORK" -maxdepth 1 -type f -name 'pgo*.profraw' -print -quit | grep -q . || { echo "Clang PGO profile data is missing from $WORK." >&2; exit 3; }
      llvm-profdata merge -output="$WORK/pgo.profdata" "$WORK"/pgo*.profraw
      PGO_FLAGS="-fprofile-instr-use=$WORK/pgo.profdata"
    fi
    ;;
  *) echo "Unsupported UMN_VGPU_PGO_MODE: $PGO_MODE (use off, generate, or use)." >&2; exit 2 ;;
esac
CMAKE_ARGS=(
  -S "$SOURCE" -B "$WORK/build" -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX"
  -DCMAKE_INTERPROCEDURAL_OPTIMIZATION="$CMAKE_LTO"
  -DGGML_NATIVE="$NATIVE_FLAG" -DGGML_BLAS=ON -DGGML_BLAS_VENDOR=OpenBLAS -DGGML_OPENMP=ON
  -DGGML_CUDA=OFF -DGGML_VULKAN=OFF -DGGML_SYCL=OFF -DGGML_HIP=OFF -DGGML_METAL=OFF
  -DSD_BUILD_EXAMPLES=ON -DSD_WEBM=OFF -DSD_WEBP=OFF
)
if [[ -n "$PGO_FLAGS" ]]; then
  CMAKE_ARGS+=("-DCMAKE_C_FLAGS=$PGO_FLAGS" "-DCMAKE_CXX_FLAGS=$PGO_FLAGS"
    "-DCMAKE_EXE_LINKER_FLAGS=$PGO_FLAGS")
fi
if [[ "$CPU_PROFILE" != "generic" && "$CPU_PROFILE" != *"-generic" ]]; then
  if has_flag avx512f; then CMAKE_ARGS+=(-DGGML_AVX512=ON); fi
  if has_flag avx512_vbmi; then CMAKE_ARGS+=(-DGGML_AVX512_VBMI=ON); fi
  if has_flag avx512_vnni; then CMAKE_ARGS+=(-DGGML_AVX512_VNNI=ON); fi
  if has_flag avx512_bf16; then CMAKE_ARGS+=(-DGGML_AVX512_BF16=ON); fi
  if has_flag avx_vnni; then CMAKE_ARGS+=(-DGGML_AVX_VNNI=ON); fi
fi
echo "[UMN vGPU] Building pinned stable-diffusion.cpp $COMMIT for CPU-only execution (profile: $CPU_PROFILE, compiler: $COMPILER, LTO: $CMAKE_LTO, PGO: $PGO_MODE)."
echo "[UMN vGPU] CPU flags detected: $(printf '%s' "$CPU_FLAGS" | tr '\n' ' ')"
echo "[UMN vGPU] OpenBLAS + OpenMP enabled; physical GPU backends disabled."
cmake "${CMAKE_ARGS[@]}"
cmake --build "$WORK/build" --target sd-cli --parallel "$BUILD_JOBS"
mkdir -p "$PREFIX/bin"
install -m 0755 "$WORK/build/bin/sd-cli" "$PREFIX/bin/sd-cli"
# Keep engine-owned shared objects beside the binary. Never vendor libc, the
# ELF loader, or libstdc++: those must come from the target container ABI.
mkdir -p "$PREFIX/lib"
while IFS= read -r -d '' library; do
  cp -a "$library" "$PREFIX/lib/"
done < <(find "$WORK/build" \( -type f -o -type l \) -name '*.so*' -print0)
export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
"$PREFIX/bin/sd-cli" -h >/dev/null
if [[ "${UMN_VGPU_SKIP_TEMPLATE_CHECK:-0}" != "1" ]]; then
  for template in wan2-2-ti2v-5b-fastwan-txt2video.dgl wan2-2-ti2v-5b-fastwan-img2video.dgl; do
    [[ -s "$TEMPLATE_DIR/$template" ]] || { echo "Missing DGL template: $TEMPLATE_DIR/$template" >&2; exit 1; }
    LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$PREFIX/bin/sd-cli" -M dgl --script "$TEMPLATE_DIR/$template" --check
  done
fi
echo "[UMN vGPU] CPU-only generative engine binary verified."