#!/usr/bin/env bash
set -Eeuo pipefail

DRIVER_ROOT="${UMN_VGPU_DRIVER_ROOT:-/opt/umn-vgpu-driver}"
WORK_ROOT="${UMN_VGPU_MATRIX_WORKDIR:-/tmp/umn-vgpu-engine-matrix}"
OUTPUT_ROOT="${UMN_VGPU_MATRIX_OUTPUT:-/out}"
MODEL="${UMN_VGPU_IMAGE_MODEL:-/models/image/realvisxl-v5.0-lightning-Q4_K.gguf}"
PROMPT="A photorealistic red apple on a neutral studio background"
SEED=3060
mkdir -p "$WORK_ROOT" "$OUTPUT_ROOT" "$WORK_ROOT/logs"
[[ -s "$MODEL" ]] || { echo "Compiler matrix requires the verified RealVisXL Q4 model: $MODEL" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required for timed image benchmarks." >&2; exit 2; }
SOURCE="${UMN_VGPU_SD_SOURCE_DIR:-$WORK_ROOT/source}"
export UMN_VGPU_SD_SOURCE_DIR="$SOURCE"
REPORT="$WORK_ROOT/results.tsv"
: > "$REPORT"

build_candidate() {
  local compiler="$1" lto="$2" pgo="$3" work="$4" prefix="$5" log="$6"
  mkdir -p "$work" "$prefix"
  UMN_VGPU_COMPILER="$compiler" \
  UMN_VGPU_CMAKE_LTO="$lto" \
  UMN_VGPU_PGO_MODE="$pgo" \
  UMN_VGPU_SD_WORKDIR="$work" \
  UMN_VGPU_PREFIX="$prefix" \
  UMN_VGPU_DRIVER_ROOT="$DRIVER_ROOT" \
  UMN_VGPU_DGL_TEMPLATE_DIR="$DRIVER_ROOT/vgpu_driver/dgl_templates" \
    bash "$DRIVER_ROOT/build-sd-engine.sh" >"$log" 2>&1
}

bench_candidate() {
  local name="$1" binary="$2" libdir="$3" output="$4"
  python3 - "$name" "$binary" "$libdir" "$MODEL" "$PROMPT" "$SEED" "$output" <<'PY'
import json, os, pathlib, statistics, subprocess, sys, time
name, binary, libdir, model, prompt, seed, output_dir = sys.argv[1:]
outdir = pathlib.Path(output_dir)
outdir.mkdir(parents=True, exist_ok=True)
env = os.environ.copy()
env["LD_LIBRARY_PATH"] = libdir + (os.pathsep + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
args = [binary, "-M", "img_gen", "-m", model, "-p", prompt, "-W", "512", "-H", "512",
        "--steps", "4", "--cfg-scale", "1.5", "--sampling-method", "euler", "--seed", seed]
def run(index):
    target = outdir / f"{name}-{index}.png"
    started = time.perf_counter()
    subprocess.run(args + ["-o", str(target)], env=env, check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE, text=True, timeout=3600)
    elapsed = time.perf_counter() - started
    if not target.is_file() or target.stat().st_size < 1024:
        raise RuntimeError(f"{name} produced no valid image output")
    target.unlink()
    return elapsed
run("warmup")
samples = [run(i) for i in range(3)]
print(json.dumps({"candidate": name, "samples_seconds": samples,
                  "median_seconds": statistics.median(samples),
                  "resolution": "512x512", "steps": 4}))
PY
}

best_name=""
best_compiler=""
best_lto=""
best_prefix=""
best_seconds=""
for compiler in gcc clang; do
  for lto in OFF ON; do
    name="$compiler-lto-$lto"
    work="$WORK_ROOT/$name"
    prefix="$work/prefix"
    log="$WORK_ROOT/logs/$name.log"
    echo "[UMN vGPU build matrix] Building $name"
    if ! build_candidate "$compiler" "$lto" off "$work" "$prefix" "$log"; then
      echo "[UMN vGPU build matrix] $name build failed; preserving log $log" >&2
      find "$work" -mindepth 1 -delete
      rmdir "$work"
      continue
    fi
    if ! result="$(bench_candidate "$name" "$prefix/bin/sd-cli" "$prefix/lib" "$WORK_ROOT/outputs")"; then
      echo "[UMN vGPU build matrix] $name image benchmark failed." >&2
      find "$work" -mindepth 1 -delete
      rmdir "$work"
      continue
    fi
    printf '%s\n' "$result" >> "$WORK_ROOT/results.jsonl"
    seconds="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["median_seconds"])' "$result")"
    printf '%s\t%s\t%s\t%s\n' "$name" "$compiler" "$lto" "$seconds" >> "$REPORT"
    if [[ -z "$best_seconds" ]] || python3 -c 'import sys; raise SystemExit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$seconds" "$best_seconds"; then
      if [[ -n "$best_name" ]]; then
        old_work="$WORK_ROOT/$best_name"
        find "$old_work" -mindepth 1 -delete
        rmdir "$old_work"
      fi
      best_name="$name"; best_compiler="$compiler"; best_lto="$lto"; best_prefix="$prefix"; best_seconds="$seconds"
    else
      find "$work" -mindepth 1 -delete
      rmdir "$work"
    fi
  done
done
[[ -n "$best_name" ]] || { echo "No GCC/Clang engine candidate completed a valid image benchmark." >&2; exit 4; }

# Train and evaluate PGO for the fastest compiler/LTO baseline. Keep it only
# when the measured inference median beats the best non-PGO candidate.
pgo_work="$WORK_ROOT/$best_compiler-pgo"
pgo_prefix="$pgo_work/prefix"
pgo_log="$WORK_ROOT/logs/$best_compiler-pgo.log"
if build_candidate "$best_compiler" "$best_lto" generate "$pgo_work" "$pgo_prefix" "$pgo_log"; then
  pgo_env=()
  if [[ "$best_compiler" == "clang" ]]; then
    pgo_env+=(LLVM_PROFILE_FILE="$pgo_work/pgo-%p.profraw")
  fi
  if env "${pgo_env[@]}" LD_LIBRARY_PATH="$pgo_prefix/lib" "$pgo_prefix/bin/sd-cli" \
    -M img_gen -m "$MODEL" -p "$PROMPT" -W 512 -H 512 --steps 4 --cfg-scale 1.5 \
    --sampling-method euler --seed "$SEED" -o "$WORK_ROOT/pgo-training.png" >/dev/null 2>&1; then
    rm -f "$WORK_ROOT/pgo-training.png"
    if build_candidate "$best_compiler" "$best_lto" use "$pgo_work" "$pgo_prefix" "$pgo_log"; then
      if pgo_result="$(bench_candidate "$best_compiler-pgo" "$pgo_prefix/bin/sd-cli" "$pgo_prefix/lib" "$WORK_ROOT/outputs")"; then
        printf '%s\n' "$pgo_result" >> "$WORK_ROOT/results.jsonl"
        pgo_seconds="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["median_seconds"])' "$pgo_result")"
        printf '%s\t%s\t%s\t%s\n' "$best_compiler-pgo" "$best_compiler" "$best_lto+PGO" "$pgo_seconds" >> "$REPORT"
        if python3 -c 'import sys; raise SystemExit(0 if float(sys.argv[1]) < float(sys.argv[2]) else 1)' "$pgo_seconds" "$best_seconds"; then
          old_work="$WORK_ROOT/$best_name"
          find "$old_work" -mindepth 1 -delete
          rmdir "$old_work"
          best_name="$best_compiler-pgo"; best_prefix="$pgo_prefix"; best_seconds="$pgo_seconds"
          best_lto="$best_lto+PGO"
        else
          find "$pgo_work" -mindepth 1 -delete
          rmdir "$pgo_work"
        fi
      fi
    fi
  fi
fi

mkdir -p "$OUTPUT_ROOT/bin" "$OUTPUT_ROOT/lib"
install -m 0555 "$best_prefix/bin/sd-cli" "$OUTPUT_ROOT/bin/sd-cli"
while IFS= read -r -d '' library; do
  cp -a "$library" "$OUTPUT_ROOT/lib/"
done < <(find "$best_prefix/lib" -maxdepth 1 \( -type f -o -type l \) -name '*.so*' -print0)
install -m 0555 "$OUTPUT_ROOT/bin/sd-cli" "$OUTPUT_ROOT/sd-cli"
python3 - "$WORK_ROOT/results.jsonl" "$OUTPUT_ROOT/.umn-engine-matrix-report.json" "$best_name" "$best_compiler" "$best_lto" "$best_seconds" <<'PY'
import json, pathlib, sys
source, target, winner, compiler, lto, seconds = sys.argv[1:]
results = [json.loads(line) for line in pathlib.Path(source).read_text().splitlines() if line.strip()]
pathlib.Path(target).write_text(json.dumps({
    "matrix": "gcc-clang-lto-pgo",
    "winner": winner,
    "compiler": compiler,
    "lto": lto,
    "median_image_seconds": float(seconds),
    "candidates": results,
}, indent=2) + "\n")
PY
{
  printf 'abi=ubuntu-22.04\n'
  printf 'commit=5078b7a7198698c28189be1b0ac6f83f1c8c1cc6\n'
  printf 'matrix=compiler-lto-pgo-v1\n'
  printf 'cpu_signature=%s\n' "${UMN_VGPU_CPU_BUILD_SIGNATURE:-unknown}"
  printf 'winner=%s\n' "$best_name"
  printf 'compiler=%s\n' "$best_compiler"
  printf 'lto=%s\n' "$best_lto"
  printf 'image_median_seconds=%s\n' "$best_seconds"
} > "$OUTPUT_ROOT/.umn-engine-build"
export LD_LIBRARY_PATH="$OUTPUT_ROOT/lib"
"$OUTPUT_ROOT/sd-cli" -h >/dev/null
echo "[UMN vGPU build matrix] Winner: $best_name at $best_seconds seconds/image."
cat "$REPORT"
