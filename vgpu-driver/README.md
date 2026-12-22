# UMN VGPU 3.0 — Hybrid Native Compute

UMN VGPU is a virtual accelerator runtime that schedules work over native CPU
instructions and optimized compute libraries available inside the current
container. It does not require a physical GPU.

## Execution model

- Native CPU execution using the instruction sets exposed by the running kernel
  (for example AVX2, AVX-512, VNNI and FMA when available).
- NumPy matrix operations dispatched to the installed BLAS/OpenMP library
  (OpenBLAS, oneMKL, BLIS or another implementation discovered at runtime).
- Detection of optional PyTorch/oneDNN and ONNX Runtime CPU libraries; these are reported but are not yet selected as execution adapters.
- Adaptive thread budgeting based on CPU affinity, cgroup quota and CPU pressure.
- AI tensor operators, quantization helpers, profiling and real llama.cpp inference.

The runtime does not call a CPU implementation a physical GPU. Its virtual
identity is stable for UMN-aware applications; arbitrary operating systems and
third-party applications will not recognize it as a native PCI, CUDA, Vulkan,
OpenCL or SYCL GPU without a corresponding real driver/API adapter.

## Identity and API support

- Vendor label: Iustin's Corporation
- Virtual device: UMN vGPU MTX 2080
- Virtual IDs: vendor `0x1A57`, device `0x2080` (UMN namespace; not PCI IDs)
- Architecture: UMN Hybrid Native Compute
- Execution class: native CPU compute
- Physical GPU: not required and not claimed

| Interface | Status |
| --- | --- |
| UMN VGPU Python runtime and tensor API | Native |
| llama.cpp Qwen GGUF inference | Native CPU backend managed by VGPU |
| NumPy + optimized BLAS | Native CPU backend when installed |
| PyTorch CPU / oneDNN | Detected only; execution adapter not yet implemented |
| ONNX Runtime CPU | Detected only; execution adapter not yet implemented |
| Vulkan native accelerator | Not implemented |
| OpenCL / SYCL native adapters | Not implemented |
| CUDA runtime/device | Not implemented |

The legacy Vulkan identity layer is diagnostic compatibility code only. Its
lavapipe execution is software Vulkan on CPU and is not used as proof of
accelerator performance. Do not enable it for production AI workloads.

## Installation

The base driver has no mandatory third-party runtime dependencies. For optimized
AI kernels, install the optional dependencies from the UMN private package index
or a prewarmed wheelhouse:

```bash
python -m pip install --retries 5 --timeout 30 "vGPU-driver[ai]==3.0.0"
```

If the notebook is offline, install from a local wheelhouse:

```bash
python -m pip install --no-index --find-links /workspace/.cache/umn-wheels "vGPU-driver[ai]==3.0.0"
```

The runtime never requires executing files from `/tmp`. Build tools and caches
should use a user-writable executable filesystem such as `$HOME/.cache` or the
NEXORA workspace.

## Benchmarks

```bash
vgpu info
vgpu benchmark-kernels --size 1024 --repeats 20
vgpu benchmark-ai --tokens 64
```

The kernel benchmark reports measured CPU GEMM throughput. The AI benchmark
builds llama.cpp with native CPU/OpenMP/OpenBLAS settings and runs a verified
Qwen GGUF model, reporting actual generated tokens per second. These are
separate measurements; GEMM GFLOPS must not be presented as LLM tokens/sec.

## Capability reporting

`vgpu info` reports the CPU features, cgroup-visible CPU budget, BLAS/OpenMP
libraries, and optional AI runtimes that were actually detected. An API is
advertised as supported only after a real adapter and conformance tests exist.


## Virtual accelerator SKUs

Both products are software-only profiles executed by the CPU allocated to
NEXORA. They are not physical NVIDIA devices.

- `UMN_VGPU_MODEL=mtx2080`: tensor/scientific/image-processing/software-graphics compute. Generative image/video entry points are disabled.
- `UMN_VGPU_MODEL=mtx3060`: shared compute core plus native stable-diffusion.cpp CPU image/video pipelines.

SKU names do not fabricate 2x/3x speed multipliers. Performance claims require
same-runner, same-workload measurements. The NEXORA image compiles the pinned
stable-diffusion.cpp source on the runner with native CPU dispatch and OpenBLAS;
the build enables the CPU backend only.

## CPU-only generative API (MTX 3060)

The native engine is built into the NEXORA image. Put model assets in
`/workspace/.umn-vgpu/models` or set the model path environment variables.
Prepare/download model files with:

```bash
bash scripts/prepare-vgpu-generative-models.sh
```

Set `UMN_VGPU_MODEL=mtx3060` and use:

```python
from vgpu_driver import (
    umn_image_generate, umn_image_edit, umn_image_refine, umn_image_upscale,
    umn_video_generate, umn_video_from_image, umn_video_extend, umn_video_upscale,
)
image = umn_image_generate("Photorealistic alpine lake at sunrise", width=1024, height=1024)
video = umn_video_generate("A cinematic camera move across an alpine lake", frames=33, fps=24)
```

The default image slot expects an SDXL Turbo-compatible checkpoint.
Video generation uses LTX-2.3 GGUF plus its Gemma 3 text encoder, embeddings
connectors, video VAE and audio VAE. Model paths are configurable with
`UMN_VGPU_IMAGE_MODEL`, `UMN_VGPU_VIDEO_DIFFUSION_MODEL`,
`UMN_VGPU_VIDEO_LLM`, `UMN_VGPU_VIDEO_CONNECTORS`,
`UMN_VGPU_VIDEO_VAE`, and `UMN_VGPU_VIDEO_AUDIO_VAE`.

LTX-2.3 CPU generation requires at least 24 GiB of container memory by default;
override `UMN_VGPU_VIDEO_MIN_MEMORY_GIB` only when using a smaller quantized
model and after measuring its real memory use. Video generation is not a
millisecond operation. Resolution, frame count, quantization and CPU budget
determine latency. Image/video Lanczos upscaling is deterministic resampling,
not AI super-resolution; video resize helpers do not preserve source audio.
