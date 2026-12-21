# UMN VGPU 2.2 — software virtual device

**Device identity**
- Vendor: Iustin's Corporation
- Device: vGPU MTX 2080
- Internal virtual IDs: vendor `0x1A57`, device `0x2080` (UMN namespace; not PCI IDs)\n- Architecture: UMN Software Virtual Compute
- Execution: CPU-backed software runtime; no physical GPU or external worker is used.

The device descriptor is available from `vgpu_driver.device_info()` and `vgpu info`.
The identity is a software device descriptor, not a PCI device, CUDA device, Vulkan ICD,
or OpenCL platform. An API is advertised as supported only when its adapter actually
exists. Current native interfaces are the UMN VGPU Python tensor/runtime API.

## Real AI benchmark

In NEXORA, run:

```bash
vgpu benchmark-ai
```

If the notebook is in CPU mode, the small bootstrap command explains how to select
an online UMN VGPU instance in JupyterLab Accelerator Settings. NEXORA then performs
its normal workspace-preserving restart and installs the driver only in the VGPU
container.

When VGPU mode is active, the command:
1. Builds upstream llama.cpp with CPU-native/OpenMP/OpenBLAS settings.
2. Downloads the official Qwen2.5-1.5B-Instruct Q4_K_M GGUF file.
3. Verifies the pinned SHA-256 before accepting the model.
4. Runs real text generation and reports model-load time, generation tokens/s,
   wall time, thread budget, and peak llama.cpp process RSS.
5. Keeps the source and model under `/workspace/.cache/umn-vgpu` for later runs.

The llama.cpp inference backend is CPU, managed by the UMN VGPU thread budget.
This is a real LLM benchmark, but it is not GPU acceleration and does not imply
CUDA, Vulkan, or OpenCL compatibility.

## API compatibility status

| Interface | Status |
| --- | --- |
| UMN VGPU Python runtime and tensor API | Native |
| llama.cpp Qwen GGUF inference | CPU backend managed by VGPU |
| Vulkan ICD | Not implemented |
| OpenCL ICD | Not implemented |
| CUDA runtime/device emulation | Not implemented |
| DirectX | Not applicable to the Linux NEXORA container |

Future API adapters must pass real execution and conformance tests before being
advertised as supported. A device name alone is never treated as proof of GPU support.
