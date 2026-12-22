from setuptools import Extension, setup
import os
import platform

# Native flags are enabled only inside the target runner's NEXORA container.
# The private wheel remains portable across heterogeneous Personal Runners.
machine = platform.machine().lower()
native_build = os.environ.get("UMN_VGPU_NATIVE_BUILD", "0") == "1"
native_flags = (
    ["-march=native", "-mtune=native"]
    if native_build and machine in {"x86_64", "amd64"}
    else []
)
extension = Extension(
    "vgpu_driver._graphics_ext",
    sources=["vgpu_driver/_graphics_ext.c"],
    extra_compile_args=["-O3", "-fopenmp", *native_flags],
    extra_link_args=["-fopenmp"],
    optional=True,
)
setup(ext_modules=[extension])