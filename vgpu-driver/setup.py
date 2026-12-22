from setuptools import Extension, setup
import platform

# This wheel is built inside the target NEXORA container, on the selected
# runner itself. Native flags match that runner and are not shipped as a
# cross-runner binary artifact.
machine = platform.machine().lower()
native_flags = ["-march=native", "-mtune=native"] if machine in {"x86_64", "amd64"} else []
extension = Extension(
    "vgpu_driver._graphics_ext",
    sources=["vgpu_driver/_graphics_ext.c"],
    extra_compile_args=["-O3", "-fopenmp", *native_flags],
    extra_link_args=["-fopenmp"],
    optional=True,
)
setup(ext_modules=[extension])
