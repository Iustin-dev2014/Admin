from setuptools import Extension, setup

# Portable baseline C + optional OpenMP. We deliberately avoid -march=native:
# the wheel/image can move between heterogeneous UMN runners with different CPUs.
extension = Extension(
    "vgpu_driver._graphics_ext",
    sources=["vgpu_driver/_graphics_ext.c"],
    extra_compile_args=["-O3", "-fopenmp"],
    extra_link_args=["-fopenmp"],
    optional=True,
)
setup(ext_modules=[extension])
