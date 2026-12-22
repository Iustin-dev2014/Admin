import os
import sys

os.environ.setdefault("UMN_VGPU_MODE", "vgpu")
import numpy as np
import pytest

sys.path.insert(0, "vgpu-driver")

from vgpu_driver.graphics import rasterize_triangle, rasterize_triangle_zbuffer
from vgpu_driver.image import gaussian_blur, sobel_edges


def test_scanline_triangle_is_clipped_and_draws_in_place():
    canvas = np.zeros((32, 48, 3), dtype=np.uint8)
    returned = rasterize_triangle([[-20, 2], [30, 2], [8, 28]], 48, 32,
                                  color=(12, 34, 56), out=canvas)
    assert returned is canvas
    assert np.any(canvas == 12)
    assert np.all(canvas[0] == 0)
    assert np.all(canvas[:, 40:] == 0)


def test_scanline_triangle_handles_reversed_winding_and_degenerate():
    first = rasterize_triangle([[2, 2], [20, 2], [2, 20]], 24, 24, color=(255, 0, 0))
    second = rasterize_triangle([[2, 20], [20, 2], [2, 2]], 24, 24, color=(255, 0, 0))
    assert np.array_equal(first, second)
    empty = rasterize_triangle([[1, 1], [2, 2], [3, 3]], 24, 24)
    assert not np.any(empty)


def test_out_canvas_validation_is_strict():
    with pytest.raises(ValueError):
        rasterize_triangle([[1, 1], [8, 1], [1, 8]], 10, 10,
                           out=np.zeros((10, 10, 3), dtype=np.float32))


def _reference_blur(image, radius, sigma):
    source = np.asarray(image, dtype=np.float32)
    if source.ndim == 2:
        source = source[..., None]
    x = np.arange(-radius, radius + 1, dtype=np.float32)
    kernel = np.exp(-(x * x) / (2 * sigma * sigma))
    kernel /= kernel.sum()
    padded = np.pad(source, ((0, 0), (radius, radius), (0, 0)),
                    mode="reflect" if source.shape[1] > 1 else "edge")
    tmp = sum(padded[:, i:i + source.shape[1], :] * weight
              for i, weight in enumerate(kernel))
    padded = np.pad(tmp, ((radius, radius), (0, 0), (0, 0)),
                    mode="reflect" if source.shape[0] > 1 else "edge")
    out = sum(padded[i:i + source.shape[0], :, :] * weight
              for i, weight in enumerate(kernel))
    return out[..., 0] if np.asarray(image).ndim == 2 else out


@pytest.mark.parametrize("shape", [(24, 31), (18, 27, 3), (10, 12, 4)])
def test_gaussian_blur_matches_separable_reference(shape):
    rng = np.random.default_rng(42)
    image = rng.random(shape, dtype=np.float32)
    actual = gaussian_blur(image, radius=3, sigma=1.4)
    expected = _reference_blur(image, 3, 1.4)
    assert actual.shape == image.shape
    assert actual.dtype == np.float32
    assert np.allclose(actual, expected, rtol=2e-5, atol=2e-5)


def test_gaussian_blur_radius_zero_returns_copy():
    image = np.ones((5, 6, 3), dtype=np.float32)
    result = gaussian_blur(image, radius=0)
    assert np.array_equal(result, image)
    assert result is not image


def test_zbuffer_keeps_nearest_triangle_and_updates_color_in_place():
    canvas = np.zeros((24, 24, 3), dtype=np.uint8)
    depth = np.full((24, 24), np.inf, dtype=np.float32)
    vertices = [[2, 2], [20, 2], [2, 20]]
    image, z = rasterize_triangle_zbuffer(vertices, [0.2, 0.2, 0.2], 24, 24,
                                          color=(255, 0, 0), out=canvas, zbuffer=depth)
    assert image is canvas and z is depth
    rasterize_triangle_zbuffer(vertices, [0.8, 0.8, 0.8], 24, 24,
                               color=(0, 0, 255), out=canvas, zbuffer=depth)
    assert tuple(canvas[5, 5]) == (255, 0, 0)
    rasterize_triangle_zbuffer(vertices, [0.1, 0.1, 0.1], 24, 24,
                               color=(0, 255, 0), out=canvas, zbuffer=depth)
    assert tuple(canvas[5, 5]) == (0, 255, 0)
    assert np.isclose(depth[5, 5], 0.1)


def test_sobel_edges_preserves_shape_and_detects_step():
    image = np.zeros((20, 20), dtype=np.float32)
    image[:, 10:] = 1.0
    edges = sobel_edges(image)
    assert edges.shape == image.shape
    assert np.isfinite(edges).all()
    assert edges[:, 9:11].max() > edges[:, :5].max()
