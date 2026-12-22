"""Clipped scanline rasterization and image geometry for UMN vGPU."""
from __future__ import annotations
from . import require_driver
require_driver()

try:
    from . import _graphics_ext as _native
except ImportError:
    _native = None

def rasterize_triangle(vertices, width, height, color=(255,255,255), out=None):
    """Rasterize a triangle into RGB uint8; optional out draws in-place.

    The implementation visits only scanlines intersecting the triangle, never
    allocates a full-frame coordinate grid, and uses the optional native C path.
    """
    import numpy as np
    w=max(1,min(int(width),8192)); h=max(1,min(int(height),8192))
    if out is None: image=np.zeros((h,w,3),dtype=np.uint8)
    else:
        image=np.asarray(out)
        if image.shape!=(h,w,3) or image.dtype!=np.uint8 or not image.flags.writeable:
            raise ValueError("out must be a writable HxWx3 uint8 canvas matching width and height")
    v=np.asarray(vertices,dtype=np.float64)
    if v.shape!=(3,2) or not np.isfinite(v).all(): raise ValueError("vertices must be finite with shape (3,2)")
    rgb=np.clip(np.asarray(color,dtype=np.int64),0,255)
    if rgb.shape!=(3,): raise ValueError("color must contain three channels")
    if _native is not None and image.flags.c_contiguous:
        _native.rasterize_triangle(v.tolist(),w,h,rgb.tolist(),image)
        return image
    a,b,c=v
    area=(b[0]-a[0])*(c[1]-a[1])-(b[1]-a[1])*(c[0]-a[0])
    if abs(area)<1e-12:return image
    y0=max(0,int(np.floor(v[:,1].min()))); y1=min(h-1,int(np.ceil(v[:,1].max()))-1)
    for y in range(y0,y1+1):
        py=y+0.5; intersections=[]
        for p,q in ((a,b),(b,c),(c,a)):
            if (p[1]<=py<q[1]) or (q[1]<=py<p[1]):
                intersections.append(p[0]+(py-p[1])*(q[0]-p[0])/(q[1]-p[1]))
        if len(intersections)<2:continue
        left,right=sorted(intersections[:2])
        x0=max(0,int(np.ceil(left-0.5))); x1=min(w-1,int(np.floor(right-0.5)))
        if x0<=x1:image[y,x0:x1+1]=rgb.astype(np.uint8)
    return image

def resize_nearest(image,width,height):
    import numpy as np
    src=np.asarray(image)
    if src.ndim not in (2,3) or src.shape[0]<1 or src.shape[1]<1: raise ValueError("image must be a non-empty 2D or 3D array")
    w=max(1,min(int(width),8192)); h=max(1,min(int(height),8192))
    yi=np.minimum((np.arange(h)*src.shape[0]/h).astype(int),src.shape[0]-1)
    xi=np.minimum((np.arange(w)*src.shape[1]/w).astype(int),src.shape[1]-1)
    return src[yi[:,None],xi[None,:]]
