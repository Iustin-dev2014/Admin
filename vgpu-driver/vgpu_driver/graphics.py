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

def rasterize_triangle_zbuffer(vertices, depths, width, height, color=(255,255,255), out=None, zbuffer=None):
    """Draw a depth-tested RGB triangle; smaller depth values are closer."""
    import numpy as np
    w=max(1,min(int(width),8192)); h=max(1,min(int(height),8192))
    image=np.zeros((h,w,3),dtype=np.uint8) if out is None else np.asarray(out)
    depth=np.full((h,w),np.inf,dtype=np.float32) if zbuffer is None else np.asarray(zbuffer)
    if image.shape!=(h,w,3) or image.dtype!=np.uint8 or not image.flags.writeable:
        raise ValueError("out must be a writable HxWx3 uint8 canvas")
    if depth.shape!=(h,w) or depth.dtype!=np.float32 or not depth.flags.writeable:
        raise ValueError("zbuffer must be a writable HxW float32 array")
    v=np.asarray(vertices,dtype=np.float64);z=np.asarray(depths,dtype=np.float64)
    if v.shape!=(3,2) or z.shape!=(3,) or not np.isfinite(v).all() or not np.isfinite(z).all():
        raise ValueError("vertices must be finite (3,2) and depths finite (3,)")
    rgb=np.clip(np.asarray(color,dtype=np.int64),0,255)
    if rgb.shape!=(3,):raise ValueError("color must contain three channels")
    if _native is not None and image.flags.c_contiguous and depth.flags.c_contiguous:
        _native.rasterize_triangle_zbuffer(v.tolist(),z.tolist(),rgb.tolist(),image,depth,w,h)
        return image,depth
    a,b,d=v;area=(b[0]-a[0])*(d[1]-a[1])-(b[1]-a[1])*(d[0]-a[0])
    if abs(area)<1e-12:return image,depth
    y0=max(0,int(np.floor(v[:,1].min())));y1=min(h-1,int(np.ceil(v[:,1].max())))
    for y in range(y0,y1+1):
        py=y+.5;crossings=[]
        for p,q in ((a,b),(b,d),(d,a)):
            if (p[1]<=py<q[1]) or (q[1]<=py<p[1]):
                crossings.append(p[0]+(py-p[1])*(q[0]-p[0])/(q[1]-p[1]))
        if len(crossings)<2:continue
        x0=max(0,int(np.ceil(min(crossings)-.5)));x1=min(w-1,int(np.floor(max(crossings)-.5)))
        if x0>x1:continue
        xs=np.arange(x0,x1+1,dtype=np.float64)+.5
        w0=((b[0]-xs)*(d[1]-py)-(b[1]-py)*(d[0]-xs))/area
        w1=((d[0]-xs)*(a[1]-py)-(d[1]-py)*(a[0]-xs))/area
        w2=1.0-w0-w1
        zrow=w0*z[0]+w1*z[1]+w2*z[2]
        mask=(w0>=-1e-12)&(w1>=-1e-12)&(w2>=-1e-12)&(zrow<depth[y,x0:x1+1])
        if mask.any():
            depth[y,x0:x1+1][mask]=zrow[mask].astype(np.float32)
            image[y,x0:x1+1][mask]=rgb.astype(np.uint8)
    return image,depth

def resize_nearest(image,width,height):
    import numpy as np
    src=np.asarray(image)
    if src.ndim not in (2,3) or src.shape[0]<1 or src.shape[1]<1: raise ValueError("image must be a non-empty 2D or 3D array")
    w=max(1,min(int(width),8192)); h=max(1,min(int(height),8192))
    yi=np.minimum((np.arange(h)*src.shape[0]/h).astype(int),src.shape[0]-1)
    xi=np.minimum((np.arange(w)*src.shape[1]/w).astype(int),src.shape[1]-1)
    return src[yi[:,None],xi[None,:]]
