"""Bounding-box scanline rasterization for the UMN vGPU CPU backend."""
from __future__ import annotations
from . import require_driver
require_driver()

def rasterize_triangle(vertices,width,height,color=(255,255,255),out=None):
    """Draw into an RGB uint8 canvas; pass out to draw in-place."""
    import numpy as np
    w=max(1,min(int(width),8192)); h=max(1,min(int(height),8192))
    if out is None: image=np.zeros((h,w,3),dtype=np.uint8)
    else:
        image=np.asarray(out)
        if image.shape!=(h,w,3) or image.dtype!=np.uint8 or not image.flags.writeable:
            raise ValueError("out must be a writable HxWx3 uint8 canvas matching width and height")
    v=np.asarray(vertices,dtype=np.float64)
    if v.shape!=(3,2) or not np.isfinite(v).all(): raise ValueError("vertices must be finite with shape (3,2)")
    rgb=np.asarray(color,dtype=np.int64)
    if rgb.shape!=(3,): raise ValueError("color must contain three channels")
    rgb=np.clip(rgb,0,255).astype(np.uint8)
    a,b,c=v
    area=(b[0]-a[0])*(c[1]-a[1])-(b[1]-a[1])*(c[0]-a[0])
    if abs(area)<1e-12:return image
    xmin=max(0,int(np.floor(v[:,0].min()))); xmax=min(w-1,int(np.ceil(v[:,0].max())))
    ymin=max(0,int(np.floor(v[:,1].min()))); ymax=min(h-1,int(np.ceil(v[:,1].max())))
    if xmin>xmax or ymin>ymax:return image
    orient=1.0 if area>0 else -1.0
    xs=np.arange(xmin,xmax+1,dtype=np.float64)+0.5
    for y in range(ymin,ymax+1):
        py=y+0.5
        e0=orient*((xs-a[0])*(b[1]-a[1])-(py-a[1])*(b[0]-a[0]))
        e1=orient*((xs-b[0])*(c[1]-b[1])-(py-b[1])*(c[0]-b[0]))
        e2=orient*((xs-c[0])*(a[1]-c[1])-(py-c[1])*(a[0]-c[0]))
        inside=(e0>=0)&(e1>=0)&(e2>=0)
        if inside.any():
            ids=np.flatnonzero(inside)
            image[y,xmin+int(ids[0]):xmin+int(ids[-1])+1]=rgb
    return image

def resize_nearest(image,width,height):
    import numpy as np
    src=np.asarray(image)
    if src.ndim not in (2,3) or src.shape[0]<1 or src.shape[1]<1: raise ValueError("image must be a non-empty 2D or 3D array")
    w=max(1,min(int(width),8192)); h=max(1,min(int(height),8192))
    yi=np.minimum((np.arange(h)*src.shape[0]/h).astype(int),src.shape[0]-1)
    xi=np.minimum((np.arange(w)*src.shape[1]/w).astype(int),src.shape[1]-1)
    return src[yi[:,None],xi[None,:]]
