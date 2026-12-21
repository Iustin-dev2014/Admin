"""Reference CPU graphics primitives; deliberately reports software rendering only."""
from __future__ import annotations
from . import require_driver
require_driver()
def rasterize_triangle(vertices,width,height,color=(255,255,255)):
    """Rasterize one 2D triangle into an RGB uint8 array using pixel-center edge tests."""
    try:import numpy as np
    except ImportError as exc:raise RuntimeError("Install numpy for VGPU software rasterization") from exc
    w=max(1,min(int(width),4096));h=max(1,min(int(height),4096))
    v=np.asarray(vertices,dtype=np.float64)
    if v.shape!=(3,2):raise ValueError("vertices must have shape (3,2)")
    image=np.zeros((h,w,3),dtype=np.uint8)
    x0=max(0,int(np.floor(v[:,0].min())));x1=min(w-1,int(np.ceil(v[:,0].max())))
    y0=max(0,int(np.floor(v[:,1].min())));y1=min(h-1,int(np.ceil(v[:,1].max())))
    if x0>x1 or y0>y1:return image
    a,b,c=v
    def edge(p,q,x,y):return (x-p[0])*(q[1]-p[1])-(y-p[1])*(q[0]-p[0])
    area=edge(a,b,c[0],c[1])
    if abs(area)<1e-12:return image
    yy,xx=np.mgrid[y0:y1+1,x0:x1+1];px=xx+.5;py=yy+.5
    e0=edge(a,b,px,py);e1=edge(b,c,px,py);e2=edge(c,a,px,py)
    inside=(e0>=0)&(e1>=0)&(e2>=0) if area>0 else (e0<=0)&(e1<=0)&(e2<=0)
    rgb=np.asarray(color,dtype=np.int64)
    if rgb.shape!=(3,):raise ValueError("color must contain three channels")
    image[y0:y1+1,x0:x1+1][inside]=np.clip(rgb,0,255).astype(np.uint8)
    return image
def resize_nearest(image,width,height):
    try:import numpy as np
    except ImportError as exc:raise RuntimeError("Install numpy for VGPU image processing") from exc
    src=np.asarray(image)
    if src.ndim not in (2,3) or src.shape[0]<1 or src.shape[1]<1:raise ValueError("image must be a non-empty 2D or 3D array")
    w=max(1,min(int(width),8192));h=max(1,min(int(height),8192))
    yi=np.minimum((np.arange(h)*src.shape[0]/h).astype(int),src.shape[0]-1)
    xi=np.minimum((np.arange(w)*src.shape[1]/w).astype(int),src.shape[1]-1)
    return src[yi[:,None],xi[None,:]]
