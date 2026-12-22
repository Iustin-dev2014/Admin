"""Optimized CPU image-processing primitives for UMN vGPU."""
from __future__ import annotations
from . import require_driver
require_driver()
try:
    from . import _graphics_ext as _native
except ImportError:
    _native=None

def _np():
    try: import numpy as np; return np
    except ImportError as exc: raise RuntimeError("UMN VGPU image operations require numpy.") from exc

def normalize(image,mean=None,std=None):
    np=_np();a=np.asarray(image,dtype=np.float32)
    if a.ndim not in (2,3):raise ValueError("Image must be HxW or HxWxC.")
    if a.size and float(np.max(a))>1.0:a=a/255.0
    if mean is not None:a=a-np.asarray(mean,dtype=np.float32)
    if std is not None:
        scale=np.asarray(std,dtype=np.float32)
        if np.any(scale==0):raise ValueError("std must be non-zero.")
        a=a/scale
    return a

def to_grayscale(image):
    np=_np();a=np.asarray(image,dtype=np.float32)
    if a.ndim==2:return a.copy()
    if a.ndim!=3 or a.shape[-1] not in (3,4):raise ValueError("Expected RGB/RGBA image.")
    return a[...,:3] @ np.asarray([.2126,.7152,.0722],dtype=np.float32)

def resize_nearest(image,width,height):
    from .graphics import resize_nearest as _resize
    return _resize(image,width,height)

def resize_bilinear(image,width,height):
    np=_np();a=np.asarray(image,dtype=np.float32)
    if a.ndim not in (2,3) or min(a.shape[:2])<1:raise ValueError("Image must be a non-empty HxW or HxWxC array.")
    h,w=a.shape[:2];ow=max(1,min(int(width),8192));oh=max(1,min(int(height),8192))
    ys=np.linspace(0,max(0,h-1),oh);xs=np.linspace(0,max(0,w-1),ow)
    y0=np.floor(ys).astype(int);x0=np.floor(xs).astype(int);y1=np.minimum(y0+1,h-1);x1=np.minimum(x0+1,w-1)
    wy=(ys-y0).reshape(oh,1);wx=(xs-x0).reshape(1,ow)
    if a.ndim==3:wy=wy[...,None];wx=wx[...,None]
    top=a[y0[:,None],x0[None,:]]*(1-wx)+a[y0[:,None],x1[None,:]]*wx
    bottom=a[y1[:,None],x0[None,:]]*(1-wx)+a[y1[:,None],x1[None,:]]*wx
    return top*(1-wy)+bottom*wy

def center_crop(image,width,height):
    a=_np().asarray(image);h,w=a.shape[:2];cw=max(1,min(int(width),w));ch=max(1,min(int(height),h))
    x=(w-cw)//2;y=(h-ch)//2
    return a[y:y+ch,x:x+cw].copy()

def horizontal_flip(image):return _np().flip(_np().asarray(image),axis=1).copy()
def vertical_flip(image):return _np().flip(_np().asarray(image),axis=0).copy()
def rotate90(image,k=1):return _np().rot90(_np().asarray(image),k=int(k)%4).copy()

def gaussian_blur(image,radius=1,sigma=None):
    """Separable 1-D Gaussian; uses native OpenMP C when the extension is built."""
    np=_np();a=np.ascontiguousarray(image,dtype=np.float32)
    if a.ndim not in (2,3) or min(a.shape[:2])<1:raise ValueError("Image must be a non-empty HxW or HxWxC array.")
    r=max(0,min(int(radius),32))
    if r==0:return a.copy()
    s=float(sigma if sigma is not None else max(.5,r/2))
    if not np.isfinite(s) or s<=0:raise ValueError("sigma must be positive and finite.")
    h,w=a.shape[:2];channels=1 if a.ndim==2 else a.shape[2]
    source=a.reshape(h,w,channels);out=np.empty_like(source)
    if _native is not None:
        _native.gaussian_blur(source,out,h,w,channels,r,s)
        return out.reshape(a.shape)
    x=np.arange(-r,r+1,dtype=np.float32);kernel=np.exp(-(x*x)/(2*s*s));kernel/=kernel.sum()
    tmp=np.empty_like(source)
    # Correct reflect borders in the fallback too; only 1-D passes are used.
    padded=np.pad(source,((0,0),(r,r),(0,0)),mode="reflect" if w>1 else "edge")
    tmp.fill(0)
    for k,weight in enumerate(kernel):
        tmp+=padded[:,k:k+w,:]*weight
    padded=np.pad(tmp,((r,r),(0,0),(0,0)),mode="reflect" if h>1 else "edge")
    out.fill(0)
    for k,weight in enumerate(kernel):
        out+=padded[k:k+h,:,:]*weight
    return out.reshape(a.shape)

def sobel_edges(image):
    np=_np();g=np.ascontiguousarray(to_grayscale(image),dtype=np.float32)
    if _native is not None:
        out=np.empty_like(g)
        _native.sobel_edges(g,out,g.shape[0],g.shape[1])
        return out
    p=np.pad(g,1,mode="edge")
    gx=(-p[:-2,:-2]+p[:-2,2:]-2*p[1:-1,:-2]+2*p[1:-1,2:]-p[2:,:-2]+p[2:,2:])
    gy=(-p[:-2,:-2]-2*p[:-2,1:-1]-p[:-2,2:]+p[2:,:-2]+2*p[2:,1:-1]+p[2:,2:])
    return np.sqrt(gx*gx+gy*gy)

def histogram(image,bins=256):
    np=_np();a=np.asarray(image);return np.histogram(a,bins=max(2,min(int(bins),4096)))

def threshold(image,value):
    np=_np();return (np.asarray(image)>=float(value)).astype(np.uint8)

def pad(image,padding,value=0):
    np=_np();p=int(padding)
    if p<0 or p>4096:raise ValueError("padding must be between 0 and 4096.")
    spec=((p,p),(p,p))+(((0,0),) if np.asarray(image).ndim==3 else ())
    return np.pad(np.asarray(image),spec,mode="constant",constant_values=value)
