"""Neural-network losses, pooling and metrics using the verified VGPU tensor backend."""
from __future__ import annotations
from . import require_driver
require_driver()
from .tensor import as_tensor, softmax

def _np():
    try:import numpy as np;return np
    except ImportError as exc:raise RuntimeError("UMN VGPU neural operators require numpy.") from exc

def dropout(x,p=.5,training=True,seed=None):
    np=_np();a=as_tensor(x,dtype="float32");p=float(p)
    if not 0<=p<1:raise ValueError("dropout p must be in [0,1).")
    if not training or p==0:return a.copy()
    rng=np.random.default_rng(seed);mask=rng.random(a.shape)>=p
    return a*mask/(1-p)

def max_pool2d(x,kernel_size=2,stride=None):
    np=_np();a=as_tensor(x,dtype="float32")
    if a.ndim!=4:raise ValueError("max_pool2d expects NCHW input.")
    kh,kw=(kernel_size,kernel_size) if isinstance(kernel_size,int) else kernel_size
    if stride is None:sh,sw=kh,kw
    elif isinstance(stride,int):sh=sw=stride
    else:sh,sw=stride
    n,c,h,w=a.shape;oh=(h-kh)//sh+1;ow=(w-kw)//sw+1
    if oh<1 or ow<1:raise ValueError("Pooling kernel is larger than input.")
    out=np.empty((n,c,oh,ow),dtype=np.float32)
    for y in range(oh):
        for x0 in range(ow):out[:,:,y,x0]=a[:,:,y*sh:y*sh+kh,x0*sw:x0*sw+kw].max(axis=(2,3))
    return out

def avg_pool2d(x,kernel_size=2,stride=None):
    np=_np();a=as_tensor(x,dtype="float32")
    if a.ndim!=4:raise ValueError("avg_pool2d expects NCHW input.")
    kh,kw=(kernel_size,kernel_size) if isinstance(kernel_size,int) else kernel_size
    if stride is None:sh,sw=kh,kw
    elif isinstance(stride,int):sh=sw=stride
    else:sh,sw=stride
    n,c,h,w=a.shape;oh=(h-kh)//sh+1;ow=(w-kw)//sw+1
    if oh<1 or ow<1:raise ValueError("Pooling kernel is larger than input.")
    out=np.empty((n,c,oh,ow),dtype=np.float32)
    for y in range(oh):
        for x0 in range(ow):out[:,:,y,x0]=a[:,:,y*sh:y*sh+kh,x0*sw:x0*sw+kw].mean(axis=(2,3))
    return out

def mse_loss(prediction,target):return float(_np().mean((as_tensor(prediction,dtype="float32")-as_tensor(target,dtype="float32"))**2))
def mae_loss(prediction,target):return float(_np().mean(_np().abs(as_tensor(prediction,dtype="float32")-as_tensor(target,dtype="float32"))))
def binary_cross_entropy(probability,target,epsilon=1e-7):
    np=_np();p=np.clip(as_tensor(probability,dtype="float32"),epsilon,1-epsilon);y=as_tensor(target,dtype="float32")
    return float(-np.mean(y*np.log(p)+(1-y)*np.log(1-p)))
def cross_entropy(logits,target,axis=-1):
    np=_np();raw=as_tensor(logits,dtype="float32");p=np.clip(softmax(raw,axis=axis),1e-12,1.0);p=np.moveaxis(p,axis,-1);y=np.asarray(target)
    if y.shape==raw.shape:y=np.moveaxis(y,axis,-1)
    if y.shape==p.shape:return float(-np.mean(np.sum(y*np.log(p),axis=-1)))
    flat=p.reshape(-1,p.shape[-1]);idx=y.astype(np.int64).reshape(-1)
    if np.any(idx<0) or np.any(idx>=flat.shape[-1]):raise ValueError("class target out of range.")
    return float(-np.log(flat[np.arange(len(idx)),idx]).mean())
def accuracy(prediction,target):
    np=_np();p=as_tensor(prediction);y=np.asarray(target)
    predicted=np.argmax(p,axis=-1) if p.ndim>y.ndim or p.shape==y.shape else (p>=.5)
    expected=np.argmax(y,axis=-1) if y.shape==p.shape else y
    return float(np.mean(predicted==expected))
def confusion_matrix(prediction,target,classes):
    np=_np();p=np.asarray(prediction);y=np.asarray(target);pred=np.argmax(p,axis=-1) if p.ndim>y.ndim or p.shape==y.shape else (p>=.5).astype(np.int64)
    if y.shape==p.shape:y=np.argmax(y,axis=-1)
    y=y.astype(np.int64)
    n=int(classes);m=np.zeros((n,n),dtype=np.int64)
    for a,b in zip(y.reshape(-1),pred.reshape(-1)):
        if 0<=a<n and 0<=b<n:m[a,b]+=1
    return m
