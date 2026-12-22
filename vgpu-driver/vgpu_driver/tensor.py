"""Functional CPU tensor operators exposed through the mandatory UMN VGPU driver."""
from __future__ import annotations
from . import require_driver
require_driver()

def _np():
    try:
        import numpy as np
        return np
    except ImportError as exc:
        raise RuntimeError("UMN VGPU tensor operators require numpy in this environment.") from exc

def as_tensor(value, dtype="float32"):
    return _np().asarray(value, dtype=dtype)

def zeros(shape, dtype="float32"): return _np().zeros(shape, dtype=dtype)
def ones(shape, dtype="float32"): return _np().ones(shape, dtype=dtype)
def full(shape, value, dtype="float32"): return _np().full(shape, value, dtype=dtype)
def arange(*args, **kwargs): return _np().arange(*args, **kwargs)
def reshape(value, shape): return _np().reshape(as_tensor(value), shape)
def transpose(value, axes=None): return _np().transpose(as_tensor(value), axes=axes)
def concatenate(values, axis=0): return _np().concatenate([as_tensor(v) for v in values], axis=axis)
def stack(values, axis=0): return _np().stack([as_tensor(v) for v in values], axis=axis)
def split(value, sections, axis=0): return _np().split(as_tensor(value), sections, axis=axis)
def add(a,b): return _np().add(as_tensor(a),as_tensor(b))
def subtract(a,b): return _np().subtract(as_tensor(a),as_tensor(b))
def multiply(a,b): return _np().multiply(as_tensor(a),as_tensor(b))
def divide(a,b):
    np=_np();x,y=np.broadcast_arrays(as_tensor(a),as_tensor(b));return np.divide(x,y,out=np.zeros_like(x,dtype=np.float32),where=y!=0)
def matmul(a,b,precision="fp32"):
    from .runtime import gemm
    return gemm(a,b,precision=precision)
def relu(x): return _np().maximum(as_tensor(x),0)
def leaky_relu(x,alpha=0.01):
    np=_np();a=as_tensor(x);return np.where(a>=0,a,float(alpha)*a)
def sigmoid(x):
    np=_np();a=as_tensor(x,dtype="float32");return 1.0/(1.0+np.exp(-np.clip(a,-80,80)))
def tanh(x): return _np().tanh(as_tensor(x,dtype="float32"))
def gelu(x):
    np=_np();a=as_tensor(x,dtype="float32");return .5*a*(1+np.tanh(.7978845608*(a+.044715*a**3)))
def softmax(x,axis=-1):
    from .runtime import softmax as _softmax
    return _softmax(x,axis=axis)
def log_softmax(x,axis=-1):
    np=_np();a=as_tensor(x,dtype="float32");m=np.max(a,axis=axis,keepdims=True)
    return a-m-np.log(np.maximum(np.exp(a-m).sum(axis=axis,keepdims=True),1e-30))
def layer_norm(x,axis=-1,epsilon=1e-5,weight=None,bias=None):
    np=_np();a=as_tensor(x,dtype="float32");m=a.mean(axis=axis,keepdims=True);v=((a-m)**2).mean(axis=axis,keepdims=True)
    out=(a-m)/np.sqrt(v+float(epsilon))
    if weight is not None:out=out*as_tensor(weight)
    if bias is not None:out=out+as_tensor(bias)
    return out
def mean(x,axis=None,keepdims=False): return _np().mean(as_tensor(x),axis=axis,keepdims=keepdims)
def sum(x,axis=None,keepdims=False): return _np().sum(as_tensor(x),axis=axis,keepdims=keepdims)
def variance(x,axis=None,keepdims=False): return _np().var(as_tensor(x),axis=axis,keepdims=keepdims)
def maximum(x,value): return _np().maximum(as_tensor(x),value)
def minimum(x,value): return _np().minimum(as_tensor(x),value)
def clip(x,low,high): return _np().clip(as_tensor(x),low,high)
def topk(x,k,axis=-1,largest=True,sorted=True):
    np=_np();a=as_tensor(x);k=max(1,min(int(k),a.shape[axis]))
    idx=np.argpartition(a,-k if largest else k-1,axis=axis)
    sl=[slice(None)]*a.ndim;sl[axis]=slice(-k,None) if largest else slice(0,k)
    idx=idx[tuple(sl)];values=np.take_along_axis(a,idx,axis=axis)
    if sorted:
        order=np.argsort(values,axis=axis)
        if largest:order=np.flip(order,axis=axis)
        idx=np.take_along_axis(idx,order,axis=axis);values=np.take_along_axis(values,order,axis=axis)
    return values,idx
def one_hot(indices,classes,dtype="float32"):
    np=_np();idx=np.asarray(indices,dtype=np.int64);n=int(classes)
    if n<1 or np.any(idx<0) or np.any(idx>=n):raise ValueError("one_hot indices must be in [0, classes).")
    out=np.zeros(idx.shape+(n,),dtype=dtype);np.put_along_axis(out,idx[...,None],1,axis=-1);return out
def cosine_similarity(a,b,axis=-1,epsilon=1e-12):
    np=_np();x=as_tensor(a,dtype="float32");y=as_tensor(b,dtype="float32")
    return np.sum(x*y,axis=axis)/(np.maximum(np.linalg.norm(x,axis=axis)*np.linalg.norm(y,axis=axis),epsilon))
def quantize_dequantize_int8(x):
    from .runtime import quantize_int8
    q,scale=quantize_int8(x);return q.astype("float32")*scale,{"dtype":"int8","scale":scale}
def conv2d_nchw(x,weight,bias=None,stride=1,padding=0):
    """NCHW convolution lowered to one optimized BLAS-backed contraction."""
    np=_np();a=as_tensor(x,dtype="float32");w=as_tensor(weight,dtype="float32")
    if a.ndim!=4 or w.ndim!=4:raise ValueError("conv2d expects NCHW input and OIHW weights.")
    sh,sw=(stride,stride) if isinstance(stride,int) else stride
    ph,pw=(padding,padding) if isinstance(padding,int) else padding
    sh,sw,ph,pw=map(int,(sh,sw,ph,pw))
    if sh<1 or sw<1 or ph<0 or pw<0:raise ValueError("stride must be positive and padding non-negative.")
    n,ci,h,ww=a.shape;co,wci,kh,kw=w.shape
    if ci!=wci:raise ValueError("Input and kernel channel counts differ.")
    if kh<1 or kw<1:raise ValueError("Convolution kernel dimensions must be positive.")
    padded=np.pad(a,((0,0),(0,0),(ph,ph),(pw,pw))) if ph or pw else a
    if padded.shape[2]<kh or padded.shape[3]<kw:raise ValueError("Convolution kernel is larger than input.")
    # sliding_window_view creates a view, not an im2col copy. einsum's
    # optimized contraction delegates the channel/kernel reduction to BLAS
    # where possible and removes the Python loop over every kernel element.
    windows=np.lib.stride_tricks.sliding_window_view(padded,(kh,kw),axis=(2,3))
    windows=windows[:,:,::sh,::sw,:,:]
    out=np.einsum("ncyxkl,ockl->noyx",windows,w,optimize=True)
    if bias is not None:out+=as_tensor(bias,dtype="float32")[None,:,None,None]
    return np.asarray(out,dtype=np.float32)
