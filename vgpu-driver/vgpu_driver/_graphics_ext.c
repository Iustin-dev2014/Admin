#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define UMN_X86_SIMD 1
#endif
#ifdef _OPENMP
#include <omp.h>
#endif

static int read_vec2(PyObject *obj, double *x, double *y) {
    PyObject *seq = PySequence_Fast(obj, "vertex must be a 2-item sequence");
    if (!seq) return 0;
    if (PySequence_Fast_GET_SIZE(seq) != 2) {
        Py_DECREF(seq); PyErr_SetString(PyExc_ValueError, "each vertex must contain x,y"); return 0;
    }
    *x = PyFloat_AsDouble(PySequence_Fast_GET_ITEM(seq, 0));
    *y = PyFloat_AsDouble(PySequence_Fast_GET_ITEM(seq, 1));
    Py_DECREF(seq);
    return !PyErr_Occurred();
}

static PyObject *native_rasterize_triangle(PyObject *self, PyObject *args) {
    PyObject *vertices, *canvas, *color;
    int width, height;
    if (!PyArg_ParseTuple(args, "OiiOO", &vertices, &width, &height, &color, &canvas)) return NULL;
    if (width <= 0 || height <= 0) { PyErr_SetString(PyExc_ValueError, "width and height must be positive"); return NULL; }
    PyObject *vs = PySequence_Fast(vertices, "vertices must contain three points");
    PyObject *cs = PySequence_Fast(color, "color must contain three channels");
    if (!vs || !cs) { Py_XDECREF(vs); Py_XDECREF(cs); return NULL; }
    if (PySequence_Fast_GET_SIZE(vs) != 3 || PySequence_Fast_GET_SIZE(cs) != 3) {
        Py_DECREF(vs); Py_DECREF(cs); PyErr_SetString(PyExc_ValueError, "triangle requires 3 vertices and RGB color"); return NULL;
    }
    double vx[3], vy[3];
    for (int i=0;i<3;i++) {
        if (!read_vec2(PySequence_Fast_GET_ITEM(vs,i), &vx[i], &vy[i])) { Py_DECREF(vs); Py_DECREF(cs); return NULL; }
        if (!isfinite(vx[i]) || !isfinite(vy[i])) { Py_DECREF(vs); Py_DECREF(cs); PyErr_SetString(PyExc_ValueError, "vertices must be finite"); return NULL; }
    }
    unsigned char rgb[3];
    for (int i=0;i<3;i++) {
        long value = PyLong_AsLong(PySequence_Fast_GET_ITEM(cs,i));
        if (PyErr_Occurred()) { Py_DECREF(vs); Py_DECREF(cs); return NULL; }
        if (value < 0) value=0; if (value > 255) value=255; rgb[i]=(unsigned char)value;
    }
    Py_DECREF(vs); Py_DECREF(cs);
    Py_buffer view;
    if (PyObject_GetBuffer(canvas, &view, PyBUF_WRITABLE | PyBUF_C_CONTIGUOUS) < 0) return NULL;
    if (view.len < (Py_ssize_t)width * height * 3) {
        PyBuffer_Release(&view); PyErr_SetString(PyExc_ValueError, "canvas buffer is smaller than HxWx3 uint8"); return NULL;
    }
    unsigned char *dst=(unsigned char *)view.buf;
    double area=(vx[1]-vx[0])*(vy[2]-vy[0])-(vy[1]-vy[0])*(vx[2]-vx[0]);
    if (fabs(area) < 1e-12) { PyBuffer_Release(&view); Py_RETURN_NONE; }
    if (!isfinite(area)) { PyBuffer_Release(&view); PyErr_SetString(PyExc_ValueError, "triangle area overflowed"); return NULL; }
    double miny=fmin(vy[0],fmin(vy[1],vy[2]));
    double maxy=fmax(vy[0],fmax(vy[1],vy[2]));
    if (maxy<=0.0 || miny>=(double)height) { PyBuffer_Release(&view); Py_RETURN_NONE; }
    int y0=(int)fmax(0.0,floor(miny));
    int y1=(int)fmin((double)(height-1),ceil(maxy)-1.0);
    Py_BEGIN_ALLOW_THREADS
    #pragma omp parallel for schedule(static) if(y1-y0 > 64)
    for (int y=y0; y<=y1; y++) {
        double py=(double)y+0.5, intersections[3]; int count=0;
        for (int e=0;e<3;e++) {
            int j=(e+1)%3; double ya=vy[e], yb=vy[j];
            if ((ya <= py && py < yb) || (yb <= py && py < ya))
                intersections[count++]=vx[e]+(py-ya)*(vx[j]-vx[e])/(yb-ya);
        }
        if (count<2) continue;
        if (intersections[0]>intersections[1]) { double t=intersections[0]; intersections[0]=intersections[1]; intersections[1]=t; }
        double x0d=ceil(intersections[0]-0.5), x1d=floor(intersections[1]-0.5);
        if (x1d<0.0 || x0d>=(double)width) continue;
        int x0=(int)fmax(0.0,x0d);
        int x1=(int)fmin((double)(width-1),x1d);
        if (x0<=x1) {
            unsigned char *row=dst+((Py_ssize_t)y*width+x0)*3;
            for (int x=x0;x<=x1;x++,row+=3) { row[0]=rgb[0]; row[1]=rgb[1]; row[2]=rgb[2]; }
        }
    }
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&view);
    Py_RETURN_NONE;
}

static int reflect_index(int i, int n) {
    if (n <= 1) return 0;
    while (i < 0 || i >= n) { if (i < 0) i=-i; if (i >= n) i=2*n-2-i; }
    return i;
}

#if defined(UMN_X86_SIMD) && (defined(__GNUC__) || defined(__clang__))
/* Runtime-dispatched AVX2/FMA kernels: the wheel remains safe on older CPUs. */
__attribute__((target("avx2,fma")))
static void gaussian_horizontal_avx2_row(const float *src,float *dst,int width,int channels,int radius,const float *kernel) {
    int row_count=width*channels;
    memset(dst,0,(size_t)row_count*sizeof(float));
    int left_end=radius<width?radius:width;
    int right_start=width-radius;
    if(right_start<left_end)right_start=left_end;
    for(int x=0;x<left_end;x++)for(int ch=0;ch<channels;ch++){
        float acc=0.0f;
        for(int k=-radius;k<=radius;k++)acc+=src[reflect_index(x+k,width)*channels+ch]*kernel[k+radius];
        dst[x*channels+ch]=acc;
    }
    for(int x=right_start;x<width;x++)for(int ch=0;ch<channels;ch++){
        float acc=0.0f;
        for(int k=-radius;k<=radius;k++)acc+=src[reflect_index(x+k,width)*channels+ch]*kernel[k+radius];
        dst[x*channels+ch]=acc;
    }
    int start=radius*channels,end=(width-radius)*channels,i=start;
    for(;i+8<=end;i+=8){
        __m256 acc=_mm256_setzero_ps();
        for(int k=-radius;k<=radius;k++){
            __m256 values=_mm256_loadu_ps(src+i+k*channels);
            acc=_mm256_fmadd_ps(values,_mm256_set1_ps(kernel[k+radius]),acc);
        }
        _mm256_storeu_ps(dst+i,acc);
    }
    for(;i<end;i++){
        float acc=0.0f;
        for(int k=-radius;k<=radius;k++)acc+=src[i+k*channels]*kernel[k+radius];
        dst[i]=acc;
    }
}

__attribute__((target("avx2,fma")))
static void gaussian_vertical_avx2_row(const float *src,float *dst,int height,int row_count,int y,int radius,const float *kernel) {
    int i=0;
    for(;i+8<=row_count;i+=8){
        __m256 acc=_mm256_setzero_ps();
        for(int k=-radius;k<=radius;k++){
            int yy=reflect_index(y+k,height);
            __m256 values=_mm256_loadu_ps(src+(Py_ssize_t)yy*row_count+i);
            acc=_mm256_fmadd_ps(values,_mm256_set1_ps(kernel[k+radius]),acc);
        }
        _mm256_storeu_ps(dst+(Py_ssize_t)y*row_count+i,acc);
    }
    for(;i<row_count;i++){
        float acc=0.0f;
        for(int k=-radius;k<=radius;k++){
            int yy=reflect_index(y+k,height);
            acc+=src[(Py_ssize_t)yy*row_count+i]*kernel[k+radius];
        }
        dst[(Py_ssize_t)y*row_count+i]=acc;
    }
}
#endif

static PyObject *native_rasterize_triangle_zbuffer(PyObject *self, PyObject *args) {
    PyObject *vertices,*depths,*color,*canvas,*zbuffer;
    int width,height;
    if(!PyArg_ParseTuple(args,"OOOOOii",&vertices,&depths,&color,&canvas,&zbuffer,&width,&height))return NULL;
    if(width<1||height<1){PyErr_SetString(PyExc_ValueError,"width and height must be positive");return NULL;}
    PyObject *vs=PySequence_Fast(vertices,"vertices must contain three points");
    PyObject *ds=PySequence_Fast(depths,"depths must contain three values");
    PyObject *cs=PySequence_Fast(color,"color must contain three channels");
    if(!vs||!ds||!cs){Py_XDECREF(vs);Py_XDECREF(ds);Py_XDECREF(cs);return NULL;}
    if(PySequence_Fast_GET_SIZE(vs)!=3||PySequence_Fast_GET_SIZE(ds)!=3||PySequence_Fast_GET_SIZE(cs)!=3){
        Py_DECREF(vs);Py_DECREF(ds);Py_DECREF(cs);PyErr_SetString(PyExc_ValueError,"z-buffer triangle requires 3 vertices, depths and RGB channels");return NULL;
    }
    double vx[3],vy[3],z[3];
    for(int i=0;i<3;i++){
        if(!read_vec2(PySequence_Fast_GET_ITEM(vs,i),&vx[i],&vy[i])){Py_DECREF(vs);Py_DECREF(ds);Py_DECREF(cs);return NULL;}
        z[i]=PyFloat_AsDouble(PySequence_Fast_GET_ITEM(ds,i));
        if(PyErr_Occurred()){Py_DECREF(vs);Py_DECREF(ds);Py_DECREF(cs);return NULL;}
        if(!isfinite(vx[i])||!isfinite(vy[i])||!isfinite(z[i])){Py_DECREF(vs);Py_DECREF(ds);Py_DECREF(cs);PyErr_SetString(PyExc_ValueError,"vertices and depths must be finite");return NULL;}
    }
    unsigned char rgb[3];
    for(int i=0;i<3;i++){long v=PyLong_AsLong(PySequence_Fast_GET_ITEM(cs,i));if(PyErr_Occurred()){Py_DECREF(vs);Py_DECREF(ds);Py_DECREF(cs);return NULL;}if(v<0)v=0;if(v>255)v=255;rgb[i]=(unsigned char)v;}
    Py_DECREF(vs);Py_DECREF(ds);Py_DECREF(cs);
    Py_buffer cv,zv;
    if(PyObject_GetBuffer(canvas,&cv,PyBUF_WRITABLE|PyBUF_C_CONTIGUOUS)<0)return NULL;
    if(PyObject_GetBuffer(zbuffer,&zv,PyBUF_WRITABLE|PyBUF_C_CONTIGUOUS)<0){PyBuffer_Release(&cv);return NULL;}
    Py_ssize_t pixels=(Py_ssize_t)width*height;
    if(cv.len<pixels*3||zv.len<pixels*(Py_ssize_t)sizeof(float)){PyBuffer_Release(&cv);PyBuffer_Release(&zv);PyErr_SetString(PyExc_ValueError,"canvas or z-buffer is smaller than the requested frame");return NULL;}
    double area=(vx[1]-vx[0])*(vy[2]-vy[0])-(vy[1]-vy[0])*(vx[2]-vx[0]);
    if(fabs(area)<1e-12){PyBuffer_Release(&cv);PyBuffer_Release(&zv);Py_RETURN_NONE;}
    if(!isfinite(area)){PyBuffer_Release(&cv);PyBuffer_Release(&zv);PyErr_SetString(PyExc_ValueError,"triangle area overflowed");return NULL;}
    double minx=fmin(vx[0],fmin(vx[1],vx[2])),maxx=fmax(vx[0],fmax(vx[1],vx[2]));
    double miny=fmin(vy[0],fmin(vy[1],vy[2])),maxy=fmax(vy[0],fmax(vy[1],vy[2]));
    if(maxx<0||minx>=width||maxy<0||miny>=height){PyBuffer_Release(&cv);PyBuffer_Release(&zv);Py_RETURN_NONE;}
    int x0=(int)fmax(0.0,floor(minx)),x1=(int)fmin((double)(width-1),ceil(maxx));
    int y0=(int)fmax(0.0,floor(miny)),y1=(int)fmin((double)(height-1),ceil(maxy));
    unsigned char *dst=(unsigned char *)cv.buf;float *zb=(float *)zv.buf;
    Py_BEGIN_ALLOW_THREADS
    #pragma omp parallel for schedule(static) if((y1-y0)*(x1-x0) > 100000)
    for(int y=y0;y<=y1;y++){
        for(int x=x0;x<=x1;x++){
            double px=x+0.5,py=y+0.5;
            double w0=((vx[1]-px)*(vy[2]-py)-(vy[1]-py)*(vx[2]-px))/area;
            double w1=((vx[2]-px)*(vy[0]-py)-(vy[2]-py)*(vx[0]-px))/area;
            double w2=1.0-w0-w1;
            if(w0 < -1e-12 || w1 < -1e-12 || w2 < -1e-12)continue;
            float depth=(float)(w0*z[0]+w1*z[1]+w2*z[2]);
            Py_ssize_t index=(Py_ssize_t)y*width+x;
            if(depth<zb[index]){zb[index]=depth;dst[index*3]=rgb[0];dst[index*3+1]=rgb[1];dst[index*3+2]=rgb[2];}
        }
    }
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&cv);PyBuffer_Release(&zv);Py_RETURN_NONE;
}

static PyObject *native_sobel_edges(PyObject *self, PyObject *args) {
    PyObject *source,*destination;int height,width;
    if(!PyArg_ParseTuple(args,"OOii",&source,&destination,&height,&width))return NULL;
    if(height<1||width<1){PyErr_SetString(PyExc_ValueError,"Sobel image dimensions must be positive");return NULL;}
    Py_buffer src,dst;
    if(PyObject_GetBuffer(source,&src,PyBUF_CONTIG_RO)<0)return NULL;
    if(PyObject_GetBuffer(destination,&dst,PyBUF_WRITABLE|PyBUF_C_CONTIGUOUS)<0){PyBuffer_Release(&src);return NULL;}
    Py_ssize_t count=(Py_ssize_t)height*width,bytes=count*(Py_ssize_t)sizeof(float);
    if(src.len<bytes||dst.len<bytes){PyBuffer_Release(&src);PyBuffer_Release(&dst);PyErr_SetString(PyExc_ValueError,"Sobel float32 buffers are too small");return NULL;}
    float *in=(float *)src.buf,*out=(float *)dst.buf;
    Py_BEGIN_ALLOW_THREADS
    #pragma omp parallel for schedule(static) if(height*width > 100000)
    for(int y=0;y<height;y++)for(int x=0;x<width;x++){
        int ym=y>0?y-1:y,yp=y+1<height?y+1:y,xm=x>0?x-1:x,xp=x+1<width?x+1:x;
        float gx=-in[(Py_ssize_t)ym*width+xm]+in[(Py_ssize_t)ym*width+xp]
                 -2.0f*in[(Py_ssize_t)y*width+xm]+2.0f*in[(Py_ssize_t)y*width+xp]
                 -in[(Py_ssize_t)yp*width+xm]+in[(Py_ssize_t)yp*width+xp];
        float gy=-in[(Py_ssize_t)ym*width+xm]-2.0f*in[(Py_ssize_t)ym*width+x]-in[(Py_ssize_t)ym*width+xp]
                 +in[(Py_ssize_t)yp*width+xm]+2.0f*in[(Py_ssize_t)yp*width+x]+in[(Py_ssize_t)yp*width+xp];
        out[(Py_ssize_t)y*width+x]=sqrtf(gx*gx+gy*gy);
    }
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&src);PyBuffer_Release(&dst);Py_RETURN_NONE;
}

static PyObject *native_gaussian_blur(PyObject *self, PyObject *args) {
    PyObject *source, *destination;
    int height,width,channels,radius; double sigma;
    if (!PyArg_ParseTuple(args,"OOiiiid",&source,&destination,&height,&width,&channels,&radius,&sigma)) return NULL;
    if (height<1 || width<1 || channels<1 || radius<1 || radius>32 || !isfinite(sigma) || sigma<=0) {
        PyErr_SetString(PyExc_ValueError,"invalid gaussian blur dimensions or kernel"); return NULL;
    }
    Py_buffer src,dst;
    if (PyObject_GetBuffer(source,&src,PyBUF_CONTIG_RO)<0)return NULL;
    if (PyObject_GetBuffer(destination,&dst,PyBUF_WRITABLE|PyBUF_C_CONTIGUOUS)<0){PyBuffer_Release(&src);return NULL;}
    Py_ssize_t count=(Py_ssize_t)height*width*channels, bytes=count*(Py_ssize_t)sizeof(float);
    if(src.len<bytes || dst.len<bytes){PyBuffer_Release(&src);PyBuffer_Release(&dst);PyErr_SetString(PyExc_ValueError,"float32 image buffer is too small");return NULL;}
    float *tmp=(float *)malloc((size_t)bytes);
    if(!tmp){PyBuffer_Release(&src);PyBuffer_Release(&dst);return PyErr_NoMemory();}
    float *in=(float *)src.buf,*out=(float *)dst.buf;
    int ksize=2*radius+1; float *kernel=(float *)malloc((size_t)ksize*sizeof(float));
    if(!kernel){free(tmp);PyBuffer_Release(&src);PyBuffer_Release(&dst);return PyErr_NoMemory();}
    double sum=0.0;
    for(int k=-radius;k<=radius;k++){double v=exp(-((double)k*k)/(2.0*sigma*sigma));kernel[k+radius]=(float)v;sum+=v;}
    for(int k=0;k<ksize;k++)kernel[k]=(float)(kernel[k]/sum);
    int row_count=width*channels;
#if defined(UMN_X86_SIMD) && (defined(__GNUC__) || defined(__clang__))
    __builtin_cpu_init();
    int use_avx2=__builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma");
#else
    int use_avx2=0;
#endif
    Py_BEGIN_ALLOW_THREADS
#if defined(UMN_X86_SIMD) && (defined(__GNUC__) || defined(__clang__))
    if(use_avx2){
        #pragma omp parallel for schedule(static) if(height*row_count > 100000)
        for(int y=0;y<height;y++)
            gaussian_horizontal_avx2_row(in+(Py_ssize_t)y*row_count,tmp+(Py_ssize_t)y*row_count,width,channels,radius,kernel);
        #pragma omp parallel for schedule(static) if(height*row_count > 100000)
        for(int y=0;y<height;y++)
            gaussian_vertical_avx2_row(tmp,out,height,row_count,y,radius,kernel);
    }else
#endif
    {
        #pragma omp parallel for schedule(static) if(height*width*channels > 100000)
        for(int y=0;y<height;y++) for(int x=0;x<width;x++) for(int ch=0;ch<channels;ch++){
            float acc=0.0f;
            for(int k=-radius;k<=radius;k++){int xx=reflect_index(x+k,width);acc+=in[((Py_ssize_t)y*width+xx)*channels+ch]*kernel[k+radius];}
            tmp[((Py_ssize_t)y*width+x)*channels+ch]=acc;
        }
        #pragma omp parallel for schedule(static) if(height*width*channels > 100000)
        for(int y=0;y<height;y++) for(int x=0;x<width;x++) for(int ch=0;ch<channels;ch++){
            float acc=0.0f;
            for(int k=-radius;k<=radius;k++){int yy=reflect_index(y+k,height);acc+=tmp[((Py_ssize_t)yy*width+x)*channels+ch]*kernel[k+radius];}
            out[((Py_ssize_t)y*width+x)*channels+ch]=acc;
        }
    }
    Py_END_ALLOW_THREADS
    free(kernel);free(tmp);PyBuffer_Release(&src);PyBuffer_Release(&dst);Py_RETURN_NONE;
}

static PyMethodDef methods[]={
    {"rasterize_triangle",native_rasterize_triangle,METH_VARARGS,"Native clipped scanline triangle rasterizer."},
    {"rasterize_triangle_zbuffer",native_rasterize_triangle_zbuffer,METH_VARARGS,"Native depth-tested 3D triangle rasterizer."},
    {"gaussian_blur",native_gaussian_blur,METH_VARARGS,"Native separable Gaussian blur with OpenMP."},
    {"sobel_edges",native_sobel_edges,METH_VARARGS,"Native Sobel edge detector with OpenMP."},
    {NULL,NULL,0,NULL}
};
static struct PyModuleDef module={PyModuleDef_HEAD_INIT,"_graphics_ext",NULL,-1,methods};
PyMODINIT_FUNC PyInit__graphics_ext(void){return PyModule_Create(&module);}
