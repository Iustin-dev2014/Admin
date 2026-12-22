#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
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
    int y0=(int)floor(fmin(vy[0],fmin(vy[1],vy[2])));
    int y1=(int)ceil(fmax(vy[0],fmax(vy[1],vy[2])))-1;
    if (y0<0)y0=0; if(y1>=height)y1=height-1;
    for (int y=y0; y<=y1; y++) {
        double py=(double)y+0.5, intersections[3]; int count=0;
        for (int e=0;e<3;e++) {
            int j=(e+1)%3; double ya=vy[e], yb=vy[j];
            if ((ya <= py && py < yb) || (yb <= py && py < ya))
                intersections[count++]=vx[e]+(py-ya)*(vx[j]-vx[e])/(yb-ya);
        }
        if (count<2) continue;
        if (intersections[0]>intersections[1]) { double t=intersections[0]; intersections[0]=intersections[1]; intersections[1]=t; }
        int x0=(int)ceil(intersections[0]-0.5);
        int x1=(int)floor(intersections[1]-0.5);
        if (x0<0)x0=0; if(x1>=width)x1=width-1;
        if (x0<=x1) {
            unsigned char *row=dst+((Py_ssize_t)y*width+x0)*3;
            for (int x=x0;x<=x1;x++,row+=3) { row[0]=rgb[0]; row[1]=rgb[1]; row[2]=rgb[2]; }
        }
    }
    PyBuffer_Release(&view);
    Py_RETURN_NONE;
}

static int reflect_index(int i, int n) {
    if (n <= 1) return 0;
    while (i < 0 || i >= n) { if (i < 0) i=-i; if (i >= n) i=2*n-2-i; }
    return i;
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
    Py_BEGIN_ALLOW_THREADS
    #pragma omp parallel for schedule(static) if(height*width*channels > 100000)
    for(int y=0;y<height;y++) for(int x=0;x<width;x++) for(int ch=0;ch<channels;ch++){
        double acc=0.0;
        for(int k=-radius;k<=radius;k++){int xx=reflect_index(x+k,width);acc+=(double)in[((Py_ssize_t)y*width+xx)*channels+ch]*kernel[k+radius];}
        tmp[((Py_ssize_t)y*width+x)*channels+ch]=(float)acc;
    }
    #pragma omp parallel for schedule(static) if(height*width*channels > 100000)
    for(int y=0;y<height;y++) for(int x=0;x<width;x++) for(int ch=0;ch<channels;ch++){
        double acc=0.0;
        for(int k=-radius;k<=radius;k++){int yy=reflect_index(y+k,height);acc+=(double)tmp[((Py_ssize_t)yy*width+x)*channels+ch]*kernel[k+radius];}
        out[((Py_ssize_t)y*width+x)*channels+ch]=(float)acc;
    }
    Py_END_ALLOW_THREADS
    free(kernel);free(tmp);PyBuffer_Release(&src);PyBuffer_Release(&dst);Py_RETURN_NONE;
}

static PyMethodDef methods[]={
    {"rasterize_triangle",native_rasterize_triangle,METH_VARARGS,"Native clipped scanline triangle rasterizer."},
    {"gaussian_blur",native_gaussian_blur,METH_VARARGS,"Native separable Gaussian blur with OpenMP."},
    {NULL,NULL,0,NULL}
};
static struct PyModuleDef module={PyModuleDef_HEAD_INIT,"_graphics_ext",NULL,-1,methods};
PyMODINIT_FUNC PyInit__graphics_ext(void){return PyModule_Create(&module);}
