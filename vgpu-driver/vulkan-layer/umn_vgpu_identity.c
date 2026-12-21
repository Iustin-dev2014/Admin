#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#include <vulkan/vk_layer.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>

typedef struct InstanceNode {
    VkInstance handle;
    PFN_vkGetInstanceProcAddr gipa;
    PFN_vkGetDeviceProcAddr gdpa;
    PFN_vkEnumeratePhysicalDevices enumerate_physical;
    PFN_vkGetPhysicalDeviceProperties get_properties;
    PFN_vkGetPhysicalDeviceProperties2 get_properties2;
    PFN_vkCreateDevice create_device;
    PFN_vkDestroyInstance destroy_instance;
    struct InstanceNode *next;
} InstanceNode;
typedef struct PhysicalNode { VkPhysicalDevice handle; VkInstance instance; struct PhysicalNode *next; } PhysicalNode;
typedef struct DeviceNode {
    VkDevice handle;
    PFN_vkGetDeviceProcAddr gdpa;
    PFN_vkDestroyDevice destroy_device;
    struct DeviceNode *next;
} DeviceNode;
static InstanceNode *instances;
static PhysicalNode *physicals;
static DeviceNode *devices;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static void vgpu_debug(const char *format, ...) {
    if (getenv("UMN_VGPU_DEBUG") == NULL) return;
    va_list args;
    va_start(args, format);
    fputs("[UMN_VGPU] ", stderr);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
}

static PFN_vkVoidFunction VKAPI_CALL layer_gipa(VkInstance,const char *);
static PFN_vkVoidFunction VKAPI_CALL layer_gdpa(VkDevice,const char *);
static VkResult VKAPI_CALL layer_create_instance(const VkInstanceCreateInfo *,const VkAllocationCallbacks *,VkInstance *);
static void VKAPI_CALL layer_destroy_instance(VkInstance,const VkAllocationCallbacks *);
static VkResult VKAPI_CALL layer_create_device(VkPhysicalDevice,const VkDeviceCreateInfo *,const VkAllocationCallbacks *,VkDevice *);
static void VKAPI_CALL layer_destroy_device(VkDevice,const VkAllocationCallbacks *);
static VkResult VKAPI_CALL layer_enum_physical(VkInstance,uint32_t *,VkPhysicalDevice *);
static void VKAPI_CALL layer_properties(VkPhysicalDevice,VkPhysicalDeviceProperties *);
static void VKAPI_CALL layer_properties2(VkPhysicalDevice,VkPhysicalDeviceProperties2 *);

/*
 * Debian Bookworm's Vulkan loader calls these implicit-layer pre-instance
 * hooks while enumerating instance layers/extensions/version. Chain directly
 * to the next loader entry so UMN adds no synthetic layer/extension entries.
 */
VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceLayerProperties(
    const VkEnumerateInstanceLayerPropertiesChain *chain,
    uint32_t *property_count,
    VkLayerProperties *properties) {
    if (chain == NULL || chain->pfnNextLayer == NULL) return VK_ERROR_INITIALIZATION_FAILED;
    return chain->pfnNextLayer(chain->pNextLink, property_count, properties);
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceExtensionProperties(
    const VkEnumerateInstanceExtensionPropertiesChain *chain,
    const char *layer_name,
    uint32_t *property_count,
    VkExtensionProperties *properties) {
    if (chain == NULL || chain->pfnNextLayer == NULL) return VK_ERROR_INITIALIZATION_FAILED;
    return chain->pfnNextLayer(chain->pNextLink, layer_name, property_count, properties);
}

VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceVersion(
    const VkEnumerateInstanceVersionChain *chain,
    uint32_t *api_version) {
    if (chain == NULL || chain->pfnNextLayer == NULL) return VK_ERROR_INITIALIZATION_FAILED;
    return chain->pfnNextLayer(chain->pNextLink, api_version);
}

static InstanceNode *instance_node(VkInstance h) { for (InstanceNode *n=instances;n;n=n->next) if(n->handle==h)return n; return NULL; }
static int add_instance(VkInstance h, PFN_vkGetInstanceProcAddr g) {
    InstanceNode *n=calloc(1,sizeof(*n));
    if(!n)return 0;
    n->handle=h;
    n->gipa=g;
    /*
     * Resolve the next-layer entrypoints before vkCreateInstance returns to
     * the loader. Once the loader installs our dispatch table, calling the
     * saved GIPA lazily can resolve back to this layer and recurse forever.
     */
    n->enumerate_physical=(PFN_vkEnumeratePhysicalDevices)g(h,"vkEnumeratePhysicalDevices");
    n->get_properties=(PFN_vkGetPhysicalDeviceProperties)g(h,"vkGetPhysicalDeviceProperties");
    n->get_properties2=(PFN_vkGetPhysicalDeviceProperties2)g(h,"vkGetPhysicalDeviceProperties2");
    if(!n->get_properties2)n->get_properties2=(PFN_vkGetPhysicalDeviceProperties2)g(h,"vkGetPhysicalDeviceProperties2KHR");
    n->create_device=(PFN_vkCreateDevice)g(h,"vkCreateDevice");
    n->destroy_instance=(PFN_vkDestroyInstance)g(h,"vkDestroyInstance");
    vgpu_debug("next dispatch: enumerate=%p properties=%p properties2=%p createDevice=%p destroyInstance=%p",
        (void *)n->enumerate_physical,(void *)n->get_properties,(void *)n->get_properties2,(void *)n->create_device,(void *)n->destroy_instance);
    if(!n->enumerate_physical || n->enumerate_physical==layer_enum_physical ||
       !n->get_properties || n->get_properties==layer_properties ||
       (n->get_properties2 && n->get_properties2==layer_properties2) ||
       !n->create_device || n->create_device==layer_create_device ||
       !n->destroy_instance || n->destroy_instance==layer_destroy_instance) {
        vgpu_debug("rejecting invalid/recursive next-layer instance dispatch table");
        free(n);
        return 0;
    }
    pthread_mutex_lock(&mutex);n->next=instances;instances=n;pthread_mutex_unlock(&mutex);
    return 1;
}
static void add_physical(VkInstance i,VkPhysicalDevice p) {
    PhysicalNode *n=calloc(1,sizeof(*n));if(!n)return;n->instance=i;n->handle=p;
    pthread_mutex_lock(&mutex);n->next=physicals;physicals=n;pthread_mutex_unlock(&mutex);
}
static int add_device(VkDevice h,PFN_vkGetDeviceProcAddr g) {
    DeviceNode *n=calloc(1,sizeof(*n));
    if(!n)return 0;
    n->handle=h;n->gdpa=g;
    n->destroy_device=(PFN_vkDestroyDevice)g(h,"vkDestroyDevice");
    vgpu_debug("next device dispatch: destroyDevice=%p",(void *)n->destroy_device);
    if(!n->destroy_device || n->destroy_device==layer_destroy_device) {
        vgpu_debug("rejecting invalid/recursive next-layer device dispatch table");
        free(n);
        return 0;
    }
    pthread_mutex_lock(&mutex);n->next=devices;devices=n;pthread_mutex_unlock(&mutex);
    return 1;
}
static void brand(VkPhysicalDeviceProperties *p) {
    p->vendorID=0x1A57;p->deviceID=0x2080;p->deviceType=VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU;
    strncpy(p->deviceName,"vGPU MTX 2080",VK_MAX_PHYSICAL_DEVICE_NAME_SIZE-1);
    p->deviceName[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE-1]='\0';
}
static VkResult VKAPI_CALL layer_create_instance(const VkInstanceCreateInfo *ci,const VkAllocationCallbacks *a,VkInstance *out) {
    vgpu_debug("vkCreateInstance entered; create-info=%p pNext=%p", (const void *)ci, ci ? ci->pNext : NULL);
    if (ci == NULL || out == NULL) {
        vgpu_debug("vkCreateInstance rejected null create-info/output");
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkLayerInstanceCreateInfo *chain=(VkLayerInstanceCreateInfo *)ci->pNext;
    while(chain && !(chain->sType==VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO && chain->function==VK_LAYER_LINK_INFO))chain=(VkLayerInstanceCreateInfo *)chain->pNext;
    if(!chain || !chain->u.pLayerInfo) {
        vgpu_debug("vkCreateInstance could not find VK_LAYER_LINK_INFO in pNext chain");
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkLayerInstanceLink *link=chain->u.pLayerInfo;
    PFN_vkGetInstanceProcAddr g=link->pfnNextGetInstanceProcAddr;
    vgpu_debug("vkCreateInstance link=%p nextGIPA=%p", (void *)link, (void *)g);
    if (g == NULL) return VK_ERROR_INITIALIZATION_FAILED;
    chain->u.pLayerInfo=link->pNext;
    PFN_vkCreateInstance fn=(PFN_vkCreateInstance)g(VK_NULL_HANDLE,"vkCreateInstance");
    if(!fn) {
        vgpu_debug("next vkGetInstanceProcAddr returned NULL for vkCreateInstance");
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    VkResult r=fn(ci,a,out);
    vgpu_debug("next vkCreateInstance returned VkResult=%d instance=%p", (int)r, r == VK_SUCCESS ? (void *)*out : NULL);
    if(r==VK_SUCCESS && !add_instance(*out,g)) {
        PFN_vkDestroyInstance destroy=(PFN_vkDestroyInstance)g(*out,"vkDestroyInstance");
        if(destroy && destroy!=layer_destroy_instance)destroy(*out,a);
        *out=VK_NULL_HANDLE;
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    return r;
}
static void VKAPI_CALL layer_destroy_instance(VkInstance h,const VkAllocationCallbacks *a) {
    pthread_mutex_lock(&mutex);InstanceNode **q=&instances;while(*q&&(*q)->handle!=h)q=&(*q)->next;
    InstanceNode *n=*q;if(n)*q=n->next;
    PhysicalNode **p=&physicals;while(*p){if((*p)->instance==h){PhysicalNode *x=*p;*p=x->next;free(x);}else p=&(*p)->next;}
    pthread_mutex_unlock(&mutex);
    if(n){if(n->destroy_instance)n->destroy_instance(h,a);free(n);}
}
static VkResult VKAPI_CALL layer_create_device(VkPhysicalDevice physical,const VkDeviceCreateInfo *ci,const VkAllocationCallbacks *a,VkDevice *out) {
    VkInstance instance=VK_NULL_HANDLE;PFN_vkCreateDevice fn=NULL;
    pthread_mutex_lock(&mutex);
    for(PhysicalNode *p=physicals;p;p=p->next)if(p->handle==physical){
        instance=p->instance;
        InstanceNode *n=instance_node(instance);
        if(n)fn=n->create_device;
        break;
    }
    pthread_mutex_unlock(&mutex);
    if(!fn || ci==NULL || out==NULL)return VK_ERROR_INITIALIZATION_FAILED;
    VkLayerDeviceCreateInfo *chain=(VkLayerDeviceCreateInfo *)ci->pNext;
    while(chain&&!(chain->sType==VK_STRUCTURE_TYPE_LOADER_DEVICE_CREATE_INFO&&chain->function==VK_LAYER_LINK_INFO))chain=(VkLayerDeviceCreateInfo *)chain->pNext;
    if(!chain||!chain->u.pLayerInfo)return VK_ERROR_INITIALIZATION_FAILED;
    VkLayerDeviceLink *link=chain->u.pLayerInfo;
    PFN_vkGetDeviceProcAddr gd=link->pfnNextGetDeviceProcAddr;
    chain->u.pLayerInfo=link->pNext;
    if(gd==NULL)return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r=fn(physical,ci,a,out);
    if(r==VK_SUCCESS && !add_device(*out,gd)) {
        PFN_vkDestroyDevice destroy=(PFN_vkDestroyDevice)gd(*out,"vkDestroyDevice");
        if(destroy && destroy!=layer_destroy_device)destroy(*out,a);
        *out=VK_NULL_HANDLE;
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    return r;
}
static void VKAPI_CALL layer_destroy_device(VkDevice h,const VkAllocationCallbacks *a) {
    pthread_mutex_lock(&mutex);DeviceNode **q=&devices;while(*q&&(*q)->handle!=h)q=&(*q)->next;DeviceNode *n=*q;if(n)*q=n->next;pthread_mutex_unlock(&mutex);
    if(n){if(n->destroy_device)n->destroy_device(h,a);free(n);}
}
static VkResult VKAPI_CALL layer_enum_physical(VkInstance h,uint32_t *count,VkPhysicalDevice *out) {
    pthread_mutex_lock(&mutex);InstanceNode *n=instance_node(h);PFN_vkEnumeratePhysicalDevices fn=n?n->enumerate_physical:NULL;pthread_mutex_unlock(&mutex);
    vgpu_debug("vkEnumeratePhysicalDevices instance=%p count=%p output=%p cachedNext=%p", (void *)h, (void *)count, (void *)out, (void *)fn);
    if(!fn || fn==layer_enum_physical)return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r=fn(h,count,out);
    vgpu_debug("next vkEnumeratePhysicalDevices returned VkResult=%d count=%u", (int)r, count ? *count : 0);
    if((r==VK_SUCCESS||r==VK_INCOMPLETE)&&out)for(uint32_t i=0;i<*count;i++)add_physical(h,out[i]);
    return r;
}
static void VKAPI_CALL layer_properties(VkPhysicalDevice p,VkPhysicalDeviceProperties *out) {
    PFN_vkGetPhysicalDeviceProperties fn=NULL;
    pthread_mutex_lock(&mutex);for(PhysicalNode *x=physicals;x;x=x->next)if(x->handle==p){InstanceNode *n=instance_node(x->instance);if(n)fn=n->get_properties;break;}pthread_mutex_unlock(&mutex);
    if(fn && fn!=layer_properties){fn(p,out);brand(out);}
}
static void VKAPI_CALL layer_properties2(VkPhysicalDevice p,VkPhysicalDeviceProperties2 *out) {
    PFN_vkGetPhysicalDeviceProperties2 fn=NULL;
    pthread_mutex_lock(&mutex);for(PhysicalNode *x=physicals;x;x=x->next)if(x->handle==p){InstanceNode *n=instance_node(x->instance);if(n)fn=n->get_properties2;break;}pthread_mutex_unlock(&mutex);
    if(fn && fn!=layer_properties2){fn(p,out);brand(&out->properties);}
}
static PFN_vkVoidFunction VKAPI_CALL layer_gipa(VkInstance h,const char *name) {
    if(!strcmp(name,"vkGetInstanceProcAddr"))return (PFN_vkVoidFunction)layer_gipa;
    if(!strcmp(name,"vkCreateInstance"))return (PFN_vkVoidFunction)layer_create_instance;
    if(!strcmp(name,"vkDestroyInstance"))return (PFN_vkVoidFunction)layer_destroy_instance;
    if(!strcmp(name,"vkCreateDevice"))return (PFN_vkVoidFunction)layer_create_device;
    if(!strcmp(name,"vkEnumeratePhysicalDevices"))return (PFN_vkVoidFunction)layer_enum_physical;
    if(!strcmp(name,"vkGetPhysicalDeviceProperties"))return (PFN_vkVoidFunction)layer_properties;
    if(!strcmp(name,"vkGetPhysicalDeviceProperties2")||!strcmp(name,"vkGetPhysicalDeviceProperties2KHR"))return (PFN_vkVoidFunction)layer_properties2;
    pthread_mutex_lock(&mutex);InstanceNode *n=instance_node(h);PFN_vkGetInstanceProcAddr g=n?n->gipa:NULL;pthread_mutex_unlock(&mutex);
    return g?g(h,name):NULL;
}
static PFN_vkVoidFunction VKAPI_CALL layer_gdpa(VkDevice h,const char *name) {
    if(!strcmp(name,"vkGetDeviceProcAddr"))return (PFN_vkVoidFunction)layer_gdpa;
    if(!strcmp(name,"vkDestroyDevice"))return (PFN_vkVoidFunction)layer_destroy_device;
    pthread_mutex_lock(&mutex);DeviceNode *n=devices;PFN_vkGetDeviceProcAddr g=NULL;while(n){if(n->handle==h){g=n->gdpa;break;}n=n->next;}pthread_mutex_unlock(&mutex);
    return g?g(h,name):NULL;
}
VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL vkNegotiateLoaderLayerInterfaceVersion(VkNegotiateLayerInterface *v) {
    vgpu_debug("vkNegotiateLoaderLayerInterfaceVersion called with struct=%p", (void *)v);
    if(!v||v->sType!=LAYER_NEGOTIATE_INTERFACE_STRUCT)return VK_ERROR_INITIALIZATION_FAILED;
    if(v->loaderLayerInterfaceVersion>2)v->loaderLayerInterfaceVersion=2;
    v->pfnGetInstanceProcAddr=layer_gipa;v->pfnGetDeviceProcAddr=layer_gdpa;v->pfnGetPhysicalDeviceProcAddr=NULL;
    vgpu_debug("loader interface negotiated at version %u", v->loaderLayerInterfaceVersion);
    return VK_SUCCESS;
}
VK_LAYER_EXPORT VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance h,const char *name){return layer_gipa(h,name);}
VK_LAYER_EXPORT VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetDeviceProcAddr(VkDevice h,const char *name){return layer_gdpa(h,name);}
