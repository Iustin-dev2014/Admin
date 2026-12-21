#define VK_NO_PROTOTYPES
#include <vulkan/vulkan.h>
#include <vulkan/vk_layer.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>

typedef struct InstanceNode {
    VkInstance instance;
    PFN_vkGetInstanceProcAddr next_gipa;
    struct InstanceNode *next;
} InstanceNode;
static InstanceNode *instances;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static InstanceNode *find_instance(VkInstance instance) {
    InstanceNode *n;
    for (n = instances; n; n = n->next) if (n->instance == instance) return n;
    return NULL;
}
static void remember_instance(VkInstance instance, PFN_vkGetInstanceProcAddr gipa) {
    InstanceNode *n = calloc(1, sizeof(*n));
    if (!n) return;
    n->instance = instance; n->next_gipa = gipa;
    pthread_mutex_lock(&lock); n->next = instances; instances = n; pthread_mutex_unlock(&lock);
}
static PFN_vkVoidFunction VKAPI_CALL layer_gipa(VkInstance, const char *);
static VkResult VKAPI_CALL layer_create_instance(const VkInstanceCreateInfo *, const VkAllocationCallbacks *, VkInstance *);
static void VKAPI_CALL layer_destroy_instance(VkInstance, const VkAllocationCallbacks *);
static VkResult VKAPI_CALL layer_enumerate_physical_devices(VkInstance, uint32_t *, VkPhysicalDevice *);
static void VKAPI_CALL layer_get_physical_device_properties(VkPhysicalDevice, VkPhysicalDeviceProperties *);
static void VKAPI_CALL layer_get_physical_device_properties2(VkPhysicalDevice, VkPhysicalDeviceProperties2 *);

static void brand_properties(VkPhysicalDeviceProperties *p) {
    p->vendorID = 0x1A57;
    p->deviceID = 0x2080;
    p->deviceType = VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU;
    strncpy(p->deviceName, "vGPU MTX 2080", VK_MAX_PHYSICAL_DEVICE_NAME_SIZE - 1);
    p->deviceName[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE - 1] = '\0';
}
static VkResult VKAPI_CALL layer_create_instance(const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *a, VkInstance *out) {
    VkLayerInstanceCreateInfo *chain = (VkLayerInstanceCreateInfo *)ci->pNext;
    while (chain && !(chain->sType == VK_STRUCTURE_TYPE_LOADER_INSTANCE_CREATE_INFO && chain->function == VK_LAYER_LINK_INFO)) chain = (VkLayerInstanceCreateInfo *)chain->pNext;
    if (!chain || !chain->u.pLayerInfo) return VK_ERROR_INITIALIZATION_FAILED;
    VkLayerInstanceLink *link = chain->u.pLayerInfo;
    PFN_vkGetInstanceProcAddr next_gipa = link->pfnNextGetInstanceProcAddr;
    chain->u.pLayerInfo = link->pNext;
    PFN_vkCreateInstance next_create = (PFN_vkCreateInstance)next_gipa(VK_NULL_HANDLE, "vkCreateInstance");
    if (!next_create) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = next_create(ci, a, out);
    if (r == VK_SUCCESS) remember_instance(*out, next_gipa);
    return r;
}
static void VKAPI_CALL layer_destroy_instance(VkInstance instance, const VkAllocationCallbacks *a) {
    pthread_mutex_lock(&lock);
    InstanceNode **p = &instances;
    while (*p && (*p)->instance != instance) p = &(*p)->next;
    InstanceNode *old = *p;
    if (old) *p = old->next;
    pthread_mutex_unlock(&lock);
    if (old) { PFN_vkDestroyInstance fn = (PFN_vkDestroyInstance)old->next_gipa(instance, "vkDestroyInstance"); if (fn) fn(instance, a); free(old); }
}
static VkResult VKAPI_CALL layer_enumerate_physical_devices(VkInstance instance, uint32_t *count, VkPhysicalDevice *devices) {
    pthread_mutex_lock(&lock); InstanceNode *n = find_instance(instance); PFN_vkGetInstanceProcAddr gipa = n ? n->next_gipa : NULL; pthread_mutex_unlock(&lock);
    PFN_vkEnumeratePhysicalDevices fn = gipa ? (PFN_vkEnumeratePhysicalDevices)gipa(instance, "vkEnumeratePhysicalDevices") : NULL;
    return fn ? fn(instance, count, devices) : VK_ERROR_INITIALIZATION_FAILED;
}
static void VKAPI_CALL layer_get_physical_device_properties(VkPhysicalDevice physical, VkPhysicalDeviceProperties *properties) {
    /* Dispatchable Vulkan handles begin with the loader dispatch table. The
       instance is recovered from the per-instance enumeration registry. */
    pthread_mutex_lock(&lock);
    InstanceNode *n = instances;
    PFN_vkGetPhysicalDeviceProperties fn = NULL;
    while (n && !fn) { fn = (PFN_vkGetPhysicalDeviceProperties)n->next_gipa(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties"); n = n->next; }
    pthread_mutex_unlock(&lock);
    if (fn) { fn(physical, properties); brand_properties(properties); }
}
static void VKAPI_CALL layer_get_physical_device_properties2(VkPhysicalDevice physical, VkPhysicalDeviceProperties2 *properties) {
    pthread_mutex_lock(&lock);
    InstanceNode *n = instances;
    PFN_vkGetPhysicalDeviceProperties2 fn = NULL;
    while (n && !fn) { fn = (PFN_vkGetPhysicalDeviceProperties2)n->next_gipa(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties2"); n = n->next; }
    pthread_mutex_unlock(&lock);
    if (fn) { fn(physical, properties); brand_properties(&properties->properties); }
}
static PFN_vkVoidFunction VKAPI_CALL layer_gipa(VkInstance instance, const char *name) {
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)layer_gipa;
    if (!strcmp(name, "vkCreateInstance")) return (PFN_vkVoidFunction)layer_create_instance;
    if (!strcmp(name, "vkDestroyInstance")) return (PFN_vkVoidFunction)layer_destroy_instance;
    if (!strcmp(name, "vkEnumeratePhysicalDevices")) return (PFN_vkVoidFunction)layer_enumerate_physical_devices;
    if (!strcmp(name, "vkGetPhysicalDeviceProperties")) return (PFN_vkVoidFunction)layer_get_physical_device_properties;
    if (!strcmp(name, "vkGetPhysicalDeviceProperties2") || !strcmp(name, "vkGetPhysicalDeviceProperties2KHR")) return (PFN_vkVoidFunction)layer_get_physical_device_properties2;
    pthread_mutex_lock(&lock); InstanceNode *n = find_instance(instance); PFN_vkGetInstanceProcAddr gipa = n ? n->next_gipa : NULL; pthread_mutex_unlock(&lock);
    return gipa ? gipa(instance, name) : NULL;
}
VK_LAYER_EXPORT VKAPI_ATTR VkResult VKAPI_CALL vkNegotiateLoaderLayerInterfaceVersion(VkNegotiateLayerInterface *v) {
    if (!v || v->sType != LAYER_NEGOTIATE_INTERFACE_STRUCT) return VK_ERROR_INITIALIZATION_FAILED;
    if (v->loaderLayerInterfaceVersion > 2) v->loaderLayerInterfaceVersion = 2;
    v->pfnGetInstanceProcAddr = layer_gipa;
    v->pfnGetDeviceProcAddr = NULL;
    v->pfnGetPhysicalDeviceProcAddr = NULL;
    return VK_SUCCESS;
}
VK_LAYER_EXPORT VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance instance, const char *name) { return layer_gipa(instance, name); }
