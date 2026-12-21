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
typedef struct PhysicalNode { VkPhysicalDevice physical; VkInstance instance; struct PhysicalNode *next; } PhysicalNode;
static PhysicalNode *physical_devices;
static InstanceNode *instances;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static InstanceNode *find_instance(VkInstance instance) {
    InstanceNode *n;
    for (n = instances; n; n = n->next) if (n->instance == instance) return n;
    return NULL;
}
static void remember_physical(VkInstance instance, VkPhysicalDevice physical) {
    PhysicalNode *p = calloc(1, sizeof(*p));
    if (!p) return;
    p->instance = instance; p->physical = physical;
    pthread_mutex_lock(&lock); p->next = physical_devices; physical_devices = p; pthread_mutex_unlock(&lock);
}
static PFN_vkGetInstanceProcAddr physical_gipa(VkPhysicalDevice physical, VkInstance *instance) {
    PFN_vkGetInstanceProcAddr result = NULL;
    pthread_mutex_lock(&lock);
    for (PhysicalNode *p = physical_devices; p; p = p->next) {
        if (p->physical == physical) {
            *instance = p->instance;
            InstanceNode *n = find_instance(p->instance);
            if (n) result = n->next_gipa;
            break;
        }
    }
    pthread_mutex_unlock(&lock);
    return result;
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
static VkResult VKAPI_CALL layer_enumerate_physical_devices(VkInstance instance, uint32_t *count, VkPhysicalDevice *devices) {
    pthread_mutex_lock(&lock); InstanceNode *n = find_instance(instance); PFN_vkGetInstanceProcAddr gipa = n ? n->next_gipa : NULL; pthread_mutex_unlock(&lock);
    PFN_vkEnumeratePhysicalDevices fn = gipa ? (PFN_vkEnumeratePhysicalDevices)gipa(instance, "vkEnumeratePhysicalDevices") : NULL;
    if (!fn) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r = fn(instance, count, devices);
    if ((r == VK_SUCCESS || r == VK_INCOMPLETE) && devices) {
        uint32_t ndev = *count;
        for (uint32_t i = 0; i < ndev; ++i) remember_physical(instance, devices[i]);
    }
    return r;
}
static void VKAPI_CALL layer_get_physical_device_properties(VkPhysicalDevice physical, VkPhysicalDeviceProperties *properties) {
    VkInstance instance = VK_NULL_HANDLE;
    PFN_vkGetInstanceProcAddr gipa = physical_gipa(physical, &instance);
    PFN_vkGetPhysicalDeviceProperties fn = gipa ? (PFN_vkGetPhysicalDeviceProperties)gipa(instance, "vkGetPhysicalDeviceProperties") : NULL;
    if (fn) { fn(physical, properties); brand_properties(properties); }
}
static void VKAPI_CALL layer_get_physical_device_properties2(VkPhysicalDevice physical, VkPhysicalDeviceProperties2 *properties) {
    VkInstance instance = VK_NULL_HANDLE;
    PFN_vkGetInstanceProcAddr gipa = physical_gipa(physical, &instance);
    PFN_vkGetPhysicalDeviceProperties2 fn = gipa ? (PFN_vkGetPhysicalDeviceProperties2)gipa(instance, "vkGetPhysicalDeviceProperties2") : NULL;
    if (!fn && gipa) fn = (PFN_vkGetPhysicalDeviceProperties2)gipa(instance, "vkGetPhysicalDeviceProperties2KHR");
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
