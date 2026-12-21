#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    VkApplicationInfo app={.sType=VK_STRUCTURE_TYPE_APPLICATION_INFO,.pApplicationName="UMN VGPU detection test",.apiVersion=VK_API_VERSION_1_1};
    VkInstanceCreateInfo ici={.sType=VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,.pApplicationInfo=&app};
    VkInstance instance=VK_NULL_HANDLE;
    VkResult r=vkCreateInstance(&ici,NULL,&instance);
    if(r!=VK_SUCCESS){fprintf(stderr,"vkCreateInstance failed: %d\n",r);return 10;}
    uint32_t count=0;r=vkEnumeratePhysicalDevices(instance,&count,NULL);
    if(r!=VK_SUCCESS||!count){fprintf(stderr,"No Vulkan physical devices: result=%d count=%u\n",r,count);vkDestroyInstance(instance,NULL);return 11;}
    VkPhysicalDevice *physical=calloc(count,sizeof(*physical));
    r=vkEnumeratePhysicalDevices(instance,&count,physical);
    if(r!=VK_SUCCESS){fprintf(stderr,"vkEnumeratePhysicalDevices failed: %d\n",r);free(physical);vkDestroyInstance(instance,NULL);return 12;}
    int found=0,device_ok=0;
    for(uint32_t i=0;i<count;i++){
        VkPhysicalDeviceProperties props;vkGetPhysicalDeviceProperties(physical[i],&props);
        printf("GPU name: %s\nVendor ID: 0x%04x\nDevice ID: 0x%04x\nDevice type: %u\n",props.deviceName,props.vendorID,props.deviceID,props.deviceType);
        if(strcmp(props.deviceName,"vGPU MTX 2080")||props.vendorID!=0x1A57||props.deviceID!=0x2080||props.deviceType!=VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU)continue;
        found=1;
        uint32_t qcount=0;vkGetPhysicalDeviceQueueFamilyProperties(physical[i],&qcount,NULL);
        VkQueueFamilyProperties *queues=calloc(qcount,sizeof(*queues));vkGetPhysicalDeviceQueueFamilyProperties(physical[i],&qcount,queues);
        uint32_t q=UINT32_MAX;for(uint32_t k=0;k<qcount;k++)if(queues[k].queueCount&&(queues[k].queueFlags&VK_QUEUE_COMPUTE_BIT)){q=k;break;}
        free(queues);if(q==UINT32_MAX)continue;
        float priority=1.0f;VkDeviceQueueCreateInfo qci={.sType=VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,.queueFamilyIndex=q,.queueCount=1,.pQueuePriorities=&priority};
        VkDeviceCreateInfo dci={.sType=VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,.queueCreateInfoCount=1,.pQueueCreateInfos=&qci};
        VkDevice device=VK_NULL_HANDLE;r=vkCreateDevice(physical[i],&dci,NULL,&device);
        if(r==VK_SUCCESS){PFN_vkGetDeviceQueue getq=(PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(device,"vkGetDeviceQueue");VkQueue queue=VK_NULL_HANDLE;if(getq)getq(device,q,0,&queue);device_ok=queue!=VK_NULL_HANDLE;vkDestroyDevice(device,NULL);}
    }
    free(physical);vkDestroyInstance(instance,NULL);
    if(!found){fprintf(stderr,"UMN virtual GPU identity not exposed by Vulkan.\n");return 13;}
    if(!device_ok){fprintf(stderr,"Virtual GPU enumerated but Vulkan compute queue/device creation failed.\n");return 14;}
    puts("UMN VGPU Vulkan enumeration and compute-device creation: PASS");
    return 0;
}
