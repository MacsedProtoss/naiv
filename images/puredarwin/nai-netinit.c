/*
 * Minimal open-source IOKit IONetworkStack trigger for PureDarwin headless images.
 * Requests IONetworkStack to register all attached IOEthernetInterface instances (e.g. en0)
 * with BSD ifnet when full configd is absent.
 */
#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

int main(void) {
    io_service_t svc = IOServiceGetMatchingService(0, IOServiceMatching("IONetworkStack"));
    if (!svc) {
        fprintf(stderr, "nai-netinit: IONetworkStack not found\n");
        return 1;
    }
    int cmd = 2; /* kIONetworkStackRegisterInterfaceAll */
    CFNumberRef num = CFNumberCreate(NULL, kCFNumberIntType, &cmd);
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        NULL, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(dict, CFSTR("IONetworkStackUserCommand"), num);
    kern_return_t kr = IORegistryEntrySetCFProperties(svc, dict);
    CFRelease(dict);
    CFRelease(num);
    IOObjectRelease(svc);
    if (kr != 0) {
        fprintf(stderr, "nai-netinit: IORegistryEntrySetCFProperties failed: 0x%x\n", kr);
        return 2;
    }
    return 0;
}
