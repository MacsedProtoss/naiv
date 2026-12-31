// Guest-side smoke test for the stock PureDarwin IOVirtIOGPU framebuffer client.
#include <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    // PureDarwin ships IOKit in libIOKitCF. Use the SDK for declarations only.
    void *io = dlopen("/usr/lib/libIOKitCF.dylib", RTLD_NOW);
    if (!io) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
#define LOAD(fn) __typeof__(&fn) fn = dlsym(io, #fn); if (!fn) return 1
    LOAD(IOServiceMatching);
    LOAD(IOServiceGetMatchingService);
    LOAD(IOServiceOpen);
    LOAD(IOConnectMapMemory64);
#undef LOAD
    io_service_t service = IOServiceGetMatchingService(0, IOServiceMatching("IOVirtIOGPU"));
    io_connect_t conn;
    if (!service || IOServiceOpen(service, mach_task_self(), 0, &conn))
        return 2;

    enum { width = 1024, height = 768, vram_memory = 110 };
    mach_vm_address_t addr = 0;
    mach_vm_size_t len = 0;
    if (IOConnectMapMemory64(conn, vram_memory, mach_task_self(), &addr, &len, kIOMapAnywhere)
        || len < width * height * 4)
        return 3;

    uint32_t *pixels = (uint32_t *)addr;
    for (unsigned y = 0; y < height; y++)
        for (unsigned x = 0; x < width; x++)
            pixels[y * width + x] = 0xff000000 | ((x / 4) << 16) | ((y / 3) << 8) | ((x ^ y) & 255);

    puts("NAIVIRT_SCANOUT_READY");
    fflush(stdout);
    sleep(5);
    return 0;
}
