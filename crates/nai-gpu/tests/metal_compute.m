// Compile with clang -fobjc-arc -framework Foundation -framework Metal.
// Run in the guest. Only a completed Metal command with correct output passes.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

int main(void) {
    @autoreleasepool {
        NSArray<id<MTLDevice>> *devices = MTLCopyAllDevices();
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        printf("Metal devices=%lu default=%s\n", (unsigned long)devices.count,
               device ? device.name.UTF8String : "none");
        fflush(stdout);
        if (!device) return 1;

        NSString *source = @"#include <metal_stdlib>\n"
            "using namespace metal;\n"
            "kernel void transform(device uint *data [[buffer(0)]], "
            "uint i [[thread_position_in_grid]]) { data[i] = 7u * data[i] + i; }";
        NSError *error = nil;
        id<MTLLibrary> lib = [device newLibraryWithSource:source options:nil error:&error];
        if (!lib) { NSLog(@"Metal compiler: %@", error); return 2; }
        id<MTLFunction> fn = [lib newFunctionWithName:@"transform"];
        id<MTLComputePipelineState> pipeline =
            [device newComputePipelineStateWithFunction:fn error:&error];
        if (!pipeline) { NSLog(@"Pipeline: %@", error); return 3; }
        const unsigned count = 65536;
        id<MTLBuffer> buffer = [device newBufferWithLength:count * sizeof(uint32_t)
                                                  options:MTLResourceStorageModeShared];
        id<MTLCommandQueue> queue = [device newCommandQueue];
        id<MTLCommandBuffer> cmd = [queue commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [cmd computeCommandEncoder];
        if (!buffer || !encoder) return 4;
        uint32_t *data = buffer.contents;
        for (unsigned i = 0; i < count; i++) data[i] = i + 13;
        [encoder setComputePipelineState:pipeline];
        [encoder setBuffer:buffer offset:0 atIndex:0];
        [encoder dispatchThreadgroups:MTLSizeMake(count / 64, 1, 1)
                threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
        [encoder endEncoding];
        [cmd commit];
        [cmd waitUntilCompleted];
        if (cmd.status != MTLCommandBufferStatusCompleted) {
            NSLog(@"Command failed: %@", cmd.error);
            return 5;
        }
        for (unsigned i = 0; i < count; i++) {
            if (data[i] != 8 * i + 91) {
                fprintf(stderr, "Mismatch at %u: %u\n", i, data[i]);
                return 6;
            }
        }
        printf("METAL_COMPUTE_OK count=%u first=%u last=%u\n", count, data[0], data[count-1]);
        return 0;
    }
}
