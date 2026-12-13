#include <cstdio>
#include <cuda_runtime.h>

#define CHECK(call) do { cudaError_t e = (call); if (e != cudaSuccess) { \
    std::fprintf(stderr, "%s: %s\n", #call, cudaGetErrorString(e)); return 1; } } while (0)

// Kernels whose resources limit occupancy in different ways; main prints
// what the CUDA occupancy API and cudaFuncGetAttributes report for each.

// Many live accumulators keep the register count high.
__global__ void xprobe_occ_registers(const float *in, float *out, int n)
{
    float acc[48];
#pragma unroll
    for (int i = 0; i < 48; ++i) acc[i] = in[(threadIdx.x + i) % n];
    for (int step = 0; step < 64; ++step) {
#pragma unroll
        for (int i = 0; i < 48; ++i) acc[i] = acc[i] * acc[(i + 7) % 48] + 1.0f;
    }
    float sum = 0.0f;
#pragma unroll
    for (int i = 0; i < 48; ++i) sum += acc[i];
    out[blockIdx.x * blockDim.x + threadIdx.x] = sum;
}

// A dynamically indexed local array lives in local memory.
__global__ void xprobe_occ_local(const float *in, float *out, int n)
{
    float scratch[256];
    for (int i = 0; i < 256; ++i) scratch[i] = in[(threadIdx.x * 3 + i) % n];
    int index = (int)in[threadIdx.x % n] & 255;
    out[blockIdx.x * blockDim.x + threadIdx.x] = scratch[index] + scratch[(index * 7) & 255];
}

__global__ void xprobe_occ_shared(const float *in, float *out, int n, size_t shared_bytes)
{
    extern __shared__ float tile[];
    const int count = (int)(shared_bytes / sizeof(float));
    for (int i = threadIdx.x; i < count; i += blockDim.x) tile[i] = in[i % n];
    __syncthreads();
    out[blockIdx.x * blockDim.x + threadIdx.x] = tile[(threadIdx.x * 31) % count];
}

template <typename Kernel>
static int report(const char *name, Kernel kernel, int block, size_t shared)
{
    int blocks = 0;
    cudaFuncAttributes attributes;
    CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&blocks, kernel, block, shared));
    CHECK(cudaFuncGetAttributes(&attributes, kernel));
    std::printf("{\"name\":\"%s\",\"blocks_per_sm\":%d,\"registers\":%d,\"local\":%zu,\"static_shared\":%zu,\"dynamic_shared\":%zu}\n",
                name, blocks, attributes.numRegs, attributes.localSizeBytes, attributes.sharedSizeBytes, shared);
    return 0;
}

int main()
{
    const int n = 1 << 16;
    float *in, *out;
    CHECK(cudaMalloc(&in, n * sizeof(float)));
    CHECK(cudaMalloc(&out, 64 * 1024 * sizeof(float)));
    CHECK(cudaMemset(in, 0, n * sizeof(float)));
    // As much dynamic shared memory as one block may opt in to (90 KiB on
    // 8.6, 64 KiB on 7.5), so one block fills the SM.
    int optin = 0;
    CHECK(cudaDeviceGetAttribute(&optin, cudaDevAttrMaxSharedMemoryPerBlockOptin, 0));
    const size_t shared = (size_t)optin < 90 * 1024 ? (size_t)optin : 90 * 1024;
    CHECK(cudaFuncSetAttribute(xprobe_occ_shared, cudaFuncAttributeMaxDynamicSharedMemorySize, (int)shared));
    for (int round = 0; round < 3; ++round) {
        xprobe_occ_registers<<<64, 256>>>(in, out, n);
        xprobe_occ_local<<<64, 128>>>(in, out, n);
        xprobe_occ_shared<<<64, 128, shared>>>(in, out, n, shared);
    }
    CHECK(cudaDeviceSynchronize());
    if (report("xprobe_occ_registers", xprobe_occ_registers, 256, 0) ||
        report("xprobe_occ_local", xprobe_occ_local, 128, 0) ||
        report("xprobe_occ_shared", xprobe_occ_shared, 128, shared)) return 1;
    return 0;
}
