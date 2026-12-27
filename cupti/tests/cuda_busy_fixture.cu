// Launches kernels until <stop-file> exists. "short" waits for each pair of
// tiny kernels and prints its rate; "queued" keeps two streams full, so the
// GPU is never idle.
#include <cuda_runtime.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <unistd.h>

__global__ void xprobe_busy_short(int *output)
{
    *output += 1;
}

__global__ void xprobe_busy_spin(int *output, long cycles)
{
    long start = clock64();

    while (clock64() - start < cycles) {
    }
    *output += 1;
}

int main(int argc, char **argv)
{
    using clock = std::chrono::steady_clock;
    int *output = nullptr;
    cudaStream_t streams[2];
    long pairs = 0;

    if (argc != 3 || cudaMalloc(&output, sizeof(*output)) != cudaSuccess) {
        return 2;
    }
    for (cudaStream_t &stream : streams) {
        if (cudaStreamCreate(&stream) != cudaSuccess) {
            return 3;
        }
    }
    std::puts("ready");
    std::fflush(stdout);
    clock::time_point last = clock::now();
    while (access(argv[2], F_OK) != 0) {
        if (std::strcmp(argv[1], "short") == 0) {
            xprobe_busy_short<<<1, 1>>>(output);
            xprobe_busy_short<<<1, 1>>>(output);
            if (cudaDeviceSynchronize() != cudaSuccess) {
                return 4;
            }
            ++pairs;
            double seconds = std::chrono::duration<double>(clock::now() - last).count();
            if (seconds >= 0.1) {
                std::printf("%lld %.0f\n",
                            static_cast<long long>(
                                std::chrono::duration_cast<std::chrono::milliseconds>(
                                    clock::now().time_since_epoch())
                                    .count()),
                            pairs / seconds);
                std::fflush(stdout);
                pairs = 0;
                last = clock::now();
            }
            continue;
        }
        for (cudaStream_t stream : streams) {
            xprobe_busy_spin<<<1, 1, 0, stream>>>(output, 2000000L);
        }
        /* Let one stream drain while the other still has work. */
        if (++pairs % 32 == 0 &&
            cudaStreamSynchronize(streams[pairs / 32 % 2]) != cudaSuccess) {
            return 5;
        }
    }
    return 0;
}
