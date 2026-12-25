/* A process that calls HIP in a loop. It needs the HIP runtime but no GPU:
 * without one every call returns an error, and still goes through the
 * dispatch table rocprofiler-sdk wraps. */
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
    void *hip = dlopen("libamdhip64.so", RTLD_NOW);
    int (*device_count)(int *) = NULL;
    int (*allocate)(void **, size_t) = NULL;
    int (*query_stream)(void *) = NULL;
    /* Stands for a stream created before the SDK, which does not know it.
     * Without a GPU, HIP fails before it looks at the stream. */
    static long early_stream[64];
    int count = 0;
    void *memory = NULL;

    if (hip == NULL) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    *(void **)&device_count = dlsym(hip, "hipGetDeviceCount");
    *(void **)&allocate = dlsym(hip, "hipMalloc");
    *(void **)&query_stream = dlsym(hip, "hipStreamQuery");
    if (device_count == NULL || allocate == NULL || query_stream == NULL) {
        return 1;
    }
    (void)device_count(&count);
    puts("ready");
    fflush(stdout);
    for (;;) {
        (void)device_count(&count);
        (void)allocate(&memory, 64U);
        (void)query_stream(early_stream);
        usleep(1000);
    }
}
