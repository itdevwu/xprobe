/* What the ROCm Agent tests ask of the stand-in rocprofiler-sdk. */
#ifndef XPROBE_FAKE_SDK_H
#define XPROBE_FAKE_SDK_H

#include <rocprofiler-sdk/registration.h>
#include <rocprofiler-sdk/rocprofiler.h>

struct fake_sdk_controls {
    uint32_t version[3];
    /* The SDK's clock minus CLOCK_MONOTONIC. */
    int64_t clock_offset_ns;
    int refuse_configure;
    /* Fail after the tool is set up. */
    int fail_configured;
    int fail_start;
    int refuse_streams;
    /* Records the SDK dropped so far. */
    uint64_t report_drops;
    int configured;
    /* Another tool initialized the SDK first. */
    int initialized;
};
extern struct fake_sdk_controls fake_sdk;

struct fake_kernel {
    uint64_t kernel_id;
    uint64_t correlation;
    uint64_t agent;
    /* On the SDK's clock. */
    uint64_t start_ns;
    uint64_t end_ns;
    /* Flushes before the kernel is reported as finished. */
    int after_flushes;
};

int fake_sdk_contexts_started(void);
void fake_sdk_load_kernel(uint64_t kernel_id, const char *name);
/* Arguments of the next HIP calls. */
void fake_sdk_hip_arguments(const void *first, const void *second);
void fake_sdk_hip_call(int operation, uint64_t correlation, int phase);
/* Run the Agent's finalizer, as the SDK does at process exit. */
void fake_sdk_finalize(void);
/* Enter or leave a HIP call on `stream`. */
void fake_sdk_stream(uint64_t stream, int phase);
void fake_sdk_kernel(const struct fake_kernel *kernel);
/* A whole launch call of `stub`; the kernel is submitted while the kernel
 * context is on, and finishes at the next flush. */
void fake_sdk_launch(const void *stub, uint64_t kernel_id, uint64_t correlation, uint64_t agent);
void fake_sdk_copy(int operation, uint64_t source, uint64_t destination, uint64_t bytes,
                   uint64_t start_ns, uint64_t end_ns);

#endif
