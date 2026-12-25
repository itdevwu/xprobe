/* rocprofiler-sdk's clock against CLOCK_MONOTONIC.
 * Included by rocm_agent.c; not a separate translation unit. */

/* The SDK converts GPU timestamps to one host clock and returns it from
 * rocprofiler_get_timestamp(). That is CLOCK_BOOTTIME today, which differs
 * from CLOCK_MONOTONIC by the time spent suspended; the offset is measured
 * instead of assumed. */
#define XPROBE_CLOCK_SAMPLES 32U
/* How far the offset may move during a capture, as after a suspend, before
 * its activity counts as unaligned. */
#define XPROBE_CLOCK_STEP_NS 100000U

static int64_t sdk_clock_offset_ns;
static uint64_t sdk_clock_error_ns;
static _Atomic int activity_unaligned;

/* The SDK's clock minus CLOCK_MONOTONIC, from the narrowest of several reads;
 * `error_ns` is half that read's width. */
static int sample_sdk_clock(int64_t *offset_ns, uint64_t *error_ns)
{
    uint64_t narrowest = UINT64_MAX;

    if (enter_sdk() == 0) {
        return 0;
    }
    for (unsigned sample = 0U; sample < XPROBE_CLOCK_SAMPLES; ++sample) {
        rocprofiler_timestamp_t timestamp = 0U;
        uint64_t before;
        uint64_t after;

        if (monotonic_timestamp_ns(&before) != XPROBE_CUPTI_AGENT_READY ||
            sdk.rocprofiler_get_timestamp(&timestamp) != ROCPROFILER_STATUS_SUCCESS ||
            monotonic_timestamp_ns(&after) != XPROBE_CUPTI_AGENT_READY) {
            leave_sdk();
            return 0;
        }
        if (after - before < narrowest) {
            narrowest = after - before;
            *offset_ns = (int64_t)timestamp - (int64_t)(before + narrowest / 2U);
        }
    }
    leave_sdk();
    *error_ns = narrowest / 2U;
    return 1;
}

static uint64_t to_monotonic(uint64_t sdk_timestamp_ns)
{
    return (uint64_t)((int64_t)sdk_timestamp_ns - sdk_clock_offset_ns);
}

static void check_sdk_clock(void)
{
    int64_t offset_ns = 0;
    uint64_t error_ns = 0U;
    int64_t moved_ns;

    if (sample_sdk_clock(&offset_ns, &error_ns) == 0) {
        /* A process that is exiting says nothing about the clock. */
        if (atomic_load_explicit(&sdk_state, memory_order_acquire) == XPROBE_SDK_FINALIZED) {
            return;
        }
        atomic_store_explicit(&activity_unaligned, 1, memory_order_relaxed);
        return;
    }
    moved_ns = offset_ns - sdk_clock_offset_ns;
    if (moved_ns < 0) {
        moved_ns = -moved_ns;
    }
    if ((uint64_t)moved_ns > XPROBE_CLOCK_STEP_NS + error_ns + sdk_clock_error_ns) {
        atomic_store_explicit(&activity_unaligned, 1, memory_order_relaxed);
    }
}
