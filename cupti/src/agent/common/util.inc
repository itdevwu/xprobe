/* Error state, clock and thread helpers, and name copies.
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

static void remember_output_error(void)
{
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_OUTPUT_ERROR,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_OUTPUT_ERROR,
                          memory_order_relaxed);
}

static uint32_t current_tid(void)
{
    return (uint32_t)syscall(SYS_gettid);
}

static int monotonic_timestamp_ns(uint64_t *timestamp_ns)
{
    struct timespec timestamp;

    if (clock_gettime(CLOCK_MONOTONIC, &timestamp) != 0) {
        fprintf(stderr, XPROBE_AGENT_LOG "clock_gettime failed: %s\n", strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    *timestamp_ns = (uint64_t)timestamp.tv_sec * 1000000000U +
                    (uint64_t)timestamp.tv_nsec;
    return XPROBE_CUPTI_AGENT_READY;
}

static void copy_name(char destination[XPROBE_CUPTI_NAME_LENGTH],
                      const char *source)
{
    size_t index;

    if (source == NULL) {
        destination[0] = '\0';
        return;
    }
    for (index = 0U; index + 1U < XPROBE_CUPTI_NAME_LENGTH && source[index] != '\0';
         ++index) {
        destination[index] = source[index];
    }
    destination[index] = '\0';
}
