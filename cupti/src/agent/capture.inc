/* Capture storage, error state, timestamps, and name copies.
 * Included by cupti_agent.c; not a separate translation unit. */

static int allocate_capture(uint64_t capacity, int needs_nvtx)
{
    struct xprobe_cupti_record *new_records;
    struct xprobe_cupti_record *new_ring_snapshot;
    _Atomic uint64_t *new_ready;
    struct xprobe_cupti_aggregate_slot *new_aggregate_slots;
    struct xprobe_nvtx_range_slot *new_nvtx_range_slots;

    if (capacity == 0U || capacity > SIZE_MAX / sizeof(*records) ||
        capacity > SIZE_MAX / sizeof(*record_sequence)) {
        fprintf(stderr, "xprobe CUPTI: invalid record capacity %llu\n",
                (unsigned long long)capacity);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    new_records = NULL;
    new_ring_snapshot = NULL;
    new_ready = NULL;
    new_aggregate_slots = NULL;
    new_nvtx_range_slots = NULL;
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        if (capacity > SIZE_MAX / sizeof(*aggregate_slots)) {
            fprintf(stderr, "xprobe CUPTI: aggregate capacity exceeds size_t\n");
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        new_aggregate_slots = calloc((size_t)capacity, sizeof(*new_aggregate_slots));
    } else {
        new_records = calloc((size_t)capacity, sizeof(*new_records));
        new_ready = malloc((size_t)capacity * sizeof(*new_ready));
        if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
            new_ring_snapshot = calloc((size_t)capacity, sizeof(*new_ring_snapshot));
        }
    }
    if (needs_nvtx != 0) {
        if (capacity > SIZE_MAX / sizeof(*nvtx_range_slots)) {
            fprintf(stderr, "xprobe CUPTI: NVTX range capacity exceeds size_t\n");
            free(new_records);
            free(new_ring_snapshot);
            free(new_ready);
            free(new_aggregate_slots);
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        new_nvtx_range_slots =
            calloc((size_t)capacity, sizeof(*new_nvtx_range_slots));
    }
    if ((capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
         new_aggregate_slots == NULL) ||
        (capture_mode != XPROBE_CUPTI_CAPTURE_AGGREGATE &&
         (new_records == NULL || new_ready == NULL)) ||
        (capture_mode == XPROBE_CUPTI_CAPTURE_RING && new_ring_snapshot == NULL) ||
        (needs_nvtx != 0 && new_nvtx_range_slots == NULL)) {
        fprintf(stderr, "xprobe CUPTI: failed to allocate %llu capture records\n",
                (unsigned long long)capacity);
        free(new_records);
        free(new_ring_snapshot);
        free(new_ready);
        free(new_aggregate_slots);
        free(new_nvtx_range_slots);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (new_ready != NULL) {
        for (uint64_t index = 0U; index < capacity; ++index) {
            atomic_init(&new_ready[index], 0U);
        }
    }
    free(records);
    free(ring_snapshot);
    free(record_sequence);
    free(aggregate_slots);
    free(nvtx_range_slots);
    records = new_records;
    ring_snapshot = new_ring_snapshot;
    record_sequence = new_ready;
    aggregate_slots = new_aggregate_slots;
    nvtx_range_slots = new_nvtx_range_slots;
    nvtx_range_capacity = needs_nvtx != 0 ? capacity : 0U;
    record_capacity = capacity;
    return XPROBE_CUPTI_AGENT_READY;
}

static void reset_capture(void)
{
    uint64_t index;

    atomic_store_explicit(&callbacks_stopped, 0, memory_order_relaxed);
    atomic_store_explicit(&stop_timestamp_ns, 0U, memory_order_relaxed);
    atomic_store_explicit(&nvtx_unnamed_ranges, 0U, memory_order_relaxed);
    atomic_store_explicit(&nvtx_unknown_domain_ranges, 0U, memory_order_relaxed);
    atomic_store_explicit(&records_before_arm, 0U, memory_order_relaxed);
    atomic_store_explicit(&records_after_stop, 0U, memory_order_relaxed);

    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        for (index = 0U; index < record_capacity; ++index) {
            atomic_store_explicit(&aggregate_slots[index].state, 0U,
                                  memory_order_relaxed);
        }
    } else {
        for (index = 0U; index < record_capacity; ++index) {
            atomic_store_explicit(&record_sequence[index], 0U, memory_order_relaxed);
        }
    }
    for (index = 0U; index < nvtx_range_capacity; ++index) {
        atomic_store_explicit(&nvtx_range_slots[index].state, 0U,
                              memory_order_relaxed);
    }
    atomic_store_explicit(&record_count, 0U, memory_order_relaxed);
    atomic_store_explicit(&committed_record_count, 0U, memory_order_relaxed);
    atomic_store_explicit(&ring_writers, 0U, memory_order_relaxed);
    atomic_store_explicit(&agent_dropped_records, 0U, memory_order_relaxed);
    atomic_store_explicit(&cupti_dropped_records, 0U, memory_order_relaxed);
    atomic_store_explicit(&invalid_activity_buffers, 0U, memory_order_relaxed);
    atomic_store_explicit(&capture_peer_memcpy, 0, memory_order_relaxed);
    atomic_store_explicit(&unknown_records, 0U, memory_order_relaxed);
    atomic_store_explicit(&requested_buffers, 0U, memory_order_relaxed);
    atomic_store_explicit(&completed_buffers, 0U, memory_order_relaxed);
    atomic_store_explicit(&last_cupti_result, 0U, memory_order_relaxed);
    atomic_store_explicit(&output_written, 0, memory_order_relaxed);
    atomic_store_explicit(&clock_alignment_warning_emitted, 0,
                          memory_order_relaxed);
    atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNKNOWN,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_IDLE,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_NONE,
                          memory_order_relaxed);
}

static void remember_cupti_error(CUptiResult result)
{
    atomic_store_explicit(&last_cupti_result, (unsigned int)result,
                          memory_order_relaxed);
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CUPTI_ERROR,
                          memory_order_relaxed);
}

static void remember_output_error(void)
{
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_OUTPUT_ERROR,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_OUTPUT_ERROR,
                          memory_order_relaxed);
}

static void report_cupti_error(const char *operation, CUptiResult result)
{
    const char *message = NULL;
    CUptiResult string_result;

    remember_cupti_error(result);
    string_result = cuptiGetResultString(result, &message);
    if (string_result == CUPTI_SUCCESS && message != NULL) {
        fprintf(stderr, "xprobe CUPTI: %s failed: %s\n", operation, message);
    } else {
        fprintf(stderr, "xprobe CUPTI: %s failed with code %u\n", operation,
                (unsigned int)result);
    }
}

static uint32_t current_tid(void)
{
    return (uint32_t)syscall(SYS_gettid);
}

static int monotonic_timestamp_ns(uint64_t *timestamp_ns)
{
    struct timespec timestamp;

    if (clock_gettime(CLOCK_MONOTONIC, &timestamp) != 0) {
        fprintf(stderr, "xprobe CUPTI: clock_gettime failed: %s\n", strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    *timestamp_ns = (uint64_t)timestamp.tv_sec * 1000000000U +
                    (uint64_t)timestamp.tv_nsec;
    return XPROBE_CUPTI_AGENT_READY;
}

#if CUPTI_API_VERSION >= 130000
static uint64_t activity_timestamp(void)
{
    uint64_t timestamp_ns = 0U;

    (void)monotonic_timestamp_ns(&timestamp_ns);
    return timestamp_ns;
}

static uint64_t clock_ns(clockid_t clock)
{
    struct timespec timestamp;

    if (clock_gettime(clock, &timestamp) != 0) {
        return 0U;
    }
    return (uint64_t)timestamp.tv_sec * 1000000000U + (uint64_t)timestamp.tv_nsec;
}

static uint64_t realtime_timestamp(void)
{
    return clock_ns(CLOCK_REALTIME);
}

static uint64_t raw_timestamp(void)
{
    return clock_ns(CLOCK_MONOTONIC_RAW);
}

/* Remember the clock CUPTI uses now and switch it to CLOCK_MONOTONIC. CUPTI
 * cannot unregister a timestamp callback or say which clock is its default,
 * so the current clock is compared with the ones it may be. A clock that is
 * neither, such as another profiler's callback, cannot be put back. */
static CUptiResult use_monotonic_activity_clock(void)
{
    static const CUpti_TimestampCallbackFunc clocks[] = {realtime_timestamp, raw_timestamp};
    CUptiResult result;

    previous_activity_clock = NULL;
    for (size_t index = 0U; index < sizeof(clocks) / sizeof(clocks[0]); ++index) {
        uint64_t before = clocks[index]();
        uint64_t cupti_timestamp = 0U;

        if (cuptiGetTimestamp(&cupti_timestamp) == CUPTI_SUCCESS &&
            before <= cupti_timestamp && cupti_timestamp <= clocks[index]()) {
            previous_activity_clock = clocks[index];
            break;
        }
    }
    result = cuptiActivityRegisterTimestampCallback(activity_timestamp);
    if (result != CUPTI_SUCCESS) {
        previous_activity_clock = NULL;
    }
    return result;
}

/* Give a profiler that runs after this capture the clock CUPTI had before
 * it. Only once no activity is enabled, so no record mixes the clocks. */
static void restore_activity_clock(void)
{
    if (previous_activity_clock == NULL || enabled_activity_mask != 0U) {
        return;
    }
    if (cuptiActivityRegisterTimestampCallback(previous_activity_clock) != CUPTI_SUCCESS) {
        fprintf(stderr, "xprobe CUPTI: CUPTI's activity clock stays CLOCK_MONOTONIC\n");
    }
    previous_activity_clock = NULL;
}
#else

/* CUPTI's clock minus CLOCK_MONOTONIC. A thread switched out between the
 * reads widens a sample, so the narrowest of several is kept: `error_ns` is
 * half its width. */
static int sample_activity_clock(int64_t *offset_ns, uint64_t *error_ns)
{
    uint64_t narrowest = UINT64_MAX;

    for (unsigned sample = 0U; sample < XPROBE_CUPTI_CLOCK_SAMPLES; ++sample) {
        uint64_t before;
        uint64_t after;
        uint64_t cupti_timestamp;
        CUptiResult result;

        if (monotonic_timestamp_ns(&before) != XPROBE_CUPTI_AGENT_READY) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        result = cuptiGetTimestamp(&cupti_timestamp);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiGetTimestamp", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        if (monotonic_timestamp_ns(&after) != XPROBE_CUPTI_AGENT_READY) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (cupti_timestamp > (uint64_t)INT64_MAX || after > (uint64_t)INT64_MAX) {
            fprintf(stderr, "xprobe CUPTI: activity clock offset exceeds int64\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (after - before < narrowest) {
            narrowest = after - before;
            *offset_ns = (int64_t)cupti_timestamp - (int64_t)(before + narrowest / 2U);
        }
    }
    *error_ns = narrowest / 2U;
    return XPROBE_CUPTI_AGENT_READY;
}

static int calibrate_activity_timestamp(void)
{
    int64_t offset_ns = 0;
    int status = sample_activity_clock(&offset_ns, &activity_timestamp_error_ns);

    if (status == XPROBE_CUPTI_AGENT_READY) {
        activity_timestamp_offset_ns = -offset_ns;
    }
    return status;
}
#endif

/* CUPTI 12 stamps activity with the wall clock, which can be set during a
 * capture. Its activity is then no longer on CLOCK_MONOTONIC. */
static void check_activity_clock_offset(void)
{
#if CUPTI_API_VERSION < 130000
    int64_t offset_ns = 0;
    uint64_t error_ns = 0U;
    int64_t moved_ns;

    if (sample_activity_clock(&offset_ns, &error_ns) != XPROBE_CUPTI_AGENT_READY) {
        return;
    }
    moved_ns = offset_ns + activity_timestamp_offset_ns;
    if (moved_ns < 0) {
        moved_ns = -moved_ns;
    }
    if ((uint64_t)moved_ns >
        XPROBE_CUPTI_CLOCK_STEP_NS + error_ns + activity_timestamp_error_ns) {
        atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNALIGNED,
                              memory_order_relaxed);
    }
#endif
}

static uint64_t normalize_activity_timestamp(uint64_t timestamp_ns)
{
    if (activity_timestamp_offset_ns < 0) {
        return timestamp_ns - (uint64_t)(-activity_timestamp_offset_ns);
    }
    return timestamp_ns + (uint64_t)activity_timestamp_offset_ns;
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
