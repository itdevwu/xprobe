/* ARM, SNAPSHOT, STOP, and the reply.
 * Included by rocm_agent.c; not a separate translation unit. */

/* Which contexts the running capture started. */
static int hip_api_started;
static int kernels_started;
static int copies_started;
static int streams_started;
static int launches_started;
/* Kernels or copies still running when STOP gave up on them. */
static uint64_t activity_unfinished;

static void fail_capture(uint32_t reason)
{
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED, memory_order_release);
    atomic_store_explicit(&stop_reason, (int)reason, memory_order_relaxed);
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR, memory_order_relaxed);
}

static int allocate_capture(uint64_t capacity)
{
    int aggregate = capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE;
    int ring = capture_mode == XPROBE_CUPTI_CAPTURE_RING;

    free(records);
    free(ring_snapshot);
    free(record_sequence);
    free(aggregate_slots);
    records = NULL;
    ring_snapshot = NULL;
    record_sequence = NULL;
    aggregate_slots = NULL;
    record_capacity = 0U;
    if (capacity == 0U || capacity > SIZE_MAX / sizeof(*records)) {
        fprintf(stderr, XPROBE_AGENT_LOG "invalid record capacity %llu\n",
                (unsigned long long)capacity);
        return 0;
    }
    if (aggregate != 0) {
        aggregate_slots = calloc((size_t)capacity, sizeof(*aggregate_slots));
    } else {
        records = calloc((size_t)capacity, sizeof(*records));
        record_sequence = calloc((size_t)capacity, sizeof(*record_sequence));
        ring_snapshot = ring != 0 ? calloc((size_t)capacity, sizeof(*ring_snapshot)) : NULL;
    }
    if ((aggregate != 0 && aggregate_slots == NULL) ||
        (aggregate == 0 && (records == NULL || record_sequence == NULL)) ||
        (ring != 0 && ring_snapshot == NULL)) {
        fprintf(stderr, XPROBE_AGENT_LOG "failed to allocate %llu capture records\n",
                (unsigned long long)capacity);
        return 0;
    }
    record_capacity = capacity;
    return 1;
}

static void reset_capture(void)
{
    _Atomic uint64_t *const counters[] = {
        &record_count,       &committed_record_count, &ring_writers, &agent_dropped_records,
        &cupti_dropped_records, &records_before_arm,  &records_after_stop, &stop_timestamp_ns,
    };

    for (size_t index = 0U; index < sizeof(counters) / sizeof(counters[0]); ++index) {
        atomic_store_explicit(counters[index], 0U, memory_order_relaxed);
    }
    atomic_store_explicit(&callbacks_stopped, 0, memory_order_relaxed);
    atomic_store_explicit(&activity_unaligned, 0, memory_order_relaxed);
    atomic_store_explicit(&kernels_unnamed, 0, memory_order_relaxed);
    activity_unfinished = 0U;
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_IDLE, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_NONE, memory_order_relaxed);
}

static int capture_wants(uint32_t first_kind, uint32_t second_kind)
{
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        if (capture_filters[index].record_kind == first_kind ||
            capture_filters[index].record_kind == second_kind) {
            return 1;
        }
    }
    return 0;
}

static int start_context(rocprofiler_context_id_t context, int *started)
{
    rocprofiler_status_t status = sdk.rocprofiler_start_context(context);

    if (status != ROCPROFILER_STATUS_SUCCESS) {
        report_sdk_error("rocprofiler_start_context", status);
        return 0;
    }
    *started = 1;
    return 1;
}

/* Stop what the capture started; a context that does not stop is retried by
 * the next STOP, CLOSE, or ARM. */
static int stop_contexts(void)
{
    const struct {
        rocprofiler_context_id_t context;
        int *started;
    } contexts[] = {
        /* Kernels and copies first: none is submitted without its stream. */
        {kernel_context, &kernels_started},
        {copy_context, &copies_started},
        {hip_api_context, &hip_api_started},
        {stream_context, &streams_started},
        {launch_context, &launches_started},
    };
    int stopped = 1;

    if (enter_sdk() == 0) {
        return 1;
    }
    for (size_t index = 0U; index < sizeof(contexts) / sizeof(contexts[0]); ++index) {
        rocprofiler_status_t status;

        if (*contexts[index].started == 0) {
            continue;
        }
        status = sdk.rocprofiler_stop_context(contexts[index].context);
        /* At process exit the SDK stops them itself. */
        if (status != ROCPROFILER_STATUS_SUCCESS &&
            status != ROCPROFILER_STATUS_ERROR_CONTEXT_NOT_FOUND) {
            report_sdk_error("rocprofiler_stop_context", status);
            stopped = 0;
        } else {
            *contexts[index].started = 0;
        }
    }
    leave_sdk();
    return stopped;
}

/* Start what the capture asks for; streams and launches first, so no kernel is
 * submitted without them. */
static int start_contexts(void)
{
    int calls = capture_wants(XPROBE_CUPTI_CUDA_API_ENTRY, XPROBE_CUPTI_CUDA_API_EXIT);
    int kernels = capture_wants(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END);
    int copies = capture_wants(XPROBE_CUPTI_GPU_MEMCPY_START, XPROBE_CUPTI_GPU_MEMCPY_END);
    /* An aggregate has no streams. */
    int streams = streams_tracked != 0 && (kernels != 0 || copies != 0) &&
                  capture_mode != XPROBE_CUPTI_CAPTURE_AGGREGATE;
    int launches = submissions_tracked != 0 && kernels != 0 && kernel_names_missed != 0;
    int started;

    if (enter_sdk() == 0) {
        return 0;
    }
    started = (streams == 0 || start_context(stream_context, &streams_started) != 0) &&
              (launches == 0 || start_context(launch_context, &launches_started) != 0) &&
              (calls == 0 || start_context(hip_api_context, &hip_api_started) != 0) &&
              (kernels == 0 || start_context(kernel_context, &kernels_started) != 0) &&
              (copies == 0 || start_context(copy_context, &copies_started) != 0);
    leave_sdk();
    return started;
}

static int valid_request(const struct xprobe_cupti_control_request *request)
{
    if (request->filter_count == 0U || request->filter_count > XPROBE_CUPTI_FILTER_COUNT) {
        return 0;
    }
    for (size_t index = 0U; index < request->filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &request->filters[index];

        /* HIP calls, kernels, copies, and memsets, which HIP runs as kernels
         * and so never appear as records of their own. */
        if (filter->record_kind == 0U || filter->record_kind > XPROBE_CUPTI_GPU_MEMSET_END ||
            filter->memcpy_kind > 5U || filter->name_match > XPROBE_CUPTI_NAME_CONTAINS ||
            (filter->name_match != XPROBE_CUPTI_NAME_ANY &&
             bounded_name_length(filter->name) >= XPROBE_CUPTI_NAME_LENGTH)) {
            return 0;
        }
    }
    return 1;
}

static int arm_capture(const struct xprobe_cupti_control_request *request)
{
    uint32_t reason;

    if (valid_request(request) == 0) {
        fprintf(stderr, XPROBE_AGENT_LOG "invalid or unsupported capture filter\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (stop_contexts() == 0) {
        fail_capture(XPROBE_CUPTI_STOP_CLEANUP_ERROR);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (quiesce_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    /* Before the storage changes, so a failure reports no records. */
    reset_capture();
    capture_mode = request->capture_mode;
    if (allocate_capture(request->record_capacity) == 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    memcpy(capture_filters, request->filters, sizeof(capture_filters));
    capture_filter_count = request->filter_count;
    atomic_store_explicit(&capture_filter_enabled, 1, memory_order_release);
    reason = ensure_sdk();
    if (reason != XPROBE_CUPTI_STOP_NONE) {
        fail_capture(reason);
        return XPROBE_CUPTI_AGENT_UNAVAILABLE;
    }
    if (sample_sdk_clock(&sdk_clock_offset_ns, &sdk_clock_error_ns) == 0 ||
        monotonic_timestamp_ns(&capture_start_timestamp_ns) != XPROBE_CUPTI_AGENT_READY) {
        fail_capture(XPROBE_CUPTI_STOP_CUPTI_ERROR);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (capture_wants(XPROBE_CUPTI_CUDA_API_ENTRY, XPROBE_CUPTI_CUDA_API_EXIT) != 0 &&
        select_hip_apis() == 0U) {
        fprintf(stderr, XPROBE_AGENT_LOG "no HIP Runtime function matched the API filter\n");
        fail_capture(XPROBE_CUPTI_STOP_ROCM_UNKNOWN_API);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_READY, memory_order_relaxed);
    /* Submissions of earlier captures, and streams of their calls, are not
     * this one's. */
    atomic_store_explicit(&submissions_before_capture,
                          atomic_load_explicit(&submission_count, memory_order_acquire),
                          memory_order_relaxed);
    atomic_store_explicit(&submissions_finished, 0U, memory_order_relaxed);
    atomic_fetch_add_explicit(&capture_number, 1U, memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_ACTIVE, memory_order_release);
    if (start_contexts() == 0) {
        (void)stop_contexts();
        fail_capture(XPROBE_CUPTI_STOP_CUPTI_ERROR);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/* Hand over finished activity. A busy buffer is already being delivered. */
static int flush_activity(int kernels, int copies)
{
    const int used[2] = {kernels, copies};
    int flushed = 1;

    if (enter_sdk() == 0) {
        return 1;
    }
    for (size_t index = 0U; index < 2U && flushed != 0; ++index) {
        rocprofiler_status_t status;

        if (used[index] == 0) {
            continue;
        }
        status = sdk.rocprofiler_flush_buffer(activity_buffers[index]);
        if (status != ROCPROFILER_STATUS_SUCCESS &&
            status != ROCPROFILER_STATUS_ERROR_BUFFER_BUSY) {
            report_sdk_error("rocprofiler_flush_buffer", status);
            flushed = 0;
        }
    }
    leave_sdk();
    return flushed;
}

static int deliver_completed_buffers(void)
{
    if (flush_activity(kernels_started, copies_started) == 0) {
        fail_capture(XPROBE_CUPTI_STOP_CUPTI_ERROR);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (kernels_started != 0 || copies_started != 0) {
        check_sdk_clock();
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/*
 * Wait up to 1 s for what the capture submitted to finish and arrive. The
 * contexts are already stopped, so nothing new joins, and a busy target does
 * not hold STOP up; work submitted before still reports. A thread that was
 * submitting when they stopped may count one more, so the end has to hold for
 * two rounds. Without submissions to count, 100 ms of quiet has to do.
 */
static int settle_activity(int kernels, int copies)
{
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
    unsigned rounds_needed = submissions_tracked != 0 ? 2U : 10U;
    uint64_t seen = atomic_load_explicit(&activity_records_read, memory_order_acquire);
    unsigned quiet = 0U;

    for (unsigned round = 0U;
         round < 100U && quiet < rounds_needed &&
         atomic_load_explicit(&capture_state, memory_order_acquire) ==
             XPROBE_CUPTI_CAPTURE_ACTIVE &&
         atomic_load_explicit(&sdk_state, memory_order_acquire) == XPROBE_SDK_READY;
         ++round) {
        uint64_t now;

        if (flush_activity(kernels, copies) == 0) {
            return 0;
        }
        (void)nanosleep(&pause, NULL);
        now = atomic_load_explicit(&activity_records_read, memory_order_acquire);
        quiet = now == seen && submissions_running() == 0U ? quiet + 1U : 0U;
        seen = now;
    }
    /* A full capture reads no more records, finished or not. */
    if (atomic_load_explicit(&capture_state, memory_order_acquire) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return 1;
    }
    activity_unfinished = submissions_running();
    if (activity_unfinished != 0U) {
        fprintf(stderr, XPROBE_AGENT_LOG "%llu kernels or copies did not finish within 1 s "
                                         "of STOP and are not in the capture\n",
                (unsigned long long)activity_unfinished);
    }
    return 1;
}

static int stop_capture(void)
{
    int status = XPROBE_CUPTI_AGENT_READY;
    int kernels = kernels_started;
    int copies = copies_started;
    /* A second STOP or a CLOSE after STOP has nothing left to deliver. */
    int first = (kernels != 0 || copies != 0) &&
                atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) == 0U;

    atomic_store_explicit(&callbacks_stopped, 1, memory_order_relaxed);
    if (first != 0) {
        uint64_t now_ns = 0U;

        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        atomic_store_explicit(&stop_timestamp_ns, now_ns, memory_order_relaxed);
    }
    if (stop_contexts() == 0) {
        fail_capture(XPROBE_CUPTI_STOP_CLEANUP_ERROR);
        status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (first != 0) {
        if (settle_activity(kernels, copies) == 0 && status == XPROBE_CUPTI_AGENT_READY) {
            fail_capture(XPROBE_CUPTI_STOP_CUPTI_ERROR);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        check_sdk_clock();
    }
    if (finish_capture() != XPROBE_CUPTI_AGENT_READY && status == XPROBE_CUPTI_AGENT_READY) {
        status = XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

static void fill_header(struct xprobe_cupti_output_header *header, uint64_t count,
                        uint64_t record_offset)
{
    int aggregate = capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE;

    memset(header, 0, sizeof(*header));
    memcpy(header->magic, XPROBE_CUPTI_OUTPUT_MAGIC, sizeof(header->magic));
    header->abi_version = XPROBE_CUPTI_AGENT_ABI_VERSION;
    header->header_size = sizeof(*header);
    header->record_size = sizeof(struct xprobe_cupti_record);
    header->feature_flags = XPROBE_CUPTI_FEATURE_ROCM | XPROBE_CUPTI_FEATURE_TRANSFER_RECORDS |
                            XPROBE_CUPTI_FEATURE_PEER_MEMCPY | XPROBE_CUPTI_FEATURE_CLOCK_TABLE;
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_RING_RECORDS;
    }
    if (atomic_load_explicit(&queues_missed, memory_order_relaxed) != 0 &&
        (capture_wants(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END) != 0 ||
         capture_wants(XPROBE_CUPTI_GPU_MEMCPY_START, XPROBE_CUPTI_GPU_MEMCPY_END) != 0)) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_ROCM_QUEUES_MISSED;
    }
    if (activity_unfinished != 0U) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED;
    }
    if (atomic_load_explicit(&kernels_unnamed, memory_order_relaxed) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_ROCM_UNNAMED;
    }
    if (aggregate != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_AGGREGATE_RECORDS;
    } else if (atomic_load_explicit(&activity_unaligned, memory_order_relaxed) == 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS;
    }
    header->capture_state = (uint32_t)atomic_load_explicit(&capture_state, memory_order_acquire);
    header->stop_reason = (uint32_t)atomic_load_explicit(&stop_reason, memory_order_relaxed);
    header->record_count = count;
    header->record_capacity = record_capacity;
    header->observed_records = aggregate != 0
                                   ? aggregate_observed_records()
                                   : atomic_load_explicit(&record_count, memory_order_relaxed);
    header->agent_dropped_records =
        atomic_load_explicit(&agent_dropped_records, memory_order_relaxed);
    header->cupti_dropped_records =
        atomic_load_explicit(&cupti_dropped_records, memory_order_relaxed);
    header->record_offset = record_offset;
}

static int write_capture(int descriptor, int is_socket, uint64_t record_offset)
{
    int (*write_function)(int, const void *, size_t) = is_socket != 0 ? send_all : write_all;
    struct xprobe_cupti_output_header header;
    struct xprobe_cupti_clock_table clock;
    const struct xprobe_cupti_record *output = records;
    uint64_t first = record_offset;
    uint64_t count;

    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        if (record_offset > atomic_load_explicit(&record_count, memory_order_seq_cst)) {
            return -1;
        }
        count = copy_ring_records(record_offset, &first);
        output = ring_snapshot;
    } else {
        uint64_t available;

        if (capture_mode == XPROBE_CUPTI_CAPTURE_EXACT) {
            advance_committed_records(UINT64_MAX);
        }
        available = atomic_load_explicit(&committed_record_count, memory_order_acquire);
        if (record_offset > available ||
            (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE && record_offset != 0U)) {
            fprintf(stderr, XPROBE_AGENT_LOG "record offset %llu is past the %llu committed\n",
                    (unsigned long long)record_offset, (unsigned long long)available);
            return -1;
        }
        count = available - record_offset;
        output = records != NULL ? records + record_offset : NULL;
    }
    fill_header(&header, count, first);
    clock.records_before_arm = atomic_load_explicit(&records_before_arm, memory_order_relaxed);
    clock.records_after_stop = atomic_load_explicit(&records_after_stop, memory_order_relaxed);
    if (write_function(descriptor, &header, sizeof(header)) != 0 ||
        write_function(descriptor, &clock, sizeof(clock)) != 0) {
        return -1;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        return write_aggregate_records(descriptor, write_function);
    }
    return write_function(descriptor, output, (size_t)count * sizeof(struct xprobe_cupti_record));
}

static void before_command(const struct xprobe_cupti_control_request *request, pid_t peer_pid,
                           unsigned long long peer_start_time)
{
    (void)request;
    (void)peer_pid;
    (void)peer_start_time;
}

static void after_command(void)
{
}
