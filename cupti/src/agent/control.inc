/* ARM and STOP, and the snapshot control server.
 * Included by cupti_agent.c; not a separate translation unit. */

static int valid_filter(const struct xprobe_cupti_filter *filter)
{
    if (filter->record_kind > XPROBE_CUPTI_GPU_GRAPH_END ||
        filter->api_domain > CUPTI_CB_DOMAIN_RUNTIME_API ||
        filter->memcpy_kind > 5U ||
        filter->name_match > XPROBE_CUPTI_NAME_CONTAINS) {
        return 0;
    }
    return filter->name_match == XPROBE_CUPTI_NAME_ANY ||
           bounded_name_length(filter->name) < XPROBE_CUPTI_NAME_LENGTH;
}

static int valid_aggregate_filters(
    const struct xprobe_cupti_filter filters[XPROBE_CUPTI_FILTER_COUNT],
    uint32_t filter_count)
{
    uint32_t start = filters[0].record_kind;
    uint32_t end = filters[1].record_kind;

    if (filter_count != 2U) {
        return 0;
    }
    if (!((start == XPROBE_CUPTI_GPU_KERNEL_START &&
           end == XPROBE_CUPTI_GPU_KERNEL_END) ||
          (start == XPROBE_CUPTI_GPU_MEMCPY_START &&
           end == XPROBE_CUPTI_GPU_MEMCPY_END) ||
          (start == XPROBE_CUPTI_GPU_MEMSET_START &&
           end == XPROBE_CUPTI_GPU_MEMSET_END))) {
        return 0;
    }
    return filters[0].api_domain == filters[1].api_domain &&
           filters[0].memcpy_kind == filters[1].memcpy_kind &&
           filters[0].name_match == filters[1].name_match &&
           memcmp(filters[0].name, filters[1].name,
                  XPROBE_CUPTI_NAME_LENGTH) == 0;
}

static int arm_capture(const struct xprobe_cupti_control_request *request)
{
    uint32_t previous_mode;
    int status;
    int needs_nvtx = 0;

    if (request->filter_count == 0U ||
        request->filter_count > XPROBE_CUPTI_FILTER_COUNT) {
        fprintf(stderr, "xprobe CUPTI: invalid capture filter count\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    for (size_t index = 0U; index < XPROBE_CUPTI_FILTER_COUNT; ++index) {
        if (valid_filter(&request->filters[index]) == 0 ||
            (index >= request->filter_count &&
             request->filters[index].record_kind != 0U)) {
            fprintf(stderr, "xprobe CUPTI: invalid capture filter\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (request->filters[index].record_kind ==
                XPROBE_CUPTI_NVTX_RANGE_START ||
            request->filters[index].record_kind ==
                XPROBE_CUPTI_NVTX_RANGE_END) {
            needs_nvtx = 1;
        }
    }
    if (request->capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
        valid_aggregate_filters(request->filters, request->filter_count) == 0) {
        fprintf(stderr,
                "xprobe CUPTI: aggregate capture requires one matching "
                "activity start/end pair\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (subscriber_active != 0 || enabled_activity_mask != 0U) {
        status = shutdown_agent();
        if (status != XPROBE_CUPTI_AGENT_READY) {
            return status;
        }
    }
    if (quiesce_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    previous_mode = capture_mode;
    capture_mode = request->capture_mode;
    if (allocate_capture(request->record_capacity, needs_nvtx) !=
        XPROBE_CUPTI_AGENT_READY) {
        /* The reply still describes the earlier capture's storage. */
        capture_mode = previous_mode;
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    reset_capture();
    memcpy(capture_filters, request->filters, sizeof(capture_filters));
    capture_filter_count = request->filter_count;
    atomic_store_explicit(&capture_filter_enabled, 1, memory_order_release);
    return activate_capture();
}

/* Activity records reach this capture: the kinds it enabled, or graph
 * tracing it turned on. */
static int capture_uses_activity(void)
{
    return enabled_activity_mask != 0U || graph_trace_capture != 0;
}

static int stop_capture(void)
{
    int status = XPROBE_CUPTI_AGENT_READY;

    atomic_store_explicit(&callbacks_stopped, 1, memory_order_relaxed);
    /* A second STOP or a CLOSE after STOP has nothing left to deliver. */
    if (capture_uses_activity() != 0 &&
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) == 0U) {
        uint64_t now_ns = 0U;

        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        atomic_store_explicit(&kept_while_stopping, 0U, memory_order_relaxed);
        atomic_store_explicit(&stop_timestamp_ns, now_ns, memory_order_relaxed);
        /* Stop new activity before delivering what was recorded: under
         * sustained GPU work the buffers never go quiet otherwise, and the
         * capture keeps filling while it flushes. */
        status = disable_activities(disable_kernel_activity_between_graph_launches());
        if (status == XPROBE_CUPTI_AGENT_READY) {
            status = flush_activity_buffers(1, 1);
        }
        if (status == XPROBE_CUPTI_AGENT_READY) {
            check_activity_clock_offset();
        }
    }
    {
        uint64_t invalid = atomic_exchange_explicit(&invalid_activity_buffers, 0U,
                                                    memory_order_relaxed);

        if (invalid != 0U) {
            fprintf(stderr,
                    "xprobe CUPTI: %llu activity buffers held an unreadable record; "
                    "their remaining records count as dropped\n",
                    (unsigned long long)invalid);
        }
    }
    /* Disable callbacks and activity even after a failed flush; the failed
     * capture state already tells the caller the records are incomplete. */
    if (subscriber_active != 0 || enabled_activity_mask != 0U) {
        int shutdown_status = shutdown_agent();

        if (shutdown_status != XPROBE_CUPTI_AGENT_READY) {
            atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                                  memory_order_release);
            atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CLEANUP_ERROR,
                                  memory_order_relaxed);
        }
        if (status == XPROBE_CUPTI_AGENT_READY) {
            status = shutdown_status;
        }
    }
    if (finish_capture() != XPROBE_CUPTI_AGENT_READY &&
        status == XPROBE_CUPTI_AGENT_READY) {
        status = XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

/* Before the server takes flush_mutex for a command, so a driver call or the
 * loader never holds up a flush or a callback waiting on it. */
static void before_command(const struct xprobe_cupti_control_request *request,
                           pid_t peer_pid, unsigned long long peer_start_time)
{
    read_device_table();
    prepare_nvtx_for_arm(request, peer_pid, peer_start_time);
}

/* A dlclose that drops a library's last reference runs its destructors:
 * never under an Agent lock. */
static void after_command(void)
{
    release_prepared_nvtx();
}
