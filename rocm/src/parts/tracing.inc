/* rocprofiler-sdk callbacks: HIP calls, code objects, and finished activity.
 * Included by rocm_agent.c; not a separate translation unit. */

/* rocprofiler-sdk correlation IDs are 64-bit and sequential; a record keeps
 * the low half, skipping 0, which means none. */
static uint32_t record_correlation_id(uint64_t internal)
{
    uint32_t id = (uint32_t)internal;

    return id == 0U && internal != 0U ? UINT32_MAX : id;
}

/* On the thread that calls HIP, before and after each call. */
static void hip_api_callback(rocprofiler_callback_tracing_record_t record,
                             rocprofiler_user_data_t *user_data, void *data)
{
    struct xprobe_cupti_record output;
    uint64_t timestamp_ns;
    size_t operation = (size_t)record.operation;

    (void)user_data;
    (void)data;
    if (record.kind != ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API ||
        (record.phase != ROCPROFILER_CALLBACK_PHASE_ENTER &&
         record.phase != ROCPROFILER_CALLBACK_PHASE_EXIT) ||
        operation >= XPROBE_HIP_API_CAPACITY || asking_hip != 0 ||
        atomic_load_explicit(&hip_api_selected[operation], memory_order_relaxed) == 0U ||
        atomic_load_explicit(&callbacks_stopped, memory_order_relaxed) != 0) {
        return;
    }
    atomic_fetch_add_explicit(&capture_writers, 1, memory_order_seq_cst);
    if (atomic_load_explicit(&capture_state, memory_order_seq_cst) ==
            XPROBE_CUPTI_CAPTURE_ACTIVE &&
        monotonic_timestamp_ns(&timestamp_ns) == XPROBE_CUPTI_AGENT_READY) {
        initialize_record(&output,
                          record.phase == ROCPROFILER_CALLBACK_PHASE_ENTER
                              ? XPROBE_CUPTI_CUDA_API_ENTRY
                              : XPROBE_CUPTI_CUDA_API_EXIT,
                          timestamp_ns);
        output.correlation_id = record_correlation_id(record.correlation_id.internal);
        output.callback_domain = XPROBE_HIP_RUNTIME_DOMAIN;
        output.callback_id = (uint32_t)record.operation;
        copy_name(output.name, hip_api_names[operation]);
        enqueue_record(&output);
    }
    atomic_fetch_sub_explicit(&capture_writers, 1, memory_order_seq_cst);
}

/* Runs for the process lifetime: a kernel's name arrives only when its code
 * object loads, which may be long before a capture. */
static void code_object_callback(rocprofiler_callback_tracing_record_t record,
                                 rocprofiler_user_data_t *user_data, void *data)
{
    (void)user_data;
    (void)data;
    if (record.kind == ROCPROFILER_CALLBACK_TRACING_CODE_OBJECT &&
        record.operation == ROCPROFILER_CODE_OBJECT_DEVICE_KERNEL_SYMBOL_REGISTER &&
        record.phase == ROCPROFILER_CALLBACK_PHASE_LOAD) {
        const rocprofiler_callback_tracing_code_object_kernel_symbol_register_data_t *symbol =
            record.payload;

        add_kernel_name(symbol->kernel_id, symbol->kernel_name);
    }
}

/* Whether an activity belongs to the capture. Aggregates count whole
 * durations, so they keep only activity that started after ARM. */
static int activity_in_capture(uint64_t start_ns, uint64_t end_ns)
{
    uint64_t stop_ns = atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed);

    if (start_ns == 0U || end_ns < start_ns) {
        atomic_fetch_add_explicit(&cupti_dropped_records, 1U, memory_order_relaxed);
        return 0;
    }
    if (to_monotonic(capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE ? start_ns : end_ns) <
        capture_start_timestamp_ns) {
        atomic_fetch_add_explicit(&records_before_arm, 1U, memory_order_relaxed);
        return 0;
    }
    if (stop_ns != 0U && to_monotonic(start_ns) > stop_ns) {
        atomic_fetch_add_explicit(&records_after_stop, 1U, memory_order_relaxed);
        return 0;
    }
    return 1;
}

static void enqueue_activity(struct xprobe_cupti_record *output, uint64_t start_ns,
                             uint64_t end_ns)
{
    output->timestamp_ns = to_monotonic(start_ns);
    enqueue_record(output);
    ++output->kind;
    output->timestamp_ns = to_monotonic(end_ns);
    enqueue_record(output);
}

/* A grid counts work-items; the record, like CUDA's, counts work-groups. */
static uint32_t work_groups(uint32_t work_items, uint32_t group)
{
    return group == 0U ? work_items : (work_items + group - 1U) / group;
}

static void read_kernel(const rocprofiler_buffer_tracing_kernel_dispatch_record_t *kernel)
{
    const rocprofiler_kernel_dispatch_info_t *info = &kernel->dispatch_info;
    struct xprobe_cupti_record output;
    struct xprobe_submitted submitted;
    const char *name;

    if (finish_submission(kernel->correlation_id.external.value,
                          (uint32_t)info->queue_id.handle, &submitted) == 0) {
        return;
    }
    name = kernel_name(info->kernel_id, submitted.kernel);
    if (values_match_capture(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END, 0U, 0U,
                             name) == 0 ||
        activity_in_capture(kernel->start_timestamp, kernel->end_timestamp) == 0) {
        return;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        aggregate_activity(XPROBE_CUPTI_GPU_KERNEL_START, device_ordinal(info->agent_id), 0U, 0U,
                           0U, name, kernel->start_timestamp, kernel->end_timestamp, 0U);
        return;
    }
    initialize_record(&output, XPROBE_CUPTI_GPU_KERNEL_START, 0U);
    output.tid = (uint32_t)kernel->thread_id;
    output.device_id = device_ordinal(info->agent_id);
    /* HIP has one context per device. */
    output.context_id = 0U;
    output.stream_id = submitted.stream;
    output.correlation_id = record_correlation_id(kernel->correlation_id.internal);
    output.grid_x = work_groups(info->grid_size.x, info->workgroup_size.x);
    output.grid_y = work_groups(info->grid_size.y, info->workgroup_size.y);
    output.grid_z = work_groups(info->grid_size.z, info->workgroup_size.z);
    output.block_x = info->workgroup_size.x;
    output.block_y = info->workgroup_size.y;
    output.block_z = info->workgroup_size.z;
    copy_name(output.name, name);
    enqueue_activity(&output, kernel->start_timestamp, kernel->end_timestamp);
}

/* The protocol's CUpti_ActivityMemcpyKind for a copy. */
static uint32_t copy_kind(const rocprofiler_buffer_tracing_memory_copy_record_t *copy)
{
    /* Some SDKs report a copy between two GPUs as one with the host. */
    if (copy->src_agent_id.handle != copy->dst_agent_id.handle &&
        is_gpu(copy->src_agent_id) != 0 && is_gpu(copy->dst_agent_id) != 0) {
        return 10U;
    }
    switch (copy->operation) {
    case ROCPROFILER_MEMORY_COPY_HOST_TO_DEVICE:
        return 1U;
    case ROCPROFILER_MEMORY_COPY_DEVICE_TO_HOST:
        return 2U;
    case ROCPROFILER_MEMORY_COPY_DEVICE_TO_DEVICE:
        return 8U;
    case ROCPROFILER_MEMORY_COPY_HOST_TO_HOST:
        return 9U;
    default:
        return 0U;
    }
}

static void read_copy(const rocprofiler_buffer_tracing_memory_copy_record_t *copy)
{
    struct xprobe_cupti_record output;
    struct xprobe_submitted submitted;
    uint32_t kind = copy_kind(copy);
    /* The GPU that is not the host side; a peer copy goes by its source. */
    uint32_t device = device_ordinal(copy->src_agent_id);

    /* The SDK does not say which queue or engine a copy used. */
    if (finish_submission(copy->correlation_id.external.value, XPROBE_CUPTI_VALUE_UNKNOWN,
                          &submitted) == 0) {
        return;
    }
    if (device == XPROBE_CUPTI_VALUE_UNKNOWN) {
        device = device_ordinal(copy->dst_agent_id);
    }
    if (values_match_capture(XPROBE_CUPTI_GPU_MEMCPY_START, XPROBE_CUPTI_GPU_MEMCPY_END, 0U,
                             semantic_memcpy_kind(kind), NULL) == 0 ||
        activity_in_capture(copy->start_timestamp, copy->end_timestamp) == 0) {
        return;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        aggregate_activity(XPROBE_CUPTI_GPU_MEMCPY_START, device, semantic_memcpy_kind(kind), 0U,
                           0U, NULL, copy->start_timestamp, copy->end_timestamp, copy->bytes);
        return;
    }
    initialize_record(&output, XPROBE_CUPTI_GPU_MEMCPY_START, 0U);
    output.tid = (uint32_t)copy->thread_id;
    output.device_id = device;
    output.context_id = 0U;
    output.stream_id = submitted.stream;
    output.correlation_id = record_correlation_id(copy->correlation_id.internal);
    output.grid_x = (uint32_t)copy->bytes;
    output.grid_y = (uint32_t)(copy->bytes >> 32U);
    output.grid_z = kind;
    enqueue_activity(&output, copy->start_timestamp, copy->end_timestamp);
}

/* On rocprofiler-sdk's own thread, with finished kernels and copies. `data`
 * is the buffer's drop count when it was last called: the SDK's only grows. */
static void activity_callback(rocprofiler_context_id_t context, rocprofiler_buffer_id_t buffer,
                              rocprofiler_record_header_t **headers, size_t count, void *data,
                              uint64_t drop_count)
{
    uint64_t *drops = data;

    (void)context;
    (void)buffer;
    atomic_fetch_add_explicit(&capture_writers, 1, memory_order_seq_cst);
    if (atomic_load_explicit(&capture_state, memory_order_seq_cst) ==
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        atomic_fetch_add_explicit(&cupti_dropped_records, drop_count - *drops,
                                  memory_order_relaxed);
    }
    *drops = drop_count;
    for (size_t index = 0U; index < count; ++index) {
        const rocprofiler_record_header_t *header = headers[index];

        if (atomic_load_explicit(&capture_state, memory_order_seq_cst) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE) {
            break;
        }
        if (header->category != ROCPROFILER_BUFFER_CATEGORY_TRACING) {
            continue;
        }
        if (header->kind == ROCPROFILER_BUFFER_TRACING_KERNEL_DISPATCH) {
            read_kernel(header->payload);
        } else if (header->kind == ROCPROFILER_BUFFER_TRACING_MEMORY_COPY) {
            read_copy(header->payload);
        }
    }
    atomic_fetch_sub_explicit(&capture_writers, 1, memory_order_seq_cst);
    atomic_fetch_add_explicit(&activity_records_read, count, memory_order_release);
}
