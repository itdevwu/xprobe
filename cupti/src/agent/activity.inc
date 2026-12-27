/* CUPTI activity buffers: kernel, memcpy, memset, and graph records.
 * Included by cupti_agent.c; not a separate translation unit. */

static void CUPTIAPI activity_buffer_requested(uint8_t **buffer, size_t *size,
                                               size_t *maximum_records)
{
    void *memory = NULL;
    size_t buffer_size =
        atomic_load_explicit(&small_activity_buffers, memory_order_relaxed) != 0
            ? XPROBE_CUPTI_GRAPH_ACTIVITY_BUFFER_SIZE
            : XPROBE_CUPTI_ACTIVITY_BUFFER_SIZE;
    int result = posix_memalign(&memory, 8U, buffer_size);

    if (result != 0) {
        *buffer = NULL;
        *size = 0U;
        remember_output_error();
        return;
    }
    *buffer = memory;
    *size = buffer_size;
    *maximum_records = 0U;
    atomic_fetch_add_explicit(&requested_buffers, 1U, memory_order_relaxed);
    atomic_fetch_add_explicit(&outstanding_buffers, 1, memory_order_relaxed);
}

/* Mark the start record of an activity still running at STOP; see
 * XPROBE_CUPTI_RECORD_START_UNKNOWN. */
static void mark_running_start(struct xprobe_cupti_record *record, int running)
{
    if (running != 0) {
        record->timestamp_ns = 0U;
        record->callback_domain = XPROBE_CUPTI_RECORD_START_UNKNOWN;
    }
}

/* A kernel's resources as CUPTI reports them. */
struct xprobe_kernel_resources {
    uint16_t registers_per_thread;
    int32_t static_shared;
    int32_t dynamic_shared;
    uint32_t local_per_thread;
    uint32_t shared_executed;
};

/* Pack resources into fields kernel records leave unused; see
 * XPROBE_CUPTI_RECORD_KERNEL_RESOURCES. Values that do not fit are left out
 * rather than truncated. */
static void pack_kernel_resources(struct xprobe_cupti_record *record,
                                  const struct xprobe_kernel_resources *resources)
{
    uint32_t executed_kib = 0U;

    if (resources->registers_per_thread > 0xFFU || resources->static_shared < 0 ||
        resources->static_shared > 0xFFFF || resources->dynamic_shared < 0 ||
        resources->dynamic_shared > 0xFFFFFF ||
        resources->local_per_thread > 0xFFFFFFU) {
        return;
    }
    /* A carveout that is not whole KiB or exceeds 16 bits of KiB stays 0,
     * "not reported"; the other resources are still exact. */
    if (resources->shared_executed % 1024U == 0U &&
        resources->shared_executed / 1024U <= 0xFFFFU) {
        executed_kib = resources->shared_executed / 1024U;
    }
    record->callback_domain |= (uint32_t)XPROBE_CUPTI_RECORD_KERNEL_RESOURCES |
                               ((executed_kib & 0xFFU) << 8) |
                               ((uint32_t)resources->static_shared << 16);
    record->callback_id = (uint32_t)resources->dynamic_shared |
                          ((uint32_t)resources->registers_per_thread << 24);
    record->runtime_correlation_id = resources->local_per_thread |
                                     ((executed_kib >> 8) << 24);
}

static void enqueue_kernel_record(uint32_t device_id, uint32_t context_id,
                                  uint32_t stream_id, uint32_t correlation_id,
                                  int32_t grid_x, int32_t grid_y, int32_t grid_z,
                                  int32_t block_x, int32_t block_y, int32_t block_z,
                                  const struct xprobe_kernel_resources *resources,
                                  const char *name, uint32_t kind,
                                  uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = device_id;
    record.context_id = context_id;
    record.stream_id = stream_id;
    record.correlation_id = correlation_id;
    record.grid_x = (uint32_t)grid_x;
    record.grid_y = (uint32_t)grid_y;
    record.grid_z = (uint32_t)grid_z;
    record.block_x = (uint32_t)block_x;
    record.block_y = (uint32_t)block_y;
    record.block_z = (uint32_t)block_z;
    pack_kernel_resources(&record, resources);
    copy_name(record.name, name);
    enqueue_record(&record);
}

/* An activity inside the capture ended after ARM; on CLOCK_MONOTONIC it
 * also ended before now. Each one is checked while buffers are processed,
 * where both timestamps are known even when only start records are kept. */
static void check_activity_clock(uint64_t end_ns)
{
    uint64_t now_ns;

    if (atomic_load_explicit(&activity_clock, memory_order_relaxed) ==
        XPROBE_CLOCK_UNALIGNED) {
        return;
    }
    if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
        (end_ns > now_ns && end_ns - now_ns > XPROBE_CUPTI_CLOCK_MARGIN_NS)) {
        atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNALIGNED,
                              memory_order_relaxed);
        return;
    }
    /* Only an unknown verdict becomes aligned; unaligned is final. */
    int expected = XPROBE_CLOCK_UNKNOWN;
    (void)atomic_compare_exchange_strong_explicit(
        &activity_clock, &expected, XPROBE_CLOCK_ALIGNED, memory_order_relaxed,
        memory_order_relaxed);
}

/*
 * Decide whether a filter-matching activity belongs to the capture. CUPTI
 * hands over records whose timestamps were lost when its device buffers
 * overflow; such a record cannot be placed in time, so it is counted as a
 * dropped record instead of being skipped as pre-capture activity.
 */
/* Whether an activity record belongs to the capture: 0 if not, 1 for both
 * boundaries, or XPROBE_ACTIVITY_RUNNING when a forced flush delivered an
 * activity still running at STOP. Only its start, if anything, is known; it
 * is kept as a start record (flagged when the start is unknown) because
 * dropping it would leave its stream and device looking idle. */
enum { XPROBE_ACTIVITY_RUNNING = 2 };

static int activity_in_capture_of(uint64_t start_ns, uint64_t end_ns, int graph)
{
    uint64_t stop_ns = atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed);
    /* Only for graph records: STOP's disable hands over the graph still
     * running even in a default flush on CUPTI before 13.0.1. */
    int stopping_graph = graph != 0 && stop_ns != 0U;

    /* CUPTI hands over an activity still running at a forced flush with no
     * end, and on current drivers no start either. */
    if (end_ns == 0U &&
        capture_mode != XPROBE_CUPTI_CAPTURE_AGGREGATE &&
        (atomic_load_explicit(&forced_flush_active, memory_order_acquire) != 0 ||
         stopping_graph != 0)) {
        if (stop_ns != 0U) {
            atomic_fetch_add_explicit(&kept_while_stopping, 1U, memory_order_relaxed);
        }
        return XPROBE_ACTIVITY_RUNNING;
    }
    /* CUPTI could not time this activity, from the capture's first record
     * on: a burst's first kernels can arrive this way. */
    if (start_ns == 0U || end_ns == 0U || end_ns < start_ns) {
        if (atomic_load_explicit(&forced_flush_active, memory_order_acquire) ==
                0 &&
            stopping_graph == 0) {
            atomic_fetch_add_explicit(&cupti_dropped_records, 1U,
                                      memory_order_relaxed);
        }
        return 0;
    }
    /* Event captures keep activity still running at ARM, so work that
     * overlaps the capture is not hidden. Aggregates count whole durations,
     * so they keep only activity that started after ARM. */
    if (normalize_activity_timestamp(
            capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE ? start_ns : end_ns) <
        capture_start_timestamp_ns) {
        atomic_fetch_add_explicit(&records_before_arm, 1U, memory_order_relaxed);
        return 0;
    }
    if (stop_ns != 0U) {
        uint64_t start = normalize_activity_timestamp(start_ns);
        uint64_t now_ns = 0U;

        /* Only a start between STOP and now is after STOP. One later than
         * now means CUPTI's clock is not the host's (CUPTI 12.1, for
         * example); keep it and let the clock check flag it. */
        if (start > stop_ns &&
            monotonic_timestamp_ns(&now_ns) == XPROBE_CUPTI_AGENT_READY &&
            start <= now_ns) {
            atomic_fetch_add_explicit(&records_after_stop, 1U, memory_order_relaxed);
            return 0;
        }
        atomic_fetch_add_explicit(&kept_while_stopping, 1U, memory_order_relaxed);
    }
    check_activity_clock(normalize_activity_timestamp(end_ns));
    return 1;
}

static int activity_in_capture(uint64_t start_ns, uint64_t end_ns)
{
    return activity_in_capture_of(start_ns, end_ns, 0);
}

#define ENQUEUE_KERNEL_RECORDS(kernel)                                             \
    do {                                                                           \
        if (values_match_capture(XPROBE_CUPTI_GPU_KERNEL_START,                    \
                                 XPROBE_CUPTI_GPU_KERNEL_END, 0U, 0U,               \
                                 (kernel)->name) == 0) {                             \
            return;                                                                \
        }                                                                          \
        int xprobe_in_capture =                                                    \
            activity_in_capture((kernel)->start, (kernel)->end);                   \
        if (xprobe_in_capture == 0) {                                              \
            return;                                                                \
        }                                                                          \
        if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {                       \
            aggregate_activity(                                                     \
                XPROBE_CUPTI_GPU_KERNEL_START, (kernel)->deviceId, 0U, 0U, 0U,      \
                (kernel)->name, normalize_activity_timestamp((kernel)->start),      \
                normalize_activity_timestamp((kernel)->end), 0U);                   \
            return;                                                                \
        }                                                                          \
        struct xprobe_kernel_resources xprobe_resources = {                       \
            (kernel)->registersPerThread, (kernel)->staticSharedMemory,            \
            (kernel)->dynamicSharedMemory, (kernel)->localMemoryPerThread,         \
            (kernel)->sharedMemoryExecuted};                                       \
        enqueue_kernel_record(                                                     \
            (kernel)->deviceId, (kernel)->contextId, (kernel)->streamId,           \
            (kernel)->correlationId, (kernel)->gridX, (kernel)->gridY,             \
            (kernel)->gridZ, (kernel)->blockX, (kernel)->blockY,                   \
            (kernel)->blockZ, &xprobe_resources, (kernel)->name,                   \
            XPROBE_CUPTI_GPU_KERNEL_START, (kernel)->start,                        \
            xprobe_in_capture == XPROBE_ACTIVITY_RUNNING);                         \
        if (xprobe_in_capture == XPROBE_ACTIVITY_RUNNING) {                         \
            return;                                                                \
        }                                                                          \
        enqueue_kernel_record(                                                     \
            (kernel)->deviceId, (kernel)->contextId, (kernel)->streamId,           \
            (kernel)->correlationId, (kernel)->gridX, (kernel)->gridY,             \
            (kernel)->gridZ, (kernel)->blockX, (kernel)->blockY,                   \
            (kernel)->blockZ, &xprobe_resources, (kernel)->name,                   \
            XPROBE_CUPTI_GPU_KERNEL_END, (kernel)->end, 0);                        \
    } while (0)

static void enqueue_kernel_activity(const CUpti_Activity *activity)
{
#if CUPTI_API_VERSION < 130000
    const CUpti_ActivityKernel9 *kernel =
        (const CUpti_ActivityKernel9 *)activity;

    ENQUEUE_KERNEL_RECORDS(kernel);
#else
    if (runtime_cupti_version >= 130300U) {
        const CUpti_ActivityKernel12 *kernel =
            (const CUpti_ActivityKernel12 *)activity;
        ENQUEUE_KERNEL_RECORDS(kernel);
    } else if (runtime_cupti_version >= 130200U) {
        const CUpti_ActivityKernel11 *kernel =
            (const CUpti_ActivityKernel11 *)activity;
        ENQUEUE_KERNEL_RECORDS(kernel);
    } else {
        const CUpti_ActivityKernel10 *kernel =
            (const CUpti_ActivityKernel10 *)activity;
        ENQUEUE_KERNEL_RECORDS(kernel);
    }
#endif
}

#undef ENQUEUE_KERNEL_RECORDS

static void set_transfer_bytes(struct xprobe_cupti_record *record, uint64_t bytes)
{
    record->grid_x = (uint32_t)bytes;
    record->grid_y = (uint32_t)(bytes >> 32U);
}

/* The fields xprobe reads from a MEMCPY or MEMCPY2 (peer-to-peer) record. */
struct xprobe_memcpy_activity {
    uint32_t copy_kind;
    uint32_t src_kind;
    uint32_t dst_kind;
    uint64_t bytes;
    uint64_t start;
    uint64_t end;
    uint32_t device_id;
    uint32_t context_id;
    uint32_t stream_id;
    uint32_t correlation_id;
    uint32_t runtime_correlation_id;
};

static void enqueue_memcpy_record(const struct xprobe_memcpy_activity *memcpy_record,
                                  uint32_t kind, uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = memcpy_record->device_id;
    record.context_id = memcpy_record->context_id;
    record.stream_id = memcpy_record->stream_id;
    record.correlation_id = memcpy_record->correlation_id;
    record.runtime_correlation_id = memcpy_record->runtime_correlation_id;
    set_transfer_bytes(&record, memcpy_record->bytes);
    record.grid_z = memcpy_record->copy_kind;
    record.block_x = memcpy_record->src_kind;
    record.block_y = memcpy_record->dst_kind;
    enqueue_record(&record);
}

static void handle_memcpy_activity(const struct xprobe_memcpy_activity *memcpy_record)
{
    uint32_t semantic_kind = semantic_memcpy_kind(memcpy_record->copy_kind);

    if (values_match_capture(XPROBE_CUPTI_GPU_MEMCPY_START,
                             XPROBE_CUPTI_GPU_MEMCPY_END, 0U, semantic_kind,
                             NULL) == 0) {
        return;
    }
    int in_capture = activity_in_capture(memcpy_record->start, memcpy_record->end);

    if (in_capture == 0) {
        return;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        aggregate_activity(XPROBE_CUPTI_GPU_MEMCPY_START, memcpy_record->device_id,
                           semantic_kind, memcpy_record->src_kind,
                           memcpy_record->dst_kind, NULL,
                           normalize_activity_timestamp(memcpy_record->start),
                           normalize_activity_timestamp(memcpy_record->end),
                           memcpy_record->bytes);
        return;
    }
    if (in_capture == XPROBE_ACTIVITY_RUNNING) {
        enqueue_memcpy_record(memcpy_record, XPROBE_CUPTI_GPU_MEMCPY_START,
                              memcpy_record->start, 1);
        return;
    }
    enqueue_memcpy_record(memcpy_record, XPROBE_CUPTI_GPU_MEMCPY_START,
                          memcpy_record->start, 0);
    enqueue_memcpy_record(memcpy_record, XPROBE_CUPTI_GPU_MEMCPY_END,
                          memcpy_record->end, 0);
}

static void enqueue_memset_record(const CUpti_ActivityMemset4 *memset_record,
                                  uint32_t kind, uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = memset_record->deviceId;
    record.context_id = memset_record->contextId;
    record.stream_id = memset_record->streamId;
    record.correlation_id = memset_record->correlationId;
    set_transfer_bytes(&record, memset_record->bytes);
    record.block_x = memset_record->value;
    enqueue_record(&record);
}

/* The leading fields CUpti_ActivityGraphTrace (CUDA 12.0) and
 * CUpti_ActivityGraphTrace2 (CUDA 12.x/13.x) share. */
struct xprobe_graph_trace {
    CUpti_ActivityKind kind;
    uint32_t correlation_id;
    uint64_t start;
    uint64_t end;
    uint32_t device_id;
    uint32_t graph_id;
    uint32_t context_id;
    uint32_t stream_id;
};
_Static_assert(offsetof(struct xprobe_graph_trace, start) == 8U, "graph start");
_Static_assert(offsetof(struct xprobe_graph_trace, graph_id) == 28U, "graph ID");
_Static_assert(offsetof(struct xprobe_graph_trace, stream_id) == 36U, "graph stream");

static void enqueue_graph_record(const struct xprobe_graph_trace *graph,
                                 uint32_t kind, uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = graph->device_id;
    record.context_id = graph->context_id;
    record.stream_id = graph->stream_id;
    record.correlation_id = graph->correlation_id;
    record.grid_x = graph->graph_id;
    enqueue_record(&record);
}

static void enqueue_graph_activity(const CUpti_Activity *activity)
{
    const struct xprobe_graph_trace *graph =
        (const struct xprobe_graph_trace *)(const void *)activity;
    int in_capture;

    if (values_match_capture(XPROBE_CUPTI_GPU_GRAPH_START,
                             XPROBE_CUPTI_GPU_GRAPH_END, 0U, 0U, NULL) == 0) {
        /* An instantiate call turned graph tracing on during a kernel
         * capture: CUPTI reported this replay instead of its kernels. */
        if (atomic_load_explicit(&capture_wants_kernels, memory_order_relaxed) != 0 &&
            graph->end != 0U &&
            normalize_activity_timestamp(graph->end) >= capture_start_timestamp_ns) {
            atomic_fetch_add_explicit(&cupti_dropped_records, 1U, memory_order_relaxed);
        }
        return;
    }
    in_capture = activity_in_capture_of(graph->start, graph->end, 1);
    if (in_capture == 0) {
        return;
    }
    enqueue_graph_record(graph, XPROBE_CUPTI_GPU_GRAPH_START, graph->start,
                         in_capture == XPROBE_ACTIVITY_RUNNING);
    if (in_capture == XPROBE_ACTIVITY_RUNNING) {
        return;
    }
    enqueue_graph_record(graph, XPROBE_CUPTI_GPU_GRAPH_END, graph->end, 0);
}

static void read_activity_buffer(CUcontext context, uint32_t stream_id, uint8_t *buffer,
                                 size_t valid_size);

static void CUPTIAPI activity_buffer_completed(CUcontext context, uint32_t stream_id,
                                               uint8_t *buffer, size_t size,
                                               size_t valid_size)
{
    (void)size;
    atomic_fetch_add_explicit(&capture_writers, 1, memory_order_seq_cst);
    read_activity_buffer(context, stream_id, buffer, valid_size);
    atomic_fetch_sub_explicit(&capture_writers, 1, memory_order_seq_cst);
    free(buffer);
    atomic_fetch_add_explicit(&completed_buffers, 1U, memory_order_release);
    atomic_fetch_sub_explicit(&outstanding_buffers, 1, memory_order_release);
}

static void read_activity_buffer(CUcontext context, uint32_t stream_id, uint8_t *buffer,
                                 size_t valid_size)
{
    CUpti_Activity *activity = NULL;
    CUptiResult result;

    for (;;) {
        /* Nothing more is recorded once the capture stopped or filled, and
         * kernel activity that stays enabled between captures is not read.
         * Sequentially consistent with capture_writers; see ARM. */
        if (atomic_load_explicit(&capture_state, memory_order_seq_cst) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE) {
            break;
        }
        result = cuptiActivityGetNextRecord(buffer, valid_size, &activity);
        if (result == CUPTI_ERROR_MAX_LIMIT_REACHED) {
            break;
        }
        if (result == CUPTI_ERROR_INVALID_KIND) {
            /* A forced flush hands over records still being written, which
             * CUPTI reports as invalid. A normal flush should not, but at
             * the start of a kernel burst CUPTI 13.3 sometimes does; the
             * rest of that buffer is unreadable, so it counts as at least
             * one dropped record instead of failing the capture. STOP
             * reports it from the control thread: this callback must not
             * block on the target's stderr. */
            if (atomic_load_explicit(&forced_flush_active, memory_order_acquire) == 0) {
                atomic_fetch_add_explicit(&cupti_dropped_records, 1U,
                                          memory_order_relaxed);
                atomic_fetch_add_explicit(&invalid_activity_buffers, 1U,
                                          memory_order_relaxed);
            }
            break;
        }
        if (result != CUPTI_SUCCESS) {
            remember_cupti_error(result);
            break;
        }
        if (activity->kind == CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL) {
            enqueue_kernel_activity(activity);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_MEMCPY) {
            const CUpti_ActivityMemcpy6 *copy =
                (const CUpti_ActivityMemcpy6 *)activity;
            const struct xprobe_memcpy_activity memcpy_record = {
                .copy_kind = (uint32_t)copy->copyKind,
                .src_kind = (uint32_t)copy->srcKind,
                .dst_kind = (uint32_t)copy->dstKind,
                .bytes = copy->bytes,
                .start = copy->start,
                .end = copy->end,
                .device_id = copy->deviceId,
                .context_id = copy->contextId,
                .stream_id = copy->streamId,
                .correlation_id = copy->correlationId,
                .runtime_correlation_id = copy->runtimeCorrelationId,
            };
            handle_memcpy_activity(&memcpy_record);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_MEMCPY2) {
            /* A peer copy has no runtime correlation ID; deviceId, contextId,
             * and streamId name the stream it runs on. */
            const CUpti_ActivityMemcpyPtoP4 *copy =
                (const CUpti_ActivityMemcpyPtoP4 *)activity;
            const struct xprobe_memcpy_activity memcpy_record = {
                .copy_kind = (uint32_t)copy->copyKind,
                .src_kind = (uint32_t)copy->srcKind,
                .dst_kind = (uint32_t)copy->dstKind,
                .bytes = copy->bytes,
                .start = copy->start,
                .end = copy->end,
                .device_id = copy->deviceId,
                .context_id = copy->contextId,
                .stream_id = copy->streamId,
                .correlation_id = copy->correlationId,
                .runtime_correlation_id = 0U,
            };
            handle_memcpy_activity(&memcpy_record);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_GRAPH_TRACE) {
            enqueue_graph_activity(activity);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_MEMSET) {
            const CUpti_ActivityMemset4 *memset_record =
                (const CUpti_ActivityMemset4 *)activity;
            if (values_match_capture(XPROBE_CUPTI_GPU_MEMSET_START,
                                     XPROBE_CUPTI_GPU_MEMSET_END, 0U, 0U,
                                     NULL) == 0) {
                continue;
            }
            int in_capture =
                activity_in_capture(memset_record->start, memset_record->end);

            if (in_capture == 0) {
                continue;
            }
            if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
                aggregate_activity(
                    XPROBE_CUPTI_GPU_MEMSET_START, memset_record->deviceId, 0U,
                    0U, 0U, NULL, normalize_activity_timestamp(memset_record->start),
                    normalize_activity_timestamp(memset_record->end),
                    memset_record->bytes);
                continue;
            }
            if (in_capture == XPROBE_ACTIVITY_RUNNING) {
                enqueue_memset_record(memset_record, XPROBE_CUPTI_GPU_MEMSET_START,
                                      memset_record->start, 1);
                continue;
            }
            enqueue_memset_record(memset_record, XPROBE_CUPTI_GPU_MEMSET_START,
                                  memset_record->start, 0);
            enqueue_memset_record(memset_record, XPROBE_CUPTI_GPU_MEMSET_END,
                                  memset_record->end, 0);
        } else {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
        }
    }

    if (context != NULL &&
        atomic_load_explicit(&capture_state, memory_order_relaxed) ==
            XPROBE_CUPTI_CAPTURE_ACTIVE) {
        /* Per-context and per-stream queues keep their own dropped counts;
         * the global query at flush does not include them. */
        size_t dropped = 0U;
        result = cuptiActivityGetNumDroppedRecords(context, stream_id, &dropped);
        if (result != CUPTI_SUCCESS) {
            remember_cupti_error(result);
        } else if (dropped != 0U &&
                   atomic_load_explicit(&capture_state, memory_order_relaxed) ==
                       XPROBE_CUPTI_CAPTURE_ACTIVE) {
            atomic_fetch_add_explicit(&cupti_dropped_records, dropped,
                                      memory_order_relaxed);
        }
    }
}

/*
 * Wait after a flush until `progress` grows and then holds for 100 ms, or,
 * when `allow_empty_flush`, until `empty_wait_ns` pass without it growing.
 * CUPTI delivers flushed buffers on its own thread. Once it holds none, 100 ms
 * are enough to tell that nothing more comes.
 */
static int wait_for_activity_buffers(const _Atomic uint64_t *progress,
                                     uint64_t completed_before_flush,
                                     int allow_empty_flush,
                                     uint64_t empty_wait_ns)
{
    struct timespec now;
    struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
    uint64_t deadline_ns;
    uint64_t started_ns;
    uint64_t quiet_since_ns = 0U;
    uint64_t previous_completed = 0U;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        fprintf(stderr, "xprobe CUPTI: clock_gettime failed: %s\n", strerror(errno));
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    started_ns = (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec;
    deadline_ns = started_ns + 5000000000U;

    for (;;) {
        uint64_t completed = atomic_load_explicit(progress, memory_order_acquire);
        uint64_t now_ns;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            fprintf(stderr, "xprobe CUPTI: clock_gettime failed: %s\n",
                    strerror(errno));
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        now_ns = (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec;
        if (completed > completed_before_flush) {
            if (completed != previous_completed) {
                quiet_since_ns = now_ns;
            } else if (now_ns - quiet_since_ns >= 100000000U) {
                return XPROBE_CUPTI_AGENT_READY;
            }
        } else {
            quiet_since_ns = 0U;
        }
        previous_completed = completed;

        if (allow_empty_flush != 0 && completed == completed_before_flush &&
            now_ns - started_ns >=
                (atomic_load_explicit(&outstanding_buffers, memory_order_acquire) <= 0
                     ? 100000000U
                     : empty_wait_ns)) {
            return XPROBE_CUPTI_AGENT_READY;
        }

        if (nanosleep(&pause, NULL) != 0 && errno != EINTR) {
            fprintf(stderr, "xprobe CUPTI: nanosleep failed: %s\n", strerror(errno));
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (now_ns >= deadline_ns) {
            fprintf(stderr,
                    "xprobe CUPTI: timed out waiting for activity buffers "
                    "(%llu/%llu completed)\n",
                    (unsigned long long)atomic_load_explicit(
                        &completed_buffers, memory_order_relaxed),
                    (unsigned long long)atomic_load_explicit(
                        &requested_buffers, memory_order_relaxed));
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
}
