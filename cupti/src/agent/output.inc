/* Socket I/O, the capture output, and activity flushes.
 * Included by cupti_agent.c; not a separate translation unit. */

static int write_all(int descriptor, const void *data, size_t size)
{
    const uint8_t *cursor = data;

    while (size > 0U) {
        ssize_t written = write(descriptor, cursor, size);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        size -= (size_t)written;
    }
    return 0;
}

static int send_all(int descriptor, const void *data, size_t size)
{
    const uint8_t *cursor = data;

    while (size > 0U) {
        ssize_t written = send(descriptor, cursor, size, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        size -= (size_t)written;
    }
    return 0;
}

static int receive_all(int descriptor, void *data, size_t size)
{
    uint8_t *cursor = data;

    while (size > 0U) {
        ssize_t received = recv(descriptor, cursor, size, 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return -1;
        }
        cursor += (size_t)received;
        size -= (size_t)received;
    }
    return 0;
}

static int activity_timestamps_are_host_monotonic(
    const struct xprobe_cupti_record *checked, uint64_t available)
{
    uint64_t capture_end_timestamp_ns;

    if (monotonic_timestamp_ns(&capture_end_timestamp_ns) !=
        XPROBE_CUPTI_AGENT_READY) {
        return 0;
    }
    unsigned correlation_checks = 0U;
    /* Launch calls to compare kernel starts with, gathered once so the check
     * stays linear in the reply. */
    struct {
        uint32_t correlation_id;
        uint64_t timestamp_ns;
    } launches[XPROBE_CUPTI_LAUNCH_SAMPLES];
    unsigned launch_count = 0U;
    int activity = atomic_load_explicit(&activity_clock, memory_order_relaxed);
    /* A start may predate ARM, so only an end or a start after its launch
     * call bounds the clock from both sides. */
    int bounded = activity == XPROBE_CLOCK_ALIGNED;

    if (activity == XPROBE_CLOCK_UNALIGNED) {
        goto unaligned;
    }
    for (uint64_t index = 0U;
         index < available && launch_count < XPROBE_CUPTI_LAUNCH_SAMPLES; ++index) {
        if (checked[index].kind == XPROBE_CUPTI_CUDA_API_ENTRY) {
            launches[launch_count].correlation_id = checked[index].correlation_id;
            launches[launch_count].timestamp_ns = checked[index].timestamp_ns;
            ++launch_count;
        }
    }
    for (uint64_t index = 0U; index < available; ++index) {
        const struct xprobe_cupti_record *record = &checked[index];
        uint64_t timestamp_ns = record->timestamp_ns;
        int is_start = record->kind == XPROBE_CUPTI_GPU_KERNEL_START ||
                       record->kind == XPROBE_CUPTI_GPU_MEMCPY_START ||
                       record->kind == XPROBE_CUPTI_GPU_MEMSET_START;
        int is_end = record->kind == XPROBE_CUPTI_GPU_KERNEL_END ||
                     record->kind == XPROBE_CUPTI_GPU_MEMCPY_END ||
                     record->kind == XPROBE_CUPTI_GPU_MEMSET_END;

        /* Activity running at STOP has no end, and its start was checked
         * when it was recorded; it says nothing about the clock. */
        if ((is_start == 0 && is_end == 0) || record->callback_domain != 0U) {
            continue;
        }
        /* An activity running at ARM keeps its earlier start, so a start is
         * bounded only by the capture's end; an end by both. */
        if ((is_end != 0 && timestamp_ns < capture_start_timestamp_ns &&
             capture_start_timestamp_ns - timestamp_ns >
                 XPROBE_CUPTI_CLOCK_MARGIN_NS) ||
            (timestamp_ns > capture_end_timestamp_ns &&
             timestamp_ns - capture_end_timestamp_ns >
                 XPROBE_CUPTI_CLOCK_MARGIN_NS)) {
            goto unaligned;
        }
        if (is_end != 0) {
            bounded = 1;
        }
        if (record->kind == XPROBE_CUPTI_GPU_KERNEL_START &&
            timestamp_ns >= capture_start_timestamp_ns &&
            correlation_checks < XPROBE_CUPTI_CORRELATION_CHECKS) {
            /* A kernel cannot start before the API call that launched it. */
            for (unsigned api = 0U; api < launch_count; ++api) {
                if (launches[api].correlation_id == record->correlation_id) {
                    if (timestamp_ns < launches[api].timestamp_ns &&
                        launches[api].timestamp_ns - timestamp_ns >
                            XPROBE_CUPTI_CORRELATION_CLOCK_MARGIN_NS) {
                        goto unaligned;
                    }
                    ++correlation_checks;
                    bounded = 1;
                    break;
                }
            }
        }
    }
    return bounded;

unaligned:
    /* Once any reply is unaligned, every later one is too, so one capture
     * never mixes clock labels. */
    atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNALIGNED,
                          memory_order_relaxed);
    if (atomic_exchange_explicit(&clock_alignment_warning_emitted, 1,
                                 memory_order_relaxed) == 0) {
        fprintf(stderr,
                "xprobe CUPTI: activity timestamps are not aligned to "
                "CLOCK_MONOTONIC\n");
    }
    return 0;
}

static uint64_t aggregate_observed_records(void)
{
    uint64_t observed = 0U;
    uint64_t dropped;

    for (uint64_t index = 0U; index < record_capacity; ++index) {
        const struct xprobe_cupti_aggregate_slot *slot = &aggregate_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);
        uint64_t count;

        if (state < 2U) {
            continue;
        }
        count = atomic_load_explicit(&slot->count, memory_order_relaxed);
        if (UINT64_MAX - observed < count) {
            remember_output_error();
            return UINT64_MAX;
        }
        observed += count;
    }
    dropped =
        atomic_load_explicit(&agent_dropped_records, memory_order_relaxed);
    if (UINT64_MAX - observed < dropped) {
        remember_output_error();
        return UINT64_MAX;
    }
    observed += dropped;
    return observed;
}

static void initialize_output_header(struct xprobe_cupti_output_header *header,
                                     uint64_t available, uint64_t record_offset,
                                     const struct xprobe_cupti_record *checked,
                                     uint64_t checked_count)
{
    uint64_t observed =
        capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE
            ? aggregate_observed_records()
            : atomic_load_explicit(&record_count, memory_order_relaxed);

    memset(header, 0, sizeof(*header));
    memcpy(header->magic, XPROBE_CUPTI_OUTPUT_MAGIC, sizeof(header->magic));
    header->abi_version = XPROBE_CUPTI_AGENT_ABI_VERSION;
    header->header_size = sizeof(*header);
    header->record_size = sizeof(records[0]);
    header->feature_flags = XPROBE_CUPTI_FEATURE_TRANSFER_RECORDS;
    if (atomic_load_explicit(&nvtx_injection_active, memory_order_acquire) != 0) {
        header->feature_flags |=
            XPROBE_CUPTI_FEATURE_NVTX_RECORDS | XPROBE_CUPTI_FEATURE_NVTX_TABLE;
        if (atomic_load_explicit(&nvtx_attached_online, memory_order_acquire) != 0) {
            header->feature_flags |= XPROBE_CUPTI_FEATURE_NVTX_ATTACHED;
        }
    }
    if (atomic_load_explicit(&capture_peer_memcpy, memory_order_relaxed) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_PEER_MEMCPY;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_RING_RECORDS;
    }
    if (device_count != 0U) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_DEVICE_TABLE;
    }
    header->feature_flags |= XPROBE_CUPTI_FEATURE_MEMORY_KINDS;
    header->feature_flags |= XPROBE_CUPTI_FEATURE_CLOCK_TABLE;
    header->feature_flags |= XPROBE_CUPTI_FEATURE_KERNEL_RESOURCES;
    if ((enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) != 0U &&
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) != 0U) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_KERNEL_ACTIVITY_ON;
    }
    if (atomic_load_explicit(&graph_trace_startup, memory_order_relaxed) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_GRAPH_TRACE;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_AGGREGATE_RECORDS;
    } else if (activity_timestamps_are_host_monotonic(checked, checked_count) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS;
    }
    header->capture_state =
        (uint32_t)atomic_load_explicit(&capture_state, memory_order_acquire);
    header->stop_reason =
        (uint32_t)atomic_load_explicit(&stop_reason, memory_order_relaxed);
    header->record_count = available - record_offset;
    header->record_capacity = record_capacity;
    header->observed_records = observed;
    header->agent_dropped_records =
        atomic_load_explicit(&agent_dropped_records, memory_order_relaxed);
    header->cupti_dropped_records =
        atomic_load_explicit(&cupti_dropped_records, memory_order_relaxed);
    header->unknown_records =
        atomic_load_explicit(&unknown_records, memory_order_relaxed);
    header->record_offset = record_offset;
}

static int write_aggregate_records(int descriptor,
                                   int (*write_function)(int, const void *, size_t))
{
    for (uint64_t index = 0U; index < record_capacity; ++index) {
        const struct xprobe_cupti_aggregate_slot *slot = &aggregate_slots[index];
        struct xprobe_cupti_aggregate_record output;
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state < 2U) {
            continue;
        }
        memset(&output, 0, sizeof(output));
        output.count = atomic_load_explicit(&slot->count, memory_order_relaxed);
        output.total_duration_ns =
            atomic_load_explicit(&slot->total_duration_ns, memory_order_relaxed);
        output.min_duration_ns =
            atomic_load_explicit(&slot->min_duration_ns, memory_order_relaxed);
        output.max_duration_ns =
            atomic_load_explicit(&slot->max_duration_ns, memory_order_relaxed);
        output.total_bytes =
            atomic_load_explicit(&slot->total_bytes, memory_order_relaxed);
        output.kind = slot->kind;
        output.device_id = slot->device_id;
        output.memcpy_kind = slot->memcpy_kind;
        output.src_memory_kind = slot->src_memory_kind;
        output.dst_memory_kind = slot->dst_memory_kind;
        memcpy(output.name, slot->name, sizeof(output.name));
        if (write_function(descriptor, &output, sizeof(output)) != 0) {
            return -1;
        }
    }
    return 0;
}

/* Copy the contiguous ring records from `requested` that are still intact
 * into ring_snapshot, setting `*first` to the index of the first and
 * returning how many. A record overwritten by a newer one, or dropped by a
 * writer that could not claim its slot, is a gap: one at the start moves
 * `*first` past it, and one later ends this copy so the next snapshot
 * reports it. A record still being written ends the copy. */
static uint64_t copy_ring_records(uint64_t requested, uint64_t *first)
{
    uint64_t end = atomic_load_explicit(&record_count, memory_order_seq_cst);
    uint64_t oldest = end > record_capacity ? end - record_capacity : 0U;
    uint64_t count = 0U;

    *first = requested > oldest ? requested : oldest;
    for (uint64_t index = *first; index < end; ++index) {
        uint64_t slot = index % record_capacity;
        uint64_t expected = index + 1U;
        uint64_t seen;

        /* Own the slot while copying it; a writer that finds it owned drops
         * its record and counts the loss instead of rewriting it. */
        if (atomic_compare_exchange_strong_explicit(
                &record_sequence[slot], &expected, XPROBE_RING_READING | (index + 1U),
                memory_order_acq_rel, memory_order_acquire)) {
            ring_snapshot[count] = records[slot];
            ++count;
            atomic_store_explicit(&record_sequence[slot], index + 1U,
                                  memory_order_release);
            continue;
        }
        seen = expected & XPROBE_RING_INDEX;
        if (seen == index + 1U) {
            /* Still being written. */
            break;
        }
        if (seen < index + 1U) {
            /* Not yet claimed, or given up. With no writer pending, its
             * writer is done: read the slot again before calling it a gap. */
            if (atomic_load_explicit(&ring_writers, memory_order_seq_cst) != 0U) {
                break;
            }
            expected = index + 1U;
            if (atomic_compare_exchange_strong_explicit(
                    &record_sequence[slot], &expected,
                    XPROBE_RING_READING | (index + 1U), memory_order_acq_rel,
                    memory_order_acquire)) {
                ring_snapshot[count] = records[slot];
                ++count;
                atomic_store_explicit(&record_sequence[slot], index + 1U,
                                      memory_order_release);
                continue;
            }
        }
        if (count != 0U) {
            break;
        }
        *first = index + 1U;
    }
    return count;
}

static int write_device_table(int descriptor,
                              int (*write_function)(int, const void *, size_t))
{
    struct xprobe_cupti_device_table table = {
        .device_count = device_count,
        .entry_size = (uint32_t)sizeof(device_entries[0]),
    };

    if (device_count == 0U) {
        return 0;
    }
    if (write_function(descriptor, &table, sizeof(table)) != 0) {
        return -1;
    }
    return write_function(descriptor, device_entries,
                          device_count * sizeof(device_entries[0]));
}

/* Follows the header's flags: NVTX routing can start between building the
 * header and writing the tables. */
static int write_nvtx_table(int descriptor,
                            int (*write_function)(int, const void *, size_t),
                            uint32_t feature_flags)
{
    uint32_t count;
    struct xprobe_cupti_nvtx_table table;

    if ((feature_flags & XPROBE_CUPTI_FEATURE_NVTX_TABLE) == 0U) {
        return 0;
    }
    count = atomic_load_explicit(&nvtx_domain_count, memory_order_acquire);
    table.domain_count = count;
    table.entry_size = (uint32_t)sizeof(nvtx_domains[0]);
    table.unnamed_ranges = atomic_load_explicit(&nvtx_unnamed_ranges, memory_order_relaxed);
    table.unknown_domain_ranges =
        atomic_load_explicit(&nvtx_unknown_domain_ranges, memory_order_relaxed);
    if (write_function(descriptor, &table, sizeof(table)) != 0) {
        return -1;
    }
    for (uint32_t index = 0U; index < count; ++index) {
        if (write_function(descriptor, &nvtx_domains[index],
                           sizeof(nvtx_domains[index])) != 0) {
            return -1;
        }
    }
    return 0;
}

/* Follows the header's flags, like the NVTX table. */
static int write_clock_table(int descriptor,
                             int (*write_function)(int, const void *, size_t),
                             uint32_t feature_flags)
{
    struct xprobe_cupti_clock_table table;

    if ((feature_flags & XPROBE_CUPTI_FEATURE_CLOCK_TABLE) == 0U) {
        return 0;
    }
    table.records_before_arm =
        atomic_load_explicit(&records_before_arm, memory_order_relaxed);
    table.records_after_stop =
        atomic_load_explicit(&records_after_stop, memory_order_relaxed);
    return write_function(descriptor, &table, sizeof(table));
}

static int write_capture(int descriptor, int is_socket, uint64_t record_offset)
{
    struct xprobe_cupti_output_header header;
    int (*write_function)(int, const void *, size_t) =
        is_socket != 0 ? send_all : write_all;
    uint64_t available;
    int result;


    if (capture_mode == XPROBE_CUPTI_CAPTURE_EXACT) {
        /* Callbacks advance the commit count a bounded step at a time; the
         * reader finishes the job before taking its snapshot. */
        advance_committed_records(UINT64_MAX);
    }
    /* A ring's offsets are logical indices of every record taken. */
    available = capture_mode == XPROBE_CUPTI_CAPTURE_RING
                    ? atomic_load_explicit(&record_count, memory_order_seq_cst)
                    : atomic_load_explicit(&committed_record_count, memory_order_acquire);

    if ((capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
         record_offset != 0U) ||
        record_offset > available) {
        fprintf(stderr,
                "xprobe CUPTI: requested record offset %llu exceeds committed "
                "record count %llu\n",
                (unsigned long long)record_offset,
                (unsigned long long)available);
        return -1;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        uint64_t first = 0U;
        uint64_t count = copy_ring_records(record_offset, &first);

        initialize_output_header(&header, first + count, first, ring_snapshot, count);
        result = write_function(descriptor, &header, sizeof(header));
        if (result == 0) {
            result = write_device_table(descriptor, write_function);
        }
        if (result == 0) {
            result = write_nvtx_table(descriptor, write_function, header.feature_flags);
        }
        if (result == 0) {
            result = write_clock_table(descriptor, write_function, header.feature_flags);
        }
        if (result == 0) {
            result = write_function(descriptor, ring_snapshot,
                                    count * sizeof(records[0]));
        }
        return result;
    }
    initialize_output_header(&header, available, record_offset, records, available);
    result = write_function(descriptor, &header, sizeof(header));
    if (result == 0) {
        result = write_device_table(descriptor, write_function);
    }
    if (result == 0) {
        result = write_nvtx_table(descriptor, write_function, header.feature_flags);
    }
    if (result == 0) {
        result = write_clock_table(descriptor, write_function, header.feature_flags);
    }
    if (result == 0 && capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        result = write_aggregate_records(descriptor, write_function);
    } else if (result == 0) {
        result = write_function(descriptor, records + record_offset,
                                (available - record_offset) * sizeof(records[0]));
    }
    return result;
}

static int write_output(void)
{
    int descriptor;
    int result;

    descriptor = open(output_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        fprintf(stderr, "xprobe CUPTI: failed to open %s: %s\n", output_path,
                strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    /* Outside CUDA initialization and every lock: the driver is ready. */
    read_device_table();
    result = write_capture(descriptor, 0, 0U);
    if (close(descriptor) != 0 && result == 0) {
        result = -1;
    }
    if (result != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to write %s: %s\n", output_path,
                strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    atomic_store_explicit(&output_written, 1, memory_order_relaxed);
    return XPROBE_CUPTI_AGENT_READY;
}

/*
 * Deliver completed activity buffers. A forced flush also hands over buffers
 * holding activity that is still running, whose timestamps CUPTI never fills
 * in afterwards, so it is used only to end a capture, after a normal flush
 * has delivered everything already complete.
 */
static int flush_activity_pass(int forced, int allow_empty_flush)
{
    CUptiResult result;
    int status;
    /* While stopping, buffers of activity after STOP keep arriving when
     * kernel activity stays enabled; only the activity kept counts. */
    const _Atomic uint64_t *progress =
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) != 0U
            ? &kept_while_stopping
            : &completed_buffers;
    uint64_t completed_before_flush = atomic_load_explicit(progress, memory_order_acquire);

    if (forced != 0) {
        if (flush_forced_with_graph_tracing_off(&result, 1) == 0) {
            fprintf(stderr, "xprobe CUPTI: graph tracing stayed on for a graph being "
                            "instantiated; activity still running at STOP is not "
                            "recorded\n");
            return XPROBE_CUPTI_AGENT_READY;
        }
    } else {
        result = cuptiActivityFlushAll(0U);
    }
    if (result != CUPTI_SUCCESS) {
        atomic_store_explicit(&forced_flush_active, 0, memory_order_release);
        report_cupti_error("cuptiActivityFlushAll", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    /* The final pass decides what the capture contains, so give slow buffer
     * delivery time before concluding there is no activity. */
    status = wait_for_activity_buffers(progress, completed_before_flush,
                                       allow_empty_flush,
                                       forced != 0 ? 1000000000U : 100000000U);
    atomic_store_explicit(&forced_flush_active, 0, memory_order_release);
    return status;
}

/*
 * Ask CUPTI to hand over completed buffers and reply without waiting for
 * them: CUPTI delivers them on its own thread, and the next snapshot or
 * STOP's final flush reads them. Waiting for quiet here never ends under
 * sustained GPU work.
 */
static int deliver_completed_buffers(void)
{
    CUptiResult result;

    if (graph_trace_capture != 0 && runtime_cupti_version < 130000U) {
        fprintf(stderr, "xprobe CUPTI: CUDA Graph captures on CUDA 12 deliver "
                        "records only at STOP; snapshots are not supported\n");
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_release);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_GRAPH_SNAPSHOT_UNSUPPORTED,
                              memory_order_relaxed);
        return xprobe_cupti_agent_status();
    }
    result = cuptiActivityFlushAll(0U);

    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityFlushAll", result);
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR,
                              memory_order_relaxed);
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_relaxed);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CUPTI_ERROR,
                              memory_order_relaxed);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (capture_uses_activity() != 0) {
        check_activity_clock_offset();
    }
    return xprobe_cupti_agent_status();
}

static int flush_activity_buffers(int final_flush, int allow_empty_flush)
{
    CUptiResult result;
    size_t dropped = 0U;
    uint64_t completed_before =
        atomic_load_explicit(&completed_buffers, memory_order_acquire);
    int status = flush_activity_pass(0, 1);

    /* A forced flush hands back buffers whose records are still being
     * written. With kernel activity still enabled (CUPTI before 13.0.1) the
     * target's GPU faulted under a graph replay loop, and with graph tracing
     * on the heap was corrupted, so it is skipped then and activity running
     * at STOP is not recorded. A default flush never returns the buffer a
     * busy target is writing. */
    if (status == XPROBE_CUPTI_AGENT_READY && final_flush != 0 &&
        (enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) == 0U) {
        /* A caller that requires a delivered buffer is satisfied by either
         * pass; the forced pass may legitimately find nothing left. */
        int delivered = atomic_load_explicit(&completed_buffers,
                                             memory_order_acquire) !=
                        completed_before;
        status = flush_activity_pass(1, allow_empty_flush != 0 || delivered);
    }
    if (status != XPROBE_CUPTI_AGENT_READY) {
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR,
                              memory_order_relaxed);
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_relaxed);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CUPTI_ERROR,
                              memory_order_relaxed);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    result = cuptiActivityGetNumDroppedRecords(NULL, 0U, &dropped);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityGetNumDroppedRecords", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    atomic_fetch_add_explicit(&cupti_dropped_records, dropped,
                              memory_order_relaxed);
    return xprobe_cupti_agent_status();
}
