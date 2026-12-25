/* Socket and file I/O, and the records a reply carries.
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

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
         * its record instead of rewriting it, and the reader finds the gap. */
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
