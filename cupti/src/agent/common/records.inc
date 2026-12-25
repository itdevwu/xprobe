/* Endpoint filters, the record ring, and aggregate slots.
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

static size_t bounded_name_length(const char *name)
{
    size_t length = 0U;

    if (name == NULL) {
        return 0U;
    }
    while (length < XPROBE_CUPTI_NAME_LENGTH && name[length] != '\0') {
        ++length;
    }
    return length;
}

static int name_matches(const struct xprobe_cupti_filter *filter,
                        const char *record_name)
{
    size_t filter_length;
    size_t record_length;

    if (filter->name_match == XPROBE_CUPTI_NAME_ANY) {
        return 1;
    }
    if (record_name == NULL) {
        record_name = "";
    }
    filter_length = bounded_name_length(filter->name);
    record_length = bounded_name_length(record_name);
    if (filter_length == XPROBE_CUPTI_NAME_LENGTH) {
        return 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_EXACT) {
        return record_length < XPROBE_CUPTI_NAME_LENGTH &&
               filter_length == record_length &&
               memcmp(filter->name, record_name, filter_length) == 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_PREFIX) {
        return filter_length <= record_length &&
               memcmp(filter->name, record_name, filter_length) == 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_SUFFIX) {
        return record_length < XPROBE_CUPTI_NAME_LENGTH &&
               filter_length <= record_length &&
               memcmp(filter->name, record_name + record_length - filter_length,
                      filter_length) == 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_CONTAINS) {
        if (filter_length == 0U) {
            return 1;
        }
        for (size_t offset = 0U; offset + filter_length <= record_length;
             ++offset) {
            if (memcmp(filter->name, record_name + offset, filter_length) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static uint32_t semantic_memcpy_kind(uint32_t cupti_kind)
{
    switch (cupti_kind) {
    case 1U:
    case 3U:
        return 1U;
    case 2U:
    case 4U:
        return 2U;
    case 5U:
    case 6U:
    case 7U:
    case 8U:
        return 3U;
    case 9U:
        return 4U;
    case 10U:
        return 5U;
    default:
        return 0U;
    }
}

static int filter_matches_values(const struct xprobe_cupti_filter *filter,
                                 uint32_t record_kind, uint32_t api_domain,
                                 uint32_t memcpy_kind, const char *name)
{
    if (filter->record_kind == 0U || filter->record_kind != record_kind) {
        return 0;
    }
    if (filter->api_domain != 0U && filter->api_domain != api_domain) {
        return 0;
    }
    if (filter->memcpy_kind != 0U && filter->memcpy_kind != memcpy_kind) {
        return 0;
    }
    return name_matches(filter, name);
}

static int record_matches_filter(const struct xprobe_cupti_record *record,
                                 const struct xprobe_cupti_filter *filter)
{
    return filter_matches_values(filter, record->kind, record->callback_domain,
                                 semantic_memcpy_kind(record->grid_z),
                                 record->name);
}

static int values_match_capture(uint32_t first_kind, uint32_t second_kind,
                                uint32_t api_domain, uint32_t memcpy_kind,
                                const char *name)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &capture_filters[index];

        if (filter_matches_values(filter, first_kind, api_domain, memcpy_kind,
                                  name) != 0 ||
            (second_kind != 0U &&
             filter_matches_values(filter, second_kind, api_domain, memcpy_kind,
                                   name) != 0)) {
            return 1;
        }
    }
    return 0;
}

static int capture_filter_matches(const struct xprobe_cupti_record *record)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        if (record_matches_filter(record, &capture_filters[index]) != 0) {
            return 1;
        }
    }
    return 0;
}

/* Ring slot sequence words: the record's logical index plus one, with these
 * flags while a writer or the snapshot reader owns the slot body. */
#define XPROBE_RING_WRITING (UINT64_C(1) << 63)
#define XPROBE_RING_READING (UINT64_C(1) << 62)
#define XPROBE_RING_INDEX (~(XPROBE_RING_WRITING | XPROBE_RING_READING))
/* Committed records one callback advances over; the reader finishes. */
#define XPROBE_COMMIT_STEPS 64U
/* Claim attempts before a contended ring record is given up. */
#define XPROBE_CLAIM_ATTEMPTS 8U

static void advance_committed_records(uint64_t steps);

/* Claim a ring slot for record `index` in a bounded number of attempts.
 * The slot must hold an older record and be idle; otherwise the record is
 * given up, so no writer or reader ever shares a slot body with another.
 * The reader reports a given-up record as a gap in the logical offsets. */
static int claim_ring_slot(uint64_t slot, uint64_t index)
{
    _Atomic uint64_t *sequence = &record_sequence[slot];
    uint64_t expected = atomic_load_explicit(sequence, memory_order_acquire);

    for (unsigned attempt = 0U; attempt < XPROBE_CLAIM_ATTEMPTS; ++attempt) {
        if ((expected & (XPROBE_RING_WRITING | XPROBE_RING_READING)) != 0U ||
            (expected & XPROBE_RING_INDEX) >= index + 1U) {
            return 0;
        }
        if (atomic_compare_exchange_weak_explicit(
                sequence, &expected, XPROBE_RING_WRITING | (index + 1U),
                memory_order_acq_rel, memory_order_acquire)) {
            return 1;
        }
    }
    return 0;
}

static void enqueue_record(const struct xprobe_cupti_record *record)
{
    uint64_t index;
    uint64_t slot;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (capture_filter_matches(record) == 0) {
        return;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        atomic_fetch_add_explicit(&ring_writers, 1U, memory_order_seq_cst);
        index = atomic_fetch_add_explicit(&record_count, 1U, memory_order_seq_cst);
        slot = index % record_capacity;
        if (claim_ring_slot(slot, index) != 0) {
            records[slot] = *record;
            atomic_store_explicit(&record_sequence[slot], index + 1U,
                                  memory_order_release);
        }
        atomic_fetch_sub_explicit(&ring_writers, 1U, memory_order_seq_cst);
        return;
    }
    index = atomic_fetch_add_explicit(&record_count, 1U, memory_order_relaxed);
    if (index >= record_capacity) {
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT,
                              memory_order_relaxed);
        atomic_store_explicit(&capture_state,
                              XPROBE_CUPTI_CAPTURE_LIMIT_REACHED,
                              memory_order_release);
        return;
    } else {
        slot = index;
    }
    records[slot] = *record;
    atomic_store_explicit(&record_sequence[slot], index + 1U, memory_order_release);
    advance_committed_records(XPROBE_COMMIT_STEPS);
}

/* Advance the exact-mode committed count over at most `steps` records
 * written in order. Ring mode reads slot states directly instead. */
static void advance_committed_records(uint64_t steps)
{
    uint64_t committed =
        atomic_load_explicit(&committed_record_count, memory_order_acquire);

    for (uint64_t step = 0U; step < steps && committed < record_capacity; ++step) {
        uint64_t sequence =
            atomic_load_explicit(&record_sequence[committed], memory_order_acquire);

        if (sequence <= committed) {
            return;
        }
        if (atomic_compare_exchange_weak_explicit(
                &committed_record_count, &committed, committed + 1U,
                memory_order_release, memory_order_acquire)) {
            ++committed;
        }
    }
}

static uint64_t aggregate_hash(uint32_t kind, uint32_t device_id,
                               uint32_t memcpy_kind, const char *name)
{
    uint64_t hash = 1469598103934665603ULL;
    const unsigned char *bytes = (const unsigned char *)name;
    uint32_t values[] = {kind, device_id, memcpy_kind};

    for (size_t index = 0U; index < sizeof(values); ++index) {
        hash ^= ((const unsigned char *)values)[index];
        hash *= 1099511628211ULL;
    }
    if (bytes != NULL) {
        for (size_t index = 0U;
             index + 1U < XPROBE_CUPTI_NAME_LENGTH && bytes[index] != '\0';
             ++index) {
            hash ^= bytes[index];
            hash *= 1099511628211ULL;
        }
    }
    if (hash < 2U) {
        hash += 2U;
    }
    return hash;
}

static int aggregate_key_matches(
    const struct xprobe_cupti_aggregate_slot *slot, uint32_t kind,
    uint32_t device_id, uint32_t memcpy_kind, uint32_t src_memory_kind,
    uint32_t dst_memory_kind, const char *name)
{
    const char *key_name = name == NULL ? "" : name;

    return slot->kind == kind && slot->device_id == device_id &&
           slot->memcpy_kind == memcpy_kind &&
           slot->src_memory_kind == src_memory_kind &&
           slot->dst_memory_kind == dst_memory_kind &&
           strncmp(slot->name, key_name, XPROBE_CUPTI_NAME_LENGTH - 1U) == 0;
}

static int atomic_add_checked(_Atomic uint64_t *value, uint64_t addend)
{
    uint64_t previous =
        atomic_fetch_add_explicit(value, addend, memory_order_relaxed);

    if (UINT64_MAX - previous < addend) {
        remember_output_error();
        return 0;
    }
    return 1;
}

static void atomic_min(_Atomic uint64_t *value, uint64_t candidate)
{
    uint64_t current = atomic_load_explicit(value, memory_order_relaxed);

    while (candidate < current &&
           !atomic_compare_exchange_weak_explicit(
               value, &current, candidate, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static void atomic_max(_Atomic uint64_t *value, uint64_t candidate)
{
    uint64_t current = atomic_load_explicit(value, memory_order_relaxed);

    while (candidate > current &&
           !atomic_compare_exchange_weak_explicit(
               value, &current, candidate, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static void update_aggregate_slot(struct xprobe_cupti_aggregate_slot *slot,
                                  uint64_t duration_ns, uint64_t bytes)
{
    if (atomic_add_checked(&slot->total_duration_ns, duration_ns) == 0 ||
        (bytes != 0U && atomic_add_checked(&slot->total_bytes, bytes) == 0) ||
        atomic_add_checked(&slot->count, 1U) == 0) {
        return;
    }
    atomic_min(&slot->min_duration_ns, duration_ns);
    atomic_max(&slot->max_duration_ns, duration_ns);
}

static void aggregate_activity(uint32_t kind, uint32_t device_id,
                               uint32_t memcpy_kind, uint32_t src_memory_kind,
                               uint32_t dst_memory_kind, const char *name,
                               uint64_t start_ns, uint64_t end_ns, uint64_t bytes)
{
    uint64_t hash;
    uint64_t first;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (start_ns == 0U || end_ns < start_ns) {
        remember_output_error();
        return;
    }
    hash = aggregate_hash(kind, device_id,
                          memcpy_kind | (src_memory_kind << 8U) |
                              (dst_memory_kind << 16U),
                          name);
    first = hash % record_capacity;
    for (uint64_t probe = 0U; probe < record_capacity; ++probe) {
        uint64_t index = (first + probe) % record_capacity;
        struct xprobe_cupti_aggregate_slot *slot = &aggregate_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state == hash &&
            aggregate_key_matches(slot, kind, device_id, memcpy_kind,
                                  src_memory_kind, dst_memory_kind, name) != 0) {
            update_aggregate_slot(slot, end_ns - start_ns, bytes);
            return;
        }
        if (state == 0U) {
            uint64_t expected = 0U;
            if (!atomic_compare_exchange_strong_explicit(
                    &slot->state, &expected, 1U, memory_order_acq_rel,
                    memory_order_acquire)) {
                continue;
            }
            slot->kind = kind;
            slot->device_id = device_id;
            slot->memcpy_kind = memcpy_kind;
            slot->src_memory_kind = src_memory_kind;
            slot->dst_memory_kind = dst_memory_kind;
            copy_name(slot->name, name);
            atomic_store_explicit(&slot->count, 0U, memory_order_relaxed);
            atomic_store_explicit(&slot->total_duration_ns, 0U,
                                  memory_order_relaxed);
            atomic_store_explicit(&slot->min_duration_ns, UINT64_MAX,
                                  memory_order_relaxed);
            atomic_store_explicit(&slot->max_duration_ns, 0U,
                                  memory_order_relaxed);
            atomic_store_explicit(&slot->total_bytes, 0U, memory_order_relaxed);
            atomic_store_explicit(&slot->state, hash, memory_order_release);
            atomic_fetch_add_explicit(&committed_record_count, 1U,
                                      memory_order_relaxed);
            update_aggregate_slot(slot, end_ns - start_ns, bytes);
            return;
        }
    }
    atomic_fetch_add_explicit(&agent_dropped_records, 1U, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_LIMIT_REACHED,
                          memory_order_release);
}

static void initialize_record(struct xprobe_cupti_record *record, uint32_t kind,
                              uint64_t timestamp_ns)
{
    memset(record, 0, sizeof(*record));
    record->timestamp_ns = timestamp_ns;
    record->kind = kind;
    record->pid = (uint32_t)getpid();
    record->tid = current_tid();
    record->device_id = XPROBE_CUPTI_VALUE_UNKNOWN;
    record->context_id = XPROBE_CUPTI_VALUE_UNKNOWN;
    record->stream_id = XPROBE_CUPTI_VALUE_UNKNOWN;
}
