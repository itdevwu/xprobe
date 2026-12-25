/* NVTX range pairing and the NVTX callback.
 * Included by cupti_agent.c; not a separate translation unit. */

#define XPROBE_NVTX_RANGE_THREAD 1U
#define XPROBE_NVTX_RANGE_PROCESS 2U
#define XPROBE_NVTX_SLOT_WRITING 1U
#define XPROBE_NVTX_SLOT_TOMBSTONE 2U

static uint64_t nvtx_range_hash(uint32_t range_kind, uint64_t range_id)
{
    uint64_t hash = 1469598103934665603ULL;
    uint64_t values[] = {(uint64_t)range_kind, range_id};

    for (size_t index = 0U; index < sizeof(values); ++index) {
        hash ^= ((const unsigned char *)values)[index];
        hash *= 1099511628211ULL;
    }
    if (hash <= XPROBE_NVTX_SLOT_TOMBSTONE) {
        hash += XPROBE_NVTX_SLOT_TOMBSTONE + 1U;
    }
    return hash;
}

static int nvtx_range_key_matches(const struct xprobe_nvtx_range_slot *slot,
                                  uint32_t range_kind, uint64_t range_id)
{
    return slot->range_kind == range_kind && slot->range_id == range_id;
}

static void nvtx_range_capacity_reached(void)
{
    atomic_fetch_add_explicit(&agent_dropped_records, 1U, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_LIMIT_REACHED,
                          memory_order_release);
}

static int remember_nvtx_range(uint32_t range_kind, uint64_t range_id,
                               uint32_t start_tid, const char *name,
                               uint32_t name_complete, uint32_t domain_id)
{
    uint64_t hash = nvtx_range_hash(range_kind, range_id);
    uint64_t first = hash % nvtx_range_capacity;
    uint64_t candidate = UINT64_MAX;

    for (uint64_t probe = 0U; probe < nvtx_range_capacity; ++probe) {
        uint64_t index = (first + probe) % nvtx_range_capacity;
        struct xprobe_nvtx_range_slot *slot = &nvtx_range_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state == hash &&
            nvtx_range_key_matches(slot, range_kind, range_id) != 0) {
            atomic_fetch_add_explicit(&agent_dropped_records, 1U,
                                      memory_order_relaxed);
            return 0;
        }
        if (state == XPROBE_NVTX_SLOT_TOMBSTONE && candidate == UINT64_MAX) {
            candidate = index;
            continue;
        }
        if (state == 0U) {
            if (candidate == UINT64_MAX) {
                candidate = index;
            }
            break;
        }
    }
    if (candidate != UINT64_MAX) {
        struct xprobe_nvtx_range_slot *slot = &nvtx_range_slots[candidate];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if ((state == 0U || state == XPROBE_NVTX_SLOT_TOMBSTONE) &&
            atomic_compare_exchange_strong_explicit(
                &slot->state, &state, XPROBE_NVTX_SLOT_WRITING,
                memory_order_acq_rel, memory_order_acquire)) {
            slot->range_id = range_id;
            slot->range_kind = range_kind;
            slot->start_tid = start_tid;
            slot->name_complete = copy_nvtx_name(slot->name, name) & name_complete;
            slot->domain_id = domain_id;
            atomic_store_explicit(&slot->state, hash, memory_order_release);
            return 1;
        }
        atomic_fetch_add_explicit(&agent_dropped_records, 1U,
                                  memory_order_relaxed);
        return 0;
    }
    nvtx_range_capacity_reached();
    return 0;
}

static int take_nvtx_range(uint32_t range_kind, uint64_t range_id,
                           struct xprobe_cupti_record *record)
{
    uint64_t hash = nvtx_range_hash(range_kind, range_id);
    uint64_t first;
    uint64_t timestamp_ns;

    /* A pop CUPTI delivered during an NVTX capture can arrive in the next
     * one, which may hold no ranges. */
    if (nvtx_range_capacity == 0U) {
        return 0;
    }
    first = hash % nvtx_range_capacity;
    for (uint64_t probe = 0U; probe < nvtx_range_capacity; ++probe) {
        uint64_t index = (first + probe) % nvtx_range_capacity;
        struct xprobe_nvtx_range_slot *slot = &nvtx_range_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state == 0U) {
            return 0;
        }
        if (state != hash ||
            nvtx_range_key_matches(slot, range_kind, range_id) == 0) {
            continue;
        }
        if (!atomic_compare_exchange_strong_explicit(
                &slot->state, &state, XPROBE_NVTX_SLOT_WRITING,
                memory_order_acq_rel, memory_order_acquire)) {
            continue;
        }
        if (monotonic_timestamp_ns(&timestamp_ns) !=
            XPROBE_CUPTI_AGENT_READY) {
            atomic_store_explicit(&slot->state, XPROBE_NVTX_SLOT_TOMBSTONE,
                                  memory_order_release);
            return 0;
        }
        initialize_record(record, XPROBE_CUPTI_NVTX_RANGE_END, timestamp_ns);
        record->grid_x = (uint32_t)range_id;
        record->grid_y = (uint32_t)(range_id >> 32U);
        record->grid_z = range_kind;
        record->block_x = slot->start_tid;
        record->block_y = slot->name_complete;
        record->block_z = slot->domain_id;
        memcpy(record->name, slot->name, sizeof(record->name));
        atomic_store_explicit(&slot->state, XPROBE_NVTX_SLOT_TOMBSTONE,
                              memory_order_release);
        return 1;
    }
    return 0;
}

static void enqueue_nvtx_range_start(uint32_t range_kind, uint64_t range_id,
                                     const char *name, uint32_t name_complete,
                                     uint32_t domain_id, uint64_t timestamp_ns)
{
    struct xprobe_cupti_record record;
    uint32_t start_tid = current_tid();

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE ||
        remember_nvtx_range(range_kind, range_id, start_tid, name, name_complete,
                            domain_id) == 0) {
        return;
    }
    initialize_record(&record, XPROBE_CUPTI_NVTX_RANGE_START, timestamp_ns);
    record.grid_x = (uint32_t)range_id;
    record.grid_y = (uint32_t)(range_id >> 32U);
    record.grid_z = range_kind;
    record.block_x = start_tid;
    record.block_y = copy_nvtx_name(record.name, name) & name_complete;
    record.block_z = domain_id;
    enqueue_record(&record);
}

static void enqueue_nvtx_range_end(uint32_t range_kind, uint64_t range_id)
{
    struct xprobe_cupti_record record;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE ||
        take_nvtx_range(range_kind, range_id, &record) == 0) {
        return;
    }
    enqueue_record(&record);
}

static void enqueue_api_record(const CUpti_CallbackData *data,
                               CUpti_CallbackDomain domain,
                               CUpti_CallbackId callback_id, uint32_t kind,
                               uint64_t timestamp_ns)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, timestamp_ns);
    record.context_id = data->contextUid;
    record.correlation_id = data->correlationId;
    record.runtime_correlation_id = data->correlationId;
    record.callback_domain = (uint32_t)domain;
    record.callback_id = callback_id;
    copy_name(record.name, data->functionName);
    enqueue_record(&record);
}

/* The name and domain of a range NVTX starts. Returns 1 with a name, 0 when
 * the name cannot be read (a wide string, or a registered string registered
 * before the Agent saw it), and -1 for malformed parameters. */
static int nvtx_range_message(CUpti_CallbackId callback_id, const CUpti_NvtxData *data,
                              const char **message, uint32_t *name_complete,
                              nvtxDomainHandle_t *domain)
{
    const nvtxEventAttributes_t *attributes;
    const struct xprobe_nvtx_string *registered;

    *name_complete = 1U;
    *domain = NULL;
    switch (callback_id) {
    case CUPTI_CBID_NVTX_nvtxRangeStartA:
        *message =
            ((const nvtxRangeStartA_params *)data->functionParams)->message;
        return *message == NULL ? -1 : 1;
    case CUPTI_CBID_NVTX_nvtxRangePushA:
        *message =
            ((const nvtxRangePushA_params *)data->functionParams)->message;
        return *message == NULL ? -1 : 1;
    case CUPTI_CBID_NVTX_nvtxRangeStartEx:
        attributes =
            ((const nvtxRangeStartEx_params *)data->functionParams)->eventAttrib;
        break;
    case CUPTI_CBID_NVTX_nvtxRangePushEx:
        attributes =
            ((const nvtxRangePushEx_params *)data->functionParams)->eventAttrib;
        break;
    case CUPTI_CBID_NVTX_nvtxDomainRangeStartEx:
        *domain = ((const nvtxDomainRangeStartEx_params *)data->functionParams)->domain;
        attributes =
            ((const nvtxDomainRangeStartEx_params *)data->functionParams)->core.eventAttrib;
        break;
    case CUPTI_CBID_NVTX_nvtxDomainRangePushEx:
        *domain = ((const nvtxDomainRangePushEx_params *)data->functionParams)->domain;
        attributes =
            ((const nvtxDomainRangePushEx_params *)data->functionParams)->core.eventAttrib;
        break;
    default:
        return -1;
    }
    if (attributes == NULL ||
        attributes->size <
            offsetof(nvtxEventAttributes_t, message) +
                sizeof(attributes->message)) {
        return -1;
    }
    if (attributes->messageType == NVTX_MESSAGE_TYPE_ASCII) {
        *message = attributes->message.ascii;
        return *message == NULL ? -1 : 1;
    }
    if (attributes->messageType == NVTX_MESSAGE_TYPE_REGISTERED &&
        attributes->message.registered != NULL &&
        (registered = find_nvtx_string((uintptr_t)attributes->message.registered)) !=
            NULL) {
        *message = registered->name;
        *name_complete = registered->name_complete;
        return 1;
    }
    return 0;
}

/* A thread range: its thread, then its domain handle's key and push level,
 * since each domain handle keeps its own push stack. Levels above 0xFFFF are
 * refused before this. */
static uint64_t nvtx_thread_range_id(uint32_t tid, uint32_t handle_key, int level)
{
    return ((uint64_t)tid << 32U) | ((uint64_t)handle_key << 16U) | (uint64_t)level;
}

static void nvtx_callback(CUpti_CallbackId callback_id,
                          const CUpti_NvtxData *data)
{
    const char *name = NULL;
    nvtxDomainHandle_t domain = NULL;
    uint32_t name_complete;
    uint32_t domain_id;
    uint32_t handle_key;
    uint64_t range_id;
    uint64_t timestamp_ns;
    int message_status;
    int level;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (data == NULL) {
        atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
        return;
    }
    switch (callback_id) {
    case CUPTI_CBID_NVTX_nvtxRangeStartA:
    case CUPTI_CBID_NVTX_nvtxRangeStartEx:
    case CUPTI_CBID_NVTX_nvtxDomainRangeStartEx:
    case CUPTI_CBID_NVTX_nvtxRangePushA:
    case CUPTI_CBID_NVTX_nvtxRangePushEx:
    case CUPTI_CBID_NVTX_nvtxDomainRangePushEx: {
        int process = callback_id == CUPTI_CBID_NVTX_nvtxRangeStartA ||
                      callback_id == CUPTI_CBID_NVTX_nvtxRangeStartEx ||
                      callback_id == CUPTI_CBID_NVTX_nvtxDomainRangeStartEx;

        if (data->functionParams == NULL || data->functionReturnValue == NULL) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        message_status =
            nvtx_range_message(callback_id, data, &name, &name_complete, &domain);
        if (message_status == 0) {
            atomic_fetch_add_explicit(&nvtx_unnamed_ranges, 1U, memory_order_relaxed);
            return;
        }
        if (message_status < 0) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        if (values_match_capture(XPROBE_CUPTI_NVTX_RANGE_START,
                                 XPROBE_CUPTI_NVTX_RANGE_END, 0U, 0U,
                                 name) == 0 ||
            monotonic_timestamp_ns(&timestamp_ns) != XPROBE_CUPTI_AGENT_READY) {
            return;
        }
        if (nvtx_domain_lookup(domain, &domain_id, &handle_key) == 0) {
            atomic_fetch_add_explicit(&nvtx_unknown_domain_ranges, 1U,
                                      memory_order_relaxed);
            return;
        }
        if (process != 0) {
            range_id = *(const nvtxRangeId_t *)data->functionReturnValue;
            if (range_id == 0U) {
                atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
                return;
            }
            enqueue_nvtx_range_start(XPROBE_NVTX_RANGE_PROCESS, range_id, name,
                                     name_complete, domain_id, timestamp_ns);
            return;
        }
        level = *(const int *)data->functionReturnValue;
        if (level < 0 || level > 0xFFFF) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        enqueue_nvtx_range_start(XPROBE_NVTX_RANGE_THREAD,
                                 nvtx_thread_range_id(current_tid(), handle_key, level),
                                 name, name_complete, domain_id, timestamp_ns);
        return;
    }
    case CUPTI_CBID_NVTX_nvtxRangeEnd:
    case CUPTI_CBID_NVTX_nvtxDomainRangeEnd:
        if (data->functionParams == NULL) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        range_id = callback_id == CUPTI_CBID_NVTX_nvtxRangeEnd
                       ? ((const nvtxRangeEnd_params *)data->functionParams)->id
                       : ((const nvtxDomainRangeEnd_params *)data->functionParams)->core.id;
        enqueue_nvtx_range_end(XPROBE_NVTX_RANGE_PROCESS, range_id);
        return;
    case CUPTI_CBID_NVTX_nvtxRangePop:
    case CUPTI_CBID_NVTX_nvtxDomainRangePop:
        if (data->functionReturnValue == NULL ||
            (callback_id == CUPTI_CBID_NVTX_nvtxDomainRangePop &&
             data->functionParams == NULL)) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        level = *(const int *)data->functionReturnValue;
        if (level < 0) {
            /* CUPTI tracks push levels only while NVTX callbacks are on, so
             * popping a range pushed before ARM has no level: it ended a
             * range the capture never saw start, like an orphan end. */
            return;
        }
        if (callback_id == CUPTI_CBID_NVTX_nvtxDomainRangePop) {
            domain = ((const nvtxDomainRangePop_params *)data->functionParams)->domain;
        }
        /* The start of a range in an unrecorded domain, or above level
         * 0xFFFF, was not recorded either. */
        if (level > 0xFFFF ||
            nvtx_domain_lookup(domain, &domain_id, &handle_key) == 0) {
            return;
        }
        enqueue_nvtx_range_end(XPROBE_NVTX_RANGE_THREAD,
                               nvtx_thread_range_id(current_tid(), handle_key, level));
        return;
    default:
        atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
    }
}
