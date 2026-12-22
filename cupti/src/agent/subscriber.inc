/* Graph-launch tracking, the CUPTI subscriber, callback enables, and the device table.
 * Included by cupti_agent.c; not a separate translation unit. */

/*
 * CUPTI before 13.0 Update 1 can deadlock in
 * cuptiActivityDisable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL) while another
 * thread launches work (NVIDIA bug 5350647; XLA skips the same call). There
 * kernel activity stays enabled until the process exits, and the Agent
 * drops its records outside a capture.
 */
static int kernel_activity_can_be_disabled(void)
{
    return runtime_cupti_version >= 130001U;
}

static void start_graph_launch_tracking(void)
{
    static const CUpti_CallbackId launches[] = {
        CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch,
        CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch_ptsz,
    };

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        return;
    }
    for (size_t index = 0U; index < sizeof(launches) / sizeof(launches[0]); ++index) {
        CUptiResult result =
            cuptiEnableCallback(1U, subscriber, CUPTI_CB_DOMAIN_DRIVER_API, launches[index]);
        if (result != CUPTI_SUCCESS) {
            /* Without tracking, STOP leaves kernel activity on. */
            report_cupti_error("cuptiEnableCallback(cuGraphLaunch)", result);
            (void)pthread_mutex_unlock(&subscriber_mutex);
            return;
        }
    }
    (void)pthread_mutex_unlock(&subscriber_mutex);
    if (monotonic_timestamp_ns(&graph_launch_tracking_since_ns) != XPROBE_CUPTI_AGENT_READY) {
        return;
    }
    atomic_store(&graph_launches_in_flight, 0);
    if (atomic_fetch_add(&graph_launch_epoch, 1U) + 1U == 0U) {
        atomic_store(&graph_launch_epoch, 1U);
    }
    atomic_store_explicit(&graph_launch_tracking, 1, memory_order_release);
}

/*
 * Before CUPTI 13.0.1, disable kernel activity only while no thread is
 * inside cuGraphLaunch. Returns whether it is safe to disable now; with the
 * gate closed, the caller disables it and STOP reopens the gate.
 */
static int disable_kernel_activity_between_graph_launches(void)
{
    uint64_t now_ns = 0U;
    uint64_t deadline_ns;
    int disabled = 0;

    if ((enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) == 0U ||
        kernel_activity_can_be_disabled() != 0) {
        return 0;
    }
    if (atomic_load_explicit(&graph_launch_tracking, memory_order_acquire) == 0 ||
        monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
        fprintf(stderr, "xprobe CUPTI: kernel activity stays on: graph launches "
                        "were not tracked\n");
        return 0;
    }
    /* A launch that entered before tracking began is not counted; any such
     * launch has returned 10 ms later. */
    while (now_ns < graph_launch_tracking_since_ns + 10000000U) {
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        (void)nanosleep(&pause, NULL);
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
            return 0;
        }
    }
    deadline_ns = now_ns + 1000000000U;
    atomic_store(&graph_launch_gate, 1);
    while (atomic_load(&graph_launches_in_flight) != 0) {
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
            now_ns > deadline_ns) {
            atomic_store(&graph_launch_gate, 0);
            fprintf(stderr,
                    "xprobe CUPTI: kernel activity stays on: %d graph launches "
                    "still inside the driver after 1 s\n",
                    atomic_load(&graph_launches_in_flight));
            return 0;
        }
        sched_yield();
    }
    {
        CUptiResult result = cuptiActivityDisable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL);
        if (result == CUPTI_SUCCESS) {
            enabled_activity_mask &= ~(uint32_t)XPROBE_CUPTI_ACTIVITY_KERNEL;
            disabled = 1;
        } else {
            report_cupti_error("cuptiActivityDisable(CONCURRENT_KERNEL)", result);
        }
    }
    atomic_store(&graph_launch_gate, 0);
    return disabled;
}

/* End this capture's use of graph tracing. An instantiate call in progress
 * may still hold it on; the final forced flush waits for it, since a forced
 * flush with tracing on corrupts memory. */
static int stop_graph_trace_capture(void)
{
    CUptiResult result;

    if (graph_trace_capture == 0) {
        return XPROBE_CUPTI_AGENT_READY;
    }
    if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    result = graph_trace_use_locked(-1);
    graph_trace_capture = 0;
    atomic_store_explicit(&small_activity_buffers, 0, memory_order_relaxed);
    (void)pthread_mutex_unlock(&graph_trace_mutex);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityDisable(GRAPH_TRACE)", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/* Force a flush with graph tracing off, holding graph_trace_mutex so no
 * instantiate call turns it on meanwhile: a forced flush with graph tracing
 * on corrupts memory. Waits up to 1 s for instantiate calls in progress;
 * returns 0 without flushing if they keep tracing on. */
static int flush_forced_with_graph_tracing_off(CUptiResult *result, int mark_forced)
{
    uint64_t now_ns = 0U;
    uint64_t deadline_ns;

    /* Marked only once the forced flush runs: buffers delivered while
     * waiting are ordinary ones. The caller clears the mark. */
    if (atomic_load_explicit(&graph_trace_startup, memory_order_acquire) == 0) {
        atomic_store_explicit(&forced_flush_active, mark_forced, memory_order_release);
        *result = cuptiActivityFlushAll(CUPTI_ACTIVITY_FLAG_FLUSH_FORCED);
        return 1;
    }
    if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
        return 0;
    }
    deadline_ns = now_ns + 1000000000U;
    for (;;) {
        if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
            return 0;
        }
        if (graph_trace_users == 0 && graph_trace_stuck_on == 0) {
            atomic_store_explicit(&forced_flush_active, mark_forced, memory_order_release);
            *result = cuptiActivityFlushAll(CUPTI_ACTIVITY_FLAG_FLUSH_FORCED);
            (void)pthread_mutex_unlock(&graph_trace_mutex);
            return 1;
        }
        (void)pthread_mutex_unlock(&graph_trace_mutex);
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
            now_ns > deadline_ns) {
            return 0;
        }
        sched_yield();
    }
}

static int disable_activities(int allow_kernel)
{
    CUptiResult result;
    int status = stop_graph_trace_capture();
    static const struct {
        uint32_t bit;
        CUpti_ActivityKind kind;
    } activities[] = {
        {XPROBE_CUPTI_ACTIVITY_MEMSET, CUPTI_ACTIVITY_KIND_MEMSET},
        {XPROBE_CUPTI_ACTIVITY_MEMCPY, CUPTI_ACTIVITY_KIND_MEMCPY},
        {XPROBE_CUPTI_ACTIVITY_MEMCPY_PEER, CUPTI_ACTIVITY_KIND_MEMCPY2},
        {XPROBE_CUPTI_ACTIVITY_KERNEL, CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL},
    };

    for (size_t index = 0U; index < sizeof(activities) / sizeof(activities[0]);
         ++index) {
        if ((enabled_activity_mask & activities[index].bit) == 0U ||
            (activities[index].bit == XPROBE_CUPTI_ACTIVITY_KERNEL &&
             allow_kernel == 0 && kernel_activity_can_be_disabled() == 0)) {
            continue;
        }
        result = cuptiActivityDisable(activities[index].kind);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityDisable", result);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        } else {
            enabled_activity_mask &= ~activities[index].bit;
        }
    }
    return status;
}

/* Caller holds subscriber_mutex. */
static int enable_graph_instantiate_hook_locked(void)
{
    static const CUpti_CallbackId instantiate[] = {
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiate,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiate_v2,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithFlags,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithParams,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithParams_ptsz,
    };

    int status = XPROBE_CUPTI_AGENT_READY;

    for (size_t index = 0U; status == XPROBE_CUPTI_AGENT_READY &&
                            index < sizeof(instantiate) / sizeof(instantiate[0]);
         ++index) {
        CUptiResult result = cuptiEnableCallback(1U, subscriber, CUPTI_CB_DOMAIN_DRIVER_API,
                                                 instantiate[index]);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback(cuGraphInstantiate)", result);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    return status;
}

/* Turn off every callback of a domain except those the process lifetime
 * hooks need: graph instantiation, and NVTX string and domain registration.
 * Turning the whole domain off and the hooks on again would leave a gap. */
static int disable_callbacks_but_hooks(CUpti_CallbackDomain domain, uint32_t callback_count,
                                       int (*keep)(CUpti_CallbackId))
{
    for (uint32_t callback_id = 1U; callback_id < callback_count; ++callback_id) {
        CUptiResult result;

        if (keep(callback_id) != 0) {
            continue;
        }
        result = cuptiEnableCallback(0U, subscriber, domain, callback_id);
        if (result == CUPTI_ERROR_INVALID_PARAMETER) {
            continue;
        }
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback(disable)", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    return XPROBE_CUPTI_AGENT_READY;
}

static int shutdown_agent(void)
{
    CUptiResult result;
    int status = disable_activities(0);

#if CUPTI_API_VERSION >= 130000
    restore_activity_clock();
#endif
    atomic_store_explicit(&graph_launch_tracking, 0, memory_order_relaxed);
    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (subscriber_active != 0) {
        /* NVTX routing and the graph instantiate hook need the subscriber for
         * the process lifetime: turn its callbacks off instead. */
        if (atomic_load_explicit(&nvtx_routing_pinned, memory_order_acquire) != 0 ||
            atomic_load_explicit(&graph_trace_startup, memory_order_acquire) != 0) {
            static const CUpti_CallbackDomain domains[] = {
                CUPTI_CB_DOMAIN_DRIVER_API,
                CUPTI_CB_DOMAIN_RUNTIME_API,
                CUPTI_CB_DOMAIN_NVTX,
            };

            for (size_t index = 0U;
                 index < sizeof(domains) / sizeof(domains[0]); ++index) {
                /* The instantiate and NVTX registration hooks must never
                 * go quiet: a graph instantiated meanwhile would be
                 * untraced, a string registered meanwhile unnamed. */
                if (domains[index] == CUPTI_CB_DOMAIN_DRIVER_API &&
                    atomic_load_explicit(&graph_trace_startup, memory_order_acquire) != 0) {
                    if (disable_callbacks_but_hooks(CUPTI_CB_DOMAIN_DRIVER_API,
                                                    CUPTI_DRIVER_TRACE_CBID_SIZE,
                                                    is_graph_instantiate) !=
                        XPROBE_CUPTI_AGENT_READY) {
                        status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
                    }
                    continue;
                }
                if (domains[index] == CUPTI_CB_DOMAIN_NVTX) {
                    if (disable_callbacks_but_hooks(CUPTI_CB_DOMAIN_NVTX, CUPTI_CBID_NVTX_SIZE,
                                                    is_nvtx_registration) !=
                        XPROBE_CUPTI_AGENT_READY) {
                        status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
                    }
                    continue;
                }
                result = cuptiEnableDomain(0U, subscriber, domains[index]);
                if (result != CUPTI_SUCCESS) {
                    report_cupti_error("cuptiEnableDomain(disable)", result);
                    status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
                }
            }
        } else {
            result = cuptiUnsubscribe(subscriber);
            if (result != CUPTI_SUCCESS) {
                /* Keep the subscriber marked active so a retry still
                 * unsubscribes it. */
                report_cupti_error("cuptiUnsubscribe", result);
                status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
            } else {
                subscriber_active = 0;
            }
        }
    }
    if (pthread_mutex_unlock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

/* Caller holds subscriber_mutex. */
static int subscribe_locked(void)
{
    CUptiResult result;
    int status = XPROBE_CUPTI_AGENT_READY;

    if (subscriber_active == 0) {
        result = cuptiSubscribe(&subscriber, api_callback, NULL);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiSubscribe", result);
            if (result == CUPTI_ERROR_MULTIPLE_SUBSCRIBERS_NOT_SUPPORTED ||
                result == CUPTI_ERROR_MAX_LIMIT_REACHED) {
                atomic_store_explicit(&stop_reason,
                                      XPROBE_CUPTI_STOP_SUBSCRIBER_CONFLICT,
                                      memory_order_relaxed);
            }
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        } else {
            subscriber_active = 1;
        }
    }
    return status;
}

static int ensure_subscriber(void)
{
    int status;

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    status = subscribe_locked();
    if (pthread_mutex_unlock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

static int capture_needs_record_kind(uint32_t first_kind, uint32_t second_kind)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        uint32_t kind = capture_filters[index].record_kind;

        if (kind == first_kind || kind == second_kind) {
            return 1;
        }
    }
    return 0;
}

static int capture_needs_api_domain(uint32_t domain)
{
    if (capture_needs_record_kind(XPROBE_CUPTI_CUDA_API_ENTRY,
                                  XPROBE_CUPTI_CUDA_API_EXIT) == 0) {
        return 0;
    }
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &capture_filters[index];

        if ((filter->record_kind == XPROBE_CUPTI_CUDA_API_ENTRY ||
             filter->record_kind == XPROBE_CUPTI_CUDA_API_EXIT) &&
            (filter->api_domain == 0U || filter->api_domain == domain)) {
            return 1;
        }
    }
    return 0;
}

static int capture_needs_nvtx_records(void)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 0;
    }
    return capture_needs_record_kind(XPROBE_CUPTI_NVTX_RANGE_START,
                                     XPROBE_CUPTI_NVTX_RANGE_END);
}

static int enable_activity(uint32_t bit, CUpti_ActivityKind kind)
{
    CUptiResult result;

    /* Enable even when kernel activity stayed on from an earlier capture:
     * another profiler may have turned it off since. */
    result = cuptiActivityEnable(kind);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityEnable", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    enabled_activity_mask |= bit;
    return XPROBE_CUPTI_AGENT_READY;
}

static int api_filter_matches_callback(CUpti_CallbackDomain domain,
                                       const char *callback_name)
{
    char semantic_name[XPROBE_CUPTI_NAME_LENGTH];
    size_t length;

    copy_name(semantic_name, callback_name);
    length = bounded_name_length(semantic_name);
    if (length < XPROBE_CUPTI_NAME_LENGTH) {
        for (size_t index = length; index > 2U; --index) {
            size_t suffix = index - 2U;

            if (semantic_name[suffix] != '_' ||
                semantic_name[suffix + 1U] != 'v') {
                continue;
            }
            size_t digit = suffix + 2U;
            while (digit < length && semantic_name[digit] >= '0' &&
                   semantic_name[digit] <= '9') {
                ++digit;
            }
            if (digit == length && digit > suffix + 2U) {
                semantic_name[suffix] = '\0';
            }
            break;
        }
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &capture_filters[index];

        if ((filter->record_kind == XPROBE_CUPTI_CUDA_API_ENTRY ||
             filter->record_kind == XPROBE_CUPTI_CUDA_API_EXIT) &&
            (filter->api_domain == 0U ||
             filter->api_domain == (uint32_t)domain) &&
            name_matches(filter, semantic_name) != 0) {
            return 1;
        }
    }
    return 0;
}

static int enable_filtered_callbacks(CUpti_CallbackDomain domain,
                                     uint32_t callback_count)
{
    uint32_t enabled = 0U;

    for (uint32_t callback_id = 1U; callback_id < callback_count; ++callback_id) {
        const char *callback_name = NULL;
        CUptiResult result =
            cuptiGetCallbackName(domain, callback_id, &callback_name);

        if (result == CUPTI_ERROR_INVALID_PARAMETER) {
            continue;
        }
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiGetCallbackName", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        if (api_filter_matches_callback(domain, callback_name) == 0) {
            continue;
        }
        result = cuptiEnableCallback(1U, subscriber, domain, callback_id);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        ++enabled;
    }
    if (enabled == 0U) {
        fprintf(stderr,
                "xprobe CUPTI: no callback ID matched the requested API filter\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}

static int enable_api_callbacks_locked(CUpti_CallbackDomain domain,
                                       uint32_t callback_count)
{
    CUptiResult result;

    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        result = cuptiEnableDomain(1U, subscriber, domain);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableDomain", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        return XPROBE_CUPTI_AGENT_READY;
    }
    return enable_filtered_callbacks(domain, callback_count);
}

/* CUPTI needs one subscriber's configuration calls serialized: NVTX routing
 * may configure it from an application thread at the same time. */
static int enable_api_callbacks(CUpti_CallbackDomain domain, uint32_t callback_count)
{
    int status;

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    status = enable_api_callbacks_locked(domain, callback_count);
    (void)pthread_mutex_unlock(&subscriber_mutex);
    return status;
}

/* Read every CUDA ordinal's UUID from the driver the target loaded, once
 * the driver can report them: a capture armed during cuInit retries at its
 * first write. No device table is sent while the driver cannot. */
static _Atomic int device_warning_emitted;

static _Atomic int device_limits_warning_emitted;

static void device_warning(const char *message)
{
    if (atomic_exchange_explicit(&device_warning_emitted, 1, memory_order_relaxed) == 0) {
        fprintf(stderr, "xprobe CUPTI: %s; device UUIDs are unavailable\n", message);
    }
}

/* The limits a theoretical occupancy needs. Returns 0, leaving the entry's
 * limits unset, when any attribute is unavailable, and says which once. */
static int read_device_limits(CUresult (*get_attribute)(int *, CUdevice_attribute, CUdevice),
                              CUdevice device, struct xprobe_cupti_device_entry *entry)
{
#define XPROBE_LIMIT(attribute, field) {attribute, #attribute, &entry->field}
    const struct {
        CUdevice_attribute attribute;
        const char *name;
        uint32_t *value;
    } limits[] = {
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, compute_capability_major),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, compute_capability_minor),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT, multiprocessor_count),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_WARP_SIZE, warp_size),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR,
                     max_threads_per_multiprocessor),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MAX_BLOCKS_PER_MULTIPROCESSOR,
                     max_blocks_per_multiprocessor),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_MULTIPROCESSOR,
                     max_registers_per_multiprocessor),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_BLOCK, max_registers_per_block),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_MULTIPROCESSOR,
                     max_shared_memory_per_multiprocessor),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK_OPTIN,
                     max_shared_memory_per_block_optin),
        XPROBE_LIMIT(CU_DEVICE_ATTRIBUTE_RESERVED_SHARED_MEMORY_PER_BLOCK,
                     reserved_shared_memory_per_block),
    };
#undef XPROBE_LIMIT

    for (size_t index = 0U; index < sizeof(limits) / sizeof(limits[0]); ++index) {
        int value = 0;
        CUresult result = get_attribute(&value, limits[index].attribute, device);

        if (result != CUDA_SUCCESS || value < 0) {
            if (atomic_exchange_explicit(&device_limits_warning_emitted, 1,
                                         memory_order_relaxed) == 0) {
                fprintf(stderr,
                        "xprobe CUPTI: cuDeviceGetAttribute(%s) on device %d returned "
                        "%d (value %d); its occupancy limits are unavailable\n",
                        limits[index].name, (int)entry->ordinal, (int)result, value);
            }
            return 0;
        }
        *limits[index].value = (uint32_t)value;
    }
    return 1;
}

static void read_device_table(void)
{
    if (device_count != 0U) {
        return;
    }
    typedef CUresult (*count_function)(int *);
    typedef CUresult (*get_function)(CUdevice *, int);
    typedef CUresult (*uuid_function)(CUuuid *, CUdevice);
    typedef CUresult (*attribute_function)(int *, CUdevice_attribute, CUdevice);
    void *driver = dlopen("libcuda.so.1", RTLD_NOW | RTLD_NOLOAD);
    count_function get_count;
    get_function get_device;
    uuid_function get_uuid;
    uuid_function get_gpu_uuid;
    attribute_function get_attribute;
    int count = 0;

    if (driver == NULL) {
        device_warning("libcuda.so.1 is not loaded");
        return;
    }
    /* POSIX defines dlsym results as convertible to function pointers;
     * copying the bytes keeps ISO C from objecting. */
#define XPROBE_DRIVER_SYMBOL(target, name)                                     \
    do {                                                                       \
        void *symbol = dlsym(driver, name);                                    \
        memcpy(&(target), &symbol, sizeof(target));                            \
    } while (0)
    XPROBE_DRIVER_SYMBOL(get_count, "cuDeviceGetCount");
    XPROBE_DRIVER_SYMBOL(get_device, "cuDeviceGet");
    XPROBE_DRIVER_SYMBOL(get_uuid, "cuDeviceGetUuid_v2");
    XPROBE_DRIVER_SYMBOL(get_gpu_uuid, "cuDeviceGetUuid");
    XPROBE_DRIVER_SYMBOL(get_attribute, "cuDeviceGetAttribute");
    if (get_uuid == NULL) {
        get_uuid = get_gpu_uuid;
    }
#undef XPROBE_DRIVER_SYMBOL
    agent_driver_call = 1;
    if (get_count == NULL || get_device == NULL || get_uuid == NULL ||
        get_count(&count) != CUDA_SUCCESS || count < 0) {
        agent_driver_call = 0;
        device_warning("the CUDA driver did not report its devices");
        (void)dlclose(driver);
        return;
    }
    for (int ordinal = 0;
         ordinal < count && ordinal < (int)XPROBE_CUPTI_MAX_DEVICES; ++ordinal) {
        CUdevice device;
        CUuuid uuid;
        CUuuid gpu_uuid;
        struct xprobe_cupti_device_entry *entry = &device_entries[device_count];

        if (get_device(&device, ordinal) != CUDA_SUCCESS ||
            get_uuid(&uuid, device) != CUDA_SUCCESS) {
            device_warning("the CUDA driver did not report a device UUID");
            device_count = 0U;
            break;
        }
        memset(entry, 0, sizeof(*entry));
        entry->ordinal = (uint32_t)ordinal;
        memcpy(entry->uuid, uuid.bytes, sizeof(entry->uuid));
        /* Under MIG the two UUIDs differ: the instance's and its GPU's. */
        if (get_gpu_uuid != NULL && get_gpu_uuid != get_uuid &&
            get_gpu_uuid(&gpu_uuid, device) == CUDA_SUCCESS &&
            memcmp(gpu_uuid.bytes, uuid.bytes, sizeof(uuid.bytes)) != 0) {
            entry->flags = XPROBE_CUPTI_DEVICE_MIG;
            memcpy(entry->gpu_uuid, gpu_uuid.bytes, sizeof(entry->gpu_uuid));
        }
        if (get_attribute != NULL && read_device_limits(get_attribute, device, entry) != 0) {
            entry->flags |= XPROBE_CUPTI_DEVICE_LIMITS;
        }
        ++device_count;
    }
    agent_driver_call = 0;
    /* The driver stays loaded by the target; this only drops our reference. */
    (void)dlclose(driver);
}

static int start_graph_trace_capture(void)
{
    CUptiResult result;

    atomic_store_explicit(&small_activity_buffers, 1, memory_order_relaxed);
    /* Hand back the buffers CUPTI already holds, which may be large, so
     * graph records go to small ones. Forcing is safe only with graph tracing
     * and kernel activity off. */
    if ((enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) == 0U &&
        flush_forced_with_graph_tracing_off(&result, 0) != 0) {
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityFlushAll", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    result = graph_trace_use_locked(1);
    if (result == CUPTI_SUCCESS) {
        graph_trace_capture = 1;
    }
    (void)pthread_mutex_unlock(&graph_trace_mutex);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityEnable(GRAPH_TRACE)", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}
