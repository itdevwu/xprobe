/* The Agent as a rocprofiler-sdk tool: its contexts and configuration.
 * Included by rocm_agent.c; not a separate translation unit. */

/* The SDK takes services only while it initializes a tool, so every context is
 * made then, and captures only start and stop them. */
static rocprofiler_context_id_t code_object_context;
static rocprofiler_context_id_t hip_api_context;
static rocprofiler_context_id_t kernel_context;
static rocprofiler_context_id_t copy_context;
static rocprofiler_context_id_t stream_context;
static rocprofiler_context_id_t launch_context;
static rocprofiler_buffer_id_t activity_buffers[2];
static uint64_t buffer_drops[2];
#define XPROBE_ACTIVITY_BUFFER_SIZE (4U * 1024U * 1024U)

#define SDK_CALL(name, ...)                                                         \
    do {                                                                            \
        rocprofiler_status_t status_ = sdk.name(__VA_ARGS__);                       \
        if (status_ != ROCPROFILER_STATUS_SUCCESS) {                                \
            report_sdk_error(#name, status_);                                       \
            return -1;                                                              \
        }                                                                           \
    } while (0)

static int make_activity_context(rocprofiler_context_id_t *context,
                                 rocprofiler_buffer_id_t *buffer, uint64_t *drops,
                                 rocprofiler_buffer_tracing_kind_t kind)
{
    SDK_CALL(rocprofiler_create_context, context);
    SDK_CALL(rocprofiler_create_buffer, *context, XPROBE_ACTIVITY_BUFFER_SIZE,
             XPROBE_ACTIVITY_BUFFER_SIZE / 4U * 3U, ROCPROFILER_BUFFER_POLICY_LOSSLESS,
             activity_callback, drops, buffer);
    SDK_CALL(rocprofiler_configure_buffer_tracing_service, *context, kind, NULL, 0U, *buffer);
    return 0;
}

/* Track what submits each kernel and copy; see submissions.inc. */
static int track_submissions(void)
{
    const rocprofiler_external_correlation_id_request_kind_t kernel =
        ROCPROFILER_EXTERNAL_CORRELATION_REQUEST_KERNEL_DISPATCH;
    const rocprofiler_external_correlation_id_request_kind_t copy =
        ROCPROFILER_EXTERNAL_CORRELATION_REQUEST_MEMORY_COPY;
    rocprofiler_tracing_operation_t launches[64];
    size_t launch_count = 0U;

    SDK_CALL(rocprofiler_create_context, &stream_context);
    SDK_CALL(rocprofiler_configure_callback_tracing_service, stream_context,
             ROCPROFILER_CALLBACK_TRACING_HIP_STREAM, NULL, 0U, stream_callback, NULL);
    for (size_t operation = 0U; operation < XPROBE_HIP_API_CAPACITY && launch_count < 64U;
         ++operation) {
        if (hip_launch_kinds[operation] != XPROBE_LAUNCH_NONE) {
            launches[launch_count++] = (rocprofiler_tracing_operation_t)operation;
        }
    }
    SDK_CALL(rocprofiler_create_context, &launch_context);
    /* No operations would mean all of them. */
    if (launch_count != 0U) {
        SDK_CALL(rocprofiler_configure_callback_tracing_service, launch_context,
                 ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API, launches, launch_count,
                 launch_callback, NULL);
    }
    SDK_CALL(rocprofiler_configure_external_correlation_id_request_service, kernel_context,
             &kernel, 1U, submission_callback, NULL);
    SDK_CALL(rocprofiler_configure_external_correlation_id_request_service, copy_context, &copy,
             1U, submission_callback, NULL);
    return 0;
}

static int make_contexts(void)
{
    SDK_CALL(rocprofiler_create_context, &code_object_context);
    SDK_CALL(rocprofiler_configure_callback_tracing_service, code_object_context,
             ROCPROFILER_CALLBACK_TRACING_CODE_OBJECT, NULL, 0U, code_object_callback, NULL);
    SDK_CALL(rocprofiler_create_context, &hip_api_context);
    SDK_CALL(rocprofiler_configure_callback_tracing_service, hip_api_context,
             ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API, NULL, 0U, hip_api_callback, NULL);
    if (make_activity_context(&kernel_context, &activity_buffers[0], &buffer_drops[0],
                              ROCPROFILER_BUFFER_TRACING_KERNEL_DISPATCH) != 0 ||
        make_activity_context(&copy_context, &activity_buffers[1], &buffer_drops[1],
                              ROCPROFILER_BUFFER_TRACING_MEMORY_COPY) != 0) {
        return -1;
    }
    SDK_CALL(rocprofiler_iterate_callback_tracing_kind_operations,
             ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API, add_hip_api_name, NULL);
    submissions_tracked = track_submissions() == 0;
    streams_tracked =
        submissions_tracked != 0 && sdk_version >= XPROBE_SDK_KNOWS_EARLY_STREAMS;
    SDK_CALL(rocprofiler_query_available_agents, ROCPROFILER_AGENT_INFO_VERSION_0,
             add_gpus, offsetof(rocprofiler_agent_v0_t, uuid), NULL);
    SDK_CALL(rocprofiler_start_context, code_object_context);
    return 0;
}

static int tool_initialize(rocprofiler_client_finalize_t finalize, void *data)
{
    int status = make_contexts();

    (void)finalize;
    (void)data;
    atomic_store_explicit(&sdk_state, status == 0 ? XPROBE_SDK_READY : XPROBE_SDK_FAILED,
                          memory_order_release);
    return status;
}

/* The process that started the Agent; a forked child has no control thread. */
static pid_t agent_pid;

/* The process is exiting. Wait up to 1 s for the control thread to leave the
 * SDK; it checks sdk_state every 10 ms while it waits for activity. */
static void tool_finalize(void *data)
{
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};

    (void)data;
    atomic_store_explicit(&sdk_state, XPROBE_SDK_FINALIZED, memory_order_seq_cst);
    for (unsigned wait = 0U;
         wait < 1000U && getpid() == agent_pid && atomic_load_explicit(&sdk_calls, memory_order_seq_cst) != 0; ++wait) {
        (void)nanosleep(&pause, NULL);
    }
}

/* rocprofiler-sdk calls this when it loads the Agent from
 * ROCP_TOOL_LIBRARIES at startup, and when ARM passes it to
 * rocprofiler_force_configure() in a running process. */
rocprofiler_tool_configure_result_t *rocprofiler_configure(uint32_t version,
                                                           const char *runtime_version,
                                                           uint32_t priority,
                                                           rocprofiler_client_id_t *client_id)
{
    static rocprofiler_tool_configure_result_t result = {
        .size = sizeof(rocprofiler_tool_configure_result_t),
        .initialize = tool_initialize,
        .finalize = tool_finalize,
        .tool_data = NULL,
    };

    (void)version;
    (void)runtime_version;
    (void)priority;
    client_id->name = "xprobe";
    /* At startup the SDK is loaded but ARM has not resolved it yet. */
    return load_sdk() != 0 ? &result : NULL;
}

/* What of rocprofiler-register the Agent uses: which runtimes gave it their
 * API tables, and handing the SDK those it has not seen. */
static struct {
    __typeof__(&rocprofiler_register_iterate_registration_info) iterate;
    int (*invoke_nonpropagated)(void);
} registration;

/* Find rocprofiler-register, already loaded with HIP, and move it to the
 * global scope: a HIP that a Python extension loaded is local to it, and
 * SDKs look the library's functions up globally. */
static void find_registration(void)
{
    static const char *const names[2] = {"librocprofiler-register.so.0",
                                         "librocprofiler-register.so"};
    void *library = NULL;

    for (size_t index = 0U; index < 2U && library == NULL; ++index) {
        library = dlopen(names[index], RTLD_NOW | RTLD_NOLOAD | RTLD_GLOBAL);
    }
    if (library != NULL) {
        *(void **)&registration.iterate =
            dlsym(library, "rocprofiler_register_iterate_registration_info");
        *(void **)&registration.invoke_nonpropagated =
            dlsym(library, "rocprofiler_register_invoke_nonpropagated_registrations");
    }
}

static int find_runtime(rocprofiler_register_registration_info_t *info, void *data)
{
    unsigned *runtimes = data;

    if (info->common_name != NULL) {
        *runtimes |= strcmp(info->common_name, "hsa") == 0   ? 1U
                     : strcmp(info->common_name, "hip") == 0 ? 2U
                                                             : 0U;
    }
    return 0;
}

/* Whether the target has used HSA (1) and HIP (2). */
static unsigned used_runtimes(void)
{
    unsigned runtimes = 0U;

    if (registration.iterate != NULL) {
        (void)registration.iterate(find_runtime, &runtimes);
    }
    return runtimes;
}

/* HIP functions the Agent calls itself, once the target uses HIP. */
static void find_hip(void)
{
    static const char *const names[2] = {"libamdhip64.so.7", "libamdhip64.so"};
    void *library = NULL;

    for (size_t index = 0U; index < 2U && library == NULL; ++index) {
        library = dlopen(names[index], RTLD_NOW | RTLD_NOLOAD);
    }
    if (library != NULL) {
        *(void **)&hip.by_function = dlsym(library, "hipKernelNameRef");
        *(void **)&hip.by_stub = dlsym(library, "hipKernelNameRefByPtr");
        *(void **)&hip.device_count = dlsym(library, "hipGetDeviceCount");
        *(void **)&hip.device_pci_address = dlsym(library, "hipDeviceGetPCIBusId");
    }
}

/* Whether code objects may have been loaded before the SDK could name their
 * kernels. */
static int kernel_names_missed;
/* The Agent joined late and the SDK may lack tables of runtimes before it. */
static int tables_wanted;
/* The library refused once, so a runtime may have come up unseen since. */
static int tables_refused;

/* What a runtime set up before the SDK saw it cannot be traced in full.
 * Started with ROCP_TOOL_ATTACH=1, rocprofiler's attach library has wrapped
 * every queue and kept every code object from the start. */
static void note_early_runtime(void)
{
    void *attach;

    if ((used_runtimes() & 1U) == 0U) {
        return;
    }
    attach = dlopen("librocprofiler-sdk-attach.so.1", RTLD_NOW | RTLD_NOLOAD);
    if (attach != NULL) {
        (void)dlclose(attach);
        return;
    }
    kernel_names_missed = 1;
    atomic_store_explicit(&queues_missed, sdk_version < XPROBE_SDK_ADOPTS_QUEUES,
                          memory_order_relaxed);
}

/* Configure the Agent in a process whose runtimes may already be up. */
static uint32_t configure_late(void)
{
    int initialized = 0;
    rocprofiler_status_t status;

    if (sdk.rocprofiler_is_initialized(&initialized) == ROCPROFILER_STATUS_SUCCESS &&
        initialized != 0 && sdk_version < XPROBE_SDK_TAKES_LATE_TOOLS) {
        fprintf(stderr, XPROBE_AGENT_LOG "another tool already initialized rocprofiler-sdk\n");
        return XPROBE_CUPTI_STOP_ROCM_SDK_IN_USE;
    }
    status = sdk.rocprofiler_force_configure(rocprofiler_configure);
    if (status != ROCPROFILER_STATUS_SUCCESS) {
        report_sdk_error("rocprofiler_force_configure", status);
    }
    /* It can fail after it set the Agent up, when it could not hand over the
     * tables; the Agent does that itself. */
    if (atomic_load_explicit(&sdk_state, memory_order_acquire) != XPROBE_SDK_READY) {
        return status == ROCPROFILER_STATUS_ERROR_CONFIGURATION_LOCKED
                   ? XPROBE_CUPTI_STOP_ROCM_SDK_IN_USE
                   : XPROBE_CUPTI_STOP_ROCM_SDK_REFUSED;
    }
    note_early_runtime();
    tables_wanted = 1;
    return XPROBE_CUPTI_STOP_NONE;
}

/* Hand over the API tables of runtimes that are already up. The SDK does so
 * itself from 1.3.0 on, when it finds rocprofiler-register. Only tables it has
 * not seen: before 1.4 a second delivery aborts. Up to ROCm 7.13 the library
 * refuses while a runtime is registering, so try for 100 ms, and again at the
 * next ARM. */
static int hand_over_tables(void)
{
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
    int result = -1;

    if (registration.invoke_nonpropagated == NULL) {
        return 0;
    }
    for (unsigned attempt = 0U; attempt < 10U; ++attempt) {
        result = registration.invoke_nonpropagated();
        if (result == 0) {
            if (tables_refused != 0) {
                note_early_runtime();
            }
            return 1;
        }
        tables_refused = 1;
        (void)nanosleep(&pause, NULL);
    }
    fprintf(stderr, XPROBE_AGENT_LOG "rocprofiler-register could not hand over the runtimes' "
                                     "API tables (%d)\n", result);
    return 0;
}

/* Make the SDK ready, on the control thread at ARM. Returns a stop reason, or
 * XPROBE_CUPTI_STOP_NONE. */
static uint32_t ensure_sdk(void)
{
    uint32_t reason = XPROBE_CUPTI_STOP_NONE;
    int state = atomic_load_explicit(&sdk_state, memory_order_acquire);

    if (state == XPROBE_SDK_FAILED || state == XPROBE_SDK_FINALIZED) {
        return XPROBE_CUPTI_STOP_ROCM_SDK_REFUSED;
    }
    if (registration.iterate == NULL) {
        find_registration();
    }
    if (state == XPROBE_SDK_NOT_LOADED) {
        reason = load_sdk() != 0 ? configure_late() : XPROBE_CUPTI_STOP_ROCM_SDK_UNAVAILABLE;
    }
    if (reason == XPROBE_CUPTI_STOP_NONE && tables_wanted != 0) {
        if (hand_over_tables() != 0) {
            tables_wanted = 0;
        } else if (used_runtimes() != 0U) {
            return XPROBE_CUPTI_STOP_ROCM_SDK_REFUSED;
        }
    }
    if (reason == XPROBE_CUPTI_STOP_NONE && (used_runtimes() & 2U) != 0U) {
        if (hip.device_count == NULL) {
            find_hip();
        }
        number_gpus_as_hip();
    }
    return reason;
}
