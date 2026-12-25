/* Loading the target's own rocprofiler-sdk.
 * Included by rocm_agent.c; not a separate translation unit. */

/* The rocprofiler-sdk functions the Agent calls. ROCm 6 has them too, but its
 * SDK 0.x lays the records out differently, so load_sdk() refuses it. */
#define XPROBE_SDK_FUNCTIONS(X)                                                     \
    X(rocprofiler_get_version)                                                      \
    X(rocprofiler_get_status_string)                                                \
    X(rocprofiler_get_timestamp)                                                    \
    X(rocprofiler_is_initialized)                                                   \
    X(rocprofiler_force_configure)                                                  \
    X(rocprofiler_create_context)                                                   \
    X(rocprofiler_start_context)                                                    \
    X(rocprofiler_stop_context)                                                     \
    X(rocprofiler_create_buffer)                                                    \
    X(rocprofiler_flush_buffer)                                                     \
    X(rocprofiler_configure_callback_tracing_service)                               \
    X(rocprofiler_configure_buffer_tracing_service)                                 \
    X(rocprofiler_configure_external_correlation_id_request_service)                \
    X(rocprofiler_iterate_callback_tracing_kind_operations)                         \
    X(rocprofiler_query_callback_tracing_kind_operation_name)                       \
    X(rocprofiler_query_available_agents)

#define X(name) __typeof__(&name) name;
static struct {
    XPROBE_SDK_FUNCTIONS(X)
} sdk;
#undef X

/* What the Agent has of rocprofiler-sdk. */
enum {
    XPROBE_SDK_NOT_LOADED = 0,
    /* tool_initialize() set the Agent's contexts up. */
    XPROBE_SDK_READY = 1,
    XPROBE_SDK_FAILED = 2,
    /* The process is exiting: no more SDK calls. */
    XPROBE_SDK_FINALIZED = 3
};
static _Atomic int sdk_state;
static uint32_t sdk_version;
/* HSA queues may have existed before the Agent, and this SDK does not trace
 * kernels on such queues. */
static _Atomic int queues_missed;

#define XPROBE_SDK_VERSION(major, minor, patch) ((major) * 10000U + (minor) * 100U + (patch))
/* Asked for a stream created before it, an older SDK throws through the HIP call
 * (ROCm 7.0.0) or locks the calling thread up (7.0.2 to 7.1). */
#define XPROBE_SDK_KNOWS_EARLY_STREAMS XPROBE_SDK_VERSION(1U, 1U, 0U)
/* force_configure() accepts a tool after another one initialized the SDK. */
#define XPROBE_SDK_TAKES_LATE_TOOLS XPROBE_SDK_VERSION(1U, 4U, 1U)
/* A queue created before the SDK is adopted on its next dispatch. */
#define XPROBE_SDK_ADOPTS_QUEUES XPROBE_SDK_VERSION(1U, 5U, 2U)

/* The control thread's SDK calls in progress. When the process exits, the SDK
 * finalizes its tools before it tears its threads down, and a flush after that
 * aborts the target; tool_finalize() waits for these calls first. */
static _Atomic int sdk_calls;

/* Before calling the SDK; returns 0 when it is not ready. */
static int enter_sdk(void)
{
    atomic_fetch_add_explicit(&sdk_calls, 1, memory_order_seq_cst);
    if (atomic_load_explicit(&sdk_state, memory_order_seq_cst) == XPROBE_SDK_READY) {
        return 1;
    }
    atomic_fetch_sub_explicit(&sdk_calls, 1, memory_order_seq_cst);
    return 0;
}

static void leave_sdk(void)
{
    atomic_fetch_sub_explicit(&sdk_calls, 1, memory_order_seq_cst);
}

static void report_sdk_error(const char *operation, rocprofiler_status_t status)
{
    const char *message = sdk.rocprofiler_get_status_string(status);

    fprintf(stderr, XPROBE_AGENT_LOG "%s failed: %s\n", operation,
            message != NULL ? message : "unknown status");
}

static int resolve_sdk_functions(void *handle)
{
#define X(name)                                                                     \
    *(void **)&sdk.name = dlsym(handle, #name);                                     \
    if (sdk.name == NULL) {                                                         \
        fprintf(stderr, XPROBE_AGENT_LOG "rocprofiler-sdk has no %s\n", #name);     \
        return 0;                                                                   \
    }
    XPROBE_SDK_FUNCTIONS(X)
#undef X
    return 1;
}

/* Directories of the ROCm libraries the target maps, in the order they are
 * worth searching. */
struct xprobe_rocm_directories {
    char paths[3][PATH_MAX];
};

static const char *const rocm_libraries[3] = {
    "librocprofiler-register.so",
    "libhsa-runtime64.so",
    "libamdhip64.so",
};

static int find_rocm_directory(struct dl_phdr_info *info, size_t size, void *data)
{
    struct xprobe_rocm_directories *found = data;
    const char *name = info->dlpi_name;
    const char *file;

    (void)size;
    if (name == NULL || (file = strrchr(name, '/')) == NULL) {
        return 0;
    }
    for (size_t index = 0U; index < 3U; ++index) {
        size_t length = (size_t)(file - name);

        if (strncmp(file + 1, rocm_libraries[index], strlen(rocm_libraries[index])) == 0 &&
            length < PATH_MAX && found->paths[index][0] == '\0') {
            memcpy(found->paths[index], name, length);
            found->paths[index][length] = '\0';
        }
    }
    return 0;
}

/* The SDK must match the target's runtime, so one that is already loaded
 * wins, then the one beside the target's ROCm libraries (a system install or
 * a framework wheel), then the loader's own search. RTLD_GLOBAL, because
 * rocprofiler-register looks the SDK's entry point up in the global scope. */
static void *open_sdk(void)
{
    static const char *const names[2] = {"librocprofiler-sdk.so.1", "librocprofiler-sdk.so"};
    static struct xprobe_rocm_directories found;
    char path[PATH_MAX + 64];
    void *handle;

    for (size_t name = 0U; name < 2U; ++name) {
        handle = dlopen(names[name], RTLD_NOW | RTLD_GLOBAL | RTLD_NOLOAD);
        if (handle != NULL) {
            return handle;
        }
    }
    memset(&found, 0, sizeof(found));
    (void)dl_iterate_phdr(find_rocm_directory, &found);
    for (size_t index = 0U; index < 3U; ++index) {
        for (size_t name = 0U; name < 2U && found.paths[index][0] != '\0'; ++name) {
            (void)snprintf(path, sizeof(path), "%s/%s", found.paths[index], names[name]);
            if (access(path, R_OK) != 0) {
                continue;
            }
            handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
            if (handle != NULL) {
                return handle;
            }
            /* Usually a missing dependency, which another path to the same
             * library would only repeat. */
            fprintf(stderr, XPROBE_AGENT_LOG "could not load %s: %s\n", path, dlerror());
            return NULL;
        }
    }
    handle = dlopen(names[0], RTLD_NOW | RTLD_GLOBAL);
    if (handle == NULL) {
        fprintf(stderr, XPROBE_AGENT_LOG "rocprofiler-sdk was not found: %s\n", dlerror());
    }
    return handle;
}

/* Load the SDK and check its version. The handle is never closed: the SDK
 * keeps threads and wrapped API tables for the process lifetime. */
static int load_sdk(void)
{
    uint32_t major = 0U;
    uint32_t minor = 0U;
    uint32_t patch = 0U;
    void *handle;

    if (sdk.rocprofiler_get_version != NULL) {
        return 1;
    }
    handle = open_sdk();
    if (handle == NULL || resolve_sdk_functions(handle) == 0) {
        memset(&sdk, 0, sizeof(sdk));
        return 0;
    }
    if (sdk.rocprofiler_get_version(&major, &minor, &patch) != ROCPROFILER_STATUS_SUCCESS ||
        major != 1U) {
        fprintf(stderr, XPROBE_AGENT_LOG "rocprofiler-sdk %u.%u.%u is not supported\n", major,
                minor, patch);
        memset(&sdk, 0, sizeof(sdk));
        return 0;
    }
    sdk_version = XPROBE_SDK_VERSION(major, minor, patch);
    return 1;
}
