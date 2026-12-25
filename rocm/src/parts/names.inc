/* HIP Runtime function names and kernel names.
 * Included by rocm_agent.c; not a separate translation unit. */

/* Operation ID to name. HIP's per-thread default stream variants (_spt) go by
 * the plain name, so one selector covers both. */
#define XPROBE_HIP_API_CAPACITY 2048U
static char *hip_api_names[XPROBE_HIP_API_CAPACITY];
/* Whether the running capture wants an operation; written at ARM. */
static _Atomic unsigned char hip_api_selected[XPROBE_HIP_API_CAPACITY];

/* This thread is calling HIP for the Agent; the call is not the target's. */
static _Thread_local int asking_hip;

/* How a launch function says what it launches. */
enum {
    XPROBE_LAUNCH_NONE = 0,
    /* The first argument is the kernel's host stub. */
    XPROBE_LAUNCH_STUB = 1,
    /* The second argument is. */
    XPROBE_LAUNCH_SECOND_STUB = 2,
    /* The first argument is a hipFunction_t. */
    XPROBE_LAUNCH_FUNCTION = 3,
    /* The second argument is. */
    XPROBE_LAUNCH_SECOND_FUNCTION = 4
};
static unsigned char hip_launch_kinds[XPROBE_HIP_API_CAPACITY];

static unsigned char launch_kind(const char *name)
{
    static const struct {
        const char *name;
        unsigned char kind;
    } launches[] = {
        {"hipLaunchKernel", XPROBE_LAUNCH_STUB},
        {"hipLaunchByPtr", XPROBE_LAUNCH_STUB},
        {"hipLaunchCooperativeKernel", XPROBE_LAUNCH_STUB},
        {"hipExtLaunchKernel", XPROBE_LAUNCH_STUB},
        {"hipLaunchKernelExC", XPROBE_LAUNCH_SECOND_STUB},
        {"hipModuleLaunchKernel", XPROBE_LAUNCH_FUNCTION},
        {"hipModuleLaunchCooperativeKernel", XPROBE_LAUNCH_FUNCTION},
        {"hipExtModuleLaunchKernel", XPROBE_LAUNCH_FUNCTION},
        {"hipHccModuleLaunchKernel", XPROBE_LAUNCH_FUNCTION},
        {"hipDrvLaunchKernelEx", XPROBE_LAUNCH_SECOND_FUNCTION},
    };

    for (size_t index = 0U; index < sizeof(launches) / sizeof(launches[0]); ++index) {
        if (strcmp(launches[index].name, name) == 0) {
            return launches[index].kind;
        }
    }
    return XPROBE_LAUNCH_NONE;
}

static int add_hip_api_name(rocprofiler_callback_tracing_kind_t kind,
                            rocprofiler_tracing_operation_t operation, void *data)
{
    const char *name = NULL;
    uint64_t length = 0U;
    size_t kept;

    (void)data;
    if ((uint64_t)operation >= XPROBE_HIP_API_CAPACITY) {
        fprintf(stderr, XPROBE_AGENT_LOG "HIP operation %u is out of range\n",
                (unsigned)operation);
        return 0;
    }
    if (hip_api_names[operation] != NULL ||
        sdk.rocprofiler_query_callback_tracing_kind_operation_name(kind, operation, &name,
                                                                   &length) !=
            ROCPROFILER_STATUS_SUCCESS ||
        name == NULL) {
        return 0;
    }
    kept = strlen(name);
    if (kept > 4U && strcmp(name + kept - 4U, "_spt") == 0) {
        kept -= 4U;
    }
    hip_api_names[operation] = strndup(name, kept);
    if (hip_api_names[operation] != NULL) {
        hip_launch_kinds[operation] = launch_kind(hip_api_names[operation]);
    }
    return 0;
}

/* Mark the operations a capture's API filters ask for. */
static uint32_t select_hip_apis(void)
{
    uint32_t selected = 0U;

    for (size_t operation = 0U; operation < XPROBE_HIP_API_CAPACITY; ++operation) {
        const char *name = hip_api_names[operation];
        int wanted = name != NULL &&
                     values_match_capture(XPROBE_CUPTI_CUDA_API_ENTRY, XPROBE_CUPTI_CUDA_API_EXIT,
                                          XPROBE_HIP_RUNTIME_DOMAIN, 0U, name) != 0;

        atomic_store_explicit(&hip_api_selected[operation], (unsigned char)wanted,
                              memory_order_relaxed);
        selected += (uint32_t)wanted;
    }
    return selected;
}

/* Kernel ID to mangled name. IDs are sequential, so a kernel sits at its ID
 * modulo the capacity; one whose slot is taken stays unnamed. Written under
 * kernel_names_mutex, read without it. */
#define XPROBE_KERNEL_NAME_CAPACITY 65536U
struct xprobe_kernel_name {
    uint64_t kernel_id;
    char *name;
};
static _Atomic(struct xprobe_kernel_name *) kernel_names[XPROBE_KERNEL_NAME_CAPACITY];
static pthread_mutex_t kernel_names_mutex = PTHREAD_MUTEX_INITIALIZER;

static void add_kernel_name(uint64_t kernel_id, const char *name)
{
    size_t slot = kernel_id % XPROBE_KERNEL_NAME_CAPACITY;
    struct xprobe_kernel_name *entry;
    size_t length;

    if (name == NULL || pthread_mutex_lock(&kernel_names_mutex) != 0) {
        return;
    }
    if (atomic_load_explicit(&kernel_names[slot], memory_order_relaxed) == NULL) {
        entry = malloc(sizeof(*entry));
        /* The code object symbol is the mangled name plus ".kd". */
        length = strlen(name);
        if (length > 3U && strcmp(name + length - 3U, ".kd") == 0) {
            length -= 3U;
        }
        if (entry != NULL) {
            entry->kernel_id = kernel_id;
            entry->name = strndup(name, length);
            if (entry->name == NULL) {
                free(entry);
            } else {
                atomic_store_explicit(&kernel_names[slot], entry, memory_order_release);
            }
        }
    }
    (void)pthread_mutex_unlock(&kernel_names_mutex);
}

/* Names of kernels as launch calls gave them, one copy each. A name never
 * moves or goes away, so records in flight can point at it. */
#define XPROBE_LAUNCH_NAME_CAPACITY 16384U
#define XPROBE_LAUNCH_NAME_PROBES 64U
static _Atomic(char *) launch_names[XPROBE_LAUNCH_NAME_CAPACITY];

static const char *kernel_name_text(const char *name)
{
    uint64_t hash = 1469598103934665603U;

    if (name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (const char *byte = name; *byte != '\0'; ++byte) {
        hash = (hash ^ (unsigned char)*byte) * 1099511628211U;
    }
    for (uint64_t probe = 0U; probe < XPROBE_LAUNCH_NAME_PROBES; ++probe) {
        _Atomic(char *) *slot = &launch_names[(hash + probe) % XPROBE_LAUNCH_NAME_CAPACITY];
        char *known = atomic_load_explicit(slot, memory_order_acquire);

        if (known == NULL) {
            char *copy = strdup(name);

            if (copy == NULL || atomic_compare_exchange_strong_explicit(
                                    slot, &known, copy, memory_order_acq_rel,
                                    memory_order_acquire)) {
                return copy;
            }
            free(copy);
        }
        if (strcmp(known, name) == 0) {
            return known;
        }
    }
    return NULL;
}

/* HIP's own lookup of a kernel's mangled name. */
static struct {
    const char *(*by_function)(void *function);
    const char *(*by_stub)(const void *stub, void *stream);
    int (*device_count)(int *count);
    int (*device_pci_address)(char *address, int length, int device);
} hip;

/* The kernel a launch call is about to start, or NULL. */
static const char *launched_kernel_name(rocprofiler_tracing_operation_t operation,
                                        const rocprofiler_hip_api_args_t *arguments)
{
    /* A program launches the same kernel many times in a row. */
    static _Thread_local const void *last_stub;
    static _Thread_local const char *last_name;
    const void *const *pointers = (const void *const *)(const void *)arguments;
    const void *stub;
    const void *function;
    const char *name;

    if ((uint64_t)operation >= XPROBE_HIP_API_CAPACITY) {
        return NULL;
    }
    switch (hip_launch_kinds[operation]) {
    case XPROBE_LAUNCH_STUB:
        stub = pointers[0];
        break;
    case XPROBE_LAUNCH_SECOND_STUB:
        stub = pointers[1];
        break;
    case XPROBE_LAUNCH_FUNCTION:
    case XPROBE_LAUNCH_SECOND_FUNCTION:
        /* Not cached: a module's functions are freed and reused. */
        function = pointers[hip_launch_kinds[operation] == XPROBE_LAUNCH_FUNCTION ? 0U : 1U];
        if (hip.by_function == NULL || function == NULL) {
            return NULL;
        }
        asking_hip = 1;
        name = hip.by_function((void *)(uintptr_t)function);
        asking_hip = 0;
        return kernel_name_text(name);
    default:
        return NULL;
    }
    if (stub == NULL || hip.by_stub == NULL) {
        return NULL;
    }
    if (stub != last_stub || last_name == NULL) {
        asking_hip = 1;
        name = hip.by_stub(stub, NULL);
        asking_hip = 0;
        last_name = kernel_name_text(name);
        last_stub = stub;
    }
    return last_name;
}

/* What a kernel nobody could name is called. */
#define XPROBE_UNKNOWN_KERNEL "unknown_kernel"
/* This capture recorded one. */
static _Atomic int kernels_unnamed;

/* A finished kernel's name: by its ID, or for one whose code object was
 * loaded before the SDK, as its launch call gave it. */
static const char *kernel_name(uint64_t kernel_id, const char *launched)
{
    const struct xprobe_kernel_name *entry =
        atomic_load_explicit(&kernel_names[kernel_id % XPROBE_KERNEL_NAME_CAPACITY],
                             memory_order_acquire);

    if (entry != NULL && entry->kernel_id == kernel_id) {
        return entry->name;
    }
    if (launched != NULL) {
        return launched;
    }
    atomic_store_explicit(&kernels_unnamed, 1, memory_order_relaxed);
    return XPROBE_UNKNOWN_KERNEL;
}
