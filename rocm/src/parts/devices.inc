/* HIP device ordinals of rocprofiler-sdk's agents.
 * Included by rocm_agent.c; not a separate translation unit. */

struct xprobe_gpu {
    uint64_t agent;
    /* PCI domain, and bus, device, and function as in location_id. */
    uint32_t domain;
    uint32_t location;
    /* HIP's number for it, or XPROBE_CUPTI_VALUE_UNKNOWN. */
    _Atomic uint32_t ordinal;
};
static struct xprobe_gpu gpus[XPROBE_CUPTI_MAX_DEVICES];
static uint32_t gpu_count;

/* Without asking HIP, assume it numbers the GPUs its environment leaves
 * visible in the SDK's order. */
static rocprofiler_status_t add_gpus(rocprofiler_agent_version_t version, const void **agents,
                                     size_t count, void *data)
{
    uint32_t visible = 0U;

    (void)data;
    if (version != ROCPROFILER_AGENT_INFO_VERSION_0) {
        return ROCPROFILER_STATUS_ERROR;
    }
    gpu_count = 0U;
    for (size_t index = 0U; index < count && gpu_count < XPROBE_CUPTI_MAX_DEVICES; ++index) {
        const rocprofiler_agent_v0_t *agent = agents[index];
        struct xprobe_gpu *gpu = &gpus[gpu_count];

        if (agent->type != ROCPROFILER_AGENT_TYPE_GPU) {
            continue;
        }
        gpu->agent = agent->id.handle;
        gpu->domain = agent->domain;
        gpu->location = agent->location_id;
        atomic_store_explicit(&gpu->ordinal,
                              agent->runtime_visibility.hip != 0U ? visible++
                                                                  : XPROBE_CUPTI_VALUE_UNKNOWN,
                              memory_order_relaxed);
        ++gpu_count;
    }
    return ROCPROFILER_STATUS_SUCCESS;
}

/* Number the GPUs as HIP does, by PCI address: HIP_VISIBLE_DEVICES can also
 * reorder them. The function digit tells the partitions of one GPU apart.
 * Only once the target uses HIP, or the question itself would initialize it. */
static void number_gpus_as_hip(void)
{
    uint32_t ordinals[XPROBE_CUPTI_MAX_DEVICES];
    int count = 0;
    int matched = 0;

    if (hip.device_count == NULL || hip.device_pci_address == NULL ||
        hip.device_count(&count) != 0 || count <= 0) {
        return;
    }
    for (uint32_t index = 0U; index < gpu_count; ++index) {
        ordinals[index] = XPROBE_CUPTI_VALUE_UNKNOWN;
        /* Partitions of one GPU can share an address, which then decides
         * nothing. */
        for (uint32_t other = 0U; other < index; ++other) {
            if (gpus[other].domain == gpus[index].domain &&
                ((gpus[other].location ^ gpus[index].location) & 0xFFFFU) == 0U) {
                return;
            }
        }
    }
    for (int device = 0; device < count; ++device) {
        char address[32] = "";
        unsigned domain;
        unsigned bus;
        unsigned slot;
        unsigned function = 0U;

        if (hip.device_pci_address(address, (int)sizeof(address), device) != 0 ||
            sscanf(address, "%x:%x:%x.%x", &domain, &bus, &slot, &function) < 3) {
            return;
        }
        for (uint32_t index = 0U; index < gpu_count; ++index) {
            if (gpus[index].domain == domain &&
                (gpus[index].location & 0xFFFFU) == ((bus << 8U) | (slot << 3U) | function) &&
                ordinals[index] == XPROBE_CUPTI_VALUE_UNKNOWN) {
                ordinals[index] = (uint32_t)device;
                ++matched;
                break;
            }
        }
    }
    /* A partial match means the addresses are not comparable here. */
    if (matched != count) {
        return;
    }
    for (uint32_t index = 0U; index < gpu_count; ++index) {
        atomic_store_explicit(&gpus[index].ordinal, ordinals[index], memory_order_relaxed);
    }
}

static uint32_t device_ordinal(rocprofiler_agent_id_t agent)
{
    for (uint32_t index = 0U; index < gpu_count; ++index) {
        if (gpus[index].agent == agent.handle) {
            return atomic_load_explicit(&gpus[index].ordinal, memory_order_relaxed);
        }
    }
    return XPROBE_CUPTI_VALUE_UNKNOWN;
}

static int is_gpu(rocprofiler_agent_id_t agent)
{
    for (uint32_t index = 0U; index < gpu_count; ++index) {
        if (gpus[index].agent == agent.handle) {
            return 1;
        }
    }
    return 0;
}
