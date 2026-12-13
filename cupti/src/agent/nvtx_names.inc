/* NVTX registered strings and domains, by handle.
 * Included by cupti_agent.c; not a separate translation unit. */

static uint32_t copy_nvtx_name(char destination[XPROBE_CUPTI_NAME_LENGTH],
                               const char *source)
{
    size_t index = 0U;
    uint32_t complete;

    if (source == NULL) {
        destination[0] = '\0';
        return 1U;
    }
    while (index + 1U < XPROBE_CUPTI_NAME_LENGTH && source[index] != '\0') {
        destination[index] = source[index];
        ++index;
    }
    complete = source[index] == '\0' ? 1U : 0U;
    if (complete == 0U && index > 0U) {
        size_t lead = index;
        unsigned char first;
        size_t expected = 1U;

        while (lead > 0U &&
               ((unsigned char)destination[lead - 1U] & 0xc0U) == 0x80U) {
            --lead;
        }
        if (lead > 0U) {
            --lead;
            first = (unsigned char)destination[lead];
            if ((first & 0xe0U) == 0xc0U) {
                expected = 2U;
            } else if ((first & 0xf0U) == 0xe0U) {
                expected = 3U;
            } else if ((first & 0xf8U) == 0xf0U) {
                expected = 4U;
            }
            if (expected > index - lead) {
                index = lead;
            }
        }
    }
    destination[index] = '\0';
    return complete;
}

static uint64_t nvtx_handle_hash(uintptr_t handle)
{
    return ((uint64_t)handle >> 4U) * 11400714819323198485ULL;
}

static int lock_nvtx_names(void)
{
    for (uint32_t attempt = 0U; attempt < XPROBE_NVTX_LOCK_ATTEMPTS; ++attempt) {
        if (pthread_mutex_trylock(&nvtx_names_mutex) == 0) {
            return 1;
        }
        sched_yield();
    }
    return 0;
}

/* A dropped registration (table full, lock busy) leaves later ranges with
 * that handle unnamed or in an unrecorded domain; both are counted. */
static void register_nvtx_string(uintptr_t handle, const char *name)
{
    uint64_t first = nvtx_handle_hash(handle) % XPROBE_NVTX_STRING_CAPACITY;

    if (lock_nvtx_names() == 0) {
        return;
    }
    for (uint64_t probe = 0U; probe < XPROBE_NVTX_PROBE_LIMIT; ++probe) {
        struct xprobe_nvtx_string *slot =
            &nvtx_strings[(first + probe) % XPROBE_NVTX_STRING_CAPACITY];
        uintptr_t current = atomic_load_explicit(&slot->handle, memory_order_relaxed);

        /* A handle is never reused for another string while NVTX runs. */
        if (current == handle) {
            break;
        }
        if (current == 0U) {
            slot->name_complete = copy_nvtx_name(slot->name, name);
            atomic_store_explicit(&slot->handle, handle, memory_order_release);
            break;
        }
    }
    (void)pthread_mutex_unlock(&nvtx_names_mutex);
}

static const struct xprobe_nvtx_string *find_nvtx_string(uintptr_t handle)
{
    uint64_t first = nvtx_handle_hash(handle) % XPROBE_NVTX_STRING_CAPACITY;

    for (uint64_t probe = 0U; probe < XPROBE_NVTX_PROBE_LIMIT; ++probe) {
        const struct xprobe_nvtx_string *slot =
            &nvtx_strings[(first + probe) % XPROBE_NVTX_STRING_CAPACITY];
        uintptr_t current = atomic_load_explicit(&slot->handle, memory_order_acquire);

        if (current == handle) {
            return slot;
        }
        if (current == 0U) {
            return NULL;
        }
    }
    return NULL;
}

static void register_nvtx_domain(uintptr_t handle, const char *name)
{
    struct xprobe_cupti_nvtx_domain_entry candidate;
    uint64_t first = nvtx_handle_hash(handle) % XPROBE_NVTX_DOMAIN_HANDLE_CAPACITY;
    uint32_t count;
    uint32_t domain_id = 0U;

    memset(&candidate, 0, sizeof(candidate));
    candidate.name_complete = copy_nvtx_name(candidate.name, name);
    /* A cut name could merge two domains, and domain= could match a prefix:
     * leave the domain unrecorded instead. */
    if (candidate.name_complete == 0U || lock_nvtx_names() == 0) {
        return;
    }
    count = atomic_load_explicit(&nvtx_domain_count, memory_order_relaxed);
    for (uint32_t index = 0U; index < count; ++index) {
        if (strcmp(nvtx_domains[index].name, candidate.name) == 0) {
            domain_id = nvtx_domains[index].domain_id;
            break;
        }
    }
    if (domain_id == 0U) {
        if (count == XPROBE_NVTX_DOMAIN_CAPACITY) {
            (void)pthread_mutex_unlock(&nvtx_names_mutex);
            return;
        }
        domain_id = count + 1U;
        candidate.domain_id = domain_id;
        nvtx_domains[count] = candidate;
        atomic_store_explicit(&nvtx_domain_count, count + 1U, memory_order_release);
    }
    for (uint64_t probe = 0U; probe < XPROBE_NVTX_PROBE_LIMIT; ++probe) {
        struct xprobe_nvtx_domain_handle *slot =
            &nvtx_domain_handles[(first + probe) % XPROBE_NVTX_DOMAIN_HANDLE_CAPACITY];
        uintptr_t current = atomic_load_explicit(&slot->handle, memory_order_relaxed);

        if (current == handle) {
            break;
        }
        if (current == 0U) {
            slot->domain_id = domain_id;
            atomic_store_explicit(&slot->handle, handle, memory_order_release);
            break;
        }
    }
    (void)pthread_mutex_unlock(&nvtx_names_mutex);
}

/*
 * The domain table ID of a handle, and the handle's own key for thread range
 * IDs: 0 for the default domain (it shares the push stack of nvtxRangePushA),
 * else its slot in the handle map plus one. Two handles of one name share a
 * domain ID but keep separate push stacks. Returns 0 for a handle the Agent
 * did not record.
 */
static int nvtx_domain_lookup(nvtxDomainHandle_t domain, uint32_t *domain_id,
                              uint32_t *handle_key)
{
    uintptr_t handle = (uintptr_t)domain;
    uint64_t first = nvtx_handle_hash(handle) % XPROBE_NVTX_DOMAIN_HANDLE_CAPACITY;

    *domain_id = 0U;
    *handle_key = 0U;
    if (domain == NULL) {
        return 1;
    }
    for (uint64_t probe = 0U; probe < XPROBE_NVTX_PROBE_LIMIT; ++probe) {
        uint64_t index = (first + probe) % XPROBE_NVTX_DOMAIN_HANDLE_CAPACITY;
        const struct xprobe_nvtx_domain_handle *slot = &nvtx_domain_handles[index];
        uintptr_t current = atomic_load_explicit(&slot->handle, memory_order_acquire);

        if (current == handle) {
            *domain_id = slot->domain_id;
            *handle_key = (uint32_t)index + 1U;
            return 1;
        }
        if (current == 0U) {
            break;
        }
    }
    return 0;
}

/* Record what NVTX registration returned, whether or not a capture runs. */
static void nvtx_registration_callback(CUpti_CallbackId callback_id,
                                       const CUpti_NvtxData *data)
{
    if (data == NULL || data->functionParams == NULL ||
        data->functionReturnValue == NULL) {
        return;
    }
    if (callback_id == CUPTI_CBID_NVTX_nvtxDomainRegisterStringA) {
        const nvtxDomainRegisterStringA_params *params = data->functionParams;
        uintptr_t handle =
            (uintptr_t)*(const nvtxStringHandle_t *)data->functionReturnValue;

        if (handle != 0U && params->string != NULL) {
            register_nvtx_string(handle, params->string);
        }
    } else if (callback_id == CUPTI_CBID_NVTX_nvtxDomainCreateA) {
        const nvtxDomainCreateA_params *params = data->functionParams;
        uintptr_t handle =
            (uintptr_t)*(const nvtxDomainHandle_t *)data->functionReturnValue;

        if (handle != 0U && params->name != NULL) {
            register_nvtx_domain(handle, params->name);
        }
    }
}

static int is_nvtx_registration(CUpti_CallbackId callback_id)
{
    return callback_id == CUPTI_CBID_NVTX_nvtxDomainRegisterStringA ||
           callback_id == CUPTI_CBID_NVTX_nvtxDomainCreateA;
}
