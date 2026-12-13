/* CUDA Graph instantiate hook and Runtime/Driver API callbacks.
 * Included by cupti_agent.c; not a separate translation unit. */

/* Add or remove one user of graph tracing, enabling it for the first and
 * disabling it after the last. Caller holds graph_trace_mutex. */
static CUptiResult graph_trace_use_locked(int delta)
{
    CUptiResult result = CUPTI_SUCCESS;

    if (delta > 0 && graph_trace_users == 0) {
        result = cuptiActivityEnable(CUPTI_ACTIVITY_KIND_GRAPH_TRACE);
    } else if (delta < 0 && graph_trace_users == 1) {
        result = cuptiActivityDisable(CUPTI_ACTIVITY_KIND_GRAPH_TRACE);
        /* The user is gone either way; a failed disable leaves tracing on,
         * which blocks forced flushes until a later disable succeeds. */
        graph_trace_stuck_on = result != CUPTI_SUCCESS;
        graph_trace_users = 0;
        return result;
    }
    if (result == CUPTI_SUCCESS) {
        graph_trace_users += delta;
    }
    return result;
}

static int is_graph_instantiate(CUpti_CallbackId callback_id)
{
    return callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiate ||
           callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiate_v2 ||
           callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithFlags ||
           callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithParams ||
           callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithParams_ptsz;
}

/* Trace every graph the target instantiates, so enabling graph tracing for a
 * capture later never meets an untraced graph. */
static void graph_instantiate_hook(const CUpti_CallbackData *data)
{
    CUptiResult result;

    if (data->callbackSite == CUPTI_API_ENTER) {
        if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
            atomic_store(&graph_trace_broken, 1);
            return;
        }
        result = graph_trace_use_locked(1);
        (void)pthread_mutex_unlock(&graph_trace_mutex);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityEnable(GRAPH_TRACE) at instantiate", result);
            atomic_store(&graph_trace_broken, 1);
            return;
        }
        graph_trace_instantiating = 1;
        return;
    }
    if (graph_trace_instantiating == 0) {
        return;
    }
    graph_trace_instantiating = 0;
    if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
        atomic_store(&graph_trace_broken, 1);
        return;
    }
    result = graph_trace_use_locked(-1);
    (void)pthread_mutex_unlock(&graph_trace_mutex);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityDisable(GRAPH_TRACE) at instantiate", result);
    }
}

/* Count graph launches inside the driver, holding new ones at the gate. */
static void track_graph_launch(const void *callback_data)
{
    const CUpti_CallbackData *data = callback_data;

    unsigned int epoch;

    if (data->callbackSite != CUPTI_API_ENTER) {
        if (graph_launch_counted_epoch != 0U) {
            if (graph_launch_counted_epoch == atomic_load(&graph_launch_epoch)) {
                atomic_fetch_sub(&graph_launches_in_flight, 1);
            }
            graph_launch_counted_epoch = 0U;
        }
        return;
    }
    if (atomic_load_explicit(&graph_launch_tracking, memory_order_acquire) == 0) {
        return;
    }
    epoch = atomic_load(&graph_launch_epoch);
    for (;;) {
        atomic_fetch_add(&graph_launches_in_flight, 1);
        if (atomic_load(&graph_launch_gate) == 0) {
            graph_launch_counted_epoch = epoch;
            return;
        }
        atomic_fetch_sub(&graph_launches_in_flight, 1);
        /* STOP holds the gate only while it disables kernel activity. */
        while (atomic_load(&graph_launch_gate) != 0) {
            sched_yield();
        }
    }
}

static void record_api_callback(CUpti_CallbackDomain domain, CUpti_CallbackId callback_id,
                                const void *callback_data);

static void CUPTIAPI api_callback(void *userdata, CUpti_CallbackDomain domain,
                                  CUpti_CallbackId callback_id,
                                  const void *callback_data)
{
    (void)userdata;
    if (domain == CUPTI_CB_DOMAIN_DRIVER_API &&
        (callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch ||
         callback_id == CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch_ptsz)) {
        track_graph_launch(callback_data);
    }
    if (domain == CUPTI_CB_DOMAIN_DRIVER_API && is_graph_instantiate(callback_id) &&
        atomic_load_explicit(&graph_trace_startup, memory_order_acquire) != 0) {
        graph_instantiate_hook(callback_data);
    }
    if (domain == CUPTI_CB_DOMAIN_NVTX && is_nvtx_registration(callback_id)) {
        nvtx_registration_callback(callback_id, callback_data);
        return;
    }
    if (agent_driver_call != 0 ||
        atomic_load_explicit(&callbacks_stopped, memory_order_relaxed) != 0) {
        return;
    }
    atomic_fetch_add_explicit(&capture_writers, 1, memory_order_seq_cst);
    record_api_callback(domain, callback_id, callback_data);
    atomic_fetch_sub_explicit(&capture_writers, 1, memory_order_seq_cst);
}

static void record_api_callback(CUpti_CallbackDomain domain, CUpti_CallbackId callback_id,
                                const void *callback_data)
{
    const CUpti_CallbackData *data;
    uint32_t kind;
    uint64_t timestamp_ns;

    if (atomic_load_explicit(&capture_state, memory_order_seq_cst) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (domain == CUPTI_CB_DOMAIN_NVTX) {
        nvtx_callback(callback_id, callback_data);
        return;
    }
    if (domain != CUPTI_CB_DOMAIN_RUNTIME_API &&
        domain != CUPTI_CB_DOMAIN_DRIVER_API) {
        return;
    }
    data = callback_data;
    kind = data->callbackSite == CUPTI_API_ENTER ? XPROBE_CUPTI_CUDA_API_ENTRY
                                                : XPROBE_CUPTI_CUDA_API_EXIT;
    if (values_match_capture(kind, 0U, (uint32_t)domain, 0U,
                             data->functionName) == 0) {
        return;
    }

    if (monotonic_timestamp_ns(&timestamp_ns) != XPROBE_CUPTI_AGENT_READY) {
        return;
    }
    enqueue_api_record(data, domain, callback_id, kind, timestamp_ns);
}
