/* What the thread that submits a kernel or copy knows about it.
 * Included by rocm_agent.c; not a separate translation unit. */

/*
 * A finished kernel's record names an HSA queue and a kernel ID. HIP maps many
 * streams onto a few queues, and kernels whose code object was loaded before
 * the SDK all have ID 0. Both facts are known on the thread that calls HIP:
 *
 * - the SDK reports the stream around every HIP call that takes one
 *   (HIP_STREAM_SET), and the arguments of each launch call;
 * - when the call submits work, the SDK asks for an external correlation ID.
 *
 * The Agent answers with the number of a slot in `submissions`, where it
 * stores the stream and kernel of the call in progress. The slots also count
 * submitted work, so STOP knows what is still running.
 */
#define XPROBE_SUBMISSION_CAPACITY 262144U
struct xprobe_submission {
    /* Its number while the fields are valid, 0 while they are written. */
    _Atomic uint64_t number;
    /* A name from kernel_name_text(), or NULL. */
    _Atomic(const char *) kernel;
    /* The HIP stream plus one, or 0. */
    _Atomic uint32_t stream;
};
static struct xprobe_submission submissions[XPROBE_SUBMISSION_CAPACITY];
static _Atomic uint64_t submission_count;
/* The running capture's submissions have higher numbers. */
static _Atomic uint64_t submissions_before_capture;
static _Atomic uint64_t submissions_finished;
/* Counts captures, so a thread notices a new one. */
static _Atomic uint64_t capture_number;
/* The SDK took the services above. Without them STOP waits for activity to go
 * quiet. */
static int submissions_tracked;
/* The SDK can report streams. Otherwise a kernel's stream is its queue. */
static int streams_tracked;

/* HIP calls in progress on this thread. */
#define XPROBE_STREAM_DEPTH 16U
struct xprobe_hip_thread {
    /* The capture the rest belongs to: one that stopped inside a HIP call
     * leaves an entry its exit never removes. */
    uint64_t capture;
    uint32_t depth;
    uint32_t streams[XPROBE_STREAM_DEPTH];
    const char *kernel;
};
static _Thread_local struct xprobe_hip_thread hip_thread;

static struct xprobe_hip_thread *current_hip_thread(void)
{
    struct xprobe_hip_thread *thread = &hip_thread;
    uint64_t capture = atomic_load_explicit(&capture_number, memory_order_relaxed);

    if (thread->capture != capture) {
        thread->capture = capture;
        thread->depth = 0U;
        thread->kernel = NULL;
    }
    return thread;
}

static void stream_callback(rocprofiler_callback_tracing_record_t record,
                            rocprofiler_user_data_t *user_data, void *data)
{
    struct xprobe_hip_thread *thread;

    (void)user_data;
    (void)data;
    if (record.kind != ROCPROFILER_CALLBACK_TRACING_HIP_STREAM ||
        record.operation != ROCPROFILER_HIP_STREAM_SET) {
        return;
    }
    thread = current_hip_thread();
    if (record.phase == ROCPROFILER_CALLBACK_PHASE_ENTER) {
        const rocprofiler_callback_tracing_hip_stream_data_t *stream = record.payload;

        if (thread->depth < XPROBE_STREAM_DEPTH) {
            thread->streams[thread->depth] = (uint32_t)stream->stream_id.handle;
        }
        ++thread->depth;
    } else if (record.phase == ROCPROFILER_CALLBACK_PHASE_EXIT && thread->depth != 0U) {
        /* The first exit of a capture may belong to a call before it. */
        --thread->depth;
    }
}

/* Around each launch call, in captures where kernels may have no ID. */
static void launch_callback(rocprofiler_callback_tracing_record_t record,
                            rocprofiler_user_data_t *user_data, void *data)
{
    (void)user_data;
    (void)data;
    if (record.kind != ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API) {
        return;
    }
    if (record.phase == ROCPROFILER_CALLBACK_PHASE_ENTER) {
        const rocprofiler_callback_tracing_hip_api_data_t *call = record.payload;
        const char *name = launched_kernel_name(record.operation, &call->args);

        current_hip_thread()->kernel = name;
    } else if (record.phase == ROCPROFILER_CALLBACK_PHASE_EXIT) {
        current_hip_thread()->kernel = NULL;
    }
}

/* The SDK submits a kernel or copy on this thread. */
static int submission_callback(rocprofiler_thread_id_t thread_id,
                               rocprofiler_context_id_t context,
                               rocprofiler_external_correlation_id_request_kind_t kind,
                               rocprofiler_tracing_operation_t operation, uint64_t internal,
                               rocprofiler_user_data_t *external, void *data)
{
    const struct xprobe_hip_thread *thread = current_hip_thread();
    uint64_t number =
        atomic_fetch_add_explicit(&submission_count, 1U, memory_order_acq_rel) + 1U;
    struct xprobe_submission *submission = &submissions[number % XPROBE_SUBMISSION_CAPACITY];
    int stream_known = thread->depth != 0U && thread->depth <= XPROBE_STREAM_DEPTH;

    (void)thread_id;
    (void)context;
    (void)operation;
    (void)internal;
    (void)data;
    atomic_store_explicit(&submission->number, 0U, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&submission->stream,
                          stream_known ? thread->streams[thread->depth - 1U] + 1U : 0U,
                          memory_order_relaxed);
    atomic_store_explicit(&submission->kernel,
                          kind == ROCPROFILER_EXTERNAL_CORRELATION_REQUEST_KERNEL_DISPATCH
                              ? thread->kernel
                              : NULL,
                          memory_order_relaxed);
    atomic_store_explicit(&submission->number, number, memory_order_release);
    external->value = number;
    return 0;
}

struct xprobe_submitted {
    uint32_t stream;
    const char *kernel;
};

/* Count a finished kernel or copy and look its submission up. Returns 0 for
 * one an earlier capture submitted. A slot reused since, after a quarter of a
 * million later submissions, leaves the stream unknown. */
static int finish_submission(uint64_t number, uint32_t queue, struct xprobe_submitted *found)
{
    const struct xprobe_submission *submission = &submissions[number % XPROBE_SUBMISSION_CAPACITY];

    found->stream = streams_tracked != 0 ? XPROBE_CUPTI_VALUE_UNKNOWN : queue;
    found->kernel = NULL;
    if (submissions_tracked == 0) {
        return 1;
    }
    if (number <= atomic_load_explicit(&submissions_before_capture, memory_order_relaxed)) {
        return 0;
    }
    if (atomic_load_explicit(&submission->number, memory_order_acquire) == number) {
        uint32_t stream = atomic_load_explicit(&submission->stream, memory_order_relaxed);
        const char *kernel = atomic_load_explicit(&submission->kernel, memory_order_relaxed);

        atomic_thread_fence(memory_order_acquire);
        if (atomic_load_explicit(&submission->number, memory_order_relaxed) == number) {
            if (stream != 0U) {
                found->stream = stream - 1U;
            }
            found->kernel = kernel;
        }
    }
    atomic_fetch_add_explicit(&submissions_finished, 1U, memory_order_release);
    return 1;
}

/* Kernels and copies this capture submitted that have not finished. */
static uint64_t submissions_running(void)
{
    /* Finished first: one submitted in between only counts as running. */
    uint64_t finished = atomic_load_explicit(&submissions_finished, memory_order_acquire);
    uint64_t submitted = atomic_load_explicit(&submission_count, memory_order_acquire) -
                         atomic_load_explicit(&submissions_before_capture, memory_order_relaxed);

    return submissions_tracked == 0 || submitted < finished ? 0U : submitted - finished;
}
