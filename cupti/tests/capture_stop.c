/* Runs the Agent against a stand-in CUPTI, without a GPU, to check what a
 * capture reports when a callback is held up during STOP and, on CUDA 12,
 * when calibration is held up or the wall clock is set during the capture;
 * and, on CUDA 13, that STOP gives CUPTI its own clock back. */
#include "../src/cupti_agent.c"

#include <assert.h>
#include <signal.h>
#include <sys/mman.h>

#define STOP_RACES 200000

static CUpti_CallbackFunc subscriber_callback;
static CUpti_BuffersCallbackCompleteFunc buffer_completed;
#if CUPTI_API_VERSION < 130000
/* CUPTI's clock minus CLOCK_MONOTONIC, and a delay for one read of it. */
static _Atomic int64_t fake_clock_offset;
static _Atomic int fake_clock_stalls;

static uint64_t now(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000U + (uint64_t)t.tv_nsec;
}
#endif

static void sleep_ms(long ms)
{
    struct timespec t = {.tv_sec = ms / 1000, .tv_nsec = ms % 1000 * 1000000};

    while (nanosleep(&t, &t) != 0) {
    }
}

#define SUCCEEDS(name, ...)            \
    CUptiResult CUPTIAPI name(__VA_ARGS__) \
    {                                  \
        return CUPTI_SUCCESS;          \
    }

#pragma GCC diagnostic ignored "-Wunused-parameter"
SUCCEEDS(cuptiActivityEnable, CUpti_ActivityKind kind)
SUCCEEDS(cuptiActivityDisable, CUpti_ActivityKind kind)
SUCCEEDS(cuptiActivityFlushAll, uint32_t flag)
SUCCEEDS(cuptiEnableCallback, uint32_t enable, CUpti_SubscriberHandle handle,
         CUpti_CallbackDomain domain, CUpti_CallbackId id)
SUCCEEDS(cuptiEnableDomain, uint32_t enable, CUpti_SubscriberHandle handle,
         CUpti_CallbackDomain domain)
SUCCEEDS(cuptiUnsubscribe, CUpti_SubscriberHandle handle)
SUCCEEDS(cuptiNvtxInitialize, void *table)
SUCCEEDS(cuptiNvtxInitialize2, void *table)
#if CUPTI_API_VERSION >= 130000
/* As on WSL: CUPTI's default clock is neither the wall clock nor
 * CLOCK_MONOTONIC. */
static uint64_t default_clock(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC_RAW, &t);
    return (uint64_t)t.tv_sec * 1000000000U + (uint64_t)t.tv_nsec;
}

static CUpti_TimestampCallbackFunc registered_clock = default_clock;

CUptiResult CUPTIAPI cuptiActivityRegisterTimestampCallback(CUpti_TimestampCallbackFunc function)
{
    registered_clock = function;
    return CUPTI_SUCCESS;
}
#endif

CUptiResult CUPTIAPI cuptiActivityGetNextRecord(uint8_t *buffer, size_t size,
                                                CUpti_Activity **record)
{
    return CUPTI_ERROR_MAX_LIMIT_REACHED;
}

CUptiResult CUPTIAPI cuptiActivityGetNumDroppedRecords(CUcontext context, uint32_t stream,
                                                       size_t *dropped)
{
    *dropped = 0U;
    return CUPTI_SUCCESS;
}

CUptiResult CUPTIAPI cuptiActivityRegisterCallbacks(CUpti_BuffersCallbackRequestFunc request,
                                                    CUpti_BuffersCallbackCompleteFunc complete)
{
    buffer_completed = complete;
    return CUPTI_SUCCESS;
}

CUptiResult CUPTIAPI cuptiSubscribe(CUpti_SubscriberHandle *handle, CUpti_CallbackFunc callback,
                                    void *data)
{
    subscriber_callback = callback;
    return CUPTI_SUCCESS;
}

CUptiResult CUPTIAPI cuptiGetCallbackName(CUpti_CallbackDomain domain, uint32_t id,
                                          const char **name)
{
    *name = "fake";
    return CUPTI_SUCCESS;
}

CUptiResult CUPTIAPI cuptiGetResultString(CUptiResult result, const char **text)
{
    *text = "fake";
    return CUPTI_SUCCESS;
}

CUptiResult CUPTIAPI cuptiGetVersion(uint32_t *version)
{
    *version = CUPTI_API_VERSION >= 130000 ? 130003U : CUPTI_API_VERSION;
    return CUPTI_SUCCESS;
}

CUptiResult CUPTIAPI cuptiGetTimestamp(uint64_t *timestamp)
{
#if CUPTI_API_VERSION >= 130000
    *timestamp = registered_clock();
#else
    int stalls = atomic_load(&fake_clock_stalls);

    *timestamp = now() + (uint64_t)atomic_load(&fake_clock_offset);
    if (stalls > 0) {
        /* Switched out between the two clocks. */
        atomic_fetch_sub(&fake_clock_stalls, 1);
        sleep_ms(3);
    }
#endif
    return CUPTI_SUCCESS;
}

/* The page of the record a callback writes: its first write faults, and the
 * handler holds the callback there after the record was claimed. */
static void *held_page;
static size_t held_size;
static _Atomic int writer_held;

static void hold_writer(int signal_number, siginfo_t *info, void *context)
{
    uint8_t *address = info->si_addr;

    (void)signal_number;
    (void)context;
    if (address < (uint8_t *)held_page || address >= (uint8_t *)held_page + held_size) {
        abort();
    }
    atomic_store(&writer_held, 1);
    sleep_ms(300);
    if (mprotect(held_page, held_size, PROT_READ | PROT_WRITE) != 0) {
        abort();
    }
}

static void api_call(void)
{
    CUpti_CallbackData data;

    memset(&data, 0, sizeof(data));
    data.callbackSite = CUPTI_API_ENTER;
    data.functionName = "cuLaunchKernel";
    data.correlationId = 1U;
    subscriber_callback(NULL, CUPTI_CB_DOMAIN_DRIVER_API, CUPTI_DRIVER_TRACE_CBID_cuLaunchKernel,
                        &data);
}

static void *held_api_call(void *unused)
{
    api_call();
    return unused;
}

static struct xprobe_cupti_control_request request_for(uint32_t start, uint32_t end)
{
    struct xprobe_cupti_control_request request;

    memset(&request, 0, sizeof(request));
    request.record_capacity = 64U;
    request.capture_mode = XPROBE_CUPTI_CAPTURE_EXACT;
    request.filter_count = 2U;
    request.filters[0].record_kind = start;
    request.filters[1].record_kind = end;
    return request;
}

static void stop_waits_for_a_claimed_record(void)
{
    struct xprobe_cupti_control_request request =
        request_for(XPROBE_CUPTI_CUDA_API_ENTRY, XPROBE_CUPTI_CUDA_API_EXIT);
    struct sigaction action;
    struct xprobe_cupti_record *own_records;
    pthread_t writer;

    request.filters[0].api_domain = CUPTI_CB_DOMAIN_DRIVER_API;
    request.filters[1].api_domain = CUPTI_CB_DOMAIN_DRIVER_API;
    assert(arm_capture(&request) == XPROBE_CUPTI_AGENT_READY);

    memset(&action, 0, sizeof(action));
    action.sa_sigaction = hold_writer;
    action.sa_flags = SA_SIGINFO;
    assert(sigaction(SIGSEGV, &action, NULL) == 0);
    /* The first record sits alone in an inaccessible page. */
    held_size = (size_t)sysconf(_SC_PAGESIZE);
    while (held_size < sizeof(records[0]) * 2U) {
        held_size *= 2U;
    }
    held_page = mmap(NULL, held_size + 64U * sizeof(records[0]), PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(held_page != MAP_FAILED);
    assert(mprotect(held_page, held_size, PROT_NONE) == 0);
    own_records = records;
    records = (struct xprobe_cupti_record *)((uint8_t *)held_page + held_size -
                                              sizeof(records[0]));

    assert(pthread_create(&writer, NULL, held_api_call, NULL) == 0);
    while (atomic_load(&writer_held) == 0) {
        sched_yield();
    }
    /* These are complete, but come after the held record. */
    for (int call = 0; call < 5; ++call) {
        api_call();
    }
    assert(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    advance_committed_records(UINT64_MAX);
    if (atomic_load(&record_count) != 6U || atomic_load(&committed_record_count) != 6U) {
        fprintf(stderr, "STOP returned %llu of %llu records\n",
                (unsigned long long)atomic_load(&committed_record_count),
                (unsigned long long)atomic_load(&record_count));
        exit(1);
    }
    assert(atomic_load(&stop_reason) == XPROBE_CUPTI_STOP_REQUESTED);
    assert(pthread_join(writer, NULL) == 0);
    records = own_records;
}

#if CUPTI_API_VERSION < 130000
static void cuda12_clock_is_calibrated_and_checked(void)
{
    struct xprobe_cupti_control_request request =
        request_for(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END);
    int64_t error;

    atomic_store(&fake_clock_offset, 1000000000000000000LL);
    /* The first reads are held up, as at the start of a throttled slice. */
    atomic_store(&fake_clock_stalls, 5);
    assert(arm_capture(&request) == XPROBE_CUPTI_AGENT_READY);
    error = activity_timestamp_offset_ns + atomic_load(&fake_clock_offset);
    if (error > 100000 || error < -100000) {
        fprintf(stderr, "calibration is off by %lld ns\n", (long long)error);
        exit(1);
    }
    assert(deliver_completed_buffers() == XPROBE_CUPTI_AGENT_READY);
    assert(atomic_load(&activity_clock) != XPROBE_CLOCK_UNALIGNED);
    /* The wall clock is set 200 ms ahead. */
    atomic_fetch_add(&fake_clock_offset, 200000000);
    assert(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    if (atomic_load(&activity_clock) != XPROBE_CLOCK_UNALIGNED) {
        fprintf(stderr, "a moved clock still counts as aligned\n");
        exit(1);
    }
}
#else
static void cuda13_clock_is_given_back(void)
{
    struct xprobe_cupti_control_request request =
        request_for(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END);

    for (int capture = 0; capture < 2; ++capture) {
        assert(arm_capture(&request) == XPROBE_CUPTI_AGENT_READY);
        assert(registered_clock == activity_timestamp);
        assert(stop_capture() == XPROBE_CUPTI_AGENT_READY);
        assert(registered_clock == raw_timestamp);
    }
}
#endif

/* CUPTI delivered the pop during an NVTX capture; the thread runs it in the
 * next one, which keeps no ranges. */
static void a_late_pop_finds_no_range(void)
{
    struct xprobe_cupti_control_request request =
        request_for(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END);
    struct xprobe_cupti_record record;

    assert(arm_capture(&request) == XPROBE_CUPTI_AGENT_READY);
    assert(nvtx_range_capacity == 0U);
    assert(take_nvtx_range(XPROBE_NVTX_RANGE_THREAD, 1U, &record) == 0);
    assert(stop_capture() == XPROBE_CUPTI_AGENT_READY);
}

/* An ARM that cannot allocate still sends a reply, about storage laid out for
 * the capture before it. */
static void a_failed_arm_can_be_answered(uint32_t mode)
{
    struct xprobe_cupti_control_request request =
        request_for(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END);
    int descriptor = open("/dev/null", O_WRONLY);

    assert(descriptor >= 0);
    assert(arm_capture(&request) == XPROBE_CUPTI_AGENT_READY);
    assert(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    request.capture_mode = mode;
    request.record_capacity = UINT64_C(1) << 44U;
    assert(arm_capture(&request) != XPROBE_CUPTI_AGENT_READY);
    (void)write_capture(descriptor, 0, 0U);
    assert(atomic_load(&capture_state) == XPROBE_CUPTI_CAPTURE_FAILED);
    assert(close(descriptor) == 0);
}

/* As a callback does that finds the capture full while STOP ends it. */
static _Atomic int race_round;
static _Atomic int race_filled;

static void *fill_capture(void *unused)
{
    for (int round = 1; round <= STOP_RACES; ++round) {
        while (atomic_load(&race_round) != round) {
        }
        atomic_fetch_add(&capture_writers, 1);
        if (atomic_load(&capture_state) == XPROBE_CUPTI_CAPTURE_ACTIVE) {
            atomic_store(&race_filled, 1);
            atomic_store(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT);
            atomic_store(&capture_state, XPROBE_CUPTI_CAPTURE_LIMIT_REACHED);
        }
        atomic_fetch_sub(&capture_writers, 1);
        atomic_store(&race_round, -round);
    }
    return unused;
}

static void stop_keeps_a_capture_full(void)
{
    pthread_t callback;

    assert(pthread_create(&callback, NULL, fill_capture, NULL) == 0);
    for (int round = 1; round <= STOP_RACES; ++round) {
        atomic_store(&race_filled, 0);
        atomic_store(&stop_reason, XPROBE_CUPTI_STOP_NONE);
        atomic_store(&capture_state, XPROBE_CUPTI_CAPTURE_ACTIVE);
        atomic_store(&race_round, round);
        /* Move STOP across the callback. */
        for (volatile int delay = round % 64; delay > 0; --delay) {
        }
        assert(quiesce_capture_writers() == XPROBE_CUPTI_AGENT_READY);
        while (atomic_load(&race_round) != -round) {
        }
        if (atomic_load(&race_filled) != 0 &&
            (atomic_load(&capture_state) != XPROBE_CUPTI_CAPTURE_LIMIT_REACHED ||
             atomic_load(&stop_reason) != XPROBE_CUPTI_STOP_RECORD_LIMIT)) {
            fprintf(stderr, "STOP hid that the capture was full (round %d)\n", round);
            exit(1);
        }
    }
    assert(pthread_join(callback, NULL) == 0);
}

/* CUPTI returns nothing after STOP's flush. STOP waits for a buffer it still
 * holds, and is quick once it holds none. */
static uint64_t time_stop(void)
{
    struct xprobe_cupti_control_request request =
        request_for(XPROBE_CUPTI_GPU_KERNEL_START, XPROBE_CUPTI_GPU_KERNEL_END);
    uint64_t before;
    uint64_t after;

    assert(arm_capture(&request) == XPROBE_CUPTI_AGENT_READY);
    assert(monotonic_timestamp_ns(&before) == XPROBE_CUPTI_AGENT_READY);
    assert(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    assert(monotonic_timestamp_ns(&after) == XPROBE_CUPTI_AGENT_READY);
    return after - before;
}

static void stop_waits_only_for_held_buffers(void)
{
    uint8_t *buffer;
    size_t size;
    size_t maximum_records;
    uint64_t none_held = time_stop();
    uint64_t one_held;

    activity_buffer_requested(&buffer, &size, &maximum_records);
    assert(buffer != NULL);
    one_held = time_stop();
    /* It outlives its capture and still counts as returned. */
    buffer_completed(NULL, 0U, buffer, size, 0U);
    assert(atomic_load(&outstanding_buffers) == 0);
    if (none_held > 800000000U || one_held < 1000000000U) {
        fprintf(stderr, "STOP took %llu ns with no buffer held and %llu ns with one\n",
                (unsigned long long)none_held, (unsigned long long)one_held);
        exit(1);
    }
}

int main(void)
{
#if CUPTI_API_VERSION < 130000
    cuda12_clock_is_calibrated_and_checked();
#else
    cuda13_clock_is_given_back();
#endif
    stop_waits_for_a_claimed_record();
    a_late_pop_finds_no_range();
    a_failed_arm_can_be_answered(XPROBE_CUPTI_CAPTURE_AGGREGATE);
    a_failed_arm_can_be_answered(XPROBE_CUPTI_CAPTURE_RING);
    stop_keeps_a_capture_full();
    stop_waits_only_for_held_buffers();
    puts("capture stop: ok");
    /* The Agent was never started, so nothing is left to clean up. */
    return 0;
}
