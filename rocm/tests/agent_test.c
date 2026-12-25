/* The ROCm Agent against a stand-in rocprofiler-sdk (fake_sdk.c), without a
 * GPU: what each capture mode records, what falls outside the capture, and
 * what happens when the SDK misbehaves. */
#include "../src/rocm_agent.c"

#include "fake_sdk.h"

#define CHECK(condition)                                                            \
    do {                                                                            \
        if (!(condition)) {                                                         \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);         \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

enum { HIP_LAUNCH = 0, HIP_LAUNCH_SPT = 1, HIP_MEMCPY = 2, HIP_HOST_FUNC = 3, HIP_MODULE_LAUNCH = 4 };
#define SDK_OFFSET INT64_C(5000000000000)

static uint64_t sdk_now(void)
{
    rocprofiler_timestamp_t now;

    CHECK(rocprofiler_get_timestamp(&now) == ROCPROFILER_STATUS_SUCCESS);
    return now;
}

static struct xprobe_cupti_control_request request(uint32_t mode, uint64_t capacity)
{
    struct xprobe_cupti_control_request result;

    memset(&result, 0, sizeof(result));
    result.capture_mode = mode;
    result.record_capacity = capacity;
    return result;
}

static struct xprobe_cupti_filter *add_filter(struct xprobe_cupti_control_request *arm,
                                              uint32_t kind)
{
    struct xprobe_cupti_filter *filter = &arm->filters[arm->filter_count++];

    filter->record_kind = kind;
    return filter;
}

/* The reply a client would read for records from `offset`. */
struct reply {
    struct xprobe_cupti_output_header header;
    struct xprobe_cupti_clock_table clock;
    struct xprobe_cupti_record records[256];
};

static void read_reply(uint64_t offset, struct reply *reply)
{
    char path[] = "/tmp/xprobe-rocm-test-XXXXXX";
    int descriptor = mkstemp(path);
    ssize_t length;

    CHECK(descriptor >= 0 && unlink(path) == 0);
    CHECK(write_capture(descriptor, 0, offset) == 0);
    memset(reply, 0, sizeof(*reply));
    CHECK(lseek(descriptor, 0, SEEK_SET) == 0);
    length = read(descriptor, reply, sizeof(*reply));
    CHECK(length == (ssize_t)(sizeof(reply->header) + sizeof(reply->clock) +
                              reply->header.record_count * sizeof(reply->records[0])));
    close(descriptor);
}

static void launch(uint64_t kernel_id, uint64_t correlation, uint64_t agent, uint64_t start_ns,
                   uint64_t duration_ns, int after_flushes)
{
    const struct fake_kernel kernel = {.kernel_id = kernel_id,
                                       .correlation = correlation,
                                       .agent = agent,
                                       .start_ns = start_ns,
                                       .end_ns = start_ns + duration_ns,
                                       .after_flushes = after_flushes};

    fake_sdk_kernel(&kernel);
}

/* Another thread is registering a runtime. */
static int registration_busy;

/* A target that used HIP before xprobe came. */
static rocprofiler_register_error_code_t
two_runtimes(rocprofiler_register_registration_info_cb_t callback, void *data)
{
    if (registration_busy != 0) {
        /* The library lists a runtime only late in its registration. */
        return ROCP_REG_SUCCESS;
    }

    rocprofiler_register_registration_info_t hsa = {.common_name = "hsa"};
    rocprofiler_register_registration_info_t hip_info = {.common_name = "hip"};

    CHECK(callback(&hsa, data) == 0 && callback(&hip_info, data) == 0);
    return ROCP_REG_SUCCESS;
}

static int tables_handed_over;
static int fake_invoke_nonpropagated(void)
{
    if (registration_busy != 0) {
        return ROCP_REG_DEADLOCK;
    }
    ++tables_handed_over;
    return 0;
}

/* HIP_VISIBLE_DEVICES=1,0: HIP numbers the two GPUs the other way around. */
static int fake_device_count(int *count)
{
    *count = 2;
    return 0;
}

static int fake_pci_address(char *address, int length, int device)
{
    return snprintf(address, (size_t)length, "0001:%02x:02.1", device == 0 ? 0x43 : 0x42) <= 0;
}

static const char *fake_name_by_function(void *function)
{
    /* The Agent's own HIP call is not the target's. */
    fake_sdk_hip_call(HIP_HOST_FUNC, 999U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    return function == (void *)&tables_handed_over ? "_Z6modulev" : NULL;
}

static const char *fake_name_by_stub(const void *stub, void *stream)
{
    return stub == (const void *)&tables_handed_over && stream == NULL ? "_Z4stubv" : NULL;
}

static void an_sdk_in_use_is_reported(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    fake_sdk.initialized = 1;
    fake_sdk.version[1] = 1U;
    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    CHECK(atomic_load(&stop_reason) == XPROBE_CUPTI_STOP_ROCM_SDK_IN_USE);
    CHECK(fake_sdk.configured == 0);
    fake_sdk.initialized = 0;
}

static void refused_configuration_is_reported(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    fake_sdk.refuse_configure = 1;
    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    CHECK(atomic_load(&capture_state) == XPROBE_CUPTI_CAPTURE_FAILED);
    CHECK(atomic_load(&stop_reason) == XPROBE_CUPTI_STOP_ROCM_SDK_IN_USE);
    CHECK(tables_handed_over == 0);
    fake_sdk.refuse_configure = 0;
}

/* The refusal does not outlast its cause: the next ARM hands them over. */
static void refused_tables_are_tried_again(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    registration_busy = 1;
    /* The error comes after the SDK set the Agent up. */
    fake_sdk.fail_configured = 1;
    (void)arm_capture(&arm);
    CHECK(tables_handed_over == 0);
    registration_busy = 0;
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    CHECK(tables_handed_over == 1 && queues_missed != 0 && kernel_names_missed != 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
}

static void old_sdks_are_not_asked_for_streams(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);
    static struct reply reply;

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    streams_tracked = 0;
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    /* Code objects, launches, and kernels. */
    CHECK(fake_sdk_contexts_started() == 3);
    launch(7U, 1U, 102U, sdk_now(), 1U, 2);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    /* The queue stands in for the stream. */
    CHECK(reply.header.record_count == 1U && reply.records[0].stream_id == 5U);
    streams_tracked = 1;
}

static void kernels_pair_with_their_launch(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);
    struct xprobe_cupti_filter *api;
    static struct reply reply;
    uint64_t now;

    api = add_filter(&arm, XPROBE_CUPTI_CUDA_API_ENTRY);
    api->api_domain = XPROBE_HIP_RUNTIME_DOMAIN;
    api->name_match = XPROBE_CUPTI_NAME_EXACT;
    strcpy(api->name, "hipLaunchKernel");
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_END);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    CHECK(tables_handed_over == 1);
    /* Code objects, HIP calls, streams, launches, and kernels; no copies. */
    CHECK(fake_sdk_contexts_started() == 5);
    fake_sdk_load_kernel(7U, "_Z6kernelPf.kd");

    now = sdk_now();
    fake_sdk_hip_call(HIP_LAUNCH_SPT, 41U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    fake_sdk_hip_call(HIP_LAUNCH_SPT, 41U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    fake_sdk_hip_call(HIP_MEMCPY, 42U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    fake_sdk_stream(5U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    launch(7U, 41U, 103U, now, 1000U, 0);
    launch(9U, 43U, 102U, now, 2000U, 0);
    CHECK(deliver_completed_buffers() == XPROBE_CUPTI_AGENT_READY);
    /* Queued at STOP and finished shortly after: still part of the capture. */
    launch(7U, 44U, 103U, sdk_now(), 10U, 3);
    fake_sdk_stream(5U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    CHECK(fake_sdk_contexts_started() == 1);

    read_reply(0U, &reply);
    CHECK(reply.header.capture_state == XPROBE_CUPTI_CAPTURE_STOPPED);
    CHECK(reply.header.stop_reason == XPROBE_CUPTI_STOP_REQUESTED);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM) != 0U);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS) != 0U);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_QUEUES_MISSED) != 0U);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED) == 0U);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNNAMED) != 0U);
    CHECK(reply.header.record_count == 7U && reply.header.observed_records == 7U);
    CHECK(reply.header.cupti_dropped_records == 0U);
    /* The _spt variant goes by the plain name; the exit was not selected. */
    CHECK(reply.records[0].kind == XPROBE_CUPTI_CUDA_API_ENTRY);
    CHECK(strcmp(reply.records[0].name, "hipLaunchKernel") == 0);
    CHECK(reply.records[0].correlation_id == 41U);
    for (size_t index = 1U; index < 7U; index += 2U) {
        const struct xprobe_cupti_record *start = &reply.records[index];

        CHECK(start[0].kind == XPROBE_CUPTI_GPU_KERNEL_START);
        CHECK(start[1].kind == XPROBE_CUPTI_GPU_KERNEL_END);
        CHECK(start[0].correlation_id == start[1].correlation_id);
        CHECK(start[0].stream_id == 5U && start[0].tid == 77U && start[0].callback_domain == 0U);
        /* 1000 work-items in groups of 64 are 16 groups. */
        CHECK(start[0].grid_x == 16U && start[0].grid_y == 2U && start[0].block_x == 64U);
        /* Timestamps moved to CLOCK_MONOTONIC. */
        CHECK(start[0].timestamp_ns + 1000000000U > capture_start_timestamp_ns &&
              start[0].timestamp_ns < capture_start_timestamp_ns + 60000000000U);
        if (start[0].correlation_id == 43U) {
            CHECK(strcmp(start[0].name, "unknown_kernel") == 0 && start[0].device_id == 1U);
            CHECK(start[1].timestamp_ns - start[0].timestamp_ns == 2000U);
        } else {
            CHECK(strcmp(start[0].name, "_Z6kernelPf") == 0 && start[0].device_id == 0U);
        }
    }
    /* A second STOP or CLOSE changes nothing. */
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(7U, &reply);
    CHECK(reply.header.record_count == 0U && reply.header.record_offset == 7U);
}

/* Code objects loaded before the SDK leave every kernel with ID 0. */
static void launch_calls_name_kernels_without_an_id(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);
    static struct reply reply;
    const char *const names[] = {"_Z4stubv", "_Z6modulev", "unknown_kernel"};

    add_filter(&arm, XPROBE_CUPTI_CUDA_API_ENTRY)->api_domain = XPROBE_HIP_RUNTIME_DOMAIN;
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    fake_sdk_hip_arguments(&tables_handed_over, NULL);
    fake_sdk_hip_call(HIP_LAUNCH, 1U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    launch(0U, 1U, 102U, sdk_now(), 1U, 0);
    fake_sdk_hip_call(HIP_LAUNCH, 1U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    fake_sdk_hip_call(HIP_MODULE_LAUNCH, 2U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    launch(0U, 2U, 102U, sdk_now(), 1U, 0);
    fake_sdk_hip_call(HIP_MODULE_LAUNCH, 2U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    launch(0U, 3U, 102U, sdk_now(), 1U, 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 5U);
    for (size_t index = 0U; index < 5U; ++index) {
        const struct xprobe_cupti_record *record = &reply.records[index];

        CHECK(record->correlation_id >= 1U && record->correlation_id <= 3U);
        CHECK(strcmp(record->name, record->kind == XPROBE_CUPTI_GPU_KERNEL_START
                                       ? names[record->correlation_id - 1U]
                                   : record->correlation_id == 1U ? "hipLaunchKernel"
                                                                  : "hipModuleLaunchKernel") == 0);
    }
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNNAMED) != 0U);
}

static void work_that_outlasts_stop_is_reported(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);
    static struct reply reply;

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 1U, 102U, sdk_now(), 1U, 0);
    /* STOP flushes 100 times. */
    launch(7U, 2U, 102U, sdk_now(), 1U, 101);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 1U);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED) != 0U);
    /* It arrives in the next capture, which did not submit it. */
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 3U, 102U, sdk_now(), 1U, 3);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 1U && reply.records[0].correlation_id == 3U);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED) == 0U);
}

static void a_failed_allocation_reports_no_records(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);
    static struct reply reply;

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 1U, 102U, sdk_now(), 1U, 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    arm.record_capacity = UINT64_MAX;
    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 0U);
    CHECK(reply.header.capture_state == XPROBE_CUPTI_CAPTURE_FAILED);
}

static void *capture_until_exit(void *unused)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 1U, 102U, sdk_now(), 1U, 1000);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    return unused;
}

/* The finalizer returns once no thread is inside the SDK, and STOP gives up
 * waiting for the kernel. */
static void exit_waits_for_the_control_thread(void)
{
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 100000000};
    pthread_t thread;
    uint64_t before;
    uint64_t after;

    CHECK(pthread_create(&thread, NULL, capture_until_exit, NULL) == 0);
    (void)nanosleep(&pause, NULL);
    before = sdk_now();
    fake_sdk_finalize();
    CHECK(atomic_load(&sdk_calls) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    after = sdk_now();
    CHECK(after - before < 500000000U);
    CHECK(enter_sdk() == 0);
    CHECK(atomic_load(&activity_unaligned) == 0);
}

static void activity_outside_the_capture_is_left_out(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);
    static struct reply reply;
    uint64_t before = sdk_now();

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_END);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 1U, 102U, before - 1000U, 10U, 0);
    /* Running at ARM: kept, so work that overlaps the capture shows. */
    launch(7U, 2U, 102U, before - 1000U, 1000000000U, 0);
    /* The SDK lost its times: counted, not guessed. */
    launch(7U, 3U, 102U, 0U, 0U, 0);
    fake_sdk.report_drops = 5U;
    /* Starts well after STOP. */
    launch(7U, 4U, 102U, sdk_now() + 60000000000U, 10U, 2);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 2U && reply.records[0].correlation_id == 2U);
    CHECK(reply.clock.records_before_arm == 1U && reply.clock.records_after_stop == 1U);
    CHECK(reply.header.cupti_dropped_records == 6U);
    /* The SDK's count only grows; the next capture starts from it. */
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    fake_sdk.report_drops = 7U;
    launch(7U, 5U, 102U, sdk_now(), 10U, 0);
    launch(7U, 6U, 102U, sdk_now(), 10U, 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.cupti_dropped_records == 2U);
}

static void copies_keep_direction_and_size(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);
    static struct reply reply;
    const struct {
        int operation;
        uint64_t source;
        uint64_t destination;
        uint32_t kind;
        uint32_t device;
    } copies[] = {
        {ROCPROFILER_MEMORY_COPY_HOST_TO_DEVICE, 100U, 103U, 1U, 0U},
        {ROCPROFILER_MEMORY_COPY_DEVICE_TO_HOST, 102U, 100U, 2U, 1U},
        {ROCPROFILER_MEMORY_COPY_DEVICE_TO_DEVICE, 102U, 102U, 8U, 1U},
        {ROCPROFILER_MEMORY_COPY_DEVICE_TO_DEVICE, 103U, 102U, 10U, 0U},
        /* As some SDKs report a copy between GPUs. */
        {ROCPROFILER_MEMORY_COPY_DEVICE_TO_HOST, 103U, 102U, 10U, 0U},
        {ROCPROFILER_MEMORY_COPY_HOST_TO_HOST, 100U, 100U, 9U, XPROBE_CUPTI_VALUE_UNKNOWN},
    };

    add_filter(&arm, XPROBE_CUPTI_GPU_MEMCPY_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    for (size_t index = 0U; index < 6U; ++index) {
        uint64_t now = sdk_now();

        fake_sdk_copy(copies[index].operation, copies[index].source, copies[index].destination,
                      UINT64_C(0x100000002), now, now + 5U);
        CHECK(deliver_completed_buffers() == XPROBE_CUPTI_AGENT_READY);
    }
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 6U);
    for (size_t index = 0U; index < 6U; ++index) {
        CHECK(reply.records[index].grid_z == copies[index].kind);
        CHECK(reply.records[index].device_id == copies[index].device);
        CHECK(reply.records[index].grid_x == 2U && reply.records[index].grid_y == 1U);
    }
}

static void kernels_belong_to_the_innermost_stream(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 64U);
    static struct reply reply;
    const uint32_t expected[] = {XPROBE_CUPTI_VALUE_UNKNOWN, 0U, 9U, 0U, XPROBE_CUPTI_VALUE_UNKNOWN};

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    /* The exit of a call that began before the capture. */
    fake_sdk_stream(3U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    launch(7U, 1U, 102U, sdk_now(), 1U, 0);
    /* 0 is HIP's default stream; a call on stream 9 runs inside another. */
    fake_sdk_stream(0U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    launch(7U, 2U, 102U, sdk_now(), 1U, 0);
    fake_sdk_stream(9U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    launch(7U, 3U, 102U, sdk_now(), 1U, 0);
    fake_sdk_stream(9U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    launch(7U, 4U, 102U, sdk_now(), 1U, 0);
    fake_sdk_stream(0U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    launch(7U, 5U, 102U, sdk_now(), 1U, 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 5U);
    for (size_t index = 0U; index < 5U; ++index) {
        CHECK(reply.records[index].correlation_id >= 1U &&
              reply.records[index].correlation_id <= 5U);
        CHECK(reply.records[index].stream_id ==
              expected[reply.records[index].correlation_id - 1U]);
    }

    /* STOP inside a call: its entry does not reach the next capture. */
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    fake_sdk_stream(4U, ROCPROFILER_CALLBACK_PHASE_ENTER);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    fake_sdk_stream(4U, ROCPROFILER_CALLBACK_PHASE_EXIT);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 6U, 102U, sdk_now(), 1U, 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 1U &&
          reply.records[0].stream_id == XPROBE_CUPTI_VALUE_UNKNOWN);
}

static void aggregates_and_rings(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_AGGREGATE, 8U);
    static struct reply reply;
    uint64_t now;

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_END);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    now = sdk_now();
    for (uint64_t index = 1U; index <= 3U; ++index) {
        launch(7U, index, 102U, now, index * 100U, 0);
    }
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_count == 1U && reply.header.observed_records == 3U);
    {
        const struct xprobe_cupti_aggregate_record *group = (const void *)&reply.records[0];

        CHECK(group->count == 3U && group->total_duration_ns == 600U);
        CHECK(group->min_duration_ns == 100U && group->max_duration_ns == 300U);
        CHECK(strcmp(group->name, "_Z6kernelPf") == 0);
    }

    /* A ring of 4 keeps the newest records and says where they begin. */
    arm.capture_mode = XPROBE_CUPTI_CAPTURE_RING;
    arm.record_capacity = 4U;
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    now = sdk_now();
    for (uint64_t index = 1U; index <= 5U; ++index) {
        launch(7U, index, 102U, now, 100U, 0);
        CHECK(deliver_completed_buffers() == XPROBE_CUPTI_AGENT_READY);
    }
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK(reply.header.record_offset == 6U && reply.header.record_count == 4U);
    CHECK(reply.records[0].correlation_id == 4U && reply.records[3].correlation_id == 5U);
}

static void a_full_capture_stops(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 2U);
    static struct reply reply;

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_END);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    launch(7U, 1U, 102U, sdk_now(), 1U, 0);
    launch(7U, 2U, 102U, sdk_now(), 1U, 0);
    launch(7U, 3U, 102U, sdk_now(), 1U, 0);
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED) == 0U);
    CHECK(reply.header.capture_state == XPROBE_CUPTI_CAPTURE_LIMIT_REACHED);
    CHECK(reply.header.stop_reason == XPROBE_CUPTI_STOP_RECORD_LIMIT);
    CHECK(reply.header.record_count == 2U && reply.header.observed_records > 2U);
}

static void a_moved_clock_is_unaligned(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);
    static struct reply reply;

    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
    /* CLOCK_BOOTTIME moves on when the machine sleeps. */
    fake_sdk.clock_offset_ns += 2000000000;
    CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
    read_reply(0U, &reply);
    CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS) == 0U);
}

static void bad_requests_are_refused(void)
{
    struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);
    struct xprobe_cupti_filter *api;

    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    add_filter(&arm, XPROBE_CUPTI_NVTX_RANGE_START);
    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);
    api = add_filter(&arm, XPROBE_CUPTI_CUDA_API_ENTRY);
    api->name_match = XPROBE_CUPTI_NAME_EXACT;
    strcpy(api->name, "hipNoSuchFunction");
    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    CHECK(atomic_load(&capture_state) == XPROBE_CUPTI_CAPTURE_FAILED);
    CHECK(atomic_load(&stop_reason) == XPROBE_CUPTI_STOP_ROCM_UNKNOWN_API);
    /* A context that does not start fails the capture and leaves none on. */
    arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 16U);
    add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
    fake_sdk.fail_start = 1;
    CHECK(arm_capture(&arm) != XPROBE_CUPTI_AGENT_READY);
    CHECK(atomic_load(&capture_state) == XPROBE_CUPTI_CAPTURE_FAILED);
    fake_sdk.fail_start = 0;
    CHECK(fake_sdk_contexts_started() == 1);
}

static _Atomic int stress_stop;

static void *call_hip(void *unused)
{
    /* The record's low 32 bits hold the low 12 of the thread ID. */
    uint64_t thread = (uint64_t)current_tid() << 20U;

    for (uint64_t call = 1U; atomic_load(&stress_stop) == 0; ++call) {
        uint64_t correlation = thread | (call & 0xFFFFFU);

        fake_sdk_hip_call(HIP_LAUNCH, correlation, ROCPROFILER_CALLBACK_PHASE_ENTER);
        fake_sdk_hip_call(HIP_LAUNCH, correlation, ROCPROFILER_CALLBACK_PHASE_EXIT);
    }
    return unused;
}

/* Captures start and stop while other threads keep calling HIP: every record
 * the Agent counted comes back whole. */
static void captures_stop_cleanly_under_load(void)
{
    static struct reply reply;
    pthread_t threads[4];

    for (size_t index = 0U; index < 4U; ++index) {
        CHECK(pthread_create(&threads[index], NULL, call_hip, NULL) == 0);
    }
    for (int round = 0; round < 200; ++round) {
        struct xprobe_cupti_control_request arm = request(
            round % 2 == 0 ? XPROBE_CUPTI_CAPTURE_EXACT : XPROBE_CUPTI_CAPTURE_RING, 128U);

        add_filter(&arm, XPROBE_CUPTI_CUDA_API_ENTRY);
        add_filter(&arm, XPROBE_CUPTI_CUDA_API_EXIT);
        CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
        sched_yield();
        CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
        read_reply(0U, &reply);
        CHECK(round % 2 != 0 || reply.header.record_count ==
                                    (reply.header.observed_records < 128U
                                         ? reply.header.observed_records
                                         : 128U));
        for (uint64_t index = 0U; index < reply.header.record_count; ++index) {
            CHECK(strcmp(reply.records[index].name, "hipLaunchKernel") == 0);
            /* Fields of one record come from one call. */
            CHECK((reply.records[index].tid & 0xFFFU) == reply.records[index].correlation_id >> 20U);
        }
    }
    atomic_store(&stress_stop, 1);
    for (size_t index = 0U; index < 4U; ++index) {
        CHECK(pthread_join(threads[index], NULL) == 0);
    }
}

/* Launch on one stream and one kernel per thread, faster than captures come
 * and go. */
static void *launch_kernels(void *argument)
{
    uint64_t stream = (uint64_t)(uintptr_t)argument;
    /* Even threads launch the kernel fake_name_by_stub() knows. */
    const void *stub = stream % 2U == 0U ? (const void *)&tables_handed_over : &stress_stop;

    for (uint64_t call = 1U; atomic_load(&stress_stop) == 0; ++call) {
        fake_sdk_stream(stream, ROCPROFILER_CALLBACK_PHASE_ENTER);
        fake_sdk_launch(stub, 0U, stream << 20U | (call & 0xFFFFFU), 102U);
        fake_sdk_stream(stream, ROCPROFILER_CALLBACK_PHASE_EXIT);
        if (call % 64U == 0U) {
            sched_yield();
        }
    }
    return NULL;
}

/* Kernels keep their own thread's stream and name. */
static void submissions_do_not_mix(void)
{
    static struct reply reply;
    pthread_t threads[4];
    uint64_t kept = 0U;

    atomic_store(&stress_stop, 0);
    for (size_t index = 0U; index < 4U; ++index) {
        CHECK(pthread_create(&threads[index], NULL, launch_kernels,
                             (void *)(uintptr_t)(index + 1U)) == 0);
    }
    for (int round = 0; round < 100; ++round) {
        struct xprobe_cupti_control_request arm = request(XPROBE_CUPTI_CAPTURE_EXACT, 200U);
        const struct timespec pause = {.tv_sec = 0, .tv_nsec = 200000};

        add_filter(&arm, XPROBE_CUPTI_GPU_KERNEL_START);
        CHECK(arm_capture(&arm) == XPROBE_CUPTI_AGENT_READY);
        (void)nanosleep(&pause, NULL);
        CHECK(stop_capture() == XPROBE_CUPTI_AGENT_READY);
        read_reply(0U, &reply);
        CHECK((reply.header.feature_flags & XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED) == 0U);
        for (uint64_t index = 0U; index < reply.header.record_count; ++index) {
            const struct xprobe_cupti_record *record = &reply.records[index];
            uint32_t stream = (uint32_t)(record->correlation_id >> 20U);

            /* A call that began before ARM has no stream or name here. */
            CHECK(record->stream_id == stream ||
                  record->stream_id == XPROBE_CUPTI_VALUE_UNKNOWN);
            CHECK(strcmp(record->name, stream % 2U == 0U ? "_Z4stubv" : "unknown_kernel") == 0 ||
                  strcmp(record->name, "unknown_kernel") == 0);
            kept += record->stream_id == stream;
        }
    }
    CHECK(kept != 0U);
    atomic_store(&stress_stop, 1);
    for (size_t index = 0U; index < 4U; ++index) {
        CHECK(pthread_join(threads[index], NULL) == 0);
    }
}

int main(void)
{
    fake_sdk.clock_offset_ns = SDK_OFFSET;
    registration.iterate = two_runtimes;
    registration.invoke_nonpropagated = fake_invoke_nonpropagated;
    agent_pid = getpid();
    hip.device_count = fake_device_count;
    hip.device_pci_address = fake_pci_address;
    hip.by_function = fake_name_by_function;
    hip.by_stub = fake_name_by_stub;
    an_sdk_in_use_is_reported();
    refused_configuration_is_reported();
    refused_tables_are_tried_again();
    old_sdks_are_not_asked_for_streams();
    kernels_pair_with_their_launch();
    launch_calls_name_kernels_without_an_id();
    activity_outside_the_capture_is_left_out();
    work_that_outlasts_stop_is_reported();
    copies_keep_direction_and_size();
    kernels_belong_to_the_innermost_stream();
    aggregates_and_rings();
    a_full_capture_stops();
    a_moved_clock_is_unaligned();
    bad_requests_are_refused();
    captures_stop_cleanly_under_load();
    a_failed_allocation_reports_no_records();
    submissions_do_not_mix();
    exit_waits_for_the_control_thread();
    /* One configuration serves every capture. */
    CHECK(fake_sdk.configured == 2);
    puts("rocm agent: ok");
    return 0;
}
