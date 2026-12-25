/* A stand-in librocprofiler-sdk.so.1, so the ROCm Agent can be tested without
 * a GPU: it keeps what the Agent configures and hands over the kernels,
 * copies, and HIP calls the test asks for through fake_sdk.h. */
#include "fake_sdk.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_PENDING 64

struct fake_sdk_controls fake_sdk = {.version = {1U, 5U, 2U}};

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t contexts;
static int context_started[16];
static uint64_t buffers;
static rocprofiler_buffer_tracing_cb_t buffer_callback;
static uint64_t buffer_context[16];
static void *buffer_data[16];
static rocprofiler_tool_finalize_t finalize;
static uint64_t kind_buffer[ROCPROFILER_BUFFER_TRACING_LAST];
static struct {
    rocprofiler_callback_tracing_cb_t callback;
    uint64_t context;
    /* One bit per operation. */
    unsigned operations;
} api_services[4];
static size_t api_service_count;
static rocprofiler_callback_tracing_hip_api_data_t api_call = {.size = sizeof(api_call)};
static rocprofiler_callback_tracing_cb_t code_callback;
static rocprofiler_callback_tracing_cb_t stream_callback;
static uint64_t stream_context;
static rocprofiler_external_correlation_id_request_cb_t request_callback;
static struct {
    uint32_t kind;
    int flushes_left;
    union {
        rocprofiler_buffer_tracing_kernel_dispatch_record_t kernel;
        rocprofiler_buffer_tracing_memory_copy_record_t copy;
    } record;
} pending[MAX_PENDING];
static int pending_count;

static const char *const operations[] = {"hipLaunchKernel", "hipLaunchKernel_spt",
                                         "hipMemcpyAsync", "hipLaunchHostFunc",
                                         "hipModuleLaunchKernel"};

rocprofiler_status_t rocprofiler_get_version(uint32_t *major, uint32_t *minor, uint32_t *patch)
{
    *major = fake_sdk.version[0];
    *minor = fake_sdk.version[1];
    *patch = fake_sdk.version[2];
    return ROCPROFILER_STATUS_SUCCESS;
}

const char *rocprofiler_get_status_string(rocprofiler_status_t status)
{
    (void)status;
    return "fake status";
}

rocprofiler_status_t rocprofiler_get_timestamp(rocprofiler_timestamp_t *timestamp)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    *timestamp = (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec +
                 (uint64_t)fake_sdk.clock_offset_ns;
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_is_initialized(int *status)
{
    *status = fake_sdk.initialized;
    return ROCPROFILER_STATUS_SUCCESS;
}

void fake_sdk_finalize(void)
{
    finalize(NULL);
}

rocprofiler_status_t rocprofiler_force_configure(rocprofiler_configure_func_t configure)
{
    rocprofiler_client_id_t client = {.size = sizeof(client)};
    rocprofiler_tool_configure_result_t *tool;

    ++fake_sdk.configured;
    if (fake_sdk.refuse_configure != 0) {
        return ROCPROFILER_STATUS_ERROR_CONFIGURATION_LOCKED;
    }
    tool = configure(10502U, "1.5.2", 0U, &client);
    finalize = tool != NULL ? tool->finalize : NULL;
    return tool != NULL && tool->initialize(NULL, tool->tool_data) == 0 &&
                   fake_sdk.fail_configured == 0
               ? ROCPROFILER_STATUS_SUCCESS
               : ROCPROFILER_STATUS_ERROR;
}

rocprofiler_status_t rocprofiler_create_context(rocprofiler_context_id_t *context)
{
    context->handle = ++contexts;
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_start_context(rocprofiler_context_id_t context)
{
    if (fake_sdk.fail_start != 0 && context.handle != 1U) {
        return ROCPROFILER_STATUS_ERROR;
    }
    __atomic_store_n(&context_started[context.handle], 1, __ATOMIC_SEQ_CST);
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_stop_context(rocprofiler_context_id_t context)
{
    __atomic_store_n(&context_started[context.handle], 0, __ATOMIC_SEQ_CST);
    return ROCPROFILER_STATUS_SUCCESS;
}

int fake_sdk_contexts_started(void)
{
    int started = 0;

    for (int index = 0; index < 16; ++index) {
        started += __atomic_load_n(&context_started[index], __ATOMIC_SEQ_CST);
    }
    return started;
}

rocprofiler_status_t rocprofiler_create_buffer(rocprofiler_context_id_t context, size_t size,
                                               size_t watermark,
                                               rocprofiler_buffer_policy_t policy,
                                               rocprofiler_buffer_tracing_cb_t callback,
                                               void *data, rocprofiler_buffer_id_t *buffer)
{
    (void)policy;
    if (watermark > size) {
        return ROCPROFILER_STATUS_ERROR_INVALID_ARGUMENT;
    }
    buffer->handle = ++buffers;
    buffer_context[buffer->handle] = context.handle;
    buffer_data[buffer->handle] = data;
    buffer_callback = callback;
    return ROCPROFILER_STATUS_SUCCESS;
}

/* Deliver every pending record of this buffer whose turn has come. */
rocprofiler_status_t rocprofiler_flush_buffer(rocprofiler_buffer_id_t buffer)
{
    pthread_mutex_lock(&mutex);
    for (int index = 0; index < pending_count;) {
        rocprofiler_record_header_t header = {.category = ROCPROFILER_BUFFER_CATEGORY_TRACING,
                                              .kind = pending[index].kind,
                                              .payload = &pending[index].record};
        rocprofiler_record_header_t *headers[1] = {&header};
        rocprofiler_context_id_t context = {.handle = buffer_context[buffer.handle]};

        if (kind_buffer[pending[index].kind] != buffer.handle ||
            pending[index].flushes_left-- > 0) {
            ++index;
            continue;
        }
        buffer_callback(context, buffer, headers, 1U, buffer_data[buffer.handle],
                        fake_sdk.report_drops);
        pending[index] = pending[--pending_count];
    }
    pthread_mutex_unlock(&mutex);
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_configure_callback_tracing_service(
    rocprofiler_context_id_t context, rocprofiler_callback_tracing_kind_t kind,
    const rocprofiler_tracing_operation_t *selected, size_t count,
    rocprofiler_callback_tracing_cb_t callback, void *data)
{
    (void)data;
    if (kind == ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API) {
        unsigned wanted = count == 0U ? ~0U : 0U;

        for (size_t index = 0U; index < count; ++index) {
            wanted |= 1U << selected[index];
        }
        api_services[api_service_count].callback = callback;
        api_services[api_service_count].operations = wanted;
        api_services[api_service_count++].context = context.handle;
    } else if (kind == ROCPROFILER_CALLBACK_TRACING_CODE_OBJECT) {
        code_callback = callback;
    } else if (kind == ROCPROFILER_CALLBACK_TRACING_HIP_STREAM) {
        if (fake_sdk.refuse_streams != 0) {
            return ROCPROFILER_STATUS_ERROR_NOT_IMPLEMENTED;
        }
        stream_callback = callback;
        stream_context = context.handle;
    }
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_configure_external_correlation_id_request_service(
    rocprofiler_context_id_t context,
    const rocprofiler_external_correlation_id_request_kind_t *kinds, size_t count,
    rocprofiler_external_correlation_id_request_cb_t callback, void *data)
{
    (void)context;
    (void)kinds;
    (void)count;
    (void)data;
    request_callback = callback;
    return ROCPROFILER_STATUS_SUCCESS;
}

/* What the SDK would attach to work submitted on this thread now. */
static uint64_t requested_id(rocprofiler_external_correlation_id_request_kind_t kind)
{
    rocprofiler_user_data_t external = {0};
    rocprofiler_context_id_t context = {0};

    if (request_callback != NULL) {
        (void)request_callback(0U, context, kind, 0U, 0U, &external, NULL);
    }
    return external.value;
}

void fake_sdk_stream(uint64_t stream, int phase)
{
    rocprofiler_callback_tracing_hip_stream_data_t payload = {
        .size = sizeof(payload), .stream_id = {.handle = stream}};
    rocprofiler_callback_tracing_record_t record = {
        .kind = ROCPROFILER_CALLBACK_TRACING_HIP_STREAM,
        .operation = ROCPROFILER_HIP_STREAM_SET,
        .phase = (rocprofiler_callback_phase_t)phase,
        .payload = &payload};
    rocprofiler_user_data_t user = {0};

    if (__atomic_load_n(&context_started[stream_context], __ATOMIC_SEQ_CST) != 0) {
        stream_callback(record, &user, NULL);
    }
}

rocprofiler_status_t rocprofiler_configure_buffer_tracing_service(
    rocprofiler_context_id_t context, rocprofiler_buffer_tracing_kind_t kind,
    const rocprofiler_tracing_operation_t *selected, size_t count,
    rocprofiler_buffer_id_t buffer)
{
    (void)context;
    (void)selected;
    (void)count;
    kind_buffer[kind] = buffer.handle;
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_iterate_callback_tracing_kind_operations(
    rocprofiler_callback_tracing_kind_t kind,
    rocprofiler_callback_tracing_kind_operation_cb_t callback, void *data)
{
    for (int operation = 0; operation < 5; ++operation) {
        (void)callback(kind, (rocprofiler_tracing_operation_t)operation, data);
    }
    return ROCPROFILER_STATUS_SUCCESS;
}

rocprofiler_status_t rocprofiler_query_callback_tracing_kind_operation_name(
    rocprofiler_callback_tracing_kind_t kind, rocprofiler_tracing_operation_t operation,
    const char **name, uint64_t *length)
{
    (void)kind;
    *name = operations[operation];
    *length = strlen(*name);
    return ROCPROFILER_STATUS_SUCCESS;
}

/* A CPU, a GPU hidden from HIP, and two visible GPUs. */
rocprofiler_status_t rocprofiler_query_available_agents(
    rocprofiler_agent_version_t version, rocprofiler_query_available_agents_cb_t callback,
    size_t size, void *data)
{
    static rocprofiler_agent_v0_t agents[4];
    const void *list[4];

    /* The SDK refuses a caller that knows more fields than it does. */
    if (size > sizeof(rocprofiler_agent_v0_t)) {
        return ROCPROFILER_STATUS_ERROR_INCOMPATIBLE_ABI;
    }
    for (size_t index = 0U; index < 4U; ++index) {
        agents[index].size = sizeof(agents[index]);
        agents[index].id.handle = 100U + index;
        agents[index].type = index == 0U ? ROCPROFILER_AGENT_TYPE_CPU : ROCPROFILER_AGENT_TYPE_GPU;
        agents[index].domain = 1U;
        /* Bus 0x40 plus the index, device 2, function 1. */
        agents[index].location_id = (uint32_t)((0x40U + index) << 8U | 2U << 3U | 1U);
        agents[index].runtime_visibility.hip = index != 1U;
        agents[index].logical_node_type_id = index == 0U ? 0 : (int32_t)index - 1;
        list[index] = &agents[index];
    }
    return callback(version, list, 4U, data);
}

void fake_sdk_load_kernel(uint64_t kernel_id, const char *name)
{
    rocprofiler_callback_tracing_code_object_kernel_symbol_register_data_t symbol = {
        .size = sizeof(symbol), .kernel_id = kernel_id, .kernel_name = name};
    rocprofiler_callback_tracing_record_t record = {
        .kind = ROCPROFILER_CALLBACK_TRACING_CODE_OBJECT,
        .operation = ROCPROFILER_CODE_OBJECT_DEVICE_KERNEL_SYMBOL_REGISTER,
        .phase = ROCPROFILER_CALLBACK_PHASE_LOAD,
        .payload = &symbol};
    rocprofiler_user_data_t user = {0};

    code_callback(record, &user, NULL);
}

void fake_sdk_hip_arguments(const void *first, const void *second)
{
    const void *arguments[2] = {first, second};

    memcpy(&api_call.args, arguments, sizeof(arguments));
}

static void call_services(rocprofiler_callback_tracing_hip_api_data_t *call, int operation,
                          uint64_t correlation, int phase)
{
    rocprofiler_callback_tracing_record_t record = {
        .kind = ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API,
        .operation = (rocprofiler_tracing_operation_t)operation,
        .phase = (rocprofiler_callback_phase_t)phase,
        .correlation_id = {.internal = correlation},
        .payload = call};
    rocprofiler_user_data_t user = {0};

    for (size_t index = 0U; index < api_service_count; ++index) {
        if ((api_services[index].operations & 1U << operation) != 0U &&
            __atomic_load_n(&context_started[api_services[index].context], __ATOMIC_SEQ_CST) !=
                0) {
            api_services[index].callback(record, &user, NULL);
        }
    }
}

void fake_sdk_hip_call(int operation, uint64_t correlation, int phase)
{
    call_services(&api_call, operation, correlation, phase);
}

void fake_sdk_launch(const void *stub, uint64_t kernel_id, uint64_t correlation, uint64_t agent)
{
    rocprofiler_callback_tracing_hip_api_data_t call = {.size = sizeof(call)};
    uint64_t kernels = buffer_context[kind_buffer[ROCPROFILER_BUFFER_TRACING_KERNEL_DISPATCH]];
    struct fake_kernel kernel = {
        .kernel_id = kernel_id, .correlation = correlation, .agent = agent};
    rocprofiler_timestamp_t now;

    memcpy(&call.args, &stub, sizeof(stub));
    call_services(&call, 0, correlation, ROCPROFILER_CALLBACK_PHASE_ENTER);
    if (__atomic_load_n(&context_started[kernels], __ATOMIC_SEQ_CST) != 0) {
        int room;

        pthread_mutex_lock(&mutex);
        room = pending_count < MAX_PENDING - 8;
        pthread_mutex_unlock(&mutex);
        if (room != 0) {
            (void)rocprofiler_get_timestamp(&now);
            kernel.start_ns = now;
            kernel.end_ns = now + 1U;
            fake_sdk_kernel(&kernel);
        }
    }
    call_services(&call, 0, correlation, ROCPROFILER_CALLBACK_PHASE_EXIT);
}

static int next_pending(uint32_t kind, int flushes)
{
    if (pending_count == MAX_PENDING) {
        abort();
    }
    memset(&pending[pending_count], 0, sizeof(pending[0]));
    pending[pending_count].kind = kind;
    pending[pending_count].flushes_left = flushes;
    return pending_count++;
}

void fake_sdk_kernel(const struct fake_kernel *kernel)
{
    pthread_mutex_lock(&mutex);
    int slot = next_pending(ROCPROFILER_BUFFER_TRACING_KERNEL_DISPATCH, kernel->after_flushes);
    rocprofiler_buffer_tracing_kernel_dispatch_record_t *record = &pending[slot].record.kernel;

    record->size = sizeof(*record);
    record->kind = ROCPROFILER_BUFFER_TRACING_KERNEL_DISPATCH;
    record->correlation_id.internal = kernel->correlation;
    record->correlation_id.external.value = requested_id(ROCPROFILER_EXTERNAL_CORRELATION_REQUEST_KERNEL_DISPATCH);
    record->thread_id = 77U;
    record->start_timestamp = kernel->start_ns;
    record->end_timestamp = kernel->end_ns;
    record->dispatch_info.agent_id.handle = kernel->agent;
    record->dispatch_info.queue_id.handle = 5U;
    record->dispatch_info.kernel_id = kernel->kernel_id;
    record->dispatch_info.workgroup_size = (rocprofiler_dim3_t){64U, 2U, 1U};
    record->dispatch_info.grid_size = (rocprofiler_dim3_t){1000U, 4U, 1U};
    pthread_mutex_unlock(&mutex);
}

void fake_sdk_copy(int operation, uint64_t source, uint64_t destination, uint64_t bytes,
                   uint64_t start_ns, uint64_t end_ns)
{
    pthread_mutex_lock(&mutex);
    int slot = next_pending(ROCPROFILER_BUFFER_TRACING_MEMORY_COPY, 0);
    rocprofiler_buffer_tracing_memory_copy_record_t *record = &pending[slot].record.copy;

    record->size = sizeof(*record);
    record->kind = ROCPROFILER_BUFFER_TRACING_MEMORY_COPY;
    record->operation = (rocprofiler_memory_copy_operation_t)operation;
    record->src_agent_id.handle = source;
    record->dst_agent_id.handle = destination;
    record->bytes = bytes;
    record->correlation_id.external.value = requested_id(ROCPROFILER_EXTERNAL_CORRELATION_REQUEST_MEMORY_COPY);
    record->start_timestamp = start_ns;
    record->end_timestamp = end_ns;
    pthread_mutex_unlock(&mutex);
}
