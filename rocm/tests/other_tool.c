/* Another rocprofiler-sdk tool, as PyTorch and JAX register one: it holds the
 * SDK from the target's start and traces HIP calls without doing anything. */
#include <rocprofiler-sdk/registration.h>
#include <rocprofiler-sdk/rocprofiler.h>

#include <stddef.h>

static void ignore_call(rocprofiler_callback_tracing_record_t record,
                        rocprofiler_user_data_t *user_data, void *data)
{
    (void)record;
    (void)user_data;
    (void)data;
}

static int initialize(rocprofiler_client_finalize_t finalize, void *data)
{
    rocprofiler_context_id_t context = {0};

    (void)finalize;
    (void)data;
    return rocprofiler_create_context(&context) != ROCPROFILER_STATUS_SUCCESS ||
           rocprofiler_configure_callback_tracing_service(
               context, ROCPROFILER_CALLBACK_TRACING_HIP_RUNTIME_API, NULL, 0U, ignore_call,
               NULL) != ROCPROFILER_STATUS_SUCCESS ||
           rocprofiler_start_context(context) != ROCPROFILER_STATUS_SUCCESS;
}

static void finalize_tool(void *data)
{
    (void)data;
}

rocprofiler_tool_configure_result_t *rocprofiler_configure(uint32_t version,
                                                           const char *runtime_version,
                                                           uint32_t priority,
                                                           rocprofiler_client_id_t *client)
{
    static rocprofiler_tool_configure_result_t result = {
        .size = sizeof(result), .initialize = initialize, .finalize = finalize_tool};

    (void)version;
    (void)runtime_version;
    (void)priority;
    client->name = "other tool";
    return &result;
}
