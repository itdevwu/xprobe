/*
 * The xprobe ROCm Agent: records HIP Runtime calls, kernel dispatches, and
 * memory copies of an AMD GPU process through rocprofiler-sdk, and serves
 * them over the same control protocol as the CUPTI Agent
 * (cupti/include/xprobe/cupti_agent.h).
 *
 * It does not link rocprofiler-sdk: parts/sdk.inc loads the copy that belongs
 * to the target's own ROCm. See docs/rocm-agent.md.
 */
#include "xprobe/cupti_agent.h"

#include <rocprofiler-register/rocprofiler-register.h>
#include <rocprofiler-sdk/registration.h>
#include <rocprofiler-sdk/rocprofiler.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define XPROBE_AGENT_LOG "xprobe ROCm: "
/* api_domain and callback_domain of a HIP Runtime call, as the protocol numbers
 * the CUDA Runtime API. */
#define XPROBE_HIP_RUNTIME_DOMAIN 2U
/* Per recv/send on a control connection. */
#define XPROBE_CUPTI_CLIENT_IO_TIMEOUT_S 30

int xprobe_rocm_agent_start(const char *socket_path, uint64_t record_capacity);

#include "agent/common/state.inc"

/* Records rocprofiler-sdk reported as dropped. */
static _Atomic uint64_t cupti_dropped_records;
/* Activity left out because it ended before ARM or began after STOP. */
static _Atomic uint64_t records_before_arm;
static _Atomic uint64_t records_after_stop;
static uint64_t capture_start_timestamp_ns;
/* Monotonic time STOP began, 0 otherwise. */
static _Atomic uint64_t stop_timestamp_ns;
/* Activity records read; without submissions to count, STOP waits for it to
 * settle. */
static _Atomic uint64_t activity_records_read;

#include "agent/common/util.inc"
#include "agent/common/records.inc"
#include "parts/sdk.inc"
#include "parts/names.inc"
#include "parts/clock.inc"
#include "parts/devices.inc"
#include "parts/submissions.inc"
#include "parts/tracing.inc"
#include "parts/tool.inc"
#include "agent/common/wire.inc"
#include "agent/common/writers.inc"
#include "agent/common/session.inc"
#include "parts/capture.inc"
#include "agent/common/server.inc"
#include "parts/start.inc"
