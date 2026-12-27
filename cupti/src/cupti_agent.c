#include "xprobe/cupti_agent.h"

unsigned int xprobe_cupti_agent_abi_version(void)
{
    return XPROBE_CUPTI_AGENT_ABI_VERSION;
}

#ifndef XPROBE_HAS_CUPTI

int xprobe_cupti_agent_initialize(void)
{
    return XPROBE_CUPTI_AGENT_UNAVAILABLE;
}

int xprobe_cupti_agent_start(const char *socket_path, uint64_t record_capacity)
{
    (void)socket_path;
    (void)record_capacity;
    return XPROBE_CUPTI_AGENT_UNAVAILABLE;
}

int InitializeInjection(void)
{
    return 0;
}

int InitializeInjectionNvtx(void *get_export_table)
{
    (void)get_export_table;
    return 0;
}

int InitializeInjectionNvtx2(void *get_export_table)
{
    (void)get_export_table;
    return 0;
}

int xprobe_cupti_agent_status(void)
{
    return XPROBE_CUPTI_AGENT_UNAVAILABLE;
}

unsigned int xprobe_cupti_agent_last_cupti_result(void)
{
    return 0U;
}

int xprobe_cupti_agent_flush(void)
{
    return XPROBE_CUPTI_AGENT_UNAVAILABLE;
}

#else

#include <cupti.h>
#include <cupti_activity.h>
#include <cupti_callbacks.h>
#include <cupti_driver_cbid.h>
#include <cupti_runtime_cbid.h>
#include <nvtx3/nvToolsExt.h>
#include <generated_nvtx_meta.h>

#include <dlfcn.h>
#include <elf.h>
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
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern CUptiResult CUPTIAPI cuptiNvtxInitialize(void *get_export_table);
extern CUptiResult CUPTIAPI cuptiNvtxInitialize2(void *get_export_table);

/* Per recv/send on a control connection. */
#define XPROBE_CUPTI_CLIENT_IO_TIMEOUT_S 30
#define XPROBE_CUPTI_DEFAULT_RECORD_CAPACITY 100000U
#define XPROBE_CUPTI_ACTIVITY_BUFFER_SIZE (8U * 1024U * 1024U)
#define XPROBE_CUPTI_GRAPH_ACTIVITY_BUFFER_SIZE (128U * 1024U)
#define XPROBE_CUPTI_CLOCK_MARGIN_NS 1000000000U
/* Launch API entries a snapshot's clock check compares kernels with. */
#define XPROBE_CUPTI_LAUNCH_SAMPLES 64U
#define XPROBE_CUPTI_CORRELATION_CLOCK_MARGIN_NS 1000000U
/* Reads of CUPTI's clock per calibration, and how far its offset may move
 * during a capture before the activity counts as unaligned. */
#define XPROBE_CUPTI_CLOCK_SAMPLES 32U
#define XPROBE_CUPTI_CLOCK_STEP_NS 100000U
/* Kernels whose launch API is checked against the kernel's start. */
#define XPROBE_CUPTI_CORRELATION_CHECKS 4U

_Static_assert(sizeof(struct xprobe_cupti_output_header) == 88U,
               "unexpected CUPTI output header layout");
_Static_assert(sizeof(struct xprobe_cupti_record) == 200U,
               "unexpected CUPTI record layout");
_Static_assert(sizeof(struct xprobe_cupti_aggregate_record) == 200U,
               "unexpected CUPTI aggregate record layout");
_Static_assert(sizeof(struct xprobe_cupti_filter) == 144U,
               "unexpected CUPTI filter layout");
_Static_assert(sizeof(struct xprobe_cupti_control_request) == 1192U,
               "unexpected CUPTI control request layout");

struct xprobe_cupti_aggregate_slot {
    _Atomic uint64_t state;
    _Atomic uint64_t count;
    _Atomic uint64_t total_duration_ns;
    _Atomic uint64_t min_duration_ns;
    _Atomic uint64_t max_duration_ns;
    _Atomic uint64_t total_bytes;
    uint32_t kind;
    uint32_t device_id;
    uint32_t memcpy_kind;
    uint32_t src_memory_kind;
    uint32_t dst_memory_kind;
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

struct xprobe_nvtx_range_slot {
    _Atomic uint64_t state;
    uint64_t range_id;
    uint32_t range_kind;
    uint32_t start_tid;
    uint32_t name_complete;
    uint32_t domain_id;
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

/*
 * NVTX v3 names: a registered string reaches a range only as a handle, and a
 * domain only as a handle, so the Agent keeps what nvtxDomainRegisterStringA
 * and nvtxDomainCreateA returned from NVTX initialization on. CUPTI returns a
 * new domain handle on every nvtxDomainCreateA call, even for the same name
 * (and a new string handle on every nvtxDomainRegisterStringA call on CUDA
 * 12), so domains are kept once per name and handles map to them. Writers
 * hold nvtx_names_mutex; range callbacks read without it, after the handle is
 * published, and probe at most XPROBE_NVTX_PROBE_LIMIT slots.
 */
#define XPROBE_NVTX_STRING_CAPACITY 4096U
#define XPROBE_NVTX_DOMAIN_HANDLE_CAPACITY 4096U
#define XPROBE_NVTX_DOMAIN_CAPACITY 255U
#define XPROBE_NVTX_PROBE_LIMIT 64U
/* Registration runs on application threads, so it waits for the names lock
 * only this many times before dropping the registration. */
#define XPROBE_NVTX_LOCK_ATTEMPTS 64U

struct xprobe_nvtx_string {
    _Atomic uintptr_t handle;
    uint32_t name_complete;
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

struct xprobe_nvtx_domain_handle {
    _Atomic uintptr_t handle;
    uint32_t domain_id;
};

static struct xprobe_nvtx_string nvtx_strings[XPROBE_NVTX_STRING_CAPACITY];
static struct xprobe_nvtx_domain_handle
    nvtx_domain_handles[XPROBE_NVTX_DOMAIN_HANDLE_CAPACITY];
static struct xprobe_cupti_nvtx_domain_entry nvtx_domains[XPROBE_NVTX_DOMAIN_CAPACITY];
static _Atomic uint32_t nvtx_domain_count;
static pthread_mutex_t nvtx_names_mutex = PTHREAD_MUTEX_INITIALIZER;
/* Ranges this capture saw without a readable name, or in a domain handle the
 * Agent did not record (and so did not record either). */
static _Atomic uint64_t nvtx_unnamed_ranges;
static _Atomic uint64_t nvtx_unknown_domain_ranges;

static struct xprobe_cupti_record *records;
/* Per slot: the logical record index plus one once the record is written,
 * zero while it is empty or being rewritten. Ring snapshots read slots as a
 * sequence lock against this value. */
static _Atomic uint64_t *record_sequence;
/* Ring mode: verified copies of the records a snapshot returns. */
static struct xprobe_cupti_record *ring_snapshot;
static struct xprobe_cupti_aggregate_slot *aggregate_slots;
static struct xprobe_nvtx_range_slot *nvtx_range_slots;
static uint64_t nvtx_range_capacity;
static uint64_t record_capacity;
static uint32_t capture_mode;
static _Atomic uint64_t record_count;
static _Atomic uint64_t committed_record_count;
/* Ring mode: callbacks between taking a record index and publishing or
 * dropping it. With none pending, an index whose slot never shows it was
 * dropped rather than still being written. */
static _Atomic uint64_t ring_writers;
static _Atomic uint64_t agent_dropped_records;
static _Atomic uint64_t cupti_dropped_records;
/* Activity buffers a normal flush delivered with an unreadable record. */
static _Atomic uint64_t invalid_activity_buffers;
/* Set while a forced flush hands over buffers that may hold activity still
 * running on the device; their zero timestamps mean "not finished", not loss. */
static _Atomic int forced_flush_active;
/* Monotonic time STOP began, 0 otherwise: activity that started later is not
 * part of the capture. Kernel activity can stay enabled after STOP (see
 * kernel_activity_can_be_disabled), so it keeps arriving. */
static _Atomic uint64_t stop_timestamp_ns;
/* Activity kept since STOP began; the final flush waits for it to settle. */
static _Atomic uint64_t kept_while_stopping;
static _Atomic uint64_t unknown_records;
static _Atomic uint64_t requested_buffers;
static _Atomic uint64_t completed_buffers;
/* Buffers CUPTI holds now, across captures. */
static _Atomic int64_t outstanding_buffers;
static _Atomic int agent_status = XPROBE_CUPTI_AGENT_UNAVAILABLE;
static _Atomic int capture_state = XPROBE_CUPTI_CAPTURE_IDLE;
static _Atomic int stop_reason = XPROBE_CUPTI_STOP_NONE;
/* Set when STOP starts, so API and NVTX calls made while the activity
 * buffers flush stay out of the capture; cleared on ARM. */
static _Atomic int callbacks_stopped;
/* Callbacks that may be writing capture storage. STOP and ARM wait for none
 * after leaving the active state, before they read or free that storage. */
static _Atomic int capture_writers;
/* CUPTI before 13.0.1 can deadlock disabling kernel activity while another
 * thread is inside cuGraphLaunch (NVIDIA bug 5350647). Graph launches pass a
 * gate in their API ENTER callback: STOP closes it, waits for the launches
 * inside to leave, disables kernel activity, and opens it again. */
static _Atomic int graph_launch_tracking;
static _Atomic int graph_launch_gate;
static _Atomic int graph_launches_in_flight;
/* Each capture counts in its own epoch: a launch left inside the driver when
 * the previous capture unsubscribed never reports its exit. */
static _Atomic unsigned int graph_launch_epoch;
static _Thread_local unsigned int graph_launch_counted_epoch;
static uint64_t graph_launch_tracking_since_ns;
static _Atomic unsigned int last_cupti_result;
static _Atomic int output_written;
static uint32_t runtime_cupti_version;
static int64_t activity_timestamp_offset_ns;
#if CUPTI_API_VERSION < 130000
static uint64_t activity_timestamp_error_ns;
#else
/* The clock to give back to CUPTI after the capture; NULL for none. */
static CUpti_TimestampCallbackFunc previous_activity_clock;
#endif
/* Activity this capture left out because CUPTI's clock placed it before
 * ARM or after STOP. */
static _Atomic uint64_t records_before_arm;
static _Atomic uint64_t records_after_stop;
static uint64_t capture_start_timestamp_ns;
static _Atomic int clock_alignment_warning_emitted;
/* CUDA device ordinal to UUID, read once at ARM from the loaded driver. */
static struct xprobe_cupti_device_entry device_entries[XPROBE_CUPTI_MAX_DEVICES];
static uint32_t device_count;
/* Set while the Agent itself calls the driver, so its calls are never
 * recorded as the target's. */
static _Thread_local int agent_driver_call;
/* Whether this capture's activity timestamps were seen on CLOCK_MONOTONIC:
 * unknown until an activity is checked, and unaligned once one fails. */
enum {
    XPROBE_CLOCK_UNKNOWN = 0,
    XPROBE_CLOCK_ALIGNED = 1,
    XPROBE_CLOCK_UNALIGNED = 2
};
static _Atomic int activity_clock;
static CUpti_SubscriberHandle subscriber;
static _Atomic int subscriber_active;
static int agent_initialized;
static uint32_t enabled_activity_mask;
/* The process that registered finalize_agent; a forked child skips it. */
static pid_t agent_pid;
/*
 * CUDA Graph tracing (XPROBE_CUPTI_GRAPH_TRACE=1 at startup). CUPTI traces
 * only graphs instantiated while CUPTI_ACTIVITY_KIND_GRAPH_TRACE is enabled,
 * and on CUDA 12 enabling it while an untraced graph exists crashes that
 * graph's next launch. So the Agent enables it inside every cuGraphInstantiate*
 * call and while a graph capture runs, and keeps it off otherwise: with it
 * on, CUPTI reports no kernel records for graph launches.
 *
 * graph_trace_startup is set once the instantiate hook is installed.
 * graph_trace_users counts the instantiate calls in progress plus one for a
 * running graph capture; tracing is enabled while it is nonzero. Both are
 * guarded by graph_trace_mutex. graph_trace_broken is set when an instantiate
 * call could not enable tracing: an untraced graph may exist from then on.
 */
static _Atomic int graph_trace_startup;
static _Atomic int graph_trace_broken;
static int graph_trace_users;
static int graph_trace_capture;
/* Disabling graph tracing failed: it may still be on with no users. */
static int graph_trace_stuck_on;
static pthread_mutex_t graph_trace_mutex = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int graph_trace_instantiating;
/* A forced flush with graph tracing on corrupted the target's heap (CUDA
 * 12.9 after about 12 million launches, CUDA 13.3 within minutes when
 * another process shared the GPU), so only STOP forces a flush, after
 * tracing is off. A default flush returns only buffers whose records are all
 * complete, and under a replay loop the buffer being written always holds a
 * running graph; graph captures use small buffers that fill within about
 * 0.1 s, so a snapshot's default flush returns them. */
static _Atomic int small_activity_buffers;
/* This capture asked for kernel records; set at ARM, kept through STOP. */
static _Atomic int capture_wants_kernels;
static char output_path[PATH_MAX];
static char snapshot_socket_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
/* The xprobe process that armed the current capture, by PID and start time,
 * as seen through the control socket. 0 when no session owns it, or when the
 * owner's PID is not visible from the target. Guarded by flush_mutex. */
static pid_t owner_pid;
static unsigned long long owner_start_time;
/* A start is closing and reopening the control socket. Guarded by
 * flush_mutex. */
static int restarting;
static pthread_mutex_t flush_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t subscriber_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_t snapshot_thread;
static _Atomic int snapshot_thread_stop;
static _Atomic int snapshot_listener = -1;
static _Atomic int snapshot_thread_started;
static struct xprobe_cupti_filter capture_filters[XPROBE_CUPTI_FILTER_COUNT];
/* Written only while capture is inactive; hot paths scan just these slots. */
static size_t capture_filter_count;
static _Atomic int capture_filter_enabled;
static _Atomic int capture_peer_memcpy;
static _Atomic int nvtx_injection_active;
/* NVTX_INJECTION64_PATH loaded the Agent: every NVTX v3 copy reports to it. */
static _Atomic int nvtx_startup_injection;
/* ARM attached NVTX copies of a target that started without it. */
static _Atomic int nvtx_attached_online;
/* Set under subscriber_mutex before any NVTX table is routed to CUPTI: from
 * then on the subscriber stays for the process lifetime, since an NVTX call
 * reaching CUPTI with no subscriber crashed the target. */
static _Atomic int nvtx_routing_pinned;
/* Load addresses of the objects NVTX_INJECTION64_PATH routed, so ARM does
 * not attach them again: libnvToolsExt.so.1 hands over an internal table
 * function, not its exported one. Written under subscriber_mutex. */
#define XPROBE_NVTX_STARTUP_OBJECT_CAPACITY 256U
static uintptr_t nvtx_startup_objects[XPROBE_NVTX_STARTUP_OBJECT_CAPACITY];
static _Atomic uint32_t nvtx_startup_object_count;
static pthread_once_t injection_agent_once = PTHREAD_ONCE_INIT;
static int injection_agent_status = XPROBE_CUPTI_AGENT_UNAVAILABLE;
#define XPROBE_CUPTI_ACTIVITY_KERNEL (1U << 0)
#define XPROBE_CUPTI_ACTIVITY_MEMCPY (1U << 1)
#define XPROBE_CUPTI_ACTIVITY_MEMSET (1U << 2)
#define XPROBE_CUPTI_ACTIVITY_MEMCPY_PEER (1U << 3)

/* CUPTI reports peer-to-peer copies only as MEMCPY2 records. The Agent is
 * built against one CUPTI header and runs against CUDA 12.0 through 13.x,
 * whose CUpti_ActivityMemcpyPtoP4 layouts are identical; pin the fields it
 * reads so a header change fails the build instead of misreading records. */
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, copyKind) == 4U, "PtoP4 copyKind");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, srcKind) == 5U, "PtoP4 srcKind");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, dstKind) == 6U, "PtoP4 dstKind");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, bytes) == 8U, "PtoP4 bytes");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, start) == 16U, "PtoP4 start");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, end) == 24U, "PtoP4 end");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, deviceId) == 32U, "PtoP4 deviceId");
_Static_assert(sizeof(struct xprobe_cupti_device_table) == 8U, "device table header");
_Static_assert(sizeof(struct xprobe_cupti_nvtx_table) == 24U, "NVTX table header");
_Static_assert(sizeof(struct xprobe_cupti_clock_table) == 16U, "clock table");
_Static_assert(sizeof(struct xprobe_cupti_nvtx_domain_entry) == 136U, "NVTX domain entry");
_Static_assert(sizeof(struct xprobe_cupti_device_entry) == 96U, "device table entry");
_Static_assert(sizeof(((CUuuid *)0)->bytes) == 16U, "CUuuid size");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, contextId) == 36U, "PtoP4 contextId");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, streamId) == 40U, "PtoP4 streamId");
_Static_assert(offsetof(CUpti_ActivityMemcpyPtoP4, correlationId) == 60U,
               "PtoP4 correlationId");

static int shutdown_agent(void);
static int disable_activities(int allow_kernel);
static int disable_kernel_activity_between_graph_launches(void);
static void read_device_table(void);
static int activate_capture(void);
static int quiesce_capture_writers(void);
static int finish_capture(void);
static int route_nvtx_table(void *get_export_table, int version, uintptr_t startup_base,
                            int *published);
static void prepare_nvtx_for_arm(const struct xprobe_cupti_control_request *request,
                                 pid_t peer_pid, unsigned long long peer_start_time);
static int capture_uses_activity(void);
static void prepare_nvtx_libraries(void);
static int request_needs_nvtx(const struct xprobe_cupti_control_request *request);
static void release_prepared_nvtx(void);
static int capture_needs_record_kind(uint32_t first_kind, uint32_t second_kind);
static int flush_forced_with_graph_tracing_off(CUptiResult *result, int mark_forced);

#include "agent/capture.inc"
#include "agent/nvtx_names.inc"
#include "agent/records.inc"
#include "agent/nvtx_ranges.inc"
#include "agent/callbacks.inc"
#include "agent/activity.inc"
#include "agent/output.inc"
#include "agent/control.inc"
#include "agent/subscriber.inc"
#include "agent/nvtx_attach.inc"

static int activate_capture(void)
{
    CUptiResult result;
    int needs_kernel =
        capture_needs_record_kind(XPROBE_CUPTI_GPU_KERNEL_START,
                                  XPROBE_CUPTI_GPU_KERNEL_END);
    int needs_memcpy =
        capture_needs_record_kind(XPROBE_CUPTI_GPU_MEMCPY_START,
                                  XPROBE_CUPTI_GPU_MEMCPY_END);
    int needs_memset =
        capture_needs_record_kind(XPROBE_CUPTI_GPU_MEMSET_START,
                                  XPROBE_CUPTI_GPU_MEMSET_END);
    /* Only a filtered capture asks for graph records: without filters (file
     * output) every kind is wanted, and kernels take precedence. */
    int needs_graph =
        atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) != 0 &&
        capture_needs_record_kind(XPROBE_CUPTI_GPU_GRAPH_START,
                                  XPROBE_CUPTI_GPU_GRAPH_END) != 0;
    int needs_activities = needs_kernel != 0 || needs_memcpy != 0 ||
                           needs_memset != 0 || needs_graph != 0;
    int needs_runtime = capture_needs_api_domain(CUPTI_CB_DOMAIN_RUNTIME_API);
    int needs_driver = capture_needs_api_domain(CUPTI_CB_DOMAIN_DRIVER_API);
    int needs_nvtx = capture_needs_nvtx_records();

    if (needs_nvtx != 0) {
        int attach_status = attach_nvtx_libraries();

        /* The failure already set the capture state and stop reason. */
        if (attach_status != XPROBE_CUPTI_AGENT_READY) {
            return attach_status;
        }
    }
    if (needs_nvtx != 0 &&
        atomic_load_explicit(&nvtx_injection_active, memory_order_acquire) == 0) {
        fprintf(stderr,
                "xprobe CUPTI: no NVTX library the Agent can attach is mapped "
                "(NVTX v3 copies need a symbol table entry); restart the target "
                "with NVTX_INJECTION64_PATH set to this Agent\n");
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_UNAVAILABLE,
                              memory_order_relaxed);
        fail_nvtx_attach(XPROBE_CUPTI_STOP_NVTX_UNAVAILABLE);
        return XPROBE_CUPTI_AGENT_UNAVAILABLE;
    }
    if (needs_graph != 0 &&
        (atomic_load_explicit(&graph_trace_startup, memory_order_acquire) == 0 ||
         atomic_load_explicit(&graph_trace_broken, memory_order_acquire) != 0 ||
         needs_kernel != 0)) {
        fprintf(stderr, "xprobe CUPTI: %s\n",
                needs_kernel != 0
                    ? "graph and kernel records cannot share a capture: with "
                      "graph tracing on, CUPTI reports no kernels of graph launches"
                : atomic_load_explicit(&graph_trace_broken, memory_order_acquire) != 0
                    ? "a CUDA Graph was instantiated without graph tracing; "
                      "enabling it could crash the target"
                    : "CUDA Graph tracing was not installed at startup; restart "
                      "the target with XPROBE_CUPTI_GRAPH_TRACE=1 and "
                      "CUDA_INJECTION64_PATH set to this Agent");
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_relaxed);
        atomic_store_explicit(&stop_reason,
                              XPROBE_CUPTI_STOP_GRAPH_TRACE_UNAVAILABLE,
                              memory_order_relaxed);
        return XPROBE_CUPTI_AGENT_UNAVAILABLE;
    }
    result = cuptiGetVersion(&runtime_cupti_version);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiGetVersion", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (monotonic_timestamp_ns(&capture_start_timestamp_ns) !=
        XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    /* Subscribe even for activity alone: CUPTI allows one subscriber, so
     * this fails on a process another tool (torch.profiler, Nsight) is
     * profiling, before its activity buffer callbacks would be replaced. */
    if (ensure_subscriber() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (needs_activities != 0) {
#if CUPTI_API_VERSION < 130000
        int calibration_status = calibrate_activity_timestamp();
        if (calibration_status != XPROBE_CUPTI_AGENT_READY) {
            shutdown_agent();
            return calibration_status;
        }
#else
        result = use_monotonic_activity_clock();
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityRegisterTimestampCallback", result);
            shutdown_agent();
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
#endif
        /* Register on every capture: another profiler may have replaced
         * the process-wide buffer callbacks since the last one. */
        result = cuptiActivityRegisterCallbacks(activity_buffer_requested,
                                                activity_buffer_completed);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityRegisterCallbacks", result);
            shutdown_agent();
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    atomic_store_explicit(&capture_wants_kernels, needs_kernel != 0, memory_order_relaxed);
    if (needs_kernel != 0 &&
        enable_activity(XPROBE_CUPTI_ACTIVITY_KERNEL,
                        CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL) !=
            XPROBE_CUPTI_AGENT_READY) {
        shutdown_agent();
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (needs_memcpy != 0 &&
        (enable_activity(XPROBE_CUPTI_ACTIVITY_MEMCPY,
                         CUPTI_ACTIVITY_KIND_MEMCPY) !=
             XPROBE_CUPTI_AGENT_READY ||
         enable_activity(XPROBE_CUPTI_ACTIVITY_MEMCPY_PEER,
                         CUPTI_ACTIVITY_KIND_MEMCPY2) !=
             XPROBE_CUPTI_AGENT_READY)) {
        shutdown_agent();
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (needs_memcpy != 0) {
        atomic_store_explicit(&capture_peer_memcpy, 1, memory_order_relaxed);
    }
    if (needs_memset != 0 &&
        enable_activity(XPROBE_CUPTI_ACTIVITY_MEMSET,
                        CUPTI_ACTIVITY_KIND_MEMSET) !=
            XPROBE_CUPTI_AGENT_READY) {
        shutdown_agent();
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (needs_runtime != 0) {
        if (enable_api_callbacks(CUPTI_CB_DOMAIN_RUNTIME_API,
                                 CUPTI_RUNTIME_TRACE_CBID_SIZE) !=
            XPROBE_CUPTI_AGENT_READY) {
            shutdown_agent();
            return xprobe_cupti_agent_status();
        }
    }
    if (needs_driver != 0) {
        if (enable_api_callbacks(CUPTI_CB_DOMAIN_DRIVER_API,
                                 CUPTI_DRIVER_TRACE_CBID_SIZE) !=
            XPROBE_CUPTI_AGENT_READY) {
            shutdown_agent();
            return xprobe_cupti_agent_status();
        }
    }
    if (needs_kernel != 0 && kernel_activity_can_be_disabled() == 0) {
        start_graph_launch_tracking();
    }
    if (needs_graph != 0 && start_graph_trace_capture() != XPROBE_CUPTI_AGENT_READY) {
        shutdown_agent();
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (needs_nvtx != 0) {
        static const CUpti_CallbackId nvtx_callback_ids[] = {
            CUPTI_CBID_NVTX_nvtxRangeStartA,
            CUPTI_CBID_NVTX_nvtxRangeStartEx,
            CUPTI_CBID_NVTX_nvtxRangeEnd,
            CUPTI_CBID_NVTX_nvtxRangePushA,
            CUPTI_CBID_NVTX_nvtxRangePushEx,
            CUPTI_CBID_NVTX_nvtxRangePop,
            CUPTI_CBID_NVTX_nvtxDomainRangeStartEx,
            CUPTI_CBID_NVTX_nvtxDomainRangeEnd,
            CUPTI_CBID_NVTX_nvtxDomainRangePushEx,
            CUPTI_CBID_NVTX_nvtxDomainRangePop,
        };

        int enabled = 1;

        if (pthread_mutex_lock(&subscriber_mutex) != 0) {
            shutdown_agent();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        for (size_t index = 0U;
             enabled != 0 &&
             index < sizeof(nvtx_callback_ids) / sizeof(nvtx_callback_ids[0]);
             ++index) {
            result = cuptiEnableCallback(1U, subscriber, CUPTI_CB_DOMAIN_NVTX,
                                         nvtx_callback_ids[index]);
            if (result != CUPTI_SUCCESS) {
                report_cupti_error("cuptiEnableCallback(NVTX)", result);
                enabled = 0;
            }
        }
        (void)pthread_mutex_unlock(&subscriber_mutex);
        if (enabled == 0) {
            shutdown_agent();
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_READY,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_ACTIVE,
                          memory_order_release);
    return XPROBE_CUPTI_AGENT_READY;
}

static void finalize_agent(void)
{
    /* A forked child inherits this handler but not the snapshot thread or
     * the CUDA context; the socket and CUPTI state belong to the parent. */
    if (getpid() != agent_pid) {
        return;
    }
    if (output_path[0] != '\0' &&
        atomic_load_explicit(&output_written, memory_order_relaxed) == 0 &&
        atomic_load_explicit(&agent_status, memory_order_relaxed) ==
            XPROBE_CUPTI_AGENT_READY) {
        (void)xprobe_cupti_agent_flush();
    } else {
        stop_snapshot_server();
        shutdown_agent();
    }
}

static int restart_agent(const char *configured_socket, uint64_t capacity);

int xprobe_cupti_agent_start(const char *configured_socket, uint64_t capacity)
{
    int busy;
    int status;

    /* A restart joins the snapshot thread, so it cannot run on it. */
    if (snapshot_thread_started != 0 && pthread_equal(pthread_self(), snapshot_thread)) {
        fprintf(stderr, "xprobe CUPTI: refusing to restart from the snapshot thread\n");
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    /* Restarting would close the socket and drop the capture of a session
     * that is still running. The caller is not a socket peer, so any live
     * owner makes the Agent busy. The check and the claim are one step:
     * while restarting, every command, including another start, is busy. */
    if (pthread_mutex_lock(&flush_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    busy = owned_by_another_session(0, 0U);
    if (busy == 0) {
        restarting = 1;
    }
    if (pthread_mutex_unlock(&flush_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (busy != 0) {
        return XPROBE_CUPTI_AGENT_BUSY;
    }
    status = restart_agent(configured_socket, capacity);
    if (pthread_mutex_lock(&flush_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    restarting = 0;
    if (pthread_mutex_unlock(&flush_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

static int restart_agent(const char *configured_socket, uint64_t capacity)
{
    size_t length;

    stop_snapshot_server();
    if (shutdown_agent() != XPROBE_CUPTI_AGENT_READY) {
        return xprobe_cupti_agent_status();
    }
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_UNAVAILABLE,
                          memory_order_release);
    snapshot_socket_path[0] = '\0';
    if (quiesce_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (allocate_capture(capacity, 0) != XPROBE_CUPTI_AGENT_READY) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (configured_socket != NULL) {
        length = strlen(configured_socket);
        if (length >= sizeof(snapshot_socket_path)) {
            fprintf(stderr, "xprobe CUPTI: snapshot socket path is too long\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        memcpy(snapshot_socket_path, configured_socket, length + 1U);
    }
    if (agent_initialized == 0) {
        agent_initialized = 1;
        agent_pid = getpid();
        if (atexit(finalize_agent) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to register exit handler\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
    }
    reset_capture();
    if (configured_socket != NULL) {
        atomic_store_explicit(&capture_filter_enabled, 1, memory_order_release);
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_READY,
                              memory_order_release);
        if (start_snapshot_server() != XPROBE_CUPTI_AGENT_READY) {
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
    } else {
        atomic_store_explicit(&capture_filter_enabled, 0, memory_order_release);
        if (activate_capture() != XPROBE_CUPTI_AGENT_READY) {
            return xprobe_cupti_agent_status();
        }
    }
    return XPROBE_CUPTI_AGENT_READY;
}

int xprobe_cupti_agent_initialize(void)
{
    const char *configured_path = getenv("XPROBE_CUPTI_OUTPUT");
    const char *configured_socket = getenv("XPROBE_CUPTI_SOCKET");
    const char *configured_capacity = getenv("XPROBE_CUPTI_MAX_RECORDS");
    uint64_t capacity = XPROBE_CUPTI_DEFAULT_RECORD_CAPACITY;
    size_t length;

    output_path[0] = '\0';
    if (configured_path != NULL) {
        length = strlen(configured_path);
        if (length >= sizeof(output_path)) {
            fprintf(stderr, "xprobe CUPTI: XPROBE_CUPTI_OUTPUT is too long\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        memcpy(output_path, configured_path, length + 1U);
    }
    if (configured_capacity != NULL) {
        char *end = NULL;
        unsigned long long parsed;

        errno = 0;
        parsed = strtoull(configured_capacity, &end, 10);
        if (errno != 0 || end == configured_capacity || *end != '\0' || parsed == 0U) {
            fprintf(stderr, "xprobe CUPTI: invalid XPROBE_CUPTI_MAX_RECORDS\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        capacity = (uint64_t)parsed;
    }
    return xprobe_cupti_agent_start(configured_socket, capacity);
}

/*
 * XPROBE_CUPTI_GRAPH_TRACE=1 makes CUDA Graph launches measurable as a whole
 * (cuda:graph_start/end), at a fixed cost per launch instead of per node.
 * CUPTI traces only graphs instantiated while graph tracing is on, so this
 * runs at CUDA initialization, before the target instantiates any graph, and
 * keeps the subscriber for the process lifetime.
 */
static void install_graph_instantiate_hook(void)
{
    const char *requested = getenv("XPROBE_CUPTI_GRAPH_TRACE");
    CUptiResult result;

    if (requested == NULL) {
        return;
    }
    if (strcmp(requested, "1") != 0) {
        fprintf(stderr, "xprobe CUPTI: XPROBE_CUPTI_GRAPH_TRACE must be 1\n");
        return;
    }
    /* One lock from subscribing to publishing the hook, so a STOP cannot
     * unsubscribe in between and leave graph_trace_startup claiming a hook
     * that is gone. */
    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        return;
    }
    if (subscribe_locked() != XPROBE_CUPTI_AGENT_READY) {
        fprintf(stderr, "xprobe CUPTI: CUDA Graph tracing is off: another CUPTI "
                        "client holds the subscriber\n");
        (void)pthread_mutex_unlock(&subscriber_mutex);
        return;
    }
    /* An instantiate call while another thread replays a graph produces
     * graph records; give them a buffer outside any capture. */
    result = cuptiActivityRegisterCallbacks(activity_buffer_requested,
                                            activity_buffer_completed);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityRegisterCallbacks", result);
    } else if (enable_graph_instantiate_hook_locked() == XPROBE_CUPTI_AGENT_READY) {
        atomic_store_explicit(&graph_trace_startup, 1, memory_order_release);
    }
    (void)pthread_mutex_unlock(&subscriber_mutex);
}

static void initialize_injection_agent(void)
{
    install_graph_instantiate_hook();
    /* measure may have started the Agent before the target's first NVTX
     * call loaded it again; restarting from the control thread would join
     * itself. */
    if (atomic_load_explicit(&snapshot_thread_started, memory_order_acquire) != 0 ||
        (getenv("XPROBE_CUPTI_OUTPUT") == NULL &&
         getenv("XPROBE_CUPTI_SOCKET") == NULL)) {
        injection_agent_status = XPROBE_CUPTI_AGENT_READY;
        return;
    }
    injection_agent_status = xprobe_cupti_agent_initialize();
}

int InitializeInjection(void)
{
    if (pthread_once(&injection_agent_once, initialize_injection_agent) != 0) {
        return 0;
    }
    return injection_agent_status == XPROBE_CUPTI_AGENT_READY;
}

/* The subscriber and the NVTX registration callbacks, kept for the process
 * lifetime so registered strings and domains are named from the start. */
/*
 * Route one NVTX dispatch table to CUPTI: version 2 for an NVTX v3 copy's
 * nvtxGetExportTable_v3, 1 for libnvToolsExt.so.1's nvtxGetExportTable.
 * Subscribing, enabling the registration callbacks, and installing the
 * routing happen under subscriber_mutex, so STOP cannot unsubscribe in
 * between and libraries initializing at once do not configure CUPTI
 * concurrently.
 */
static int route_nvtx_table(void *get_export_table, int version, uintptr_t startup_base,
                            int *published)
{
    static const CUpti_CallbackId registration[] = {
        CUPTI_CBID_NVTX_nvtxDomainRegisterStringA,
        CUPTI_CBID_NVTX_nvtxDomainCreateA,
    };
    CUptiResult result;
    int status;

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    status = subscribe_locked();
    for (size_t index = 0U; status == XPROBE_CUPTI_AGENT_READY &&
                            index < sizeof(registration) / sizeof(registration[0]);
         ++index) {
        result = cuptiEnableCallback(1U, subscriber, CUPTI_CB_DOMAIN_NVTX,
                                     registration[index]);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback(NVTX registration)", result);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    if (status == XPROBE_CUPTI_AGENT_READY) {
        atomic_store_explicit(&nvtx_routing_pinned, 1, memory_order_release);
        *published = 1;
        result = version == 2 ? cuptiNvtxInitialize2(get_export_table)
                              : cuptiNvtxInitialize(get_export_table);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error(version == 2 ? "cuptiNvtxInitialize2"
                                            : "cuptiNvtxInitialize",
                               result);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        } else {
            uint32_t count =
                atomic_load_explicit(&nvtx_startup_object_count, memory_order_relaxed);

            if (startup_base != 0U && count < XPROBE_NVTX_STARTUP_OBJECT_CAPACITY) {
                nvtx_startup_objects[count] = startup_base;
                atomic_store_explicit(&nvtx_startup_object_count, count + 1U,
                                      memory_order_release);
            }
            atomic_store_explicit(&nvtx_injection_active, 1, memory_order_release);
        }
    }
    if (pthread_mutex_unlock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

/* Keep the Agent mapped for the process lifetime once CUPTI may hold its
 * callbacks: NVTX closes its handle to an injection library whose entry
 * point returns 0. */
static void pin_agent(void)
{
    static _Atomic int pinned;
    Dl_info agent;

    if (atomic_exchange_explicit(&pinned, 1, memory_order_acq_rel) == 0 &&
        dladdr(&nvtx_object_count, &agent) != 0 && agent.dli_fname != NULL) {
        /* The reference is never closed. */
        (void)dlopen(agent.dli_fname, RTLD_LAZY | RTLD_NOLOAD | RTLD_NODELETE);
    }
}

/* NVTX_INJECTION64_PATH: every library that embeds the NVTX v3 headers calls
 * InitializeInjectionNvtx2 once, libnvToolsExt.so.1 InitializeInjectionNvtx.
 * The loader lookups run before any Agent lock: a thread holding the
 * loader's lock may be making its first NVTX call. */
static int initialize_nvtx_injection(void *get_export_table, int version)
{
    Dl_info object;
    struct link_map *map = NULL;
    uintptr_t base = 1U;
    int published = 0;

    if (dladdr1(get_export_table, &object, (void **)&map, RTLD_DL_LINKMAP) != 0 &&
        map != NULL && (uintptr_t)map->l_addr != 0U) {
        base = (uintptr_t)map->l_addr;
    }
    pin_agent();
    if (InitializeInjection() == 0 ||
        route_nvtx_table(get_export_table, version, base, &published) !=
            XPROBE_CUPTI_AGENT_READY) {
        return 0;
    }
    atomic_store_explicit(&nvtx_startup_injection, 1, memory_order_release);
    return 1;
}

int InitializeInjectionNvtx(void *get_export_table)
{
    return initialize_nvtx_injection(get_export_table, 1);
}

int InitializeInjectionNvtx2(void *get_export_table)
{
    return initialize_nvtx_injection(get_export_table, 2);
}

int xprobe_cupti_agent_status(void)
{
    return atomic_load_explicit(&agent_status, memory_order_relaxed);
}

unsigned int xprobe_cupti_agent_last_cupti_result(void)
{
    return atomic_load_explicit(&last_cupti_result, memory_order_relaxed);
}

int xprobe_cupti_agent_flush(void)
{
    int status;

    if (xprobe_cupti_agent_status() != XPROBE_CUPTI_AGENT_READY) {
        const char *message = NULL;
        unsigned int code = xprobe_cupti_agent_last_cupti_result();
        if (cuptiGetResultString((CUptiResult)code, &message) == CUPTI_SUCCESS &&
            message != NULL) {
            fprintf(stderr, "xprobe CUPTI: agent failed after %llu records: %s\n",
                    (unsigned long long)atomic_load_explicit(&record_count,
                                                            memory_order_relaxed),
                    message);
        }
        return xprobe_cupti_agent_status();
    }
    if (output_path[0] == '\0') {
        fprintf(stderr, "xprobe CUPTI: XPROBE_CUPTI_OUTPUT is not set\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    stop_snapshot_server();
    if (pthread_mutex_lock(&flush_mutex) != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to lock final flush mutex\n");
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    status = flush_activity_buffers(1, 0);
    if (xprobe_cupti_agent_status() != XPROBE_CUPTI_AGENT_READY) {
        const char *message = NULL;
        unsigned int code = xprobe_cupti_agent_last_cupti_result();
        if (cuptiGetResultString((CUptiResult)code, &message) == CUPTI_SUCCESS &&
            message != NULL) {
            fprintf(stderr,
                    "xprobe CUPTI: activity completion failed after %llu records: %s\n",
                    (unsigned long long)atomic_load_explicit(&record_count,
                                                            memory_order_relaxed),
                    message);
        }
        status = xprobe_cupti_agent_status();
        goto unlock;
    }
    if (capture_uses_activity() != 0) {
        check_activity_clock_offset();
    }
    atomic_store_explicit(&callbacks_stopped, 1, memory_order_relaxed);
    status = finish_capture();
    if (status != XPROBE_CUPTI_AGENT_READY) {
        goto unlock;
    }
    status = write_output();
    if (status == XPROBE_CUPTI_AGENT_READY) {
        shutdown_agent();
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_UNAVAILABLE,
                              memory_order_release);
    }

unlock:
    if (pthread_mutex_unlock(&flush_mutex) != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to unlock final flush mutex\n");
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

#endif
