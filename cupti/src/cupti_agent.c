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
/* Set while a forced flush hands over buffers that may hold activity still
 * running on the device; their zero timestamps mean "not finished", not loss. */
static _Atomic int forced_flush_active;
/* Monotonic time STOP began, 0 otherwise: activity that started later is not
 * part of the capture. Kernel activity can stay enabled after STOP (see
 * kernel_activity_can_be_disabled), so it keeps arriving. */
static _Atomic uint64_t stop_timestamp_ns;
/* Activity kept since STOP began; the final flush waits for it to settle. */
static _Atomic uint64_t kept_while_stopping;
/* Set once a timed activity that started during the capture is processed.
 * Activity enabled while kernels are already running yields records without
 * timestamps for that earlier work; they precede the first timed record. */
static _Atomic int capture_has_timed_activity;
static _Atomic uint64_t unknown_records;
static _Atomic uint64_t requested_buffers;
static _Atomic uint64_t completed_buffers;
static _Atomic int agent_status = XPROBE_CUPTI_AGENT_UNAVAILABLE;
static _Atomic int capture_state = XPROBE_CUPTI_CAPTURE_IDLE;
static _Atomic int stop_reason = XPROBE_CUPTI_STOP_NONE;
/* Set when STOP starts, so API and NVTX calls made while the activity
 * buffers flush stay out of the capture; cleared on ARM. */
static _Atomic int callbacks_stopped;
/* Callbacks that may be writing capture storage. ARM waits for none after
 * leaving the active state, before it frees and reallocates that storage. */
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
_Static_assert(sizeof(struct xprobe_cupti_device_entry) == 48U, "device table entry");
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

static int allocate_capture(uint64_t capacity, int needs_nvtx)
{
    struct xprobe_cupti_record *new_records;
    struct xprobe_cupti_record *new_ring_snapshot;
    _Atomic uint64_t *new_ready;
    struct xprobe_cupti_aggregate_slot *new_aggregate_slots;
    struct xprobe_nvtx_range_slot *new_nvtx_range_slots;

    if (capacity == 0U || capacity > SIZE_MAX / sizeof(*records) ||
        capacity > SIZE_MAX / sizeof(*record_sequence)) {
        fprintf(stderr, "xprobe CUPTI: invalid record capacity %llu\n",
                (unsigned long long)capacity);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    new_records = NULL;
    new_ring_snapshot = NULL;
    new_ready = NULL;
    new_aggregate_slots = NULL;
    new_nvtx_range_slots = NULL;
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        if (capacity > SIZE_MAX / sizeof(*aggregate_slots)) {
            fprintf(stderr, "xprobe CUPTI: aggregate capacity exceeds size_t\n");
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        new_aggregate_slots = calloc((size_t)capacity, sizeof(*new_aggregate_slots));
    } else {
        new_records = calloc((size_t)capacity, sizeof(*new_records));
        new_ready = malloc((size_t)capacity * sizeof(*new_ready));
        if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
            new_ring_snapshot = calloc((size_t)capacity, sizeof(*new_ring_snapshot));
        }
    }
    if (needs_nvtx != 0) {
        if (capacity > SIZE_MAX / sizeof(*nvtx_range_slots)) {
            fprintf(stderr, "xprobe CUPTI: NVTX range capacity exceeds size_t\n");
            free(new_records);
            free(new_ring_snapshot);
            free(new_ready);
            free(new_aggregate_slots);
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        new_nvtx_range_slots =
            calloc((size_t)capacity, sizeof(*new_nvtx_range_slots));
    }
    if ((capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
         new_aggregate_slots == NULL) ||
        (capture_mode != XPROBE_CUPTI_CAPTURE_AGGREGATE &&
         (new_records == NULL || new_ready == NULL)) ||
        (capture_mode == XPROBE_CUPTI_CAPTURE_RING && new_ring_snapshot == NULL) ||
        (needs_nvtx != 0 && new_nvtx_range_slots == NULL)) {
        fprintf(stderr, "xprobe CUPTI: failed to allocate %llu capture records\n",
                (unsigned long long)capacity);
        free(new_records);
        free(new_ring_snapshot);
        free(new_ready);
        free(new_aggregate_slots);
        free(new_nvtx_range_slots);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (new_ready != NULL) {
        for (uint64_t index = 0U; index < capacity; ++index) {
            atomic_init(&new_ready[index], 0U);
        }
    }
    free(records);
    free(ring_snapshot);
    free(record_sequence);
    free(aggregate_slots);
    free(nvtx_range_slots);
    records = new_records;
    ring_snapshot = new_ring_snapshot;
    record_sequence = new_ready;
    aggregate_slots = new_aggregate_slots;
    nvtx_range_slots = new_nvtx_range_slots;
    nvtx_range_capacity = needs_nvtx != 0 ? capacity : 0U;
    record_capacity = capacity;
    return XPROBE_CUPTI_AGENT_READY;
}

static void reset_capture(void)
{
    uint64_t index;

    atomic_store_explicit(&callbacks_stopped, 0, memory_order_relaxed);
    atomic_store_explicit(&stop_timestamp_ns, 0U, memory_order_relaxed);
    atomic_store_explicit(&nvtx_unnamed_ranges, 0U, memory_order_relaxed);
    atomic_store_explicit(&nvtx_unknown_domain_ranges, 0U, memory_order_relaxed);
    atomic_store_explicit(&records_before_arm, 0U, memory_order_relaxed);
    atomic_store_explicit(&records_after_stop, 0U, memory_order_relaxed);

    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        for (index = 0U; index < record_capacity; ++index) {
            atomic_store_explicit(&aggregate_slots[index].state, 0U,
                                  memory_order_relaxed);
        }
    } else {
        for (index = 0U; index < record_capacity; ++index) {
            atomic_store_explicit(&record_sequence[index], 0U, memory_order_relaxed);
        }
    }
    for (index = 0U; index < nvtx_range_capacity; ++index) {
        atomic_store_explicit(&nvtx_range_slots[index].state, 0U,
                              memory_order_relaxed);
    }
    atomic_store_explicit(&record_count, 0U, memory_order_relaxed);
    atomic_store_explicit(&committed_record_count, 0U, memory_order_relaxed);
    atomic_store_explicit(&ring_writers, 0U, memory_order_relaxed);
    atomic_store_explicit(&agent_dropped_records, 0U, memory_order_relaxed);
    atomic_store_explicit(&cupti_dropped_records, 0U, memory_order_relaxed);
    atomic_store_explicit(&capture_has_timed_activity, 0, memory_order_relaxed);
    atomic_store_explicit(&capture_peer_memcpy, 0, memory_order_relaxed);
    atomic_store_explicit(&unknown_records, 0U, memory_order_relaxed);
    atomic_store_explicit(&requested_buffers, 0U, memory_order_relaxed);
    atomic_store_explicit(&completed_buffers, 0U, memory_order_relaxed);
    atomic_store_explicit(&last_cupti_result, 0U, memory_order_relaxed);
    atomic_store_explicit(&output_written, 0, memory_order_relaxed);
    atomic_store_explicit(&clock_alignment_warning_emitted, 0,
                          memory_order_relaxed);
    atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNKNOWN,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_IDLE,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_NONE,
                          memory_order_relaxed);
}

static void remember_cupti_error(CUptiResult result)
{
    atomic_store_explicit(&last_cupti_result, (unsigned int)result,
                          memory_order_relaxed);
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CUPTI_ERROR,
                          memory_order_relaxed);
}

static void remember_output_error(void)
{
    atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_OUTPUT_ERROR,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                          memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_OUTPUT_ERROR,
                          memory_order_relaxed);
}

static void report_cupti_error(const char *operation, CUptiResult result)
{
    const char *message = NULL;
    CUptiResult string_result;

    remember_cupti_error(result);
    string_result = cuptiGetResultString(result, &message);
    if (string_result == CUPTI_SUCCESS && message != NULL) {
        fprintf(stderr, "xprobe CUPTI: %s failed: %s\n", operation, message);
    } else {
        fprintf(stderr, "xprobe CUPTI: %s failed with code %u\n", operation,
                (unsigned int)result);
    }
}

static uint32_t current_tid(void)
{
    return (uint32_t)syscall(SYS_gettid);
}

static int monotonic_timestamp_ns(uint64_t *timestamp_ns)
{
    struct timespec timestamp;

    if (clock_gettime(CLOCK_MONOTONIC, &timestamp) != 0) {
        fprintf(stderr, "xprobe CUPTI: clock_gettime failed: %s\n", strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    *timestamp_ns = (uint64_t)timestamp.tv_sec * 1000000000U +
                    (uint64_t)timestamp.tv_nsec;
    return XPROBE_CUPTI_AGENT_READY;
}

#if CUPTI_API_VERSION >= 130000
static uint64_t activity_timestamp(void)
{
    uint64_t timestamp_ns = 0U;

    (void)monotonic_timestamp_ns(&timestamp_ns);
    return timestamp_ns;
}
#else

static int calibrate_activity_timestamp(void)
{
    uint64_t host_before;
    uint64_t host_after;
    uint64_t host_midpoint;
    uint64_t cupti_timestamp;
    uint64_t difference;
    CUptiResult result;

    if (monotonic_timestamp_ns(&host_before) != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    result = cuptiGetTimestamp(&cupti_timestamp);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiGetTimestamp", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    if (monotonic_timestamp_ns(&host_after) != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    host_midpoint = host_before + (host_after - host_before) / 2U;
    if (cupti_timestamp >= host_midpoint) {
        difference = cupti_timestamp - host_midpoint;
        if (difference > (uint64_t)INT64_MAX) {
            fprintf(stderr, "xprobe CUPTI: activity clock offset exceeds int64\n");
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        activity_timestamp_offset_ns = -(int64_t)difference;
    } else {
        difference = host_midpoint - cupti_timestamp;
        if (difference > (uint64_t)INT64_MAX) {
            fprintf(stderr, "xprobe CUPTI: activity clock offset exceeds int64\n");
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        activity_timestamp_offset_ns = (int64_t)difference;
    }
    return XPROBE_CUPTI_AGENT_READY;
}
#endif

static uint64_t normalize_activity_timestamp(uint64_t timestamp_ns)
{
    if (activity_timestamp_offset_ns < 0) {
        return timestamp_ns - (uint64_t)(-activity_timestamp_offset_ns);
    }
    return timestamp_ns + (uint64_t)activity_timestamp_offset_ns;
}

static void copy_name(char destination[XPROBE_CUPTI_NAME_LENGTH],
                      const char *source)
{
    size_t index;

    if (source == NULL) {
        destination[0] = '\0';
        return;
    }
    for (index = 0U; index + 1U < XPROBE_CUPTI_NAME_LENGTH && source[index] != '\0';
         ++index) {
        destination[index] = source[index];
    }
    destination[index] = '\0';
}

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

static size_t bounded_name_length(const char *name)
{
    size_t length = 0U;

    if (name == NULL) {
        return 0U;
    }
    while (length < XPROBE_CUPTI_NAME_LENGTH && name[length] != '\0') {
        ++length;
    }
    return length;
}

static int name_matches(const struct xprobe_cupti_filter *filter,
                        const char *record_name)
{
    size_t filter_length;
    size_t record_length;

    if (filter->name_match == XPROBE_CUPTI_NAME_ANY) {
        return 1;
    }
    if (record_name == NULL) {
        record_name = "";
    }
    filter_length = bounded_name_length(filter->name);
    record_length = bounded_name_length(record_name);
    if (filter_length == XPROBE_CUPTI_NAME_LENGTH) {
        return 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_EXACT) {
        return record_length < XPROBE_CUPTI_NAME_LENGTH &&
               filter_length == record_length &&
               memcmp(filter->name, record_name, filter_length) == 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_PREFIX) {
        return filter_length <= record_length &&
               memcmp(filter->name, record_name, filter_length) == 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_SUFFIX) {
        return record_length < XPROBE_CUPTI_NAME_LENGTH &&
               filter_length <= record_length &&
               memcmp(filter->name, record_name + record_length - filter_length,
                      filter_length) == 0;
    }
    if (filter->name_match == XPROBE_CUPTI_NAME_CONTAINS) {
        if (filter_length == 0U) {
            return 1;
        }
        for (size_t offset = 0U; offset + filter_length <= record_length;
             ++offset) {
            if (memcmp(filter->name, record_name + offset, filter_length) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static uint32_t semantic_memcpy_kind(uint32_t cupti_kind)
{
    switch (cupti_kind) {
    case 1U:
    case 3U:
        return 1U;
    case 2U:
    case 4U:
        return 2U;
    case 5U:
    case 6U:
    case 7U:
    case 8U:
        return 3U;
    case 9U:
        return 4U;
    case 10U:
        return 5U;
    default:
        return 0U;
    }
}

static int filter_matches_values(const struct xprobe_cupti_filter *filter,
                                 uint32_t record_kind, uint32_t api_domain,
                                 uint32_t memcpy_kind, const char *name)
{
    if (filter->record_kind == 0U || filter->record_kind != record_kind) {
        return 0;
    }
    if (filter->api_domain != 0U && filter->api_domain != api_domain) {
        return 0;
    }
    if (filter->memcpy_kind != 0U && filter->memcpy_kind != memcpy_kind) {
        return 0;
    }
    return name_matches(filter, name);
}

static int record_matches_filter(const struct xprobe_cupti_record *record,
                                 const struct xprobe_cupti_filter *filter)
{
    return filter_matches_values(filter, record->kind, record->callback_domain,
                                 semantic_memcpy_kind(record->grid_z),
                                 record->name);
}

static int values_match_capture(uint32_t first_kind, uint32_t second_kind,
                                uint32_t api_domain, uint32_t memcpy_kind,
                                const char *name)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &capture_filters[index];

        if (filter_matches_values(filter, first_kind, api_domain, memcpy_kind,
                                  name) != 0 ||
            (second_kind != 0U &&
             filter_matches_values(filter, second_kind, api_domain, memcpy_kind,
                                   name) != 0)) {
            return 1;
        }
    }
    return 0;
}

static int capture_filter_matches(const struct xprobe_cupti_record *record)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        if (record_matches_filter(record, &capture_filters[index]) != 0) {
            return 1;
        }
    }
    return 0;
}

/* Ring slot sequence words: the record's logical index plus one, with these
 * flags while a writer or the snapshot reader owns the slot body. */
#define XPROBE_RING_WRITING (UINT64_C(1) << 63)
#define XPROBE_RING_READING (UINT64_C(1) << 62)
#define XPROBE_RING_INDEX (~(XPROBE_RING_WRITING | XPROBE_RING_READING))
/* Committed records one callback advances over; the reader finishes. */
#define XPROBE_COMMIT_STEPS 64U
/* Claim attempts before a contended ring record is given up. */
#define XPROBE_CLAIM_ATTEMPTS 8U

static void advance_committed_records(uint64_t steps);

/* Claim a ring slot for record `index` in a bounded number of attempts.
 * The slot must hold an older record and be idle; otherwise the record is
 * given up, so no writer or reader ever shares a slot body with another.
 * The reader reports a given-up record as a gap in the logical offsets. */
static int claim_ring_slot(uint64_t slot, uint64_t index)
{
    _Atomic uint64_t *sequence = &record_sequence[slot];
    uint64_t expected = atomic_load_explicit(sequence, memory_order_acquire);

    for (unsigned attempt = 0U; attempt < XPROBE_CLAIM_ATTEMPTS; ++attempt) {
        if ((expected & (XPROBE_RING_WRITING | XPROBE_RING_READING)) != 0U ||
            (expected & XPROBE_RING_INDEX) >= index + 1U) {
            return 0;
        }
        if (atomic_compare_exchange_weak_explicit(
                sequence, &expected, XPROBE_RING_WRITING | (index + 1U),
                memory_order_acq_rel, memory_order_acquire)) {
            return 1;
        }
    }
    return 0;
}

static void enqueue_record(const struct xprobe_cupti_record *record)
{
    uint64_t index;
    uint64_t slot;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (capture_filter_matches(record) == 0) {
        return;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        atomic_fetch_add_explicit(&ring_writers, 1U, memory_order_seq_cst);
        index = atomic_fetch_add_explicit(&record_count, 1U, memory_order_seq_cst);
        slot = index % record_capacity;
        if (claim_ring_slot(slot, index) != 0) {
            records[slot] = *record;
            atomic_store_explicit(&record_sequence[slot], index + 1U,
                                  memory_order_release);
        }
        atomic_fetch_sub_explicit(&ring_writers, 1U, memory_order_seq_cst);
        return;
    }
    index = atomic_fetch_add_explicit(&record_count, 1U, memory_order_relaxed);
    if (index >= record_capacity) {
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT,
                              memory_order_relaxed);
        atomic_store_explicit(&capture_state,
                              XPROBE_CUPTI_CAPTURE_LIMIT_REACHED,
                              memory_order_release);
        return;
    } else {
        slot = index;
    }
    records[slot] = *record;
    atomic_store_explicit(&record_sequence[slot], index + 1U, memory_order_release);
    advance_committed_records(XPROBE_COMMIT_STEPS);
}

/* Advance the exact-mode committed count over at most `steps` records
 * written in order. Ring mode reads slot states directly instead. */
static void advance_committed_records(uint64_t steps)
{
    uint64_t committed =
        atomic_load_explicit(&committed_record_count, memory_order_acquire);

    for (uint64_t step = 0U; step < steps && committed < record_capacity; ++step) {
        uint64_t sequence =
            atomic_load_explicit(&record_sequence[committed], memory_order_acquire);

        if (sequence <= committed) {
            return;
        }
        if (atomic_compare_exchange_weak_explicit(
                &committed_record_count, &committed, committed + 1U,
                memory_order_release, memory_order_acquire)) {
            ++committed;
        }
    }
}

static uint64_t aggregate_hash(uint32_t kind, uint32_t device_id,
                               uint32_t memcpy_kind, const char *name)
{
    uint64_t hash = 1469598103934665603ULL;
    const unsigned char *bytes = (const unsigned char *)name;
    uint32_t values[] = {kind, device_id, memcpy_kind};

    for (size_t index = 0U; index < sizeof(values); ++index) {
        hash ^= ((const unsigned char *)values)[index];
        hash *= 1099511628211ULL;
    }
    if (bytes != NULL) {
        for (size_t index = 0U;
             index + 1U < XPROBE_CUPTI_NAME_LENGTH && bytes[index] != '\0';
             ++index) {
            hash ^= bytes[index];
            hash *= 1099511628211ULL;
        }
    }
    if (hash < 2U) {
        hash += 2U;
    }
    return hash;
}

static int aggregate_key_matches(
    const struct xprobe_cupti_aggregate_slot *slot, uint32_t kind,
    uint32_t device_id, uint32_t memcpy_kind, uint32_t src_memory_kind,
    uint32_t dst_memory_kind, const char *name)
{
    const char *key_name = name == NULL ? "" : name;

    return slot->kind == kind && slot->device_id == device_id &&
           slot->memcpy_kind == memcpy_kind &&
           slot->src_memory_kind == src_memory_kind &&
           slot->dst_memory_kind == dst_memory_kind &&
           strncmp(slot->name, key_name, XPROBE_CUPTI_NAME_LENGTH - 1U) == 0;
}

static int atomic_add_checked(_Atomic uint64_t *value, uint64_t addend)
{
    uint64_t previous =
        atomic_fetch_add_explicit(value, addend, memory_order_relaxed);

    if (UINT64_MAX - previous < addend) {
        remember_output_error();
        return 0;
    }
    return 1;
}

static void atomic_min(_Atomic uint64_t *value, uint64_t candidate)
{
    uint64_t current = atomic_load_explicit(value, memory_order_relaxed);

    while (candidate < current &&
           !atomic_compare_exchange_weak_explicit(
               value, &current, candidate, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static void atomic_max(_Atomic uint64_t *value, uint64_t candidate)
{
    uint64_t current = atomic_load_explicit(value, memory_order_relaxed);

    while (candidate > current &&
           !atomic_compare_exchange_weak_explicit(
               value, &current, candidate, memory_order_relaxed,
               memory_order_relaxed)) {
    }
}

static void update_aggregate_slot(struct xprobe_cupti_aggregate_slot *slot,
                                  uint64_t duration_ns, uint64_t bytes)
{
    if (atomic_add_checked(&slot->total_duration_ns, duration_ns) == 0 ||
        (bytes != 0U && atomic_add_checked(&slot->total_bytes, bytes) == 0) ||
        atomic_add_checked(&slot->count, 1U) == 0) {
        return;
    }
    atomic_min(&slot->min_duration_ns, duration_ns);
    atomic_max(&slot->max_duration_ns, duration_ns);
}

static void aggregate_activity(uint32_t kind, uint32_t device_id,
                               uint32_t memcpy_kind, uint32_t src_memory_kind,
                               uint32_t dst_memory_kind, const char *name,
                               uint64_t start_ns, uint64_t end_ns, uint64_t bytes)
{
    uint64_t hash;
    uint64_t first;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (start_ns == 0U || end_ns < start_ns) {
        remember_output_error();
        return;
    }
    hash = aggregate_hash(kind, device_id,
                          memcpy_kind | (src_memory_kind << 8U) |
                              (dst_memory_kind << 16U),
                          name);
    first = hash % record_capacity;
    for (uint64_t probe = 0U; probe < record_capacity; ++probe) {
        uint64_t index = (first + probe) % record_capacity;
        struct xprobe_cupti_aggregate_slot *slot = &aggregate_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state == hash &&
            aggregate_key_matches(slot, kind, device_id, memcpy_kind,
                                  src_memory_kind, dst_memory_kind, name) != 0) {
            update_aggregate_slot(slot, end_ns - start_ns, bytes);
            return;
        }
        if (state == 0U) {
            uint64_t expected = 0U;
            if (!atomic_compare_exchange_strong_explicit(
                    &slot->state, &expected, 1U, memory_order_acq_rel,
                    memory_order_acquire)) {
                continue;
            }
            slot->kind = kind;
            slot->device_id = device_id;
            slot->memcpy_kind = memcpy_kind;
            slot->src_memory_kind = src_memory_kind;
            slot->dst_memory_kind = dst_memory_kind;
            copy_name(slot->name, name);
            atomic_store_explicit(&slot->count, 0U, memory_order_relaxed);
            atomic_store_explicit(&slot->total_duration_ns, 0U,
                                  memory_order_relaxed);
            atomic_store_explicit(&slot->min_duration_ns, UINT64_MAX,
                                  memory_order_relaxed);
            atomic_store_explicit(&slot->max_duration_ns, 0U,
                                  memory_order_relaxed);
            atomic_store_explicit(&slot->total_bytes, 0U, memory_order_relaxed);
            atomic_store_explicit(&slot->state, hash, memory_order_release);
            atomic_fetch_add_explicit(&committed_record_count, 1U,
                                      memory_order_relaxed);
            update_aggregate_slot(slot, end_ns - start_ns, bytes);
            return;
        }
    }
    atomic_fetch_add_explicit(&agent_dropped_records, 1U, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_LIMIT_REACHED,
                          memory_order_release);
}

static void initialize_record(struct xprobe_cupti_record *record, uint32_t kind,
                              uint64_t timestamp_ns)
{
    memset(record, 0, sizeof(*record));
    record->timestamp_ns = timestamp_ns;
    record->kind = kind;
    record->pid = (uint32_t)getpid();
    record->tid = current_tid();
    record->device_id = XPROBE_CUPTI_VALUE_UNKNOWN;
    record->context_id = XPROBE_CUPTI_VALUE_UNKNOWN;
    record->stream_id = XPROBE_CUPTI_VALUE_UNKNOWN;
}

#define XPROBE_NVTX_RANGE_THREAD 1U
#define XPROBE_NVTX_RANGE_PROCESS 2U
#define XPROBE_NVTX_SLOT_WRITING 1U
#define XPROBE_NVTX_SLOT_TOMBSTONE 2U

static uint64_t nvtx_range_hash(uint32_t range_kind, uint64_t range_id)
{
    uint64_t hash = 1469598103934665603ULL;
    uint64_t values[] = {(uint64_t)range_kind, range_id};

    for (size_t index = 0U; index < sizeof(values); ++index) {
        hash ^= ((const unsigned char *)values)[index];
        hash *= 1099511628211ULL;
    }
    if (hash <= XPROBE_NVTX_SLOT_TOMBSTONE) {
        hash += XPROBE_NVTX_SLOT_TOMBSTONE + 1U;
    }
    return hash;
}

static int nvtx_range_key_matches(const struct xprobe_nvtx_range_slot *slot,
                                  uint32_t range_kind, uint64_t range_id)
{
    return slot->range_kind == range_kind && slot->range_id == range_id;
}

static void nvtx_range_capacity_reached(void)
{
    atomic_fetch_add_explicit(&agent_dropped_records, 1U, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_RECORD_LIMIT,
                          memory_order_relaxed);
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_LIMIT_REACHED,
                          memory_order_release);
}

static int remember_nvtx_range(uint32_t range_kind, uint64_t range_id,
                               uint32_t start_tid, const char *name,
                               uint32_t name_complete, uint32_t domain_id)
{
    uint64_t hash = nvtx_range_hash(range_kind, range_id);
    uint64_t first = hash % nvtx_range_capacity;
    uint64_t candidate = UINT64_MAX;

    for (uint64_t probe = 0U; probe < nvtx_range_capacity; ++probe) {
        uint64_t index = (first + probe) % nvtx_range_capacity;
        struct xprobe_nvtx_range_slot *slot = &nvtx_range_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state == hash &&
            nvtx_range_key_matches(slot, range_kind, range_id) != 0) {
            atomic_fetch_add_explicit(&agent_dropped_records, 1U,
                                      memory_order_relaxed);
            return 0;
        }
        if (state == XPROBE_NVTX_SLOT_TOMBSTONE && candidate == UINT64_MAX) {
            candidate = index;
            continue;
        }
        if (state == 0U) {
            if (candidate == UINT64_MAX) {
                candidate = index;
            }
            break;
        }
    }
    if (candidate != UINT64_MAX) {
        struct xprobe_nvtx_range_slot *slot = &nvtx_range_slots[candidate];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if ((state == 0U || state == XPROBE_NVTX_SLOT_TOMBSTONE) &&
            atomic_compare_exchange_strong_explicit(
                &slot->state, &state, XPROBE_NVTX_SLOT_WRITING,
                memory_order_acq_rel, memory_order_acquire)) {
            slot->range_id = range_id;
            slot->range_kind = range_kind;
            slot->start_tid = start_tid;
            slot->name_complete = copy_nvtx_name(slot->name, name) & name_complete;
            slot->domain_id = domain_id;
            atomic_store_explicit(&slot->state, hash, memory_order_release);
            return 1;
        }
        atomic_fetch_add_explicit(&agent_dropped_records, 1U,
                                  memory_order_relaxed);
        return 0;
    }
    nvtx_range_capacity_reached();
    return 0;
}

static int take_nvtx_range(uint32_t range_kind, uint64_t range_id,
                           struct xprobe_cupti_record *record)
{
    uint64_t hash = nvtx_range_hash(range_kind, range_id);
    uint64_t first = hash % nvtx_range_capacity;
    uint64_t timestamp_ns;

    for (uint64_t probe = 0U; probe < nvtx_range_capacity; ++probe) {
        uint64_t index = (first + probe) % nvtx_range_capacity;
        struct xprobe_nvtx_range_slot *slot = &nvtx_range_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state == 0U) {
            return 0;
        }
        if (state != hash ||
            nvtx_range_key_matches(slot, range_kind, range_id) == 0) {
            continue;
        }
        if (!atomic_compare_exchange_strong_explicit(
                &slot->state, &state, XPROBE_NVTX_SLOT_WRITING,
                memory_order_acq_rel, memory_order_acquire)) {
            continue;
        }
        if (monotonic_timestamp_ns(&timestamp_ns) !=
            XPROBE_CUPTI_AGENT_READY) {
            atomic_store_explicit(&slot->state, XPROBE_NVTX_SLOT_TOMBSTONE,
                                  memory_order_release);
            return 0;
        }
        initialize_record(record, XPROBE_CUPTI_NVTX_RANGE_END, timestamp_ns);
        record->grid_x = (uint32_t)range_id;
        record->grid_y = (uint32_t)(range_id >> 32U);
        record->grid_z = range_kind;
        record->block_x = slot->start_tid;
        record->block_y = slot->name_complete;
        record->block_z = slot->domain_id;
        memcpy(record->name, slot->name, sizeof(record->name));
        atomic_store_explicit(&slot->state, XPROBE_NVTX_SLOT_TOMBSTONE,
                              memory_order_release);
        return 1;
    }
    return 0;
}

static void enqueue_nvtx_range_start(uint32_t range_kind, uint64_t range_id,
                                     const char *name, uint32_t name_complete,
                                     uint32_t domain_id, uint64_t timestamp_ns)
{
    struct xprobe_cupti_record record;
    uint32_t start_tid = current_tid();

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE ||
        remember_nvtx_range(range_kind, range_id, start_tid, name, name_complete,
                            domain_id) == 0) {
        return;
    }
    initialize_record(&record, XPROBE_CUPTI_NVTX_RANGE_START, timestamp_ns);
    record.grid_x = (uint32_t)range_id;
    record.grid_y = (uint32_t)(range_id >> 32U);
    record.grid_z = range_kind;
    record.block_x = start_tid;
    record.block_y = copy_nvtx_name(record.name, name) & name_complete;
    record.block_z = domain_id;
    enqueue_record(&record);
}

static void enqueue_nvtx_range_end(uint32_t range_kind, uint64_t range_id)
{
    struct xprobe_cupti_record record;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE ||
        take_nvtx_range(range_kind, range_id, &record) == 0) {
        return;
    }
    enqueue_record(&record);
}

static void enqueue_api_record(const CUpti_CallbackData *data,
                               CUpti_CallbackDomain domain,
                               CUpti_CallbackId callback_id, uint32_t kind,
                               uint64_t timestamp_ns)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, timestamp_ns);
    record.context_id = data->contextUid;
    record.correlation_id = data->correlationId;
    record.runtime_correlation_id = data->correlationId;
    record.callback_domain = (uint32_t)domain;
    record.callback_id = callback_id;
    copy_name(record.name, data->functionName);
    enqueue_record(&record);
}

/* The name and domain of a range NVTX starts. Returns 1 with a name, 0 when
 * the name cannot be read (a wide string, or a registered string registered
 * before the Agent saw it), and -1 for malformed parameters. */
static int nvtx_range_message(CUpti_CallbackId callback_id, const CUpti_NvtxData *data,
                              const char **message, uint32_t *name_complete,
                              nvtxDomainHandle_t *domain)
{
    const nvtxEventAttributes_t *attributes;
    const struct xprobe_nvtx_string *registered;

    *name_complete = 1U;
    *domain = NULL;
    switch (callback_id) {
    case CUPTI_CBID_NVTX_nvtxRangeStartA:
        *message =
            ((const nvtxRangeStartA_params *)data->functionParams)->message;
        return *message == NULL ? -1 : 1;
    case CUPTI_CBID_NVTX_nvtxRangePushA:
        *message =
            ((const nvtxRangePushA_params *)data->functionParams)->message;
        return *message == NULL ? -1 : 1;
    case CUPTI_CBID_NVTX_nvtxRangeStartEx:
        attributes =
            ((const nvtxRangeStartEx_params *)data->functionParams)->eventAttrib;
        break;
    case CUPTI_CBID_NVTX_nvtxRangePushEx:
        attributes =
            ((const nvtxRangePushEx_params *)data->functionParams)->eventAttrib;
        break;
    case CUPTI_CBID_NVTX_nvtxDomainRangeStartEx:
        *domain = ((const nvtxDomainRangeStartEx_params *)data->functionParams)->domain;
        attributes =
            ((const nvtxDomainRangeStartEx_params *)data->functionParams)->core.eventAttrib;
        break;
    case CUPTI_CBID_NVTX_nvtxDomainRangePushEx:
        *domain = ((const nvtxDomainRangePushEx_params *)data->functionParams)->domain;
        attributes =
            ((const nvtxDomainRangePushEx_params *)data->functionParams)->core.eventAttrib;
        break;
    default:
        return -1;
    }
    if (attributes == NULL ||
        attributes->size <
            offsetof(nvtxEventAttributes_t, message) +
                sizeof(attributes->message)) {
        return -1;
    }
    if (attributes->messageType == NVTX_MESSAGE_TYPE_ASCII) {
        *message = attributes->message.ascii;
        return *message == NULL ? -1 : 1;
    }
    if (attributes->messageType == NVTX_MESSAGE_TYPE_REGISTERED &&
        attributes->message.registered != NULL &&
        (registered = find_nvtx_string((uintptr_t)attributes->message.registered)) !=
            NULL) {
        *message = registered->name;
        *name_complete = registered->name_complete;
        return 1;
    }
    return 0;
}

/* A thread range: its thread, then its domain handle's key and push level,
 * since each domain handle keeps its own push stack. Levels above 0xFFFF are
 * refused before this. */
static uint64_t nvtx_thread_range_id(uint32_t tid, uint32_t handle_key, int level)
{
    return ((uint64_t)tid << 32U) | ((uint64_t)handle_key << 16U) | (uint64_t)level;
}

static void nvtx_callback(CUpti_CallbackId callback_id,
                          const CUpti_NvtxData *data)
{
    const char *name = NULL;
    nvtxDomainHandle_t domain = NULL;
    uint32_t name_complete;
    uint32_t domain_id;
    uint32_t handle_key;
    uint64_t range_id;
    uint64_t timestamp_ns;
    int message_status;
    int level;

    if (atomic_load_explicit(&capture_state, memory_order_relaxed) !=
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        return;
    }
    if (data == NULL) {
        atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
        return;
    }
    switch (callback_id) {
    case CUPTI_CBID_NVTX_nvtxRangeStartA:
    case CUPTI_CBID_NVTX_nvtxRangeStartEx:
    case CUPTI_CBID_NVTX_nvtxDomainRangeStartEx:
    case CUPTI_CBID_NVTX_nvtxRangePushA:
    case CUPTI_CBID_NVTX_nvtxRangePushEx:
    case CUPTI_CBID_NVTX_nvtxDomainRangePushEx: {
        int process = callback_id == CUPTI_CBID_NVTX_nvtxRangeStartA ||
                      callback_id == CUPTI_CBID_NVTX_nvtxRangeStartEx ||
                      callback_id == CUPTI_CBID_NVTX_nvtxDomainRangeStartEx;

        if (data->functionParams == NULL || data->functionReturnValue == NULL) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        message_status =
            nvtx_range_message(callback_id, data, &name, &name_complete, &domain);
        if (message_status == 0) {
            atomic_fetch_add_explicit(&nvtx_unnamed_ranges, 1U, memory_order_relaxed);
            return;
        }
        if (message_status < 0) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        if (values_match_capture(XPROBE_CUPTI_NVTX_RANGE_START,
                                 XPROBE_CUPTI_NVTX_RANGE_END, 0U, 0U,
                                 name) == 0 ||
            monotonic_timestamp_ns(&timestamp_ns) != XPROBE_CUPTI_AGENT_READY) {
            return;
        }
        if (nvtx_domain_lookup(domain, &domain_id, &handle_key) == 0) {
            atomic_fetch_add_explicit(&nvtx_unknown_domain_ranges, 1U,
                                      memory_order_relaxed);
            return;
        }
        if (process != 0) {
            range_id = *(const nvtxRangeId_t *)data->functionReturnValue;
            if (range_id == 0U) {
                atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
                return;
            }
            enqueue_nvtx_range_start(XPROBE_NVTX_RANGE_PROCESS, range_id, name,
                                     name_complete, domain_id, timestamp_ns);
            return;
        }
        level = *(const int *)data->functionReturnValue;
        if (level < 0 || level > 0xFFFF) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        enqueue_nvtx_range_start(XPROBE_NVTX_RANGE_THREAD,
                                 nvtx_thread_range_id(current_tid(), handle_key, level),
                                 name, name_complete, domain_id, timestamp_ns);
        return;
    }
    case CUPTI_CBID_NVTX_nvtxRangeEnd:
    case CUPTI_CBID_NVTX_nvtxDomainRangeEnd:
        if (data->functionParams == NULL) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        range_id = callback_id == CUPTI_CBID_NVTX_nvtxRangeEnd
                       ? ((const nvtxRangeEnd_params *)data->functionParams)->id
                       : ((const nvtxDomainRangeEnd_params *)data->functionParams)->core.id;
        enqueue_nvtx_range_end(XPROBE_NVTX_RANGE_PROCESS, range_id);
        return;
    case CUPTI_CBID_NVTX_nvtxRangePop:
    case CUPTI_CBID_NVTX_nvtxDomainRangePop:
        if (data->functionReturnValue == NULL ||
            (callback_id == CUPTI_CBID_NVTX_nvtxDomainRangePop &&
             data->functionParams == NULL)) {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
            return;
        }
        level = *(const int *)data->functionReturnValue;
        if (level < 0) {
            /* CUPTI tracks push levels only while NVTX callbacks are on, so
             * popping a range pushed before ARM has no level: it ended a
             * range the capture never saw start, like an orphan end. */
            return;
        }
        if (callback_id == CUPTI_CBID_NVTX_nvtxDomainRangePop) {
            domain = ((const nvtxDomainRangePop_params *)data->functionParams)->domain;
        }
        /* The start of a range in an unrecorded domain, or above level
         * 0xFFFF, was not recorded either. */
        if (level > 0xFFFF ||
            nvtx_domain_lookup(domain, &domain_id, &handle_key) == 0) {
            return;
        }
        enqueue_nvtx_range_end(XPROBE_NVTX_RANGE_THREAD,
                               nvtx_thread_range_id(current_tid(), handle_key, level));
        return;
    default:
        atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
    }
}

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

static void CUPTIAPI activity_buffer_requested(uint8_t **buffer, size_t *size,
                                               size_t *maximum_records)
{
    void *memory = NULL;
    size_t buffer_size =
        atomic_load_explicit(&small_activity_buffers, memory_order_relaxed) != 0
            ? XPROBE_CUPTI_GRAPH_ACTIVITY_BUFFER_SIZE
            : XPROBE_CUPTI_ACTIVITY_BUFFER_SIZE;
    int result = posix_memalign(&memory, 8U, buffer_size);

    if (result != 0) {
        *buffer = NULL;
        *size = 0U;
        remember_output_error();
        return;
    }
    *buffer = memory;
    *size = buffer_size;
    *maximum_records = 0U;
    atomic_fetch_add_explicit(&requested_buffers, 1U, memory_order_relaxed);
}

/* Mark the start record of an activity still running at STOP; see
 * XPROBE_CUPTI_RECORD_START_UNKNOWN. */
static void mark_running_start(struct xprobe_cupti_record *record, int running)
{
    if (running != 0) {
        record->timestamp_ns = 0U;
        record->callback_domain = XPROBE_CUPTI_RECORD_START_UNKNOWN;
    }
}

static void enqueue_kernel_record(uint32_t device_id, uint32_t context_id,
                                  uint32_t stream_id, uint32_t correlation_id,
                                  int32_t grid_x, int32_t grid_y, int32_t grid_z,
                                  int32_t block_x, int32_t block_y, int32_t block_z,
                                  const char *name, uint32_t kind,
                                  uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = device_id;
    record.context_id = context_id;
    record.stream_id = stream_id;
    record.correlation_id = correlation_id;
    record.grid_x = (uint32_t)grid_x;
    record.grid_y = (uint32_t)grid_y;
    record.grid_z = (uint32_t)grid_z;
    record.block_x = (uint32_t)block_x;
    record.block_y = (uint32_t)block_y;
    record.block_z = (uint32_t)block_z;
    copy_name(record.name, name);
    enqueue_record(&record);
}

/* An activity inside the capture ended after ARM; on CLOCK_MONOTONIC it
 * also ended before now. Each one is checked while buffers are processed,
 * where both timestamps are known even when only start records are kept. */
static void check_activity_clock(uint64_t end_ns)
{
    uint64_t now_ns;

    if (atomic_load_explicit(&activity_clock, memory_order_relaxed) ==
        XPROBE_CLOCK_UNALIGNED) {
        return;
    }
    if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
        (end_ns > now_ns && end_ns - now_ns > XPROBE_CUPTI_CLOCK_MARGIN_NS)) {
        atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNALIGNED,
                              memory_order_relaxed);
        return;
    }
    /* Only an unknown verdict becomes aligned; unaligned is final. */
    int expected = XPROBE_CLOCK_UNKNOWN;
    (void)atomic_compare_exchange_strong_explicit(
        &activity_clock, &expected, XPROBE_CLOCK_ALIGNED, memory_order_relaxed,
        memory_order_relaxed);
}

/*
 * Decide whether a filter-matching activity belongs to the capture. CUPTI
 * hands over records whose timestamps were lost when its device buffers
 * overflow; such a record cannot be placed in time, so it is counted as a
 * dropped record instead of being skipped as pre-capture activity.
 */
/* Whether an activity record belongs to the capture: 0 if not, 1 for both
 * boundaries, or XPROBE_ACTIVITY_RUNNING when a forced flush delivered an
 * activity still running at STOP. Only its start, if anything, is known; it
 * is kept as a start record (flagged when the start is unknown) because
 * dropping it would leave its stream and device looking idle. */
enum { XPROBE_ACTIVITY_RUNNING = 2 };

static int activity_in_capture_of(uint64_t start_ns, uint64_t end_ns, int graph)
{
    uint64_t stop_ns = atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed);
    /* Only for graph records: STOP's disable hands over the graph still
     * running even in a default flush on CUPTI before 13.0.1. */
    int stopping_graph = graph != 0 && stop_ns != 0U;

    /* CUPTI hands over an activity still running at a forced flush with no
     * end, and on current drivers no start either. */
    if (end_ns == 0U &&
        capture_mode != XPROBE_CUPTI_CAPTURE_AGGREGATE &&
        (atomic_load_explicit(&forced_flush_active, memory_order_acquire) != 0 ||
         stopping_graph != 0)) {
        if (stop_ns != 0U) {
            atomic_fetch_add_explicit(&kept_while_stopping, 1U, memory_order_relaxed);
        }
        return XPROBE_ACTIVITY_RUNNING;
    }
    if (start_ns == 0U || end_ns == 0U || end_ns < start_ns) {
        if (atomic_load_explicit(&forced_flush_active, memory_order_acquire) ==
                0 &&
            stopping_graph == 0 &&
            atomic_load_explicit(&capture_has_timed_activity,
                                 memory_order_relaxed) != 0) {
            atomic_fetch_add_explicit(&cupti_dropped_records, 1U,
                                      memory_order_relaxed);
        }
        return 0;
    }
    /* Event captures keep activity still running at ARM, so work that
     * overlaps the capture is not hidden. Aggregates count whole durations,
     * so they keep only activity that started after ARM. */
    if (normalize_activity_timestamp(
            capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE ? start_ns : end_ns) <
        capture_start_timestamp_ns) {
        atomic_fetch_add_explicit(&records_before_arm, 1U, memory_order_relaxed);
        return 0;
    }
    if (stop_ns != 0U) {
        uint64_t start = normalize_activity_timestamp(start_ns);
        uint64_t now_ns = 0U;

        /* Only a start between STOP and now is after STOP. One later than
         * now means CUPTI's clock is not the host's (CUPTI 12.1, for
         * example); keep it and let the clock check flag it. */
        if (start > stop_ns &&
            monotonic_timestamp_ns(&now_ns) == XPROBE_CUPTI_AGENT_READY &&
            start <= now_ns) {
            atomic_fetch_add_explicit(&records_after_stop, 1U, memory_order_relaxed);
            return 0;
        }
        atomic_fetch_add_explicit(&kept_while_stopping, 1U, memory_order_relaxed);
    }
    atomic_store_explicit(&capture_has_timed_activity, 1, memory_order_relaxed);
    check_activity_clock(normalize_activity_timestamp(end_ns));
    return 1;
}

static int activity_in_capture(uint64_t start_ns, uint64_t end_ns)
{
    return activity_in_capture_of(start_ns, end_ns, 0);
}

#define ENQUEUE_KERNEL_RECORDS(kernel)                                             \
    do {                                                                           \
        if (values_match_capture(XPROBE_CUPTI_GPU_KERNEL_START,                    \
                                 XPROBE_CUPTI_GPU_KERNEL_END, 0U, 0U,               \
                                 (kernel)->name) == 0) {                             \
            return;                                                                \
        }                                                                          \
        int xprobe_in_capture =                                                    \
            activity_in_capture((kernel)->start, (kernel)->end);                   \
        if (xprobe_in_capture == 0) {                                              \
            return;                                                                \
        }                                                                          \
        if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {                       \
            aggregate_activity(                                                     \
                XPROBE_CUPTI_GPU_KERNEL_START, (kernel)->deviceId, 0U, 0U, 0U,      \
                (kernel)->name, normalize_activity_timestamp((kernel)->start),      \
                normalize_activity_timestamp((kernel)->end), 0U);                   \
            return;                                                                \
        }                                                                          \
        enqueue_kernel_record(                                                     \
            (kernel)->deviceId, (kernel)->contextId, (kernel)->streamId,           \
            (kernel)->correlationId, (kernel)->gridX, (kernel)->gridY,             \
            (kernel)->gridZ, (kernel)->blockX, (kernel)->blockY,                   \
            (kernel)->blockZ, (kernel)->name, XPROBE_CUPTI_GPU_KERNEL_START,       \
            (kernel)->start, xprobe_in_capture == XPROBE_ACTIVITY_RUNNING);        \
        if (xprobe_in_capture == XPROBE_ACTIVITY_RUNNING) {                         \
            return;                                                                \
        }                                                                          \
        enqueue_kernel_record(                                                     \
            (kernel)->deviceId, (kernel)->contextId, (kernel)->streamId,           \
            (kernel)->correlationId, (kernel)->gridX, (kernel)->gridY,             \
            (kernel)->gridZ, (kernel)->blockX, (kernel)->blockY,                   \
            (kernel)->blockZ, (kernel)->name, XPROBE_CUPTI_GPU_KERNEL_END,         \
            (kernel)->end, 0);                                                      \
    } while (0)

static void enqueue_kernel_activity(const CUpti_Activity *activity)
{
#if CUPTI_API_VERSION < 130000
    const CUpti_ActivityKernel9 *kernel =
        (const CUpti_ActivityKernel9 *)activity;

    ENQUEUE_KERNEL_RECORDS(kernel);
#else
    if (runtime_cupti_version >= 130300U) {
        const CUpti_ActivityKernel12 *kernel =
            (const CUpti_ActivityKernel12 *)activity;
        ENQUEUE_KERNEL_RECORDS(kernel);
    } else if (runtime_cupti_version >= 130200U) {
        const CUpti_ActivityKernel11 *kernel =
            (const CUpti_ActivityKernel11 *)activity;
        ENQUEUE_KERNEL_RECORDS(kernel);
    } else {
        const CUpti_ActivityKernel10 *kernel =
            (const CUpti_ActivityKernel10 *)activity;
        ENQUEUE_KERNEL_RECORDS(kernel);
    }
#endif
}

#undef ENQUEUE_KERNEL_RECORDS

static void set_transfer_bytes(struct xprobe_cupti_record *record, uint64_t bytes)
{
    record->grid_x = (uint32_t)bytes;
    record->grid_y = (uint32_t)(bytes >> 32U);
}

/* The fields xprobe reads from a MEMCPY or MEMCPY2 (peer-to-peer) record. */
struct xprobe_memcpy_activity {
    uint32_t copy_kind;
    uint32_t src_kind;
    uint32_t dst_kind;
    uint64_t bytes;
    uint64_t start;
    uint64_t end;
    uint32_t device_id;
    uint32_t context_id;
    uint32_t stream_id;
    uint32_t correlation_id;
    uint32_t runtime_correlation_id;
};

static void enqueue_memcpy_record(const struct xprobe_memcpy_activity *memcpy_record,
                                  uint32_t kind, uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = memcpy_record->device_id;
    record.context_id = memcpy_record->context_id;
    record.stream_id = memcpy_record->stream_id;
    record.correlation_id = memcpy_record->correlation_id;
    record.runtime_correlation_id = memcpy_record->runtime_correlation_id;
    set_transfer_bytes(&record, memcpy_record->bytes);
    record.grid_z = memcpy_record->copy_kind;
    record.block_x = memcpy_record->src_kind;
    record.block_y = memcpy_record->dst_kind;
    enqueue_record(&record);
}

static void handle_memcpy_activity(const struct xprobe_memcpy_activity *memcpy_record)
{
    uint32_t semantic_kind = semantic_memcpy_kind(memcpy_record->copy_kind);

    if (values_match_capture(XPROBE_CUPTI_GPU_MEMCPY_START,
                             XPROBE_CUPTI_GPU_MEMCPY_END, 0U, semantic_kind,
                             NULL) == 0) {
        return;
    }
    int in_capture = activity_in_capture(memcpy_record->start, memcpy_record->end);

    if (in_capture == 0) {
        return;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        aggregate_activity(XPROBE_CUPTI_GPU_MEMCPY_START, memcpy_record->device_id,
                           semantic_kind, memcpy_record->src_kind,
                           memcpy_record->dst_kind, NULL,
                           normalize_activity_timestamp(memcpy_record->start),
                           normalize_activity_timestamp(memcpy_record->end),
                           memcpy_record->bytes);
        return;
    }
    if (in_capture == XPROBE_ACTIVITY_RUNNING) {
        enqueue_memcpy_record(memcpy_record, XPROBE_CUPTI_GPU_MEMCPY_START,
                              memcpy_record->start, 1);
        return;
    }
    enqueue_memcpy_record(memcpy_record, XPROBE_CUPTI_GPU_MEMCPY_START,
                          memcpy_record->start, 0);
    enqueue_memcpy_record(memcpy_record, XPROBE_CUPTI_GPU_MEMCPY_END,
                          memcpy_record->end, 0);
}

static void enqueue_memset_record(const CUpti_ActivityMemset4 *memset_record,
                                  uint32_t kind, uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = memset_record->deviceId;
    record.context_id = memset_record->contextId;
    record.stream_id = memset_record->streamId;
    record.correlation_id = memset_record->correlationId;
    set_transfer_bytes(&record, memset_record->bytes);
    record.block_x = memset_record->value;
    enqueue_record(&record);
}

/* The leading fields CUpti_ActivityGraphTrace (CUDA 12.0) and
 * CUpti_ActivityGraphTrace2 (CUDA 12.x/13.x) share. */
struct xprobe_graph_trace {
    CUpti_ActivityKind kind;
    uint32_t correlation_id;
    uint64_t start;
    uint64_t end;
    uint32_t device_id;
    uint32_t graph_id;
    uint32_t context_id;
    uint32_t stream_id;
};
_Static_assert(offsetof(struct xprobe_graph_trace, start) == 8U, "graph start");
_Static_assert(offsetof(struct xprobe_graph_trace, graph_id) == 28U, "graph ID");
_Static_assert(offsetof(struct xprobe_graph_trace, stream_id) == 36U, "graph stream");

static void enqueue_graph_record(const struct xprobe_graph_trace *graph,
                                 uint32_t kind, uint64_t timestamp_ns, int running)
{
    struct xprobe_cupti_record record;

    initialize_record(&record, kind, normalize_activity_timestamp(timestamp_ns));
    mark_running_start(&record, running);
    record.device_id = graph->device_id;
    record.context_id = graph->context_id;
    record.stream_id = graph->stream_id;
    record.correlation_id = graph->correlation_id;
    record.grid_x = graph->graph_id;
    enqueue_record(&record);
}

static void enqueue_graph_activity(const CUpti_Activity *activity)
{
    const struct xprobe_graph_trace *graph =
        (const struct xprobe_graph_trace *)(const void *)activity;
    int in_capture;

    if (values_match_capture(XPROBE_CUPTI_GPU_GRAPH_START,
                             XPROBE_CUPTI_GPU_GRAPH_END, 0U, 0U, NULL) == 0) {
        /* An instantiate call turned graph tracing on during a kernel
         * capture: CUPTI reported this replay instead of its kernels. */
        if (atomic_load_explicit(&capture_wants_kernels, memory_order_relaxed) != 0 &&
            graph->end != 0U &&
            normalize_activity_timestamp(graph->end) >= capture_start_timestamp_ns) {
            atomic_fetch_add_explicit(&cupti_dropped_records, 1U, memory_order_relaxed);
        }
        return;
    }
    in_capture = activity_in_capture_of(graph->start, graph->end, 1);
    if (in_capture == 0) {
        return;
    }
    enqueue_graph_record(graph, XPROBE_CUPTI_GPU_GRAPH_START, graph->start,
                         in_capture == XPROBE_ACTIVITY_RUNNING);
    if (in_capture == XPROBE_ACTIVITY_RUNNING) {
        return;
    }
    enqueue_graph_record(graph, XPROBE_CUPTI_GPU_GRAPH_END, graph->end, 0);
}

static void read_activity_buffer(CUcontext context, uint32_t stream_id, uint8_t *buffer,
                                 size_t valid_size);

static void CUPTIAPI activity_buffer_completed(CUcontext context, uint32_t stream_id,
                                               uint8_t *buffer, size_t size,
                                               size_t valid_size)
{
    (void)size;
    atomic_fetch_add_explicit(&capture_writers, 1, memory_order_seq_cst);
    read_activity_buffer(context, stream_id, buffer, valid_size);
    atomic_fetch_sub_explicit(&capture_writers, 1, memory_order_seq_cst);
    free(buffer);
    atomic_fetch_add_explicit(&completed_buffers, 1U, memory_order_release);
}

static void read_activity_buffer(CUcontext context, uint32_t stream_id, uint8_t *buffer,
                                 size_t valid_size)
{
    CUpti_Activity *activity = NULL;
    CUptiResult result;

    for (;;) {
        /* Nothing more is recorded once the capture stopped or filled, and
         * kernel activity that stays enabled between captures is not read.
         * Sequentially consistent with capture_writers; see ARM. */
        if (atomic_load_explicit(&capture_state, memory_order_seq_cst) !=
            XPROBE_CUPTI_CAPTURE_ACTIVE) {
            break;
        }
        result = cuptiActivityGetNextRecord(buffer, valid_size, &activity);
        if (result == CUPTI_ERROR_MAX_LIMIT_REACHED) {
            break;
        }
        if (result != CUPTI_SUCCESS) {
            /* A forced flush hands over records still being written, which
             * CUPTI reports as invalid; the rest of that buffer is unusable. */
            if (result != CUPTI_ERROR_INVALID_KIND ||
                atomic_load_explicit(&forced_flush_active, memory_order_acquire) == 0) {
                remember_cupti_error(result);
            }
            break;
        }
        if (activity->kind == CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL) {
            enqueue_kernel_activity(activity);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_MEMCPY) {
            const CUpti_ActivityMemcpy6 *copy =
                (const CUpti_ActivityMemcpy6 *)activity;
            const struct xprobe_memcpy_activity memcpy_record = {
                .copy_kind = (uint32_t)copy->copyKind,
                .src_kind = (uint32_t)copy->srcKind,
                .dst_kind = (uint32_t)copy->dstKind,
                .bytes = copy->bytes,
                .start = copy->start,
                .end = copy->end,
                .device_id = copy->deviceId,
                .context_id = copy->contextId,
                .stream_id = copy->streamId,
                .correlation_id = copy->correlationId,
                .runtime_correlation_id = copy->runtimeCorrelationId,
            };
            handle_memcpy_activity(&memcpy_record);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_MEMCPY2) {
            /* A peer copy has no runtime correlation ID; deviceId, contextId,
             * and streamId name the stream it runs on. */
            const CUpti_ActivityMemcpyPtoP4 *copy =
                (const CUpti_ActivityMemcpyPtoP4 *)activity;
            const struct xprobe_memcpy_activity memcpy_record = {
                .copy_kind = (uint32_t)copy->copyKind,
                .src_kind = (uint32_t)copy->srcKind,
                .dst_kind = (uint32_t)copy->dstKind,
                .bytes = copy->bytes,
                .start = copy->start,
                .end = copy->end,
                .device_id = copy->deviceId,
                .context_id = copy->contextId,
                .stream_id = copy->streamId,
                .correlation_id = copy->correlationId,
                .runtime_correlation_id = 0U,
            };
            handle_memcpy_activity(&memcpy_record);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_GRAPH_TRACE) {
            enqueue_graph_activity(activity);
        } else if (activity->kind == CUPTI_ACTIVITY_KIND_MEMSET) {
            const CUpti_ActivityMemset4 *memset_record =
                (const CUpti_ActivityMemset4 *)activity;
            if (values_match_capture(XPROBE_CUPTI_GPU_MEMSET_START,
                                     XPROBE_CUPTI_GPU_MEMSET_END, 0U, 0U,
                                     NULL) == 0) {
                continue;
            }
            int in_capture =
                activity_in_capture(memset_record->start, memset_record->end);

            if (in_capture == 0) {
                continue;
            }
            if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
                aggregate_activity(
                    XPROBE_CUPTI_GPU_MEMSET_START, memset_record->deviceId, 0U,
                    0U, 0U, NULL, normalize_activity_timestamp(memset_record->start),
                    normalize_activity_timestamp(memset_record->end),
                    memset_record->bytes);
                continue;
            }
            if (in_capture == XPROBE_ACTIVITY_RUNNING) {
                enqueue_memset_record(memset_record, XPROBE_CUPTI_GPU_MEMSET_START,
                                      memset_record->start, 1);
                continue;
            }
            enqueue_memset_record(memset_record, XPROBE_CUPTI_GPU_MEMSET_START,
                                  memset_record->start, 0);
            enqueue_memset_record(memset_record, XPROBE_CUPTI_GPU_MEMSET_END,
                                  memset_record->end, 0);
        } else {
            atomic_fetch_add_explicit(&unknown_records, 1U, memory_order_relaxed);
        }
    }

    if (context != NULL &&
        atomic_load_explicit(&capture_state, memory_order_relaxed) ==
            XPROBE_CUPTI_CAPTURE_ACTIVE) {
        /* Per-context and per-stream queues keep their own dropped counts;
         * the global query at flush does not include them. */
        size_t dropped = 0U;
        result = cuptiActivityGetNumDroppedRecords(context, stream_id, &dropped);
        if (result != CUPTI_SUCCESS) {
            remember_cupti_error(result);
        } else if (dropped != 0U &&
                   atomic_load_explicit(&capture_state, memory_order_relaxed) ==
                       XPROBE_CUPTI_CAPTURE_ACTIVE) {
            atomic_fetch_add_explicit(&cupti_dropped_records, dropped,
                                      memory_order_relaxed);
        }
    }
}

/*
 * Wait after a flush until `progress` grows and then holds for 100 ms, or,
 * when `allow_empty_flush`, until `empty_wait_ns` pass without it growing.
 * CUPTI delivers flushed buffers on its own thread.
 */
static int wait_for_activity_buffers(const _Atomic uint64_t *progress,
                                     uint64_t completed_before_flush,
                                     int allow_empty_flush,
                                     uint64_t empty_wait_ns)
{
    struct timespec now;
    struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
    uint64_t deadline_ns;
    uint64_t empty_deadline_ns;
    uint64_t quiet_since_ns = 0U;
    uint64_t previous_completed = 0U;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        fprintf(stderr, "xprobe CUPTI: clock_gettime failed: %s\n", strerror(errno));
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    deadline_ns = (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec +
                  5000000000U;
    empty_deadline_ns = (uint64_t)now.tv_sec * 1000000000U +
                        (uint64_t)now.tv_nsec + empty_wait_ns;

    for (;;) {
        uint64_t completed = atomic_load_explicit(progress, memory_order_acquire);
        uint64_t now_ns;

        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            fprintf(stderr, "xprobe CUPTI: clock_gettime failed: %s\n",
                    strerror(errno));
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        now_ns = (uint64_t)now.tv_sec * 1000000000U + (uint64_t)now.tv_nsec;
        if (completed > completed_before_flush) {
            if (completed != previous_completed) {
                quiet_since_ns = now_ns;
            } else if (now_ns - quiet_since_ns >= 100000000U) {
                return XPROBE_CUPTI_AGENT_READY;
            }
        } else {
            quiet_since_ns = 0U;
        }
        previous_completed = completed;

        if (allow_empty_flush != 0 && completed == completed_before_flush &&
            now_ns >= empty_deadline_ns) {
            return XPROBE_CUPTI_AGENT_READY;
        }

        if (nanosleep(&pause, NULL) != 0 && errno != EINTR) {
            fprintf(stderr, "xprobe CUPTI: nanosleep failed: %s\n", strerror(errno));
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (now_ns >= deadline_ns) {
            fprintf(stderr,
                    "xprobe CUPTI: timed out waiting for activity buffers "
                    "(%llu/%llu completed)\n",
                    (unsigned long long)atomic_load_explicit(
                        &completed_buffers, memory_order_relaxed),
                    (unsigned long long)atomic_load_explicit(
                        &requested_buffers, memory_order_relaxed));
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
}

static int write_all(int descriptor, const void *data, size_t size)
{
    const uint8_t *cursor = data;

    while (size > 0U) {
        ssize_t written = write(descriptor, cursor, size);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        size -= (size_t)written;
    }
    return 0;
}

static int send_all(int descriptor, const void *data, size_t size)
{
    const uint8_t *cursor = data;

    while (size > 0U) {
        ssize_t written = send(descriptor, cursor, size, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return -1;
        }
        cursor += (size_t)written;
        size -= (size_t)written;
    }
    return 0;
}

static int receive_all(int descriptor, void *data, size_t size)
{
    uint8_t *cursor = data;

    while (size > 0U) {
        ssize_t received = recv(descriptor, cursor, size, 0);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return -1;
        }
        cursor += (size_t)received;
        size -= (size_t)received;
    }
    return 0;
}

static int activity_timestamps_are_host_monotonic(
    const struct xprobe_cupti_record *checked, uint64_t available)
{
    uint64_t capture_end_timestamp_ns;

    if (monotonic_timestamp_ns(&capture_end_timestamp_ns) !=
        XPROBE_CUPTI_AGENT_READY) {
        return 0;
    }
    unsigned correlation_checks = 0U;
    /* Launch calls to compare kernel starts with, gathered once so the check
     * stays linear in the reply. */
    struct {
        uint32_t correlation_id;
        uint64_t timestamp_ns;
    } launches[XPROBE_CUPTI_LAUNCH_SAMPLES];
    unsigned launch_count = 0U;
    int activity = atomic_load_explicit(&activity_clock, memory_order_relaxed);
    /* A start may predate ARM, so only an end or a start after its launch
     * call bounds the clock from both sides. */
    int bounded = activity == XPROBE_CLOCK_ALIGNED;

    if (activity == XPROBE_CLOCK_UNALIGNED) {
        goto unaligned;
    }
    for (uint64_t index = 0U;
         index < available && launch_count < XPROBE_CUPTI_LAUNCH_SAMPLES; ++index) {
        if (checked[index].kind == XPROBE_CUPTI_CUDA_API_ENTRY) {
            launches[launch_count].correlation_id = checked[index].correlation_id;
            launches[launch_count].timestamp_ns = checked[index].timestamp_ns;
            ++launch_count;
        }
    }
    for (uint64_t index = 0U; index < available; ++index) {
        const struct xprobe_cupti_record *record = &checked[index];
        uint64_t timestamp_ns = record->timestamp_ns;
        int is_start = record->kind == XPROBE_CUPTI_GPU_KERNEL_START ||
                       record->kind == XPROBE_CUPTI_GPU_MEMCPY_START ||
                       record->kind == XPROBE_CUPTI_GPU_MEMSET_START;
        int is_end = record->kind == XPROBE_CUPTI_GPU_KERNEL_END ||
                     record->kind == XPROBE_CUPTI_GPU_MEMCPY_END ||
                     record->kind == XPROBE_CUPTI_GPU_MEMSET_END;

        /* Activity running at STOP has no end, and its start was checked
         * when it was recorded; it says nothing about the clock. */
        if ((is_start == 0 && is_end == 0) || record->callback_domain != 0U) {
            continue;
        }
        /* An activity running at ARM keeps its earlier start, so a start is
         * bounded only by the capture's end; an end by both. */
        if ((is_end != 0 && timestamp_ns < capture_start_timestamp_ns &&
             capture_start_timestamp_ns - timestamp_ns >
                 XPROBE_CUPTI_CLOCK_MARGIN_NS) ||
            (timestamp_ns > capture_end_timestamp_ns &&
             timestamp_ns - capture_end_timestamp_ns >
                 XPROBE_CUPTI_CLOCK_MARGIN_NS)) {
            goto unaligned;
        }
        if (is_end != 0) {
            bounded = 1;
        }
        if (record->kind == XPROBE_CUPTI_GPU_KERNEL_START &&
            timestamp_ns >= capture_start_timestamp_ns &&
            correlation_checks < XPROBE_CUPTI_CORRELATION_CHECKS) {
            /* A kernel cannot start before the API call that launched it. */
            for (unsigned api = 0U; api < launch_count; ++api) {
                if (launches[api].correlation_id == record->correlation_id) {
                    if (timestamp_ns < launches[api].timestamp_ns &&
                        launches[api].timestamp_ns - timestamp_ns >
                            XPROBE_CUPTI_CORRELATION_CLOCK_MARGIN_NS) {
                        goto unaligned;
                    }
                    ++correlation_checks;
                    bounded = 1;
                    break;
                }
            }
        }
    }
    return bounded;

unaligned:
    /* Once any reply is unaligned, every later one is too, so one capture
     * never mixes clock labels. */
    atomic_store_explicit(&activity_clock, XPROBE_CLOCK_UNALIGNED,
                          memory_order_relaxed);
    if (atomic_exchange_explicit(&clock_alignment_warning_emitted, 1,
                                 memory_order_relaxed) == 0) {
        fprintf(stderr,
                "xprobe CUPTI: activity timestamps are not aligned to "
                "CLOCK_MONOTONIC\n");
    }
    return 0;
}

static uint64_t aggregate_observed_records(void)
{
    uint64_t observed = 0U;
    uint64_t dropped;

    for (uint64_t index = 0U; index < record_capacity; ++index) {
        const struct xprobe_cupti_aggregate_slot *slot = &aggregate_slots[index];
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);
        uint64_t count;

        if (state < 2U) {
            continue;
        }
        count = atomic_load_explicit(&slot->count, memory_order_relaxed);
        if (UINT64_MAX - observed < count) {
            remember_output_error();
            return UINT64_MAX;
        }
        observed += count;
    }
    dropped =
        atomic_load_explicit(&agent_dropped_records, memory_order_relaxed);
    if (UINT64_MAX - observed < dropped) {
        remember_output_error();
        return UINT64_MAX;
    }
    observed += dropped;
    return observed;
}

static void initialize_output_header(struct xprobe_cupti_output_header *header,
                                     uint64_t available, uint64_t record_offset,
                                     const struct xprobe_cupti_record *checked,
                                     uint64_t checked_count)
{
    uint64_t observed =
        capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE
            ? aggregate_observed_records()
            : atomic_load_explicit(&record_count, memory_order_relaxed);

    memset(header, 0, sizeof(*header));
    memcpy(header->magic, XPROBE_CUPTI_OUTPUT_MAGIC, sizeof(header->magic));
    header->abi_version = XPROBE_CUPTI_AGENT_ABI_VERSION;
    header->header_size = sizeof(*header);
    header->record_size = sizeof(records[0]);
    header->feature_flags = XPROBE_CUPTI_FEATURE_TRANSFER_RECORDS;
    if (atomic_load_explicit(&nvtx_injection_active, memory_order_acquire) != 0) {
        header->feature_flags |=
            XPROBE_CUPTI_FEATURE_NVTX_RECORDS | XPROBE_CUPTI_FEATURE_NVTX_TABLE;
        if (atomic_load_explicit(&nvtx_attached_online, memory_order_acquire) != 0) {
            header->feature_flags |= XPROBE_CUPTI_FEATURE_NVTX_ATTACHED;
        }
    }
    if (atomic_load_explicit(&capture_peer_memcpy, memory_order_relaxed) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_PEER_MEMCPY;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_RING_RECORDS;
    }
    if (device_count != 0U) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_DEVICE_TABLE;
    }
    header->feature_flags |= XPROBE_CUPTI_FEATURE_MEMORY_KINDS;
    header->feature_flags |= XPROBE_CUPTI_FEATURE_CLOCK_TABLE;
    if ((enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) != 0U &&
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) != 0U) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_KERNEL_ACTIVITY_ON;
    }
    if (atomic_load_explicit(&graph_trace_startup, memory_order_relaxed) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_GRAPH_TRACE;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_AGGREGATE_RECORDS;
    } else if (activity_timestamps_are_host_monotonic(checked, checked_count) != 0) {
        header->feature_flags |= XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS;
    }
    header->capture_state =
        (uint32_t)atomic_load_explicit(&capture_state, memory_order_acquire);
    header->stop_reason =
        (uint32_t)atomic_load_explicit(&stop_reason, memory_order_relaxed);
    header->record_count = available - record_offset;
    header->record_capacity = record_capacity;
    header->observed_records = observed;
    header->agent_dropped_records =
        atomic_load_explicit(&agent_dropped_records, memory_order_relaxed);
    header->cupti_dropped_records =
        atomic_load_explicit(&cupti_dropped_records, memory_order_relaxed);
    header->unknown_records =
        atomic_load_explicit(&unknown_records, memory_order_relaxed);
    header->record_offset = record_offset;
}

static int write_aggregate_records(int descriptor,
                                   int (*write_function)(int, const void *, size_t))
{
    for (uint64_t index = 0U; index < record_capacity; ++index) {
        const struct xprobe_cupti_aggregate_slot *slot = &aggregate_slots[index];
        struct xprobe_cupti_aggregate_record output;
        uint64_t state = atomic_load_explicit(&slot->state, memory_order_acquire);

        if (state < 2U) {
            continue;
        }
        memset(&output, 0, sizeof(output));
        output.count = atomic_load_explicit(&slot->count, memory_order_relaxed);
        output.total_duration_ns =
            atomic_load_explicit(&slot->total_duration_ns, memory_order_relaxed);
        output.min_duration_ns =
            atomic_load_explicit(&slot->min_duration_ns, memory_order_relaxed);
        output.max_duration_ns =
            atomic_load_explicit(&slot->max_duration_ns, memory_order_relaxed);
        output.total_bytes =
            atomic_load_explicit(&slot->total_bytes, memory_order_relaxed);
        output.kind = slot->kind;
        output.device_id = slot->device_id;
        output.memcpy_kind = slot->memcpy_kind;
        output.src_memory_kind = slot->src_memory_kind;
        output.dst_memory_kind = slot->dst_memory_kind;
        memcpy(output.name, slot->name, sizeof(output.name));
        if (write_function(descriptor, &output, sizeof(output)) != 0) {
            return -1;
        }
    }
    return 0;
}

/* Copy the contiguous ring records from `requested` that are still intact
 * into ring_snapshot, setting `*first` to the index of the first and
 * returning how many. A record overwritten by a newer one, or dropped by a
 * writer that could not claim its slot, is a gap: one at the start moves
 * `*first` past it, and one later ends this copy so the next snapshot
 * reports it. A record still being written ends the copy. */
static uint64_t copy_ring_records(uint64_t requested, uint64_t *first)
{
    uint64_t end = atomic_load_explicit(&record_count, memory_order_seq_cst);
    uint64_t oldest = end > record_capacity ? end - record_capacity : 0U;
    uint64_t count = 0U;

    *first = requested > oldest ? requested : oldest;
    for (uint64_t index = *first; index < end; ++index) {
        uint64_t slot = index % record_capacity;
        uint64_t expected = index + 1U;
        uint64_t seen;

        /* Own the slot while copying it; a writer that finds it owned drops
         * its record and counts the loss instead of rewriting it. */
        if (atomic_compare_exchange_strong_explicit(
                &record_sequence[slot], &expected, XPROBE_RING_READING | (index + 1U),
                memory_order_acq_rel, memory_order_acquire)) {
            ring_snapshot[count] = records[slot];
            ++count;
            atomic_store_explicit(&record_sequence[slot], index + 1U,
                                  memory_order_release);
            continue;
        }
        seen = expected & XPROBE_RING_INDEX;
        if (seen == index + 1U) {
            /* Still being written. */
            break;
        }
        if (seen < index + 1U) {
            /* Not yet claimed, or given up. With no writer pending, its
             * writer is done: read the slot again before calling it a gap. */
            if (atomic_load_explicit(&ring_writers, memory_order_seq_cst) != 0U) {
                break;
            }
            expected = index + 1U;
            if (atomic_compare_exchange_strong_explicit(
                    &record_sequence[slot], &expected,
                    XPROBE_RING_READING | (index + 1U), memory_order_acq_rel,
                    memory_order_acquire)) {
                ring_snapshot[count] = records[slot];
                ++count;
                atomic_store_explicit(&record_sequence[slot], index + 1U,
                                      memory_order_release);
                continue;
            }
        }
        if (count != 0U) {
            break;
        }
        *first = index + 1U;
    }
    return count;
}

static int write_device_table(int descriptor,
                              int (*write_function)(int, const void *, size_t))
{
    struct xprobe_cupti_device_table table = {
        .device_count = device_count,
        .entry_size = (uint32_t)sizeof(device_entries[0]),
    };

    if (device_count == 0U) {
        return 0;
    }
    if (write_function(descriptor, &table, sizeof(table)) != 0) {
        return -1;
    }
    return write_function(descriptor, device_entries,
                          device_count * sizeof(device_entries[0]));
}

/* Follows the header's flags: NVTX routing can start between building the
 * header and writing the tables. */
static int write_nvtx_table(int descriptor,
                            int (*write_function)(int, const void *, size_t),
                            uint32_t feature_flags)
{
    uint32_t count;
    struct xprobe_cupti_nvtx_table table;

    if ((feature_flags & XPROBE_CUPTI_FEATURE_NVTX_TABLE) == 0U) {
        return 0;
    }
    count = atomic_load_explicit(&nvtx_domain_count, memory_order_acquire);
    table.domain_count = count;
    table.entry_size = (uint32_t)sizeof(nvtx_domains[0]);
    table.unnamed_ranges = atomic_load_explicit(&nvtx_unnamed_ranges, memory_order_relaxed);
    table.unknown_domain_ranges =
        atomic_load_explicit(&nvtx_unknown_domain_ranges, memory_order_relaxed);
    if (write_function(descriptor, &table, sizeof(table)) != 0) {
        return -1;
    }
    for (uint32_t index = 0U; index < count; ++index) {
        if (write_function(descriptor, &nvtx_domains[index],
                           sizeof(nvtx_domains[index])) != 0) {
            return -1;
        }
    }
    return 0;
}

/* Follows the header's flags, like the NVTX table. */
static int write_clock_table(int descriptor,
                             int (*write_function)(int, const void *, size_t),
                             uint32_t feature_flags)
{
    struct xprobe_cupti_clock_table table;

    if ((feature_flags & XPROBE_CUPTI_FEATURE_CLOCK_TABLE) == 0U) {
        return 0;
    }
    table.records_before_arm =
        atomic_load_explicit(&records_before_arm, memory_order_relaxed);
    table.records_after_stop =
        atomic_load_explicit(&records_after_stop, memory_order_relaxed);
    return write_function(descriptor, &table, sizeof(table));
}

static int write_capture(int descriptor, int is_socket, uint64_t record_offset)
{
    struct xprobe_cupti_output_header header;
    int (*write_function)(int, const void *, size_t) =
        is_socket != 0 ? send_all : write_all;
    uint64_t available;
    int result;


    if (capture_mode == XPROBE_CUPTI_CAPTURE_EXACT) {
        /* Callbacks advance the commit count a bounded step at a time; the
         * reader finishes the job before taking its snapshot. */
        advance_committed_records(UINT64_MAX);
    }
    /* A ring's offsets are logical indices of every record taken. */
    available = capture_mode == XPROBE_CUPTI_CAPTURE_RING
                    ? atomic_load_explicit(&record_count, memory_order_seq_cst)
                    : atomic_load_explicit(&committed_record_count, memory_order_acquire);

    if ((capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
         record_offset != 0U) ||
        record_offset > available) {
        fprintf(stderr,
                "xprobe CUPTI: requested record offset %llu exceeds committed "
                "record count %llu\n",
                (unsigned long long)record_offset,
                (unsigned long long)available);
        return -1;
    }
    if (capture_mode == XPROBE_CUPTI_CAPTURE_RING) {
        uint64_t first = 0U;
        uint64_t count = copy_ring_records(record_offset, &first);

        initialize_output_header(&header, first + count, first, ring_snapshot, count);
        result = write_function(descriptor, &header, sizeof(header));
        if (result == 0) {
            result = write_device_table(descriptor, write_function);
        }
        if (result == 0) {
            result = write_nvtx_table(descriptor, write_function, header.feature_flags);
        }
        if (result == 0) {
            result = write_clock_table(descriptor, write_function, header.feature_flags);
        }
        if (result == 0) {
            result = write_function(descriptor, ring_snapshot,
                                    count * sizeof(records[0]));
        }
        return result;
    }
    initialize_output_header(&header, available, record_offset, records, available);
    result = write_function(descriptor, &header, sizeof(header));
    if (result == 0) {
        result = write_device_table(descriptor, write_function);
    }
    if (result == 0) {
        result = write_nvtx_table(descriptor, write_function, header.feature_flags);
    }
    if (result == 0) {
        result = write_clock_table(descriptor, write_function, header.feature_flags);
    }
    if (result == 0 && capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE) {
        result = write_aggregate_records(descriptor, write_function);
    } else if (result == 0) {
        result = write_function(descriptor, records + record_offset,
                                (available - record_offset) * sizeof(records[0]));
    }
    return result;
}

static int write_output(void)
{
    int descriptor;
    int result;

    descriptor = open(output_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (descriptor < 0) {
        fprintf(stderr, "xprobe CUPTI: failed to open %s: %s\n", output_path,
                strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    /* Outside CUDA initialization and every lock: the driver is ready. */
    read_device_table();
    result = write_capture(descriptor, 0, 0U);
    if (close(descriptor) != 0 && result == 0) {
        result = -1;
    }
    if (result != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to write %s: %s\n", output_path,
                strerror(errno));
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    atomic_store_explicit(&output_written, 1, memory_order_relaxed);
    return XPROBE_CUPTI_AGENT_READY;
}

/*
 * Deliver completed activity buffers. A forced flush also hands over buffers
 * holding activity that is still running, whose timestamps CUPTI never fills
 * in afterwards, so it is used only to end a capture, after a normal flush
 * has delivered everything already complete.
 */
static int flush_activity_pass(int forced, int allow_empty_flush)
{
    CUptiResult result;
    int status;
    /* While stopping, buffers of activity after STOP keep arriving when
     * kernel activity stays enabled; only the activity kept counts. */
    const _Atomic uint64_t *progress =
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) != 0U
            ? &kept_while_stopping
            : &completed_buffers;
    uint64_t completed_before_flush = atomic_load_explicit(progress, memory_order_acquire);

    if (forced != 0) {
        if (flush_forced_with_graph_tracing_off(&result, 1) == 0) {
            fprintf(stderr, "xprobe CUPTI: graph tracing stayed on for a graph being "
                            "instantiated; activity still running at STOP is not "
                            "recorded\n");
            return XPROBE_CUPTI_AGENT_READY;
        }
    } else {
        result = cuptiActivityFlushAll(0U);
    }
    if (result != CUPTI_SUCCESS) {
        atomic_store_explicit(&forced_flush_active, 0, memory_order_release);
        report_cupti_error("cuptiActivityFlushAll", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    /* The final pass decides what the capture contains, so give slow buffer
     * delivery time before concluding there is no activity. */
    status = wait_for_activity_buffers(progress, completed_before_flush,
                                       allow_empty_flush,
                                       forced != 0 ? 1000000000U : 100000000U);
    atomic_store_explicit(&forced_flush_active, 0, memory_order_release);
    return status;
}

/*
 * Ask CUPTI to hand over completed buffers and reply without waiting for
 * them: CUPTI delivers them on its own thread, and the next snapshot or
 * STOP's final flush reads them. Waiting for quiet here never ends under
 * sustained GPU work.
 */
static int deliver_completed_buffers(void)
{
    CUptiResult result;

    if (graph_trace_capture != 0 && runtime_cupti_version < 130000U) {
        fprintf(stderr, "xprobe CUPTI: CUDA Graph captures on CUDA 12 deliver "
                        "records only at STOP; snapshots are not supported\n");
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_release);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_GRAPH_SNAPSHOT_UNSUPPORTED,
                              memory_order_relaxed);
        return xprobe_cupti_agent_status();
    }
    result = cuptiActivityFlushAll(0U);

    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityFlushAll", result);
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR,
                              memory_order_relaxed);
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_relaxed);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CUPTI_ERROR,
                              memory_order_relaxed);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    return xprobe_cupti_agent_status();
}

static int flush_activity_buffers(int final_flush, int allow_empty_flush)
{
    CUptiResult result;
    size_t dropped = 0U;
    uint64_t completed_before =
        atomic_load_explicit(&completed_buffers, memory_order_acquire);
    int status = flush_activity_pass(0, 1);

    /* A forced flush hands back buffers whose records are still being
     * written. With kernel activity still enabled (CUPTI before 13.0.1) the
     * target's GPU faulted under a graph replay loop, and with graph tracing
     * on the heap was corrupted, so it is skipped then and activity running
     * at STOP is not recorded. A default flush never returns the buffer a
     * busy target is writing. */
    if (status == XPROBE_CUPTI_AGENT_READY && final_flush != 0 &&
        (enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) == 0U) {
        /* A caller that requires a delivered buffer is satisfied by either
         * pass; the forced pass may legitimately find nothing left. */
        int delivered = atomic_load_explicit(&completed_buffers,
                                             memory_order_acquire) !=
                        completed_before;
        status = flush_activity_pass(1, allow_empty_flush != 0 || delivered);
    }
    if (status != XPROBE_CUPTI_AGENT_READY) {
        atomic_store_explicit(&agent_status, XPROBE_CUPTI_AGENT_CUPTI_ERROR,
                              memory_order_relaxed);
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                              memory_order_relaxed);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CUPTI_ERROR,
                              memory_order_relaxed);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    result = cuptiActivityGetNumDroppedRecords(NULL, 0U, &dropped);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityGetNumDroppedRecords", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    atomic_fetch_add_explicit(&cupti_dropped_records, dropped,
                              memory_order_relaxed);
    return xprobe_cupti_agent_status();
}

static int valid_filter(const struct xprobe_cupti_filter *filter)
{
    if (filter->record_kind > XPROBE_CUPTI_GPU_GRAPH_END ||
        filter->api_domain > CUPTI_CB_DOMAIN_RUNTIME_API ||
        filter->memcpy_kind > 5U ||
        filter->name_match > XPROBE_CUPTI_NAME_CONTAINS) {
        return 0;
    }
    return filter->name_match == XPROBE_CUPTI_NAME_ANY ||
           bounded_name_length(filter->name) < XPROBE_CUPTI_NAME_LENGTH;
}

static int valid_aggregate_filters(
    const struct xprobe_cupti_filter filters[XPROBE_CUPTI_FILTER_COUNT],
    uint32_t filter_count)
{
    uint32_t start = filters[0].record_kind;
    uint32_t end = filters[1].record_kind;

    if (filter_count != 2U) {
        return 0;
    }
    if (!((start == XPROBE_CUPTI_GPU_KERNEL_START &&
           end == XPROBE_CUPTI_GPU_KERNEL_END) ||
          (start == XPROBE_CUPTI_GPU_MEMCPY_START &&
           end == XPROBE_CUPTI_GPU_MEMCPY_END) ||
          (start == XPROBE_CUPTI_GPU_MEMSET_START &&
           end == XPROBE_CUPTI_GPU_MEMSET_END))) {
        return 0;
    }
    return filters[0].api_domain == filters[1].api_domain &&
           filters[0].memcpy_kind == filters[1].memcpy_kind &&
           filters[0].name_match == filters[1].name_match &&
           memcmp(filters[0].name, filters[1].name,
                  XPROBE_CUPTI_NAME_LENGTH) == 0;
}

/* Leave the active state and wait until no callback can still be writing
 * capture storage: a session that exited without STOP left the capture
 * active, and ARM frees that storage next. */
static int quiesce_capture_writers(void)
{
    uint64_t now_ns = 0U;
    uint64_t deadline_ns;

    if (atomic_load_explicit(&capture_state, memory_order_seq_cst) ==
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_STOPPED,
                              memory_order_seq_cst);
    }
    if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    deadline_ns = now_ns + 1000000000U;
    while (atomic_load_explicit(&capture_writers, memory_order_seq_cst) != 0) {
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
            now_ns > deadline_ns) {
            fprintf(stderr, "xprobe CUPTI: a callback kept writing the previous "
                            "capture for 1 s; ARM refused\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        sched_yield();
    }
    return XPROBE_CUPTI_AGENT_READY;
}

static int arm_capture(const struct xprobe_cupti_control_request *request)
{
    int status;
    int needs_nvtx = 0;

    if (request->filter_count == 0U ||
        request->filter_count > XPROBE_CUPTI_FILTER_COUNT) {
        fprintf(stderr, "xprobe CUPTI: invalid capture filter count\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    for (size_t index = 0U; index < XPROBE_CUPTI_FILTER_COUNT; ++index) {
        if (valid_filter(&request->filters[index]) == 0 ||
            (index >= request->filter_count &&
             request->filters[index].record_kind != 0U)) {
            fprintf(stderr, "xprobe CUPTI: invalid capture filter\n");
            remember_output_error();
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        if (request->filters[index].record_kind ==
                XPROBE_CUPTI_NVTX_RANGE_START ||
            request->filters[index].record_kind ==
                XPROBE_CUPTI_NVTX_RANGE_END) {
            needs_nvtx = 1;
        }
    }
    if (request->capture_mode == XPROBE_CUPTI_CAPTURE_AGGREGATE &&
        valid_aggregate_filters(request->filters, request->filter_count) == 0) {
        fprintf(stderr,
                "xprobe CUPTI: aggregate capture requires one matching "
                "activity start/end pair\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (subscriber_active != 0 || enabled_activity_mask != 0U) {
        status = shutdown_agent();
        if (status != XPROBE_CUPTI_AGENT_READY) {
            return status;
        }
    }
    if (quiesce_capture_writers() != XPROBE_CUPTI_AGENT_READY) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    capture_mode = request->capture_mode;
    if (allocate_capture(request->record_capacity, needs_nvtx) !=
        XPROBE_CUPTI_AGENT_READY) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    reset_capture();
    memcpy(capture_filters, request->filters, sizeof(capture_filters));
    capture_filter_count = request->filter_count;
    atomic_store_explicit(&capture_filter_enabled, 1, memory_order_release);
    return activate_capture();
}

/* Activity records reach this capture: the kinds it enabled, or graph
 * tracing it turned on. */
static int capture_uses_activity(void)
{
    return enabled_activity_mask != 0U || graph_trace_capture != 0;
}

static int stop_capture(void)
{
    int status = XPROBE_CUPTI_AGENT_READY;

    atomic_store_explicit(&callbacks_stopped, 1, memory_order_relaxed);
    /* A second STOP or a CLOSE after STOP has nothing left to deliver. */
    if (capture_uses_activity() != 0 &&
        atomic_load_explicit(&stop_timestamp_ns, memory_order_relaxed) == 0U) {
        uint64_t now_ns = 0U;

        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
            return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
        }
        atomic_store_explicit(&kept_while_stopping, 0U, memory_order_relaxed);
        atomic_store_explicit(&stop_timestamp_ns, now_ns, memory_order_relaxed);
        /* Stop new activity before delivering what was recorded: under
         * sustained GPU work the buffers never go quiet otherwise, and the
         * capture keeps filling while it flushes. */
        status = disable_activities(disable_kernel_activity_between_graph_launches());
        if (status == XPROBE_CUPTI_AGENT_READY) {
            status = flush_activity_buffers(1, 1);
        }
    }
    /* Disable callbacks and activity even after a failed flush; the failed
     * capture state already tells the caller the records are incomplete. */
    if (subscriber_active != 0 || enabled_activity_mask != 0U) {
        int shutdown_status = shutdown_agent();

        if (shutdown_status != XPROBE_CUPTI_AGENT_READY) {
            atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED,
                                  memory_order_release);
            atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_CLEANUP_ERROR,
                                  memory_order_relaxed);
        }
        if (status == XPROBE_CUPTI_AGENT_READY) {
            status = shutdown_status;
        }
    }
    if (status == XPROBE_CUPTI_AGENT_READY &&
        atomic_load_explicit(&capture_state, memory_order_acquire) ==
            XPROBE_CUPTI_CAPTURE_ACTIVE) {
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_STOPPED,
                              memory_order_release);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_REQUESTED,
                              memory_order_relaxed);
    }
    return status;
}

/* Field 22 of /proc/<pid>/stat, after the parenthesized command name. */
static int process_start_time(pid_t pid, unsigned long long *start_time)
{
    char path[64];
    char buffer[1024];
    ssize_t length;
    int descriptor;
    const char *field;

    (void)snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return -1;
    }
    length = read(descriptor, buffer, sizeof(buffer) - 1U);
    (void)close(descriptor);
    if (length <= 0) {
        return -1;
    }
    buffer[length] = '\0';
    field = strrchr(buffer, ')');
    if (field == NULL) {
        return -1;
    }
    /* Field 3 starts two bytes after ')'; skip to field 22. */
    field += 2;
    for (int index = 3; index < 22; ++index) {
        field = strchr(field, ' ');
        if (field == NULL) {
            return -1;
        }
        ++field;
    }
    *start_time = strtoull(field, NULL, 10);
    return 0;
}

/* The process on the other end of a control connection; PID 0 when the
 * kernel cannot name it in the target's PID namespace. */
static void peer_identity(int client, pid_t *pid, unsigned long long *start_time)
{
    struct ucred credentials;
    socklen_t length = sizeof(credentials);

    *pid = 0;
    *start_time = 0U;
    if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credentials, &length) == 0 &&
        credentials.pid > 0 &&
        process_start_time(credentials.pid, start_time) == 0) {
        *pid = credentials.pid;
    }
}

/* Whether a session other than `pid` owns the capture and is still running.
 * An owner that exited without STOP gives way. Called with flush_mutex. */
static int owned_by_another_session(pid_t pid, unsigned long long start_time)
{
    unsigned long long current;

    if (restarting != 0) {
        return 1;
    }
    if (owner_pid == 0 || (owner_pid == pid && owner_start_time == start_time)) {
        return 0;
    }
    if (process_start_time(owner_pid, &current) == 0 &&
        current == owner_start_time) {
        return 1;
    }
    fprintf(stderr,
            "xprobe CUPTI: session of PID %d exited without STOP; "
            "another session takes over\n",
            (int)owner_pid);
    owner_pid = 0;
    owner_start_time = 0U;
    return 0;
}

/* A header without records telling a session that another one owns the
 * capture. Nothing in the capture changes. */
static int write_busy_reply(int descriptor)
{
    struct xprobe_cupti_output_header header;

    memset(&header, 0, sizeof(header));
    memcpy(header.magic, XPROBE_CUPTI_OUTPUT_MAGIC, sizeof(header.magic));
    header.abi_version = XPROBE_CUPTI_AGENT_ABI_VERSION;
    header.header_size = sizeof(header);
    header.record_size = sizeof(records[0]);
    header.capture_state =
        (uint32_t)atomic_load_explicit(&capture_state, memory_order_acquire);
    header.stop_reason = XPROBE_CUPTI_STOP_SESSION_BUSY;
    return send_all(descriptor, &header, sizeof(header));
}

static void *serve_snapshots(void *unused)
{
    (void)unused;
    while (atomic_load_explicit(&snapshot_thread_stop, memory_order_acquire) == 0) {
        struct pollfd poll_descriptor = {
            .fd = atomic_load_explicit(&snapshot_listener, memory_order_acquire),
            .events = POLLIN,
        };
        int poll_result = poll(&poll_descriptor, 1U, 100);
        int client;
        struct xprobe_cupti_control_request request;
        int close_requested = 0;

        if (poll_result < 0 && errno == EINTR) {
            continue;
        }
        if (poll_result < 0) {
            if (atomic_load_explicit(&snapshot_thread_stop, memory_order_acquire) == 0) {
                fprintf(stderr, "xprobe CUPTI: snapshot poll failed: %s\n",
                        strerror(errno));
            }
            break;
        }
        if (poll_result == 0 || (poll_descriptor.revents & POLLIN) == 0) {
            continue;
        }
        client = accept4(poll_descriptor.fd, NULL, NULL, SOCK_CLOEXEC);
        if (client < 0 && errno == EINTR) {
            continue;
        }
        if (client < 0) {
            if (atomic_load_explicit(&snapshot_thread_stop, memory_order_acquire) == 0) {
                fprintf(stderr, "xprobe CUPTI: snapshot accept failed: %s\n",
                        strerror(errno));
            }
            continue;
        }

        /* A client that stops sending or reading must not hold
         * flush_mutex: bound every recv and send. */
        const struct timeval io_timeout = {
            .tv_sec = XPROBE_CUPTI_CLIENT_IO_TIMEOUT_S,
            .tv_usec = 0,
        };
        if (setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &io_timeout,
                       sizeof(io_timeout)) != 0 ||
            setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &io_timeout,
                       sizeof(io_timeout)) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to bound snapshot socket I/O: %s\n",
                    strerror(errno));
            close(client);
            continue;
        }

        pid_t peer_pid;
        unsigned long long peer_start_time;

        peer_identity(client, &peer_pid, &peer_start_time);
        if (receive_all(client, &request, sizeof(request)) != 0 ||
            memcmp(request.magic, XPROBE_CUPTI_CONTROL_MAGIC,
                   sizeof(request.magic)) != 0 ||
            request.version != XPROBE_CUPTI_CONTROL_VERSION ||
            (request.command < XPROBE_CUPTI_CONTROL_ARM ||
             request.command > XPROBE_CUPTI_CONTROL_CLOSE) ||
            request.capture_mode > XPROBE_CUPTI_CAPTURE_RING ||
            (request.command != XPROBE_CUPTI_CONTROL_ARM &&
             request.filter_count != 0U)) {
            fprintf(stderr, "xprobe CUPTI: invalid snapshot control request\n");
        } else if ((read_device_table(),
                    prepare_nvtx_for_arm(&request, peer_pid, peer_start_time),
                    pthread_mutex_lock(&flush_mutex)) != 0) {
            /* The device table is read before the lock, so a driver call
             * never holds up a flush or a callback waiting on it. */
            fprintf(stderr, "xprobe CUPTI: failed to lock snapshot flush mutex\n");
        } else if (owned_by_another_session(peer_pid, peer_start_time) != 0) {
            if (write_busy_reply(client) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to send busy reply: %s\n",
                        strerror(errno));
            }
            if (pthread_mutex_unlock(&flush_mutex) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to unlock snapshot flush mutex\n");
            }
        } else {
            int command_status = XPROBE_CUPTI_AGENT_READY;

            if (request.command == XPROBE_CUPTI_CONTROL_ARM &&
                request.record_offset != 0U) {
                fprintf(stderr,
                        "xprobe CUPTI: ARM record offset must be zero\n");
                command_status = XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
            } else if (request.command == XPROBE_CUPTI_CONTROL_ARM) {
                command_status = arm_capture(&request);
                if (atomic_load_explicit(&capture_state, memory_order_acquire) ==
                    XPROBE_CUPTI_CAPTURE_ACTIVE) {
                    owner_pid = peer_pid;
                    owner_start_time = peer_start_time;
                }
            } else if (request.command == XPROBE_CUPTI_CONTROL_SNAPSHOT) {
                if (atomic_load_explicit(&capture_state, memory_order_acquire) ==
                    XPROBE_CUPTI_CAPTURE_ACTIVE) {
                    command_status = deliver_completed_buffers();
                }
            } else {
                command_status = stop_capture();
                owner_pid = 0;
                owner_start_time = 0U;
                /* Keep serving after a failed cleanup so CLOSE can retry. */
                close_requested =
                    request.command == XPROBE_CUPTI_CONTROL_CLOSE &&
                    atomic_load_explicit(&stop_reason, memory_order_relaxed) !=
                        XPROBE_CUPTI_STOP_CLEANUP_ERROR;
            }
            /* The reply's capture state and stop reason carry the outcome. */
            (void)command_status;
            if (write_capture(client, 1, request.record_offset) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to send snapshot: %s\n",
                        strerror(errno));
            }
            if (pthread_mutex_unlock(&flush_mutex) != 0) {
                fprintf(stderr, "xprobe CUPTI: failed to unlock snapshot flush mutex\n");
            }
        }
        /* A dlclose that drops a library's last reference runs its
         * destructors: never under an Agent lock. */
        release_prepared_nvtx();
        if (close(client) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to close snapshot client: %s\n",
                    strerror(errno));
        }
        if (close_requested != 0) {
            atomic_store_explicit(&snapshot_thread_stop, 1, memory_order_release);
        }
    }
    {
        int descriptor = atomic_exchange_explicit(&snapshot_listener, -1,
                                                  memory_order_acq_rel);
        if (descriptor >= 0) {
            (void)shutdown(descriptor, SHUT_RDWR);
            (void)close(descriptor);
        }
    }
    if (snapshot_socket_path[0] != '\0') {
        (void)unlink(snapshot_socket_path);
    }
    return NULL;
}

static int start_snapshot_server(void)
{
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int descriptor;
    int thread_result;

    if (snapshot_socket_path[0] == '\0') {
        return XPROBE_CUPTI_AGENT_READY;
    }
    descriptor = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        fprintf(stderr, "xprobe CUPTI: failed to create snapshot socket: %s\n",
                strerror(errno));
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    memcpy(address.sun_path, snapshot_socket_path,
           strlen(snapshot_socket_path) + 1U);
    if (bind(descriptor, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        chmod(snapshot_socket_path, 0600) != 0 || listen(descriptor, 4) != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to initialize snapshot socket %s: %s\n",
                snapshot_socket_path, strerror(errno));
        close(descriptor);
        unlink(snapshot_socket_path);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    atomic_store_explicit(&snapshot_thread_stop, 0, memory_order_release);
    atomic_store_explicit(&snapshot_listener, descriptor, memory_order_release);
    thread_result = pthread_create(&snapshot_thread, NULL, serve_snapshots, NULL);
    if (thread_result != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to create snapshot thread: %s\n",
                strerror(thread_result));
        atomic_store_explicit(&snapshot_listener, -1, memory_order_release);
        close(descriptor);
        unlink(snapshot_socket_path);
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    snapshot_thread_started = 1;
    return XPROBE_CUPTI_AGENT_READY;
}

static void stop_snapshot_server(void)
{
    int descriptor;

    if (snapshot_thread_started == 0) {
        return;
    }
    atomic_store_explicit(&snapshot_thread_stop, 1, memory_order_release);
    descriptor = atomic_exchange_explicit(&snapshot_listener, -1,
                                          memory_order_acq_rel);
    if (descriptor >= 0) {
        (void)shutdown(descriptor, SHUT_RDWR);
        if (close(descriptor) != 0) {
            fprintf(stderr, "xprobe CUPTI: failed to close snapshot socket: %s\n",
                    strerror(errno));
        }
    }
    if (pthread_join(snapshot_thread, NULL) != 0) {
        fprintf(stderr, "xprobe CUPTI: failed to join snapshot thread\n");
    }
    snapshot_thread_started = 0;
    if (unlink(snapshot_socket_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "xprobe CUPTI: failed to remove snapshot socket: %s\n",
                strerror(errno));
    }
}

/*
 * CUPTI before 13.0 Update 1 can deadlock in
 * cuptiActivityDisable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL) while another
 * thread launches work (NVIDIA bug 5350647; XLA skips the same call). There
 * kernel activity stays enabled until the process exits, and the Agent
 * drops its records outside a capture.
 */
static int kernel_activity_can_be_disabled(void)
{
    return runtime_cupti_version >= 130001U;
}

static void start_graph_launch_tracking(void)
{
    static const CUpti_CallbackId launches[] = {
        CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch,
        CUPTI_DRIVER_TRACE_CBID_cuGraphLaunch_ptsz,
    };

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        return;
    }
    for (size_t index = 0U; index < sizeof(launches) / sizeof(launches[0]); ++index) {
        CUptiResult result =
            cuptiEnableCallback(1U, subscriber, CUPTI_CB_DOMAIN_DRIVER_API, launches[index]);
        if (result != CUPTI_SUCCESS) {
            /* Without tracking, STOP leaves kernel activity on. */
            report_cupti_error("cuptiEnableCallback(cuGraphLaunch)", result);
            (void)pthread_mutex_unlock(&subscriber_mutex);
            return;
        }
    }
    (void)pthread_mutex_unlock(&subscriber_mutex);
    if (monotonic_timestamp_ns(&graph_launch_tracking_since_ns) != XPROBE_CUPTI_AGENT_READY) {
        return;
    }
    atomic_store(&graph_launches_in_flight, 0);
    if (atomic_fetch_add(&graph_launch_epoch, 1U) + 1U == 0U) {
        atomic_store(&graph_launch_epoch, 1U);
    }
    atomic_store_explicit(&graph_launch_tracking, 1, memory_order_release);
}

/*
 * Before CUPTI 13.0.1, disable kernel activity only while no thread is
 * inside cuGraphLaunch. Returns whether it is safe to disable now; with the
 * gate closed, the caller disables it and STOP reopens the gate.
 */
static int disable_kernel_activity_between_graph_launches(void)
{
    uint64_t now_ns = 0U;
    uint64_t deadline_ns;
    int disabled = 0;

    if ((enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) == 0U ||
        kernel_activity_can_be_disabled() != 0) {
        return 0;
    }
    if (atomic_load_explicit(&graph_launch_tracking, memory_order_acquire) == 0 ||
        monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
        fprintf(stderr, "xprobe CUPTI: kernel activity stays on: graph launches "
                        "were not tracked\n");
        return 0;
    }
    /* A launch that entered before tracking began is not counted; any such
     * launch has returned 10 ms later. */
    while (now_ns < graph_launch_tracking_since_ns + 10000000U) {
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        (void)nanosleep(&pause, NULL);
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
            return 0;
        }
    }
    deadline_ns = now_ns + 1000000000U;
    atomic_store(&graph_launch_gate, 1);
    while (atomic_load(&graph_launches_in_flight) != 0) {
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
            now_ns > deadline_ns) {
            atomic_store(&graph_launch_gate, 0);
            fprintf(stderr,
                    "xprobe CUPTI: kernel activity stays on: %d graph launches "
                    "still inside the driver after 1 s\n",
                    atomic_load(&graph_launches_in_flight));
            return 0;
        }
        sched_yield();
    }
    {
        CUptiResult result = cuptiActivityDisable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL);
        if (result == CUPTI_SUCCESS) {
            enabled_activity_mask &= ~(uint32_t)XPROBE_CUPTI_ACTIVITY_KERNEL;
            disabled = 1;
        } else {
            report_cupti_error("cuptiActivityDisable(CONCURRENT_KERNEL)", result);
        }
    }
    atomic_store(&graph_launch_gate, 0);
    return disabled;
}

/* End this capture's use of graph tracing. An instantiate call in progress
 * may still hold it on; the final forced flush waits for it, since a forced
 * flush with tracing on corrupts memory. */
static int stop_graph_trace_capture(void)
{
    CUptiResult result;

    if (graph_trace_capture == 0) {
        return XPROBE_CUPTI_AGENT_READY;
    }
    if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    result = graph_trace_use_locked(-1);
    graph_trace_capture = 0;
    atomic_store_explicit(&small_activity_buffers, 0, memory_order_relaxed);
    (void)pthread_mutex_unlock(&graph_trace_mutex);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityDisable(GRAPH_TRACE)", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/* Force a flush with graph tracing off, holding graph_trace_mutex so no
 * instantiate call turns it on meanwhile: a forced flush with graph tracing
 * on corrupts memory. Waits up to 1 s for instantiate calls in progress;
 * returns 0 without flushing if they keep tracing on. */
static int flush_forced_with_graph_tracing_off(CUptiResult *result, int mark_forced)
{
    uint64_t now_ns = 0U;
    uint64_t deadline_ns;

    /* Marked only once the forced flush runs: buffers delivered while
     * waiting are ordinary ones. The caller clears the mark. */
    if (atomic_load_explicit(&graph_trace_startup, memory_order_acquire) == 0) {
        atomic_store_explicit(&forced_flush_active, mark_forced, memory_order_release);
        *result = cuptiActivityFlushAll(CUPTI_ACTIVITY_FLAG_FLUSH_FORCED);
        return 1;
    }
    if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY) {
        return 0;
    }
    deadline_ns = now_ns + 1000000000U;
    for (;;) {
        if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
            return 0;
        }
        if (graph_trace_users == 0 && graph_trace_stuck_on == 0) {
            atomic_store_explicit(&forced_flush_active, mark_forced, memory_order_release);
            *result = cuptiActivityFlushAll(CUPTI_ACTIVITY_FLAG_FLUSH_FORCED);
            (void)pthread_mutex_unlock(&graph_trace_mutex);
            return 1;
        }
        (void)pthread_mutex_unlock(&graph_trace_mutex);
        if (monotonic_timestamp_ns(&now_ns) != XPROBE_CUPTI_AGENT_READY ||
            now_ns > deadline_ns) {
            return 0;
        }
        sched_yield();
    }
}

static int disable_activities(int allow_kernel)
{
    CUptiResult result;
    int status = stop_graph_trace_capture();
    static const struct {
        uint32_t bit;
        CUpti_ActivityKind kind;
    } activities[] = {
        {XPROBE_CUPTI_ACTIVITY_MEMSET, CUPTI_ACTIVITY_KIND_MEMSET},
        {XPROBE_CUPTI_ACTIVITY_MEMCPY, CUPTI_ACTIVITY_KIND_MEMCPY},
        {XPROBE_CUPTI_ACTIVITY_MEMCPY_PEER, CUPTI_ACTIVITY_KIND_MEMCPY2},
        {XPROBE_CUPTI_ACTIVITY_KERNEL, CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL},
    };

    for (size_t index = 0U; index < sizeof(activities) / sizeof(activities[0]);
         ++index) {
        if ((enabled_activity_mask & activities[index].bit) == 0U ||
            (activities[index].bit == XPROBE_CUPTI_ACTIVITY_KERNEL &&
             allow_kernel == 0 && kernel_activity_can_be_disabled() == 0)) {
            continue;
        }
        result = cuptiActivityDisable(activities[index].kind);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityDisable", result);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        } else {
            enabled_activity_mask &= ~activities[index].bit;
        }
    }
    return status;
}

/* Caller holds subscriber_mutex. */
static int enable_graph_instantiate_hook_locked(void)
{
    static const CUpti_CallbackId instantiate[] = {
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiate,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiate_v2,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithFlags,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithParams,
        CUPTI_DRIVER_TRACE_CBID_cuGraphInstantiateWithParams_ptsz,
    };

    int status = XPROBE_CUPTI_AGENT_READY;

    for (size_t index = 0U; status == XPROBE_CUPTI_AGENT_READY &&
                            index < sizeof(instantiate) / sizeof(instantiate[0]);
         ++index) {
        CUptiResult result = cuptiEnableCallback(1U, subscriber, CUPTI_CB_DOMAIN_DRIVER_API,
                                                 instantiate[index]);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback(cuGraphInstantiate)", result);
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    return status;
}

/* Turn off every callback of a domain except those the process lifetime
 * hooks need: graph instantiation, and NVTX string and domain registration.
 * Turning the whole domain off and the hooks on again would leave a gap. */
static int disable_callbacks_but_hooks(CUpti_CallbackDomain domain, uint32_t callback_count,
                                       int (*keep)(CUpti_CallbackId))
{
    for (uint32_t callback_id = 1U; callback_id < callback_count; ++callback_id) {
        CUptiResult result;

        if (keep(callback_id) != 0) {
            continue;
        }
        result = cuptiEnableCallback(0U, subscriber, domain, callback_id);
        if (result == CUPTI_ERROR_INVALID_PARAMETER) {
            continue;
        }
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback(disable)", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    return XPROBE_CUPTI_AGENT_READY;
}

static int shutdown_agent(void)
{
    CUptiResult result;
    int status = disable_activities(0);

    atomic_store_explicit(&graph_launch_tracking, 0, memory_order_relaxed);
    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    if (subscriber_active != 0) {
        /* NVTX routing and the graph instantiate hook need the subscriber for
         * the process lifetime: turn its callbacks off instead. */
        if (atomic_load_explicit(&nvtx_routing_pinned, memory_order_acquire) != 0 ||
            atomic_load_explicit(&graph_trace_startup, memory_order_acquire) != 0) {
            static const CUpti_CallbackDomain domains[] = {
                CUPTI_CB_DOMAIN_DRIVER_API,
                CUPTI_CB_DOMAIN_RUNTIME_API,
                CUPTI_CB_DOMAIN_NVTX,
            };

            for (size_t index = 0U;
                 index < sizeof(domains) / sizeof(domains[0]); ++index) {
                /* The instantiate and NVTX registration hooks must never
                 * go quiet: a graph instantiated meanwhile would be
                 * untraced, a string registered meanwhile unnamed. */
                if (domains[index] == CUPTI_CB_DOMAIN_DRIVER_API &&
                    atomic_load_explicit(&graph_trace_startup, memory_order_acquire) != 0) {
                    if (disable_callbacks_but_hooks(CUPTI_CB_DOMAIN_DRIVER_API,
                                                    CUPTI_DRIVER_TRACE_CBID_SIZE,
                                                    is_graph_instantiate) !=
                        XPROBE_CUPTI_AGENT_READY) {
                        status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
                    }
                    continue;
                }
                if (domains[index] == CUPTI_CB_DOMAIN_NVTX) {
                    if (disable_callbacks_but_hooks(CUPTI_CB_DOMAIN_NVTX, CUPTI_CBID_NVTX_SIZE,
                                                    is_nvtx_registration) !=
                        XPROBE_CUPTI_AGENT_READY) {
                        status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
                    }
                    continue;
                }
                result = cuptiEnableDomain(0U, subscriber, domains[index]);
                if (result != CUPTI_SUCCESS) {
                    report_cupti_error("cuptiEnableDomain(disable)", result);
                    status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
                }
            }
        } else {
            result = cuptiUnsubscribe(subscriber);
            if (result != CUPTI_SUCCESS) {
                /* Keep the subscriber marked active so a retry still
                 * unsubscribes it. */
                report_cupti_error("cuptiUnsubscribe", result);
                status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
            } else {
                subscriber_active = 0;
            }
        }
    }
    if (pthread_mutex_unlock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

/* Caller holds subscriber_mutex. */
static int subscribe_locked(void)
{
    CUptiResult result;
    int status = XPROBE_CUPTI_AGENT_READY;

    if (subscriber_active == 0) {
        result = cuptiSubscribe(&subscriber, api_callback, NULL);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiSubscribe", result);
            if (result == CUPTI_ERROR_MULTIPLE_SUBSCRIBERS_NOT_SUPPORTED ||
                result == CUPTI_ERROR_MAX_LIMIT_REACHED) {
                atomic_store_explicit(&stop_reason,
                                      XPROBE_CUPTI_STOP_SUBSCRIBER_CONFLICT,
                                      memory_order_relaxed);
            }
            status = XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        } else {
            subscriber_active = 1;
        }
    }
    return status;
}

static int ensure_subscriber(void)
{
    int status;

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    status = subscribe_locked();
    if (pthread_mutex_unlock(&subscriber_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return status;
}

static int capture_needs_record_kind(uint32_t first_kind, uint32_t second_kind)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        uint32_t kind = capture_filters[index].record_kind;

        if (kind == first_kind || kind == second_kind) {
            return 1;
        }
    }
    return 0;
}

static int capture_needs_api_domain(uint32_t domain)
{
    if (capture_needs_record_kind(XPROBE_CUPTI_CUDA_API_ENTRY,
                                  XPROBE_CUPTI_CUDA_API_EXIT) == 0) {
        return 0;
    }
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 1;
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &capture_filters[index];

        if ((filter->record_kind == XPROBE_CUPTI_CUDA_API_ENTRY ||
             filter->record_kind == XPROBE_CUPTI_CUDA_API_EXIT) &&
            (filter->api_domain == 0U || filter->api_domain == domain)) {
            return 1;
        }
    }
    return 0;
}

static int capture_needs_nvtx_records(void)
{
    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        return 0;
    }
    return capture_needs_record_kind(XPROBE_CUPTI_NVTX_RANGE_START,
                                     XPROBE_CUPTI_NVTX_RANGE_END);
}

static int enable_activity(uint32_t bit, CUpti_ActivityKind kind)
{
    CUptiResult result;

    /* Enable even when kernel activity stayed on from an earlier capture:
     * another profiler may have turned it off since. */
    result = cuptiActivityEnable(kind);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityEnable", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    enabled_activity_mask |= bit;
    return XPROBE_CUPTI_AGENT_READY;
}

static int api_filter_matches_callback(CUpti_CallbackDomain domain,
                                       const char *callback_name)
{
    char semantic_name[XPROBE_CUPTI_NAME_LENGTH];
    size_t length;

    copy_name(semantic_name, callback_name);
    length = bounded_name_length(semantic_name);
    if (length < XPROBE_CUPTI_NAME_LENGTH) {
        for (size_t index = length; index > 2U; --index) {
            size_t suffix = index - 2U;

            if (semantic_name[suffix] != '_' ||
                semantic_name[suffix + 1U] != 'v') {
                continue;
            }
            size_t digit = suffix + 2U;
            while (digit < length && semantic_name[digit] >= '0' &&
                   semantic_name[digit] <= '9') {
                ++digit;
            }
            if (digit == length && digit > suffix + 2U) {
                semantic_name[suffix] = '\0';
            }
            break;
        }
    }
    for (size_t index = 0U; index < capture_filter_count; ++index) {
        const struct xprobe_cupti_filter *filter = &capture_filters[index];

        if ((filter->record_kind == XPROBE_CUPTI_CUDA_API_ENTRY ||
             filter->record_kind == XPROBE_CUPTI_CUDA_API_EXIT) &&
            (filter->api_domain == 0U ||
             filter->api_domain == (uint32_t)domain) &&
            name_matches(filter, semantic_name) != 0) {
            return 1;
        }
    }
    return 0;
}

static int enable_filtered_callbacks(CUpti_CallbackDomain domain,
                                     uint32_t callback_count)
{
    uint32_t enabled = 0U;

    for (uint32_t callback_id = 1U; callback_id < callback_count; ++callback_id) {
        const char *callback_name = NULL;
        CUptiResult result =
            cuptiGetCallbackName(domain, callback_id, &callback_name);

        if (result == CUPTI_ERROR_INVALID_PARAMETER) {
            continue;
        }
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiGetCallbackName", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        if (api_filter_matches_callback(domain, callback_name) == 0) {
            continue;
        }
        result = cuptiEnableCallback(1U, subscriber, domain, callback_id);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableCallback", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        ++enabled;
    }
    if (enabled == 0U) {
        fprintf(stderr,
                "xprobe CUPTI: no callback ID matched the requested API filter\n");
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}

static int enable_api_callbacks_locked(CUpti_CallbackDomain domain,
                                       uint32_t callback_count)
{
    CUptiResult result;

    if (atomic_load_explicit(&capture_filter_enabled, memory_order_relaxed) == 0) {
        result = cuptiEnableDomain(1U, subscriber, domain);
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiEnableDomain", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
        return XPROBE_CUPTI_AGENT_READY;
    }
    return enable_filtered_callbacks(domain, callback_count);
}

/* CUPTI needs one subscriber's configuration calls serialized: NVTX routing
 * may configure it from an application thread at the same time. */
static int enable_api_callbacks(CUpti_CallbackDomain domain, uint32_t callback_count)
{
    int status;

    if (pthread_mutex_lock(&subscriber_mutex) != 0) {
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    status = enable_api_callbacks_locked(domain, callback_count);
    (void)pthread_mutex_unlock(&subscriber_mutex);
    return status;
}

/* Read every CUDA ordinal's UUID from the driver the target loaded, once
 * the driver can report them: a capture armed during cuInit retries at its
 * first write. No device table is sent while the driver cannot. */
static _Atomic int device_warning_emitted;

static void device_warning(const char *message)
{
    if (atomic_exchange_explicit(&device_warning_emitted, 1, memory_order_relaxed) == 0) {
        fprintf(stderr, "xprobe CUPTI: %s; device UUIDs are unavailable\n", message);
    }
}

static void read_device_table(void)
{
    if (device_count != 0U) {
        return;
    }
    typedef CUresult (*count_function)(int *);
    typedef CUresult (*get_function)(CUdevice *, int);
    typedef CUresult (*uuid_function)(CUuuid *, CUdevice);
    void *driver = dlopen("libcuda.so.1", RTLD_NOW | RTLD_NOLOAD);
    count_function get_count;
    get_function get_device;
    uuid_function get_uuid;
    uuid_function get_gpu_uuid;
    int count = 0;

    if (driver == NULL) {
        device_warning("libcuda.so.1 is not loaded");
        return;
    }
    /* POSIX defines dlsym results as convertible to function pointers;
     * copying the bytes keeps ISO C from objecting. */
#define XPROBE_DRIVER_SYMBOL(target, name)                                     \
    do {                                                                       \
        void *symbol = dlsym(driver, name);                                    \
        memcpy(&(target), &symbol, sizeof(target));                            \
    } while (0)
    XPROBE_DRIVER_SYMBOL(get_count, "cuDeviceGetCount");
    XPROBE_DRIVER_SYMBOL(get_device, "cuDeviceGet");
    XPROBE_DRIVER_SYMBOL(get_uuid, "cuDeviceGetUuid_v2");
    XPROBE_DRIVER_SYMBOL(get_gpu_uuid, "cuDeviceGetUuid");
    if (get_uuid == NULL) {
        get_uuid = get_gpu_uuid;
    }
#undef XPROBE_DRIVER_SYMBOL
    agent_driver_call = 1;
    if (get_count == NULL || get_device == NULL || get_uuid == NULL ||
        get_count(&count) != CUDA_SUCCESS || count < 0) {
        agent_driver_call = 0;
        device_warning("the CUDA driver did not report its devices");
        (void)dlclose(driver);
        return;
    }
    for (int ordinal = 0;
         ordinal < count && ordinal < (int)XPROBE_CUPTI_MAX_DEVICES; ++ordinal) {
        CUdevice device;
        CUuuid uuid;
        CUuuid gpu_uuid;
        struct xprobe_cupti_device_entry *entry = &device_entries[device_count];

        if (get_device(&device, ordinal) != CUDA_SUCCESS ||
            get_uuid(&uuid, device) != CUDA_SUCCESS) {
            device_warning("the CUDA driver did not report a device UUID");
            device_count = 0U;
            break;
        }
        memset(entry, 0, sizeof(*entry));
        entry->ordinal = (uint32_t)ordinal;
        memcpy(entry->uuid, uuid.bytes, sizeof(entry->uuid));
        /* Under MIG the two UUIDs differ: the instance's and its GPU's. */
        if (get_gpu_uuid != NULL && get_gpu_uuid != get_uuid &&
            get_gpu_uuid(&gpu_uuid, device) == CUDA_SUCCESS &&
            memcmp(gpu_uuid.bytes, uuid.bytes, sizeof(uuid.bytes)) != 0) {
            entry->flags = XPROBE_CUPTI_DEVICE_MIG;
            memcpy(entry->gpu_uuid, gpu_uuid.bytes, sizeof(entry->gpu_uuid));
        }
        ++device_count;
    }
    agent_driver_call = 0;
    /* The driver stays loaded by the target; this only drops our reference. */
    (void)dlclose(driver);
}

static int start_graph_trace_capture(void)
{
    CUptiResult result;

    atomic_store_explicit(&small_activity_buffers, 1, memory_order_relaxed);
    /* Hand back the buffers CUPTI already holds, which may be large, so
     * graph records go to small ones. Forcing is safe only with graph tracing
     * and kernel activity off. */
    if ((enabled_activity_mask & XPROBE_CUPTI_ACTIVITY_KERNEL) == 0U &&
        flush_forced_with_graph_tracing_off(&result, 0) != 0) {
        if (result != CUPTI_SUCCESS) {
            report_cupti_error("cuptiActivityFlushAll", result);
            return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
        }
    }
    if (pthread_mutex_lock(&graph_trace_mutex) != 0) {
        remember_output_error();
        return XPROBE_CUPTI_AGENT_OUTPUT_ERROR;
    }
    result = graph_trace_use_locked(1);
    if (result == CUPTI_SUCCESS) {
        graph_trace_capture = 1;
    }
    (void)pthread_mutex_unlock(&graph_trace_mutex);
    if (result != CUPTI_SUCCESS) {
        report_cupti_error("cuptiActivityEnable(GRAPH_TRACE)", result);
        return XPROBE_CUPTI_AGENT_CUPTI_ERROR;
    }
    return XPROBE_CUPTI_AGENT_READY;
}

/*
 * Online NVTX attach. Each library that embeds the NVTX v3 headers keeps a
 * local nvtxGetExportTable_v3 in its .symtab; the NVTX v2 libnvToolsExt.so.1
 * (linked by PyTorch 2.3, for example) exports nvtxGetExportTable. Handing
 * the table to cuptiNvtxInitialize2 or cuptiNvtxInitialize routes that copy's
 * NVTX calls to CUPTI even after the copy initialized with no tool.
 *
 * ARM does this in two steps on the control thread:
 * - prepare_nvtx_libraries(), before ARM takes flush_mutex, goes through the
 *   objects the loader lists. It pins each with dlopen(RTLD_NOLOAD) and keeps
 *   its program headers, finds its file through /proc/self/maps (the loader's
 *   name may be relative), and uses the file only when it is the mapped file
 *   (same inode) or carries the same build ID, and its code at each symbol
 *   matches memory. It then runs each v3 copy's own initializer: initializing
 *   after the attach, with no injection library, would clear every dispatch
 *   slot, and with NVTX_INJECTION64_PATH the initializer loads that library,
 *   which may be this Agent calling back into it.
 * - attach_nvtx_libraries(), under flush_mutex, routes the prepared tables,
 *   skipping those NVTX_INJECTION64_PATH already routed.
 *
 * CUPTI rejects a second attach of a v2 table, so each object is attached
 * once and keeps its pin; one whose attach failed after CUPTI was called is
 * retried with the pin it holds. Strings and domains registered before the
 * attach got NULL handles from the no-op dispatch and stay unnamed.
 */
#define XPROBE_NVTX_OBJECT_CAPACITY 4096U
#define XPROBE_NVTX_SEGMENT_CAPACITY 64U
#define XPROBE_NVTX_CODE_CHECK_BYTES 16U

enum xprobe_nvtx_object_state {
    XPROBE_NVTX_OBJECT_ATTACHED = 1,
    XPROBE_NVTX_OBJECT_WITHOUT_NVTX = 2,
    /* CUPTI was called and failed: the object keeps one pin for a retry. */
    XPROBE_NVTX_OBJECT_FAILED = 3
};

struct xprobe_nvtx_object {
    uintptr_t base;
    dev_t device;
    ino_t inode;
    int state;
};

/* Objects ARM is done with; only the control thread touches these. */
static struct xprobe_nvtx_object nvtx_objects[XPROBE_NVTX_OBJECT_CAPACITY];
static uint32_t nvtx_object_count;

struct xprobe_nvtx_candidate {
    uintptr_t base;
    int is_main;
    char *name;
};

struct xprobe_nvtx_scan {
    struct xprobe_nvtx_candidate *candidates;
    uint32_t count;
    uint32_t seen;
    uintptr_t agent_base;
};

/* An object's own copy of its program headers, taken after it is pinned. */
struct xprobe_nvtx_loaded {
    uintptr_t base;
    int is_main;
    const char *name;
    Elf64_Phdr segments[XPROBE_NVTX_SEGMENT_CAPACITY];
    Elf64_Half segment_count;
    int found;
    uint32_t index;
};

/* A table prepare_nvtx_libraries() found for attach_nvtx_libraries(). */
struct xprobe_nvtx_prepared {
    uintptr_t table;
    int version;
    /* The pin to keep on success; NULL when an earlier ARM holds it. */
    void *handle;
    struct xprobe_nvtx_object identity;
    char *path;
};

enum {
    XPROBE_NVTX_PREPARE_NONE = 0,
    XPROBE_NVTX_PREPARE_READY = 1,
    XPROBE_NVTX_PREPARE_OTHER_TOOL = 2
};

static struct xprobe_nvtx_prepared *nvtx_prepared;
static uint32_t nvtx_prepared_count;
static int nvtx_prepare_state;

static struct xprobe_nvtx_object *find_nvtx_object(const struct xprobe_nvtx_object *identity)
{
    for (uint32_t index = 0U; index < nvtx_object_count; ++index) {
        if (nvtx_objects[index].base == identity->base &&
            nvtx_objects[index].device == identity->device &&
            nvtx_objects[index].inode == identity->inode) {
            return &nvtx_objects[index];
        }
    }
    return NULL;
}

/* Record an outcome; an object already listed takes the new state. */
static void remember_nvtx_object(const struct xprobe_nvtx_object *identity, int state)
{
    struct xprobe_nvtx_object *object = find_nvtx_object(identity);

    if (object == NULL) {
        if (nvtx_object_count == XPROBE_NVTX_OBJECT_CAPACITY) {
            return;
        }
        object = &nvtx_objects[nvtx_object_count++];
        *object = *identity;
    }
    object->state = state;
}

/* Runs under the loader's lock: copy what the scan needs, load nothing. */
static int collect_nvtx_candidate(struct dl_phdr_info *info, size_t size, void *data)
{
    struct xprobe_nvtx_scan *scan = data;
    struct xprobe_nvtx_candidate *candidate;
    int is_main = scan->seen == 0U;

    (void)size;
    ++scan->seen;
    /* The vDSO has a name without a file; the Agent has no NVTX copy. */
    if ((!is_main && (info->dlpi_name == NULL || info->dlpi_name[0] == '\0')) ||
        (uintptr_t)info->dlpi_addr == scan->agent_base ||
        scan->count == XPROBE_NVTX_OBJECT_CAPACITY) {
        return 0;
    }
    candidate = &scan->candidates[scan->count];
    candidate->name = strdup(is_main || info->dlpi_name == NULL ? "" : info->dlpi_name);
    if (candidate->name == NULL) {
        return 0;
    }
    candidate->base = (uintptr_t)info->dlpi_addr;
    candidate->is_main = is_main;
    ++scan->count;
    return 0;
}

/* Runs under the loader's lock: copy the pinned object's program headers. */
static int copy_loaded_segments(struct dl_phdr_info *info, size_t size, void *data)
{
    struct xprobe_nvtx_loaded *loaded = data;
    uint32_t index = loaded->index++;

    (void)size;
    if (loaded->found != 0 || (uintptr_t)info->dlpi_addr != loaded->base ||
        (loaded->is_main != 0 ? index != 0U
                              : info->dlpi_name == NULL ||
                                    strcmp(info->dlpi_name, loaded->name) != 0)) {
        return 0;
    }
    if (info->dlpi_phnum > XPROBE_NVTX_SEGMENT_CAPACITY) {
        return 1;
    }
    memcpy(loaded->segments, info->dlpi_phdr, info->dlpi_phnum * sizeof(Elf64_Phdr));
    loaded->segment_count = info->dlpi_phnum;
    loaded->found = 1;
    return 1;
}

/* The file the kernel mapped at an object's first segment, from
 * /proc/self/maps, with its device and inode. */
static int find_mapped_file(const struct xprobe_nvtx_loaded *loaded, char *path,
                            size_t path_size, dev_t *device, ino_t *inode)
{
    char line[PATH_MAX + 128];
    uintptr_t first = 0U;
    int found = 0;
    FILE *maps;

    for (Elf64_Half index = 0U; index < loaded->segment_count; ++index) {
        if (loaded->segments[index].p_type == PT_LOAD &&
            loaded->segments[index].p_offset == 0U) {
            first = loaded->base + (uintptr_t)(loaded->segments[index].p_vaddr &
                                               ~(uint64_t)0xfffU);
            found = 1;
            break;
        }
    }
    if (found == 0) {
        return 0;
    }
    maps = fopen("/proc/self/maps", "re");
    if (maps == NULL) {
        return 0;
    }
    found = 0;
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long start;
        unsigned long offset;
        unsigned int major_number;
        unsigned int minor_number;
        unsigned long inode_number;
        int consumed = 0;
        size_t length;
        char *name;

        if (sscanf(line, "%lx-%*x %*s %lx %x:%x %lu %n", &start, &offset, &major_number,
                   &minor_number, &inode_number, &consumed) < 5 ||
            consumed == 0 || start != first || offset != 0U) {
            continue;
        }
        name = line + consumed;
        length = strcspn(name, "\n");
        name[length] = '\0';
        if (name[0] != '/' || length >= path_size ||
            (length >= sizeof(" (deleted)") - 1U &&
             strcmp(name + length - (sizeof(" (deleted)") - 1U), " (deleted)") == 0)) {
            break;
        }
        memcpy(path, name, length + 1U);
        *device = makedev(major_number, minor_number);
        *inode = (ino_t)inode_number;
        found = 1;
        break;
    }
    fclose(maps);
    return found;
}

static size_t align_note(size_t value, size_t alignment)
{
    return (value + alignment - 1U) & ~(alignment - 1U);
}

/* The GNU build ID in a run of ELF notes. */
static int find_build_id(const unsigned char *notes, size_t size, size_t alignment,
                         const unsigned char **id, size_t *length)
{
    size_t offset = 0U;

    while (size - offset >= sizeof(Elf64_Nhdr)) {
        Elf64_Nhdr note;
        size_t name_size;
        size_t description_size;

        memcpy(&note, notes + offset, sizeof(note));
        offset += sizeof(note);
        name_size = align_note(note.n_namesz, alignment);
        description_size = align_note(note.n_descsz, alignment);
        if (name_size > size - offset) {
            return 0;
        }
        if (note.n_type == NT_GNU_BUILD_ID && note.n_namesz == 4U &&
            memcmp(notes + offset, "GNU", 4U) == 0) {
            if (note.n_descsz == 0U || note.n_descsz > size - offset - name_size) {
                return 0;
            }
            *id = notes + offset + name_size;
            *length = note.n_descsz;
            return 1;
        }
        offset += name_size;
        if (description_size > size - offset) {
            return 0;
        }
        offset += description_size;
    }
    return 0;
}

static size_t note_alignment(const Elf64_Phdr *segment)
{
    return segment->p_align == 8U ? 8U : 4U;
}

/* The loaded segment holding a virtual address range, if any. */
static const Elf64_Phdr *loaded_segment(const struct xprobe_nvtx_loaded *loaded,
                                        uint64_t address, uint64_t length, int executable)
{
    for (Elf64_Half index = 0U; index < loaded->segment_count; ++index) {
        const Elf64_Phdr *segment = &loaded->segments[index];

        if (segment->p_type == PT_LOAD &&
            (executable == 0 || (segment->p_flags & PF_X) != 0U) &&
            address >= segment->p_vaddr && length <= segment->p_filesz &&
            address - segment->p_vaddr <= segment->p_filesz - length) {
            return segment;
        }
    }
    return NULL;
}

/* The loaded object's build ID, read from its PT_NOTE segments in memory. */
static int loaded_build_id(const struct xprobe_nvtx_loaded *loaded,
                           const unsigned char **id, size_t *length)
{
    for (Elf64_Half index = 0U; index < loaded->segment_count; ++index) {
        const Elf64_Phdr *note = &loaded->segments[index];

        if (note->p_type == PT_NOTE &&
            loaded_segment(loaded, note->p_vaddr, note->p_filesz, 0) != NULL &&
            find_build_id((const unsigned char *)(loaded->base + (uintptr_t)note->p_vaddr),
                          note->p_filesz, note_alignment(note), id, length) != 0) {
            return 1;
        }
    }
    return 0;
}

struct xprobe_elf_image {
    const unsigned char *bytes;
    size_t size;
    Elf64_Ehdr header;
};

static int elf_range(const struct xprobe_elf_image *image, uint64_t offset, uint64_t length)
{
    return offset <= image->size && length <= image->size - offset;
}

/* Whether the file holds the loaded object: the same program headers, and
 * either the mapped inode or the same build ID. */
static int elf_matches_loaded(const struct xprobe_elf_image *image,
                              const struct xprobe_nvtx_loaded *loaded, int same_inode)
{
    const unsigned char *loaded_id = NULL;
    const unsigned char *file_id = NULL;
    size_t loaded_length = 0U;
    size_t file_length = 0U;
    int file_has_id = 0;

    if (image->header.e_phnum != loaded->segment_count ||
        image->header.e_phentsize != sizeof(Elf64_Phdr) ||
        !elf_range(image, image->header.e_phoff,
                   (uint64_t)image->header.e_phnum * sizeof(Elf64_Phdr))) {
        return 0;
    }
    for (Elf64_Half index = 0U; index < image->header.e_phnum; ++index) {
        Elf64_Phdr segment;
        const Elf64_Phdr *mapped = &loaded->segments[index];

        memcpy(&segment, image->bytes + image->header.e_phoff + index * sizeof(segment),
               sizeof(segment));
        if (segment.p_type != mapped->p_type || segment.p_flags != mapped->p_flags ||
            segment.p_offset != mapped->p_offset || segment.p_vaddr != mapped->p_vaddr ||
            segment.p_filesz != mapped->p_filesz || segment.p_memsz != mapped->p_memsz) {
            return 0;
        }
        if (segment.p_type == PT_NOTE && file_has_id == 0 &&
            elf_range(image, segment.p_offset, segment.p_filesz)) {
            file_has_id = find_build_id(image->bytes + segment.p_offset, segment.p_filesz,
                                        note_alignment(&segment), &file_id, &file_length);
        }
    }
    if (file_has_id != 0 && loaded_build_id(loaded, &loaded_id, &loaded_length) != 0) {
        return file_length == loaded_length &&
               memcmp(file_id, loaded_id, file_length) == 0;
    }
    return same_inode;
}

/* The values of defined function symbols, from .symtab and .dynsym. */
static void find_elf_functions(const struct xprobe_elf_image *image,
                               const char *const *names, uint64_t *values, size_t count)
{
    if (image->header.e_shentsize != sizeof(Elf64_Shdr) ||
        !elf_range(image, image->header.e_shoff,
                   (uint64_t)image->header.e_shnum * sizeof(Elf64_Shdr))) {
        return;
    }
    for (Elf64_Half index = 0U; index < image->header.e_shnum; ++index) {
        Elf64_Shdr symbols;
        Elf64_Shdr strings;

        memcpy(&symbols, image->bytes + image->header.e_shoff + index * sizeof(symbols),
               sizeof(symbols));
        if ((symbols.sh_type != SHT_SYMTAB && symbols.sh_type != SHT_DYNSYM) ||
            symbols.sh_link >= image->header.e_shnum ||
            !elf_range(image, symbols.sh_offset, symbols.sh_size)) {
            continue;
        }
        memcpy(&strings,
               image->bytes + image->header.e_shoff + symbols.sh_link * sizeof(strings),
               sizeof(strings));
        if (!elf_range(image, strings.sh_offset, strings.sh_size)) {
            continue;
        }
        for (uint64_t entry = 0U; entry < symbols.sh_size / sizeof(Elf64_Sym); ++entry) {
            Elf64_Sym symbol;
            const char *name;
            uint64_t room;

            memcpy(&symbol, image->bytes + symbols.sh_offset + entry * sizeof(symbol),
                   sizeof(symbol));
            if (ELF64_ST_TYPE(symbol.st_info) != STT_FUNC || symbol.st_value == 0U ||
                symbol.st_shndx == SHN_UNDEF || symbol.st_name >= strings.sh_size) {
                continue;
            }
            name = (const char *)image->bytes + strings.sh_offset + symbol.st_name;
            room = strings.sh_size - symbol.st_name;
            for (size_t wanted = 0U; wanted < count; ++wanted) {
                size_t length = strlen(names[wanted]);

                if (values[wanted] == 0U && room > length &&
                    memcmp(name, names[wanted], length + 1U) == 0) {
                    values[wanted] = symbol.st_value;
                }
            }
        }
    }
}

/* A symbol is used only inside an executable segment of the loaded object,
 * and only when the file's code there matches memory. */
static int loaded_function_matches(const struct xprobe_elf_image *image,
                                   const struct xprobe_nvtx_loaded *loaded, uint64_t value)
{
    const Elf64_Phdr *segment;
    uint64_t file_offset;

    if (value > UINTPTR_MAX - loaded->base) {
        return 0;
    }
    segment = loaded_segment(loaded, value, XPROBE_NVTX_CODE_CHECK_BYTES, 1);
    if (segment == NULL) {
        return 0;
    }
    file_offset = segment->p_offset + (value - segment->p_vaddr);
    return elf_range(image, file_offset, XPROBE_NVTX_CODE_CHECK_BYTES) &&
           memcmp(image->bytes + file_offset,
                  (const void *)(loaded->base + (uintptr_t)value),
                  XPROBE_NVTX_CODE_CHECK_BYTES) == 0;
}

static void release_nvtx_pin(void *handle)
{
    if (handle != NULL) {
        (void)dlclose(handle);
    }
}

/* Pin one loaded object, check it against its file, and queue its NVTX
 * table; a v3 copy runs its own initializer first. */
static void prepare_nvtx_object(const struct xprobe_nvtx_candidate *candidate)
{
    static const char *const names[] = {
        "nvtxGetExportTable_v3",
        "nvtxInitialize_impl_init_v3",
        "nvtxGetExportTable",
    };
    uint64_t values[3] = {0U, 0U, 0U};
    struct xprobe_nvtx_loaded loaded;
    struct xprobe_nvtx_object identity;
    struct xprobe_nvtx_object *known;
    struct xprobe_nvtx_prepared *entry;
    struct xprobe_elf_image image;
    struct link_map *map = NULL;
    struct stat file_status;
    char path[PATH_MAX];
    int same_inode;
    int matches;
    void *handle;
    void *mapped;
    int descriptor;

    handle = candidate->is_main ? dlopen(NULL, RTLD_LAZY | RTLD_NOLOAD)
                                : dlopen(candidate->name, RTLD_LAZY | RTLD_NOLOAD);
    if (handle == NULL) {
        return;
    }
    memset(&loaded, 0, sizeof(loaded));
    loaded.base = candidate->base;
    loaded.is_main = candidate->is_main;
    loaded.name = candidate->name;
    if (dlinfo(handle, RTLD_DI_LINKMAP, &map) != 0 || map == NULL ||
        (uintptr_t)map->l_addr != candidate->base ||
        (dl_iterate_phdr(copy_loaded_segments, &loaded), loaded.found == 0)) {
        release_nvtx_pin(handle);
        return;
    }
    memset(&identity, 0, sizeof(identity));
    identity.base = candidate->base;
    if (find_mapped_file(&loaded, path, sizeof(path), &identity.device, &identity.inode) == 0) {
        release_nvtx_pin(handle);
        return;
    }
    known = find_nvtx_object(&identity);
    if (known != NULL && known->state != XPROBE_NVTX_OBJECT_FAILED) {
        release_nvtx_pin(handle);
        return;
    }
    if (known != NULL) {
        /* The failed attach kept its pin. */
        release_nvtx_pin(handle);
        handle = NULL;
    }
    descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        release_nvtx_pin(handle);
        return;
    }
    if (fstat(descriptor, &file_status) != 0 || !S_ISREG(file_status.st_mode) ||
        file_status.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(descriptor);
        release_nvtx_pin(handle);
        return;
    }
    same_inode = file_status.st_dev == identity.device && file_status.st_ino == identity.inode;
    /* With the inode verified, truncating this file would also break the
     * target's own mapping of it. */
    mapped = mmap(NULL, (size_t)file_status.st_size, PROT_READ, MAP_PRIVATE, descriptor, 0);
    close(descriptor);
    if (mapped == MAP_FAILED) {
        release_nvtx_pin(handle);
        return;
    }
    image.bytes = mapped;
    image.size = (size_t)file_status.st_size;
    memcpy(&image.header, image.bytes, sizeof(image.header));
    matches = memcmp(image.header.e_ident, ELFMAG, SELFMAG) == 0 &&
              image.header.e_ident[EI_CLASS] == ELFCLASS64 &&
              elf_matches_loaded(&image, &loaded, same_inode) != 0;
    if (matches != 0) {
        find_elf_functions(&image, names, values, sizeof(values) / sizeof(values[0]));
        for (size_t index = 0U; index < sizeof(values) / sizeof(values[0]); ++index) {
            if (values[index] != 0U &&
                loaded_function_matches(&image, &loaded, values[index]) == 0) {
                matches = 0;
            }
        }
    }
    munmap(mapped, image.size);
    if (matches == 0) {
        fprintf(stderr,
                "xprobe CUPTI: %s does not match the object the target loaded; "
                "not attaching its NVTX\n",
                path);
        remember_nvtx_object(&identity, XPROBE_NVTX_OBJECT_WITHOUT_NVTX);
        release_nvtx_pin(handle);
        return;
    }
    if (values[0] != 0U && values[1] == 0U) {
        fprintf(stderr,
                "xprobe CUPTI: %s has an NVTX v3 copy without its initializer "
                "symbol; not attaching it\n",
                path);
        values[0] = 0U;
    }
    if (values[0] == 0U && values[2] == 0U) {
        remember_nvtx_object(&identity, XPROBE_NVTX_OBJECT_WITHOUT_NVTX);
        release_nvtx_pin(handle);
        return;
    }
    if (values[0] != 0U) {
        void (*initialize)(const void *) =
            (void (*)(const void *))(candidate->base + (uintptr_t)values[1]);

        initialize(NULL);
    }
    entry = &nvtx_prepared[nvtx_prepared_count];
    entry->table = candidate->base + (uintptr_t)(values[0] != 0U ? values[0] : values[2]);
    entry->version = values[0] != 0U ? 2 : 1;
    entry->handle = handle;
    entry->identity = identity;
    entry->path = strdup(path);
    ++nvtx_prepared_count;
}

static void release_prepared_nvtx(void)
{
    for (uint32_t index = 0U; index < nvtx_prepared_count; ++index) {
        release_nvtx_pin(nvtx_prepared[index].handle);
        free(nvtx_prepared[index].path);
    }
    free(nvtx_prepared);
    nvtx_prepared = NULL;
    nvtx_prepared_count = 0U;
    nvtx_prepare_state = XPROBE_NVTX_PREPARE_NONE;
}

/* NVTX_INJECTION64_PATH naming a library other than this Agent: another
 * tool owns the target's NVTX. A path names a library only when it is a
 * regular file; a bare name is what the loader resolves it to, which counts
 * as another tool unless it is this Agent already loaded. */
static int nvtx_injection_names_other_tool(void)
{
    const char *configured = getenv("NVTX_INJECTION64_PATH");
    struct stat configured_status;
    struct stat agent_file;
    Dl_info agent;
    void *configured_handle;
    void *agent_handle;
    int other;

    if (configured == NULL || configured[0] == '\0' ||
        dladdr(&nvtx_object_count, &agent) == 0 || agent.dli_fname == NULL) {
        return 0;
    }
    if (strchr(configured, '/') != NULL) {
        if (stat(configured, &configured_status) != 0 || !S_ISREG(configured_status.st_mode)) {
            return 0;
        }
        return stat(agent.dli_fname, &agent_file) != 0 ||
               agent_file.st_dev != configured_status.st_dev ||
               agent_file.st_ino != configured_status.st_ino;
    }
    configured_handle = dlopen(configured, RTLD_LAZY | RTLD_NOLOAD);
    if (configured_handle == NULL) {
        return 1;
    }
    agent_handle = dlopen(agent.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
    other = agent_handle != configured_handle;
    release_nvtx_pin(agent_handle);
    release_nvtx_pin(configured_handle);
    return other;
}

/* Control thread, before ARM takes flush_mutex: see the block comment. */
static void prepare_nvtx_libraries(void)
{
    struct xprobe_nvtx_scan scan;
    Dl_info agent;
    struct link_map *agent_map = NULL;

    release_prepared_nvtx();
    if (nvtx_injection_names_other_tool() != 0) {
        nvtx_prepare_state = XPROBE_NVTX_PREPARE_OTHER_TOOL;
        return;
    }
    memset(&scan, 0, sizeof(scan));
    if (dladdr1(&nvtx_object_count, &agent, (void **)&agent_map, RTLD_DL_LINKMAP) != 0 &&
        agent_map != NULL) {
        scan.agent_base = (uintptr_t)agent_map->l_addr;
    }
    scan.candidates = calloc(XPROBE_NVTX_OBJECT_CAPACITY, sizeof(scan.candidates[0]));
    nvtx_prepared = calloc(XPROBE_NVTX_OBJECT_CAPACITY, sizeof(nvtx_prepared[0]));
    if (scan.candidates == NULL || nvtx_prepared == NULL) {
        free(scan.candidates);
        free(nvtx_prepared);
        nvtx_prepared = NULL;
        return;
    }
    (void)dl_iterate_phdr(collect_nvtx_candidate, &scan);
    for (uint32_t index = 0U; index < scan.count; ++index) {
        prepare_nvtx_object(&scan.candidates[index]);
        free(scan.candidates[index].name);
    }
    free(scan.candidates);
    nvtx_prepare_state = XPROBE_NVTX_PREPARE_READY;
}

static int nvtx_object_routed_at_startup(uintptr_t base)
{
    uint32_t count = atomic_load_explicit(&nvtx_startup_object_count, memory_order_acquire);

    for (uint32_t index = 0U; index < count; ++index) {
        if (nvtx_startup_objects[index] == base) {
            return 1;
        }
    }
    return 0;
}

static void fail_nvtx_attach(uint32_t reason)
{
    atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_FAILED, memory_order_relaxed);
    atomic_store_explicit(&stop_reason, reason, memory_order_relaxed);
}

/* Under flush_mutex: route what prepare_nvtx_libraries() found. */
static int attach_nvtx_libraries(void)
{
    int status = XPROBE_CUPTI_AGENT_READY;

    if (nvtx_prepare_state == XPROBE_NVTX_PREPARE_OTHER_TOOL) {
        fprintf(stderr,
                "xprobe CUPTI: NVTX_INJECTION64_PATH loads another NVTX tool; "
                "not attaching NVTX\n");
        nvtx_prepare_state = XPROBE_NVTX_PREPARE_NONE;
        fail_nvtx_attach(XPROBE_CUPTI_STOP_NVTX_OTHER_TOOL);
        return XPROBE_CUPTI_AGENT_UNAVAILABLE;
    }
    for (uint32_t index = 0U; index < nvtx_prepared_count; ++index) {
        struct xprobe_nvtx_prepared *entry = &nvtx_prepared[index];
        int published = 0;
        int result;

        if (nvtx_object_routed_at_startup(entry->identity.base) != 0) {
            remember_nvtx_object(&entry->identity, XPROBE_NVTX_OBJECT_ATTACHED);
            continue;
        }
        if (status != XPROBE_CUPTI_AGENT_READY) {
            continue;
        }
        /* An attach must be remembered, or a later ARM would pin and attach
         * the object again. */
        if (find_nvtx_object(&entry->identity) == NULL &&
            nvtx_object_count == XPROBE_NVTX_OBJECT_CAPACITY) {
            fprintf(stderr, "xprobe CUPTI: too many loaded objects; not attaching NVTX in %s\n",
                    entry->path != NULL ? entry->path : "a loaded library");
            continue;
        }
        result = route_nvtx_table((void *)entry->table, entry->version, 0U, &published);
        if (result == XPROBE_CUPTI_AGENT_READY) {
            remember_nvtx_object(&entry->identity, XPROBE_NVTX_OBJECT_ATTACHED);
            atomic_store_explicit(&nvtx_attached_online, 1, memory_order_release);
            /* The object keeps its pin while CUPTI routes it. */
            entry->handle = NULL;
            continue;
        }
        fprintf(stderr, "xprobe CUPTI: could not attach NVTX in %s\n",
                entry->path != NULL ? entry->path : "a loaded library");
        if (published != 0) {
            remember_nvtx_object(&entry->identity, XPROBE_NVTX_OBJECT_FAILED);
            entry->handle = NULL;
        }
        status = result;
    }
    /* The control thread releases the remaining pins after flush_mutex. */
    nvtx_prepare_state = XPROBE_NVTX_PREPARE_NONE;
    if (status != XPROBE_CUPTI_AGENT_READY &&
        atomic_load_explicit(&stop_reason, memory_order_relaxed) !=
            XPROBE_CUPTI_STOP_SUBSCRIBER_CONFLICT) {
        fail_nvtx_attach(XPROBE_CUPTI_STOP_NVTX_ATTACH_FAILED);
    }
    return status;
}

/* Control thread, before ARM takes flush_mutex for the capture: check the
 * session owns the Agent under the lock, then prepare outside it. Only the
 * control thread changes the owner, so the answer holds until ARM. */
static void prepare_nvtx_for_arm(const struct xprobe_cupti_control_request *request,
                                 pid_t peer_pid, unsigned long long peer_start_time)
{
    int owned_elsewhere;

    if (request->command != XPROBE_CUPTI_CONTROL_ARM || request_needs_nvtx(request) == 0 ||
        pthread_mutex_lock(&flush_mutex) != 0) {
        return;
    }
    owned_elsewhere = owned_by_another_session(peer_pid, peer_start_time);
    (void)pthread_mutex_unlock(&flush_mutex);
    if (owned_elsewhere == 0) {
        prepare_nvtx_libraries();
    }
}

/* Whether an ARM request asks for NVTX ranges. */
static int request_needs_nvtx(const struct xprobe_cupti_control_request *request)
{
    uint32_t count = request->filter_count < XPROBE_CUPTI_FILTER_COUNT
                         ? request->filter_count
                         : XPROBE_CUPTI_FILTER_COUNT;

    for (uint32_t index = 0U; index < count; ++index) {
        if (request->filters[index].record_kind == XPROBE_CUPTI_NVTX_RANGE_START ||
            request->filters[index].record_kind == XPROBE_CUPTI_NVTX_RANGE_END) {
            return 1;
        }
    }
    return 0;
}

static int activate_capture(void)
{
#if CUPTI_API_VERSION >= 130000
    CUpti_TimestampCallbackFunc timestamp_callback = activity_timestamp;
#endif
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
        result = cuptiActivityRegisterTimestampCallback(timestamp_callback);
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
    if (atomic_load_explicit(&capture_state, memory_order_relaxed) ==
        XPROBE_CUPTI_CAPTURE_ACTIVE) {
        atomic_store_explicit(&capture_state, XPROBE_CUPTI_CAPTURE_STOPPED,
                              memory_order_relaxed);
        atomic_store_explicit(&stop_reason, XPROBE_CUPTI_STOP_REQUESTED,
                              memory_order_relaxed);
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
