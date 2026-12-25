/* Capture storage, state, ownership, and the control socket.
 * Shared by the CUPTI and ROCm Agents; not a separate translation unit. */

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

static struct xprobe_cupti_record *records;
/* Per slot: the logical record index plus one once the record is written,
 * zero while it is empty or being rewritten. Ring snapshots read slots as a
 * sequence lock against this value. */
static _Atomic uint64_t *record_sequence;
/* Ring mode: verified copies of the records a snapshot returns. */
static struct xprobe_cupti_record *ring_snapshot;
static struct xprobe_cupti_aggregate_slot *aggregate_slots;
static uint64_t record_capacity;
static uint32_t capture_mode;
static _Atomic uint64_t record_count;
static _Atomic uint64_t committed_record_count;
/* Ring mode: callbacks between taking a record index and publishing or
 * dropping it. With none pending, an index whose slot never shows it was
 * dropped rather than still being written. */
static _Atomic uint64_t ring_writers;
static _Atomic uint64_t agent_dropped_records;
static _Atomic int agent_status = XPROBE_CUPTI_AGENT_UNAVAILABLE;
static _Atomic int capture_state = XPROBE_CUPTI_CAPTURE_IDLE;
static _Atomic int stop_reason = XPROBE_CUPTI_STOP_NONE;
/* Set when STOP starts, so API and NVTX calls made while the activity
 * buffers flush stay out of the capture; cleared on ARM. */
static _Atomic int callbacks_stopped;
/* Callbacks that may be writing capture storage. STOP and ARM wait for none
 * after leaving the active state, before they read or free that storage. */
static _Atomic int capture_writers;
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
static pthread_t snapshot_thread;
static _Atomic int snapshot_thread_stop;
static _Atomic int snapshot_listener = -1;
static _Atomic int snapshot_thread_started;
static struct xprobe_cupti_filter capture_filters[XPROBE_CUPTI_FILTER_COUNT];
/* Written only while capture is inactive; hot paths scan just these slots. */
static size_t capture_filter_count;
static _Atomic int capture_filter_enabled;
