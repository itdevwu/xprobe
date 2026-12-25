#ifndef XPROBE_CUPTI_AGENT_H
#define XPROBE_CUPTI_AGENT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XPROBE_CUPTI_AGENT_ABI_VERSION 4U
#define XPROBE_CUPTI_OUTPUT_MAGIC "XPCUPTI"
#define XPROBE_CUPTI_CONTROL_MAGIC "XPCTRL\0"
#define XPROBE_CUPTI_CONTROL_VERSION 6U
#define XPROBE_CUPTI_NAME_LENGTH 128U
#define XPROBE_CUPTI_FILTER_COUNT 8U
#define XPROBE_CUPTI_VALUE_UNKNOWN UINT32_MAX

enum xprobe_cupti_feature {
    XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS = 1U << 0,
    XPROBE_CUPTI_FEATURE_TRANSFER_RECORDS = 1U << 1,
    XPROBE_CUPTI_FEATURE_AGGREGATE_RECORDS = 1U << 2,
    XPROBE_CUPTI_FEATURE_NVTX_RECORDS = 1U << 3,
    /* Copies report their source and destination CUpti_ActivityMemoryKind:
     * in an exact record's block_x and block_y, in an aggregate record's
     * src_memory_kind and dst_memory_kind. */
    XPROBE_CUPTI_FEATURE_MEMORY_KINDS = 1U << 4,
    /* Peer-to-peer copies (CUPTI MEMCPY2) are captured with other copies. */
    XPROBE_CUPTI_FEATURE_PEER_MEMCPY = 1U << 5,
    /* Records come from a ring: record_offset plus record_count may exceed
     * record_capacity. */
    XPROBE_CUPTI_FEATURE_RING_RECORDS = 1U << 6,
    /* A device table follows the header: the UUID of every CUDA device
     * ordinal the target sees, so device IDs compare across processes. */
    XPROBE_CUPTI_FEATURE_DEVICE_TABLE = 1U << 7,
    /* The target started with XPROBE_CUPTI_GRAPH_TRACE=1: CUDA Graph launches
     * are traced as a whole, and GPU_GRAPH_START/END records can be armed. */
    XPROBE_CUPTI_FEATURE_GRAPH_TRACE = 1U << 8,
    /* Kernel activity is still enabled after this capture stopped: CUPTI
     * before 13.0.1 could not turn it off safely (see the Agent docs), so
     * CUPTI keeps tracing kernels until the next capture turns it off. */
    XPROBE_CUPTI_FEATURE_KERNEL_ACTIVITY_ON = 1U << 9,
    /* An NVTX table follows the device table (or the header without one):
     * the NVTX domains NVTX records name by ID, and how many ranges the
     * capture saw without a readable name. */
    XPROBE_CUPTI_FEATURE_NVTX_TABLE = 1U << 10,
    /* The Agent attached NVTX after the target started (no
     * NVTX_INJECTION64_PATH): ranges opened, strings registered, and domains
     * created before the attach are missing or unnamed. */
    XPROBE_CUPTI_FEATURE_NVTX_ATTACHED = 1U << 11,
    /* A clock table follows the NVTX table (or the tables before it). */
    XPROBE_CUPTI_FEATURE_CLOCK_TABLE = 1U << 12,
    XPROBE_CUPTI_FEATURE_KERNEL_RESOURCES = 1U << 13,
    /* The ROCm Agent sent this: API records are HIP Runtime calls, and
     * activity comes from rocprofiler-sdk. */
    XPROBE_CUPTI_FEATURE_ROCM = 1U << 14,
    /* ROCm: the target's HSA queues may predate the Agent, and this
     * rocprofiler-sdk does not see kernels on such queues. */
    XPROBE_CUPTI_FEATURE_ROCM_QUEUES_MISSED = 1U << 15,
    /* ROCm: kernels or copies submitted in this capture had not finished
     * 1 s after STOP and are not in it. */
    XPROBE_CUPTI_FEATURE_ROCM_UNFINISHED = 1U << 16,
    /* ROCm: some kernels are recorded as "unknown_kernel". */
    XPROBE_CUPTI_FEATURE_ROCM_UNNAMED = 1U << 17
};

enum xprobe_cupti_capture_mode {
    XPROBE_CUPTI_CAPTURE_EXACT = 0,
    XPROBE_CUPTI_CAPTURE_AGGREGATE = 1,
    /* Exact records in a ring: the newest record_capacity records are kept
     * and capture never stops at the limit. A snapshot's record_offset is the
     * first record it returns; a larger value than requested means the
     * records in between were overwritten before they were read. */
    XPROBE_CUPTI_CAPTURE_RING = 2
};

enum xprobe_cupti_agent_status {
    XPROBE_CUPTI_AGENT_READY = 0,
    XPROBE_CUPTI_AGENT_UNAVAILABLE = 1,
    XPROBE_CUPTI_AGENT_CUPTI_ERROR = 2,
    XPROBE_CUPTI_AGENT_OUTPUT_ERROR = 3,
    /* Another xprobe session owns the capture and is still running. */
    XPROBE_CUPTI_AGENT_BUSY = 4
};

enum xprobe_cupti_capture_state {
    XPROBE_CUPTI_CAPTURE_IDLE = 0,
    XPROBE_CUPTI_CAPTURE_ACTIVE = 1,
    XPROBE_CUPTI_CAPTURE_LIMIT_REACHED = 2,
    XPROBE_CUPTI_CAPTURE_STOPPED = 3,
    XPROBE_CUPTI_CAPTURE_FAILED = 4
};

enum xprobe_cupti_stop_reason {
    XPROBE_CUPTI_STOP_NONE = 0,
    XPROBE_CUPTI_STOP_REQUESTED = 1,
    XPROBE_CUPTI_STOP_RECORD_LIMIT = 2,
    XPROBE_CUPTI_STOP_CUPTI_ERROR = 3,
    XPROBE_CUPTI_STOP_OUTPUT_ERROR = 4,
    /* STOP could not disable every callback or activity kind; the Agent
     * keeps serving so CLOSE can retry. */
    XPROBE_CUPTI_STOP_CLEANUP_ERROR = 5,
    /* Reply to a command from a session that does not own the capture: the
     * Agent did nothing and sends a header without records. */
    XPROBE_CUPTI_STOP_SESSION_BUSY = 6,
    /* Another CUPTI client, such as torch.profiler, Nsight Systems, Nsight
     * Compute, or cuda-gdb, holds the process's CUPTI subscriber. */
    XPROBE_CUPTI_STOP_SUBSCRIBER_CONFLICT = 7,
    /* ARM asked for CUDA Graph records, but the target did not start with
     * XPROBE_CUPTI_GRAPH_TRACE=1, which graph tracing needs before the
     * target instantiates its graphs. */
    XPROBE_CUPTI_STOP_GRAPH_TRACE_UNAVAILABLE = 8,
    /* A CUDA Graph capture was asked for a snapshot on CUPTI before 13.0:
     * its default flush stops returning graph records, and a forced flush
     * with graph tracing on corrupts memory, so only STOP delivers them. */
    XPROBE_CUPTI_STOP_GRAPH_SNAPSHOT_UNSUPPORTED = 9,
    /* ARM asked for NVTX ranges, but no NVTX library is routed to the Agent
     * and none it could attach is loaded. */
    XPROBE_CUPTI_STOP_NVTX_UNAVAILABLE = 10,
    /* CUPTI refused to attach a loaded NVTX library; the target's stderr
     * names it. */
    XPROBE_CUPTI_STOP_NVTX_ATTACH_FAILED = 11,
    /* NVTX_INJECTION64_PATH loads another NVTX tool, which owns the target's
     * NVTX: the Agent does not attach over it. */
    XPROBE_CUPTI_STOP_NVTX_OTHER_TOOL = 12,
    /* ROCm: no usable librocprofiler-sdk.so.1 beside the target's ROCm. */
    XPROBE_CUPTI_STOP_ROCM_SDK_UNAVAILABLE = 13,
    /* ROCm: rocprofiler-sdk refused the Agent's configuration, for example
     * because another tool was initializing it. */
    XPROBE_CUPTI_STOP_ROCM_SDK_REFUSED = 14,
    /* ROCm: another tool in the target, such as torch.profiler's Kineto,
     * already initialized rocprofiler-sdk, which takes no further tool before
     * version 1.4.1. */
    XPROBE_CUPTI_STOP_ROCM_SDK_IN_USE = 15,
    /* ROCm: no HIP Runtime function has a selected name. */
    XPROBE_CUPTI_STOP_ROCM_UNKNOWN_API = 16
};

enum xprobe_cupti_control_command {
    XPROBE_CUPTI_CONTROL_ARM = 1,
    XPROBE_CUPTI_CONTROL_SNAPSHOT = 2,
    XPROBE_CUPTI_CONTROL_STOP = 3,
    XPROBE_CUPTI_CONTROL_CLOSE = 4
};

enum xprobe_cupti_name_match {
    XPROBE_CUPTI_NAME_ANY = 0,
    XPROBE_CUPTI_NAME_EXACT = 1,
    XPROBE_CUPTI_NAME_PREFIX = 2,
    XPROBE_CUPTI_NAME_SUFFIX = 3,
    XPROBE_CUPTI_NAME_CONTAINS = 4
};

struct xprobe_cupti_filter {
    uint32_t record_kind;
    uint32_t api_domain;
    uint32_t memcpy_kind;
    uint32_t name_match;
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

struct xprobe_cupti_control_request {
    char magic[8];
    uint32_t version;
    uint32_t command;
    uint64_t record_capacity;
    uint64_t record_offset;
    uint32_t capture_mode;
    /* ARM: active filters in filters[0..filter_count); other commands: 0. */
    uint32_t filter_count;
    struct xprobe_cupti_filter filters[XPROBE_CUPTI_FILTER_COUNT];
};

enum xprobe_cupti_record_kind {
    XPROBE_CUPTI_CUDA_API_ENTRY = 1,
    XPROBE_CUPTI_CUDA_API_EXIT = 2,
    XPROBE_CUPTI_GPU_KERNEL_START = 3,
    XPROBE_CUPTI_GPU_KERNEL_END = 4,
    XPROBE_CUPTI_GPU_MEMCPY_START = 5,
    XPROBE_CUPTI_GPU_MEMCPY_END = 6,
    XPROBE_CUPTI_GPU_MEMSET_START = 7,
    XPROBE_CUPTI_GPU_MEMSET_END = 8,
    XPROBE_CUPTI_NVTX_RANGE_START = 9,
    XPROBE_CUPTI_NVTX_RANGE_END = 10,
    XPROBE_CUPTI_GPU_GRAPH_START = 11,
    XPROBE_CUPTI_GPU_GRAPH_END = 12
};

struct xprobe_cupti_output_header {
    char magic[8];
    uint32_t abi_version;
    uint32_t header_size;
    uint32_t record_size;
    uint32_t feature_flags;
    uint32_t capture_state;
    uint32_t stop_reason;
    uint64_t record_count;
    uint64_t record_capacity;
    uint64_t observed_records;
    uint64_t agent_dropped_records;
    uint64_t cupti_dropped_records;
    uint64_t unknown_records;
    uint64_t record_offset;
};

enum { XPROBE_CUPTI_MAX_DEVICES = 64 };

/* callback_domain of a GPU activity start record whose activity was still
 * running at STOP. CUPTI's start for an in-flight record may be missing or
 * unconverted, so timestamp_ns is 0 and the reader places it at its stream's
 * previous end: it marks the stream busy, not a measured start. */
enum { XPROBE_CUPTI_RECORD_START_UNKNOWN = 1 };

/* With XPROBE_CUPTI_FEATURE_KERNEL_RESOURCES, a kernel start or end record
 * whose callback_domain has this bit carries the kernel's resources in fields
 * kernel records do not otherwise use:
 *   callback_domain bits 8-15:  low byte of the shared memory carveout
 *                               executed, in KiB (0 overall: not reported)
 *   callback_domain bits 16-31: static shared memory per block, bytes
 *   callback_id bits 0-23:      dynamic shared memory per block, bytes
 *   callback_id bits 24-31:     registers per thread
 *   runtime_correlation_id bits 0-23:  local memory per thread, bytes
 *   runtime_correlation_id bits 24-31: high byte of the carveout in KiB
 * A kernel whose registers, shared memory, or local memory do not fit has
 * no bit and no resources; a carveout that does not fit is not reported. */
enum { XPROBE_CUPTI_RECORD_KERNEL_RESOURCES = 2 };

/* With XPROBE_CUPTI_FEATURE_DEVICE_TABLE, the header is followed by this
 * table and `device_count` entries, then the records. */
struct xprobe_cupti_device_table {
    uint32_t device_count;
    uint32_t entry_size;
};

enum { XPROBE_CUPTI_DEVICE_MIG = 1 };
/* The entry's limits are valid: every cuDeviceGetAttribute call succeeded. */
enum { XPROBE_CUPTI_DEVICE_LIMITS = 2 };

struct xprobe_cupti_device_entry {
    /* The CUDA device ordinal, as in each record's device_id. */
    uint32_t ordinal;
    /* XPROBE_CUPTI_DEVICE_MIG when the ordinal is a MIG instance. */
    uint32_t flags;
    /* The device's UUID (cuDeviceGetUuid_v2): a MIG instance's own UUID
     * under MIG, as nvidia-smi prints after "MIG-", else after "GPU-". */
    uint8_t uuid[16];
    /* The physical GPU's UUID (cuDeviceGetUuid), valid with the MIG flag. */
    uint8_t gpu_uuid[16];
    uint64_t reserved;
    /* cuDeviceGetAttribute values, valid with XPROBE_CUPTI_DEVICE_LIMITS. A
     * reader also accepts 48-byte entries, which end before these. */
    uint32_t compute_capability_major;
    uint32_t compute_capability_minor;
    uint32_t multiprocessor_count;
    uint32_t warp_size;
    uint32_t max_threads_per_multiprocessor;
    uint32_t max_blocks_per_multiprocessor;
    uint32_t max_registers_per_multiprocessor;
    uint32_t max_registers_per_block;
    uint32_t max_shared_memory_per_multiprocessor;
    uint32_t max_shared_memory_per_block_optin;
    uint32_t reserved_shared_memory_per_block;
    uint32_t reserved_limits;
};

struct xprobe_cupti_record {
    uint64_t timestamp_ns;
    uint32_t kind;
    uint32_t pid;
    uint32_t tid;
    uint32_t device_id;
    uint32_t context_id;
    uint32_t stream_id;
    uint32_t correlation_id;
    uint32_t callback_domain;
    uint32_t callback_id;
    uint32_t grid_x;
    uint32_t grid_y;
    uint32_t grid_z;
    uint32_t block_x;
    uint32_t block_y;
    uint32_t block_z;
    uint32_t runtime_correlation_id;
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

struct xprobe_cupti_aggregate_record {
    uint64_t count;
    uint64_t total_duration_ns;
    uint64_t min_duration_ns;
    uint64_t max_duration_ns;
    uint64_t total_bytes;
    uint32_t kind;
    uint32_t device_id;
    uint32_t memcpy_kind;
    /* CUpti_ActivityMemoryKind of a memcpy's source and destination; 0 for
     * other activity. Valid when XPROBE_CUPTI_FEATURE_MEMORY_KINDS is set. */
    uint32_t src_memory_kind;
    uint32_t dst_memory_kind;
    uint32_t reserved[3];
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

/*
 * For memcpy and memset records, grid_x/grid_y hold the low/high halves of the
 * byte count. grid_z holds the CUpti_ActivityMemcpyKind for memcpy records,
 * and block_x holds the assigned value for memset records.
 *
 * For NVTX records, grid_x/grid_y hold the low/high halves of the range ID,
 * grid_z is 1 for a thread range or 2 for a process range, block_x is the
 * thread that started the range, block_y reports whether name is complete,
 * and block_z is the range's NVTX domain ID: 0 for the default domain, an ID
 * from the NVTX table otherwise. A thread range ID is the thread ID in the
 * high 32 bits, then the Agent's key for the domain handle in bits 16-31 (0
 * for the default domain) and the push level below: each domain handle keeps
 * its own push stack.
 *
 * For CUDA Graph records, grid_x holds the graph ID; correlation_id is the
 * graph launch's.
 */

/* With XPROBE_CUPTI_FEATURE_NVTX_TABLE, the table header and domain_count
 * entries follow the device table, before the records. */
struct xprobe_cupti_nvtx_table {
    uint32_t domain_count;
    uint32_t entry_size;
    /* Ranges the capture saw whose name it could not read: a registered
     * string registered before the Agent saw it, or a wide-character name. */
    uint64_t unnamed_ranges;
    /* Ranges the capture did not record because the Agent did not record
     * their domain handle: more than 255 domain names, a name longer than
     * 127 bytes, or a full handle table. */
    uint64_t unknown_domain_ranges;
};

/* With XPROBE_CUPTI_FEATURE_CLOCK_TABLE, after the NVTX table: activity the
 * capture left out because CUPTI's clock placed it before ARM or after STOP. */
struct xprobe_cupti_clock_table {
    uint64_t records_before_arm;
    uint64_t records_after_stop;
};

struct xprobe_cupti_nvtx_domain_entry {
    uint32_t domain_id;
    uint32_t name_complete;
    char name[XPROBE_CUPTI_NAME_LENGTH];
};

unsigned int xprobe_cupti_agent_abi_version(void);
int xprobe_cupti_agent_initialize(void);
int xprobe_cupti_agent_start(const char *socket_path, uint64_t record_capacity);
int xprobe_cupti_agent_status(void);
unsigned int xprobe_cupti_agent_last_cupti_result(void);
int xprobe_cupti_agent_flush(void);

/* CUDA calls this entry point when the library is loaded via CUDA_INJECTION64_PATH. */
int InitializeInjection(void);
/* NVTX calls this before its first API dispatch via NVTX_INJECTION64_PATH. */
int InitializeInjectionNvtx(void *get_export_table);
int InitializeInjectionNvtx2(void *get_export_table);

#ifdef __cplusplus
}
#endif

#endif
