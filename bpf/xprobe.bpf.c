#include <linux/bpf.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, value) int (*name)[value]
#define __type(name, value) value *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key,
                                   const void *value, __u64 flags) =
    (void *)BPF_FUNC_map_update_elem;
static long (*bpf_map_delete_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_delete_elem;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static __u32 (*bpf_get_smp_processor_id)(void) = (void *)BPF_FUNC_get_smp_processor_id;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size,
                                     const void *unsafe_ptr) =
    (void *)BPF_FUNC_probe_read_kernel;
static long (*bpf_get_ns_current_pid_tgid)(__u64 dev, __u64 ino,
                                           struct bpf_pidns_info *nsdata,
                                           __u32 size) =
    (void *)BPF_FUNC_get_ns_current_pid_tgid;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)BPF_FUNC_ringbuf_submit;

struct xprobe_config {
    __u64 pidns_dev;
    __u64 pidns_ino;
    __u32 target_pid;
    __u32 probe_id;
};

struct xprobe_event {
    __u64 timestamp_ns;
    __u64 sequence;
    __u32 pid;
    __u32 tid;
    __u32 cpu;
    __u32 probe_id;
};

struct xprobe_linux_config {
    __u64 pidns_dev;
    __u64 pidns_ino;
    __u32 target_pid;
    __u32 reserved;
    __s64 syscall_entry_numbers[2];
    __s64 syscall_exit_numbers[2];
};

struct xprobe_linux_event {
    __u64 timestamp_ns;
    __u64 sequence;
    __u64 values[6];
    __u32 pid;
    __u32 tid;
    __u32 cpu;
    __u32 probe_id;
};

struct xprobe_syscall_aggregate_config {
    __u64 pidns_dev;
    __u64 pidns_ino;
    __u32 target_pid;
    __u32 armed;
};

struct xprobe_syscall_start {
    __u64 timestamp_ns;
    __u32 syscall_number;
    __u32 reserved;
};

struct xprobe_syscall_aggregate {
    __u64 count;
    __u64 errors;
    __u64 total_duration_ns;
    __u64 min_duration_ns;
    __u64 max_duration_ns;
};

struct xprobe_syscall_aggregate_summary {
    __u64 entries;
    __u64 exits;
    __u64 unmatched_exits;
    __u64 dropped_aggregates;
};

/* libbpf populates these maps while attaching SEC("usdt") programs. xprobe
 * does not read USDT arguments, but the value layout must match usdt.bpf.h. */
struct xprobe_usdt_spec {
    __u8 arguments[12][16];
    __u64 cookie;
    __s16 argument_count;
};

struct xprobe_raw_tracepoint_context {
    __u64 arguments[2];
};

/* The kernel's struct pt_regs up to the fields read here. */
#if defined(__TARGET_ARCH_x86)
struct xprobe_registers {
    __u64 r15;
    __u64 r14;
    __u64 r13;
    __u64 r12;
    __u64 bp;
    __u64 bx;
    __u64 r11;
    __u64 r10;
    __u64 r9;
    __u64 r8;
    __u64 ax;
    __u64 cx;
    __u64 dx;
    __u64 si;
    __u64 di;
    __u64 orig_ax;
    __u64 ip;
    __u64 cs;
    __u64 flags;
    __u64 sp;
    __u64 ss;
};
#define XPROBE_SYSCALL_ARGUMENTS(registers)                                    \
    {(registers).di, (registers).si, (registers).dx,                           \
     (registers).r10, (registers).r8, (registers).r9}
#define XPROBE_SYSCALL_NUMBER(registers) ((__s64)(registers).orig_ax)
#elif defined(__TARGET_ARCH_arm64)
/* The first argument is orig_x0, as the kernel's syscall_get_arguments and
 * libbpf read it; syscallno is an s32 after it (little-endian). */
struct xprobe_registers {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
    __u64 orig_x0;
    __s32 syscallno;
    __u32 unused;
};
#define XPROBE_SYSCALL_ARGUMENTS(registers)                                    \
    {(registers).orig_x0, (registers).regs[1], (registers).regs[2],            \
     (registers).regs[3], (registers).regs[4], (registers).regs[5]}
#define XPROBE_SYSCALL_NUMBER(registers) ((__s64)(registers).syscallno)
#else
#error "xprobe's eBPF program supports x86_64 and arm64"
#endif


struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xprobe_config);
} config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} sequence SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xprobe_linux_config);
} linux_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} linux_sequence SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} linux_dropped SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} linux_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xprobe_syscall_aggregate_config);
} syscall_aggregate_config SEC(".maps");

struct {
    /* Not LRU: a full table must refuse new calls and count them, not evict
     * the calls blocked longest. */
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct xprobe_syscall_start);
} syscall_aggregate_inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct xprobe_syscall_aggregate);
} syscall_aggregate_groups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xprobe_syscall_aggregate_summary);
} syscall_aggregate_summary SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, int);
    __type(value, struct xprobe_usdt_spec);
} __bpf_usdt_specs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, long);
    __type(value, __u32);
} __bpf_usdt_ip_to_spec_id SEC(".maps");

SEC("uprobe")
int xprobe_handle_uprobe(void *context)
{
    __u32 key = 0;
    struct xprobe_config *current = bpf_map_lookup_elem(&config, &key);
    struct bpf_pidns_info nsdata = {};
    struct xprobe_event *event;
    __u64 *counter;

    (void)context;

    if (!current ||
        bpf_get_ns_current_pid_tgid(current->pidns_dev, current->pidns_ino,
                                    &nsdata, sizeof(nsdata)) != 0 ||
        current->target_pid != nsdata.tgid)
        return 0;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        counter = bpf_map_lookup_elem(&dropped, &key);
        if (counter)
            __sync_fetch_and_add(counter, 1);
        return 0;
    }

    counter = bpf_map_lookup_elem(&sequence, &key);
    event->timestamp_ns = bpf_ktime_get_ns();
    event->sequence = counter ? __sync_fetch_and_add(counter, 1) + 1 : 0;
    event->pid = nsdata.tgid;
    event->tid = nsdata.pid;
    event->cpu = bpf_get_smp_processor_id();
    event->probe_id = current->probe_id;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

static __attribute__((always_inline)) int
xprobe_emit_linux_event(__u32 probe_id, const __u64 *values)
{
    __u32 key = 0;
    struct xprobe_linux_config *current =
        bpf_map_lookup_elem(&linux_config, &key);
    struct bpf_pidns_info nsdata = {};
    struct xprobe_linux_event *event;
    __u64 *counter;
    int index;

    if (!current || !current->reserved ||
        bpf_get_ns_current_pid_tgid(current->pidns_dev, current->pidns_ino,
                                    &nsdata, sizeof(nsdata)) != 0 ||
        current->target_pid != nsdata.tgid)
        return 0;

    event = bpf_ringbuf_reserve(&linux_events, sizeof(*event), 0);
    if (!event) {
        counter = bpf_map_lookup_elem(&linux_dropped, &key);
        if (counter)
            __sync_fetch_and_add(counter, 1);
        return 0;
    }

    counter = bpf_map_lookup_elem(&linux_sequence, &key);
    event->timestamp_ns = bpf_ktime_get_ns();
    event->sequence = counter ? __sync_fetch_and_add(counter, 1) + 1 : 0;
#pragma unroll
    for (index = 0; index < 6; index++)
        event->values[index] = values ? values[index] : 0;
    event->pid = nsdata.tgid;
    event->tid = nsdata.pid;
    event->cpu = bpf_get_smp_processor_id();
    event->probe_id = probe_id;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

#define XPROBE_TRACEPOINT_PROGRAM(slot)                                      \
    SEC("tracepoint")                                                        \
    int xprobe_handle_tracepoint_##slot(void *context)                       \
    {                                                                        \
        (void)context;                                                       \
        return xprobe_emit_linux_event(slot, 0);                             \
    }

XPROBE_TRACEPOINT_PROGRAM(1)
XPROBE_TRACEPOINT_PROGRAM(2)

#define XPROBE_RAW_TRACEPOINT_PROGRAM(slot)                                  \
    SEC("raw_tracepoint")                                                    \
    int xprobe_handle_raw_tracepoint_##slot(void *context)                   \
    {                                                                        \
        (void)context;                                                       \
        return xprobe_emit_linux_event(slot, 0);                             \
    }

XPROBE_RAW_TRACEPOINT_PROGRAM(1)
XPROBE_RAW_TRACEPOINT_PROGRAM(2)

#define XPROBE_USDT_PROGRAM(slot)                                            \
    SEC("usdt")                                                              \
    int xprobe_handle_usdt_##slot(void *context)                              \
    {                                                                         \
        (void)context;                                                        \
        return xprobe_emit_linux_event(slot, 0);                              \
    }

XPROBE_USDT_PROGRAM(1)
XPROBE_USDT_PROGRAM(2)

static __attribute__((always_inline)) __u32
xprobe_syscall_probe_id(const __s64 numbers[2], __s64 syscall_number)
{
    if (numbers[0] == syscall_number)
        return 1;
    if (numbers[1] == syscall_number)
        return 2;
    return 0;
}

static __attribute__((always_inline)) int
xprobe_target_linux_process(struct xprobe_linux_config *current)
{
    struct bpf_pidns_info nsdata = {};

    return current && current->reserved &&
           bpf_get_ns_current_pid_tgid(current->pidns_dev, current->pidns_ino,
                                       &nsdata, sizeof(nsdata)) == 0 &&
           current->target_pid == nsdata.tgid;
}

static __attribute__((always_inline)) void xprobe_count_linux_drop(void)
{
    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&linux_dropped, &key);

    if (counter)
        __sync_fetch_and_add(counter, 1);
}

SEC("raw_tracepoint")
int xprobe_handle_syscall_entry(struct xprobe_raw_tracepoint_context *context)
{
    __u32 key = 0;
    struct xprobe_linux_config *current =
        bpf_map_lookup_elem(&linux_config, &key);
    struct xprobe_registers registers;
    __s64 syscall_number = (__s64)context->arguments[1];
    __u32 probe_id;

    if (!xprobe_target_linux_process(current))
        return 0;
    probe_id = xprobe_syscall_probe_id(current->syscall_entry_numbers,
                                       syscall_number);
    if (!probe_id)
        return 0;
    if (bpf_probe_read_kernel(&registers, sizeof(registers),
                              (void *)context->arguments[0]) != 0) {
        xprobe_count_linux_drop();
        return 0;
    }
    {
        __u64 values[6] = XPROBE_SYSCALL_ARGUMENTS(registers);

        return xprobe_emit_linux_event(probe_id, values);
    }
}

SEC("raw_tracepoint")
int xprobe_handle_syscall_exit(struct xprobe_raw_tracepoint_context *context)
{
    __u32 key = 0;
    struct xprobe_linux_config *current =
        bpf_map_lookup_elem(&linux_config, &key);
    struct xprobe_registers registers;
    __u64 values[6] = {};
    __u32 probe_id;

    if (!xprobe_target_linux_process(current))
        return 0;
    if (bpf_probe_read_kernel(&registers, sizeof(registers),
                              (void *)context->arguments[0]) != 0) {
        xprobe_count_linux_drop();
        return 0;
    }
    probe_id = xprobe_syscall_probe_id(current->syscall_exit_numbers,
                                       XPROBE_SYSCALL_NUMBER(registers));
    if (!probe_id)
        return 0;
    values[0] = context->arguments[1];
    return xprobe_emit_linux_event(probe_id, values);
}

static __attribute__((always_inline)) int
xprobe_target_syscall_aggregate(struct xprobe_syscall_aggregate_config *current,
                                struct bpf_pidns_info *nsdata)
{
    return current && current->armed &&
           bpf_get_ns_current_pid_tgid(current->pidns_dev, current->pidns_ino,
                                       nsdata, sizeof(*nsdata)) == 0 &&
           current->target_pid == nsdata->tgid;
}

static __attribute__((always_inline)) void
xprobe_count_syscall_summary(__u64 *field)
{
    if (field)
        __sync_fetch_and_add(field, 1);
}

/* exit and exit_group: their entry would stay in the in-flight table. */
static __attribute__((always_inline)) int
xprobe_syscall_never_returns(__u64 number)
{
#if defined(__TARGET_ARCH_x86)
    return number == 60 || number == 231;
#else
    return number == 93 || number == 94;
#endif
}

SEC("raw_tracepoint")
int xprobe_aggregate_syscall_entry(struct xprobe_raw_tracepoint_context *context)
{
    __u32 zero = 0;
    struct xprobe_syscall_aggregate_config *current =
        bpf_map_lookup_elem(&syscall_aggregate_config, &zero);
    struct xprobe_syscall_aggregate_summary *summary;
    struct bpf_pidns_info nsdata = {};
    struct xprobe_syscall_start start;
    __u32 thread_id;

    if (!xprobe_target_syscall_aggregate(current, &nsdata) ||
        (__s64)context->arguments[1] < 0 ||
        xprobe_syscall_never_returns(context->arguments[1]))
        return 0;
    thread_id = nsdata.pid;
    start.timestamp_ns = bpf_ktime_get_ns();
    start.syscall_number = (__u32)context->arguments[1];
    start.reserved = 0;
    summary = bpf_map_lookup_elem(&syscall_aggregate_summary, &zero);
    if (bpf_map_update_elem(&syscall_aggregate_inflight, &thread_id, &start,
                            BPF_ANY) != 0) {
        if (summary)
            xprobe_count_syscall_summary(&summary->dropped_aggregates);
        return 0;
    }
    if (summary)
        xprobe_count_syscall_summary(&summary->entries);
    return 0;
}

SEC("raw_tracepoint")
int xprobe_aggregate_syscall_exit(struct xprobe_raw_tracepoint_context *context)
{
    __u32 zero = 0;
    struct xprobe_syscall_aggregate_config *current =
        bpf_map_lookup_elem(&syscall_aggregate_config, &zero);
    struct xprobe_syscall_aggregate_summary *summary;
    struct xprobe_syscall_aggregate *aggregate;
    struct xprobe_syscall_aggregate initial = {};
    struct xprobe_syscall_start *start;
    struct bpf_pidns_info nsdata = {};
    __u64 duration_ns;
    __u32 syscall_number;
    __u32 thread_id;

    if (!xprobe_target_syscall_aggregate(current, &nsdata))
        return 0;
    thread_id = nsdata.pid;
    summary = bpf_map_lookup_elem(&syscall_aggregate_summary, &zero);
    start = bpf_map_lookup_elem(&syscall_aggregate_inflight, &thread_id);
    if (!start) {
        if (summary)
            xprobe_count_syscall_summary(&summary->unmatched_exits);
        return 0;
    }
    syscall_number = start->syscall_number;
    duration_ns = bpf_ktime_get_ns() - start->timestamp_ns;
    bpf_map_delete_elem(&syscall_aggregate_inflight, &thread_id);
    if (summary)
        xprobe_count_syscall_summary(&summary->exits);

    aggregate = bpf_map_lookup_elem(&syscall_aggregate_groups, &syscall_number);
    if (!aggregate) {
        initial.min_duration_ns = duration_ns;
        if (bpf_map_update_elem(&syscall_aggregate_groups, &syscall_number,
                                &initial, BPF_NOEXIST) != 0) {
            aggregate = bpf_map_lookup_elem(&syscall_aggregate_groups,
                                            &syscall_number);
            if (!aggregate) {
                if (summary)
                    xprobe_count_syscall_summary(&summary->dropped_aggregates);
                return 0;
            }
        } else {
            aggregate = bpf_map_lookup_elem(&syscall_aggregate_groups,
                                            &syscall_number);
        }
    }
    if (!aggregate) {
        if (summary)
            xprobe_count_syscall_summary(&summary->dropped_aggregates);
        return 0;
    }
    aggregate->count += 1;
    aggregate->total_duration_ns += duration_ns;
    if ((__s64)context->arguments[1] < 0)
        aggregate->errors += 1;
    if (aggregate->min_duration_ns == 0 ||
        duration_ns < aggregate->min_duration_ns)
        aggregate->min_duration_ns = duration_ns;
    if (duration_ns > aggregate->max_duration_ns)
        aggregate->max_duration_ns = duration_ns;
    return 0;
}

char _license[] SEC("license") = "GPL";
