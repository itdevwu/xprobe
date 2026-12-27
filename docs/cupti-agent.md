# CUPTI Agent and online injection

`libxprobe-cupti.so` runs inside a CUDA target process to collect Runtime/Driver API callbacks, kernel/memcpy/memset activity, and NVTX range boundaries. Users normally drive it through `xprobe measure --pid`; it is not a daemon or persistent profiling session.

Release packages ship separate builds linked to `libcupti.so.12` and `libcupti.so.13`. `measure` takes the major from the target's loaded `libcupti` (its file name, or its SONAME for a toolkit's calendar-versioned `libcupti.so.2025.x`), else from its `libcudart`, else from the single installed CUPTI major. When that library is mapped in two majors, the `libcupti.so.N` linked by the Agent passed with `--agent` (or `XPROBE_CUPTI_AGENT_PATH`, or an Agent the target already maps) picks the major, with the warning `CUDA_MAJOR_FROM_AGENT`. It fails before ptrace attach when two majors are mapped and no Agent picks one, when the major is unsupported, or when the `.so` is missing.

## Measurement lifecycle

1. **Validate & inject**: `validate` is read-only. When it reports `injection_required`, `measure` warns on stderr and uses Linux x86_64 or aarch64 ptrace to call target `dlopen`, `dlsym`, and `xprobe_cupti_agent_start` on a thread blocked in a system call. Loading opens a mode-0600 Unix control socket without enabling CUPTI yet.
2. **ARM**: `measure` sends `ARM` with record capacity and up to eight endpoint filters. The Agent allocates fresh storage, installs filters, and enables only the required callbacks and activity families.
   - API names/domains, memcpy directions, and exact/prefix/suffix/contains kernel or NVTX patterns under 128 bytes filter in the Agent hot path before consuming capacity.
   - Complex kernel regexes use a wider Agent filter and apply full regex matching in Rust.
3. **SNAPSHOT**: asks CUPTI to deliver completed activity buffers and returns, without waiting for them, the contiguous records after the caller's checked offset. Buffers that arrive later come with the next snapshot or `STOP`. With `--samples`, `measure` takes one about every 10 ms: each makes the target flush CUPTI, so taking them back to back slows a target that launches short kernels. CUPTI returns a buffer only when every record in it is complete, so on a GPU that is never idle records wait for their 32 KiB buffer to fill (about 150 kernels). A `--duration-ms`-only capture (without `--samples`) takes no snapshot before its duration ends.
4. **STOP / CLOSE**: stops API and NVTX recording, disables activity, then flushes the final delta and waits for callbacks that are still writing a record (up to 1 s; past that the capture fails). It takes about 0.2 s, or up to 1 s longer while CUPTI still holds a buffer. `--timeout-ms` does not cut it short. Activity that started after `STOP` is dropped.
   - CUPTI before 13.0 Update 1 (all of CUDA 12, and 13.0.0) deadlocks in `cuptiActivityDisable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL)` when another thread is inside `cuGraphLaunch`: a tight CUDA Graph replay loop hung the target on the first or second `STOP`. Leaving kernel activity on instead is no way out on CUDA 12: a forced flush with it on crashed the target with an illegal memory access once about 25 million graph-node kernels had been traced. On those versions the Agent counts `cuGraphLaunch` calls inside the driver during a kernel capture. At `STOP` it holds new graph launches at their API entry, waits until none is inside, disables kernel activity, and lets them go, then flushes. Launches wait a few milliseconds (15 ms at most under a tight replay loop).
   - If a graph launch stays inside the driver for 1 s, kernel activity stays on until the next capture turns it off. The Agent prints the reason on the target's stderr, `measure` warns `CUPTI_KERNEL_ACTIVITY_LEFT_ON`, and activities still running at `STOP` (kernels, copies, and memsets) are not recorded, since only a forced flush delivers them. While on, CUPTI adds host time to every kernel launch and CUDA Graph node: on CUDA 12.9 with empty kernels (the worst case), a 24-node graph replay took 54 µs instead of 33 µs, a 256-node replay 295 µs instead of 209 µs, and 24 separate launches 241 µs instead of 229 µs.
   - `STOP` keeps the control socket open so a preloaded Agent can handle later captures.
   - `CLOSE` (used after automatic injection) also removes the private socket.
   - Neither path calls `dlclose`: unloading callback code in a live CUDA process is unsafe.
   - A child forked from the target inherits the Agent's exit handler but not its control thread or CUDA state. The handler does nothing in a child, so the child's exit leaves the parent's control socket and capture alone.
   - After a capture the Agent stays mapped with CUPTI callbacks and activity off, and keeps the last capture's record buffers until the next capture replaces them or the target exits: 208 bytes per `--max-events` record (200 B record + 8 B sequence slot), 408 bytes per record for a trigger ring (adding the 200 B snapshot buffer), plus 160 bytes per record when NVTX is armed.
   - A later `measure` reads the start function from the mapped Agent's file. If that file was deleted, as when a temporary venv is removed, it asks the target's loader for the Agent by the name it was loaded under (`dlopen` with `RTLD_NOLOAD`), so later captures still work. `validate` warns `CUPTI_AGENT_ALREADY_LOADED` with `agent_path` and `file_deleted`.

**Prerequisites**: target and xprobe must share a mount namespace, and ptrace permissions (Yama, `CAP_SYS_PTRACE`, seccomp, LSM) apply. Every remote ptrace call saves and restores registers and touched stack memory on both success and failure.

### One session at a time

The Agent serves one xprobe session at a time. The session that sends `ARM` owns the capture until it sends `STOP` or `CLOSE`; the Agent identifies it by the PID and start time of the process on the other end of the control socket.

- While the owner is running, `xprobe_cupti_agent_start` returns `XPROBE_CUPTI_AGENT_BUSY` and changes nothing, and `ARM`, `SNAPSHOT`, `STOP`, or `CLOSE` from another process gets a header without records and stop reason `6` (`XPROBE_CUPTI_STOP_SESSION_BUSY`). The CLI reports `CUPTI_AGENT_BUSY`. To measure several edges at once, use one measurement graph.
- If the owner exited without `STOP`, the next session takes over and the Agent logs it on the target's stderr.
- If the owner's PID is not visible in the target's PID namespace, the Agent cannot track it and does not refuse other sessions.

CUPTI allows one subscriber per process. If torch.profiler, Nsight Systems, Nsight Compute, or cuda-gdb holds it, `ARM` fails with stop reason `7` (`XPROBE_CUPTI_STOP_SUBSCRIBER_CONFLICT`), and the CLI names those tools in its hint. Nsight tools and cuda-gdb hold the subscriber while attached. torch.profiler keeps it after its first run until the process exits, unless the target runs with `TEARDOWN_CUPTI=1`. After a normal `STOP` the Agent unsubscribes, so those tools work again, and every `ARM` registers the Agent's activity buffer callbacks and activity kinds again, so a capture after another profiler released CUPTI still receives records. A target whose NVTX the Agent routes, from startup or after an online attach, keeps the Agent's subscriber for its lifetime (see below).

### NVTX ranges

Every library that embeds the NVTX v3 headers (PyTorch 2.8, NVTX3 C++, the Python `nvtx` package) has its own NVTX dispatch table; builds that link the NVTX v2 `libnvToolsExt.so.1` (PyTorch 2.3, for example) share that library's table. The Agent routes them to CUPTI in one of two ways:

- **Startup**: set `NVTX_INJECTION64_PATH` to the matching Agent `.so` before the target's first NVTX call. Each copy loads the Agent at its first NVTX call, including libraries loaded later.
- **Online attach**: at `ARM`, the Agent goes through the objects the dynamic loader lists, looks for `nvtxGetExportTable_v3` (in `.symtab` or `.dynsym`) or the v2 `nvtxGetExportTable`, and hands each table to `cuptiNvtxInitialize2` or `cuptiNvtxInitialize`, skipping tables `NVTX_INJECTION64_PATH` already routed. The CLI warns `NVTX_ATTACHED_AFTER_START`.
  - Each object is pinned with `dlopen(RTLD_NOLOAD)` and stays loaded once attached. The Agent reads the file the kernel mapped (from `/proc/self/maps`, so a library opened by a relative name works), uses it only when it is the mapped inode or has the same build ID and the same program headers, and uses a symbol only inside an executable segment whose code matches memory.
  - A v3 copy runs its own initializer first: initializing after the attach, with no injection library, would clear its routing. This runs before `ARM` takes the Agent's capture lock, since with `NVTX_INJECTION64_PATH` set the initializer loads that library, which may be this Agent.
  - Each object is handled once; later `ARM`s pick up objects loaded since, and retry one whose attach failed. NVTX v3 copies in libraries whose symbol tables were stripped cannot be found.
  - `ARM` fails with stop reason `10` (`XPROBE_CUPTI_STOP_NVTX_UNAVAILABLE`) when no NVTX library is routed or attachable, `11` (`XPROBE_CUPTI_STOP_NVTX_ATTACH_FAILED`) when CUPTI refuses one, and `12` (`XPROBE_CUPTI_STOP_NVTX_OTHER_TOOL`) when `NVTX_INJECTION64_PATH` names an existing library other than this Agent: that tool owns the target's NVTX, and the Agent does not attach over it.

In both modes:

- The Agent subscribes to CUPTI before routing any NVTX copy (an NVTX call reaching CUPTI with no subscriber crashed the target), under the same lock `STOP` takes to unsubscribe and every callback configuration call takes (CUPTI needs one subscriber's configuration serialized), and keeps the subscriber and routing for the process lifetime: torch.profiler and Nsight cannot attach to the target afterwards.
- Between captures only `nvtxDomainCreateA` and `nvtxDomainRegisterStringA` stay enabled, so the Agent can name later ranges. `ARM` enables the range callbacks (`StartA`/`StartEx`/`End`, `PushA`/`PushEx`/`Pop`, and the `Domain` forms of each) with name matching before timestamping or table insertion; `STOP` disables them without unsubscribing.
- A registered string (`NVTX_MESSAGE_TYPE_REGISTERED`, used by the Python `nvtx` package and NVTX3 `registered_string`) is resolved through the strings the Agent saw registered. One registered before the Agent routed its copy has no name: such ranges and wide-string ranges are counted, not recorded, and the CLI warns `NVTX_RANGES_UNNAMED`.
- Domains are kept once per name (up to 255 names of at most 127 bytes). CUPTI returns a new handle on every `nvtxDomainCreateA` call, even for the same name, so the Agent maps up to 4096 handles to them; each handle keeps its own push stack. A range in a domain created before the Agent routed its copy reports the default domain. A range whose domain handle the Agent did not record is counted, not recorded, and the CLI warns `NVTX_DOMAIN_UNKNOWN`. On CUDA 12 every `nvtxDomainRegisterStringA` call also returns a new handle; the string table holds 4096.
- Registration runs on the application's thread. It waits only briefly for the Agent's name lock; a registration dropped under contention leaves later ranges with that handle counted as unnamed or in an unrecorded domain.
- Only names, range IDs, kind, domain, and thread IDs are copied (no payload, color, category, or environment variables).
- CUPTI tracks push levels only while callbacks are enabled, so the pop of a range pushed before `ARM` reports no level and is ignored. Levels above 65535 are not recorded. Marks (`nvtxMark*`) are not recorded.

### CUDA Graph tracing

`cuda:graph_start` / `cuda:graph_end` measure each CUDA Graph launch as a whole: one record per replay instead of one per node. Start the target with the Agent and graph tracing on, before it instantiates any graph (Agent `.so` lives under `<env>/libexec/xprobe/cuda12|cuda13/` for pip or `~/.local/lib/xprobe/cuda12|cuda13/` for the archive; `NVTX_INJECTION64_PATH` can be set alongside it):

```bash
XPROBE_CUPTI_GRAPH_TRACE=1 CUDA_INJECTION64_PATH=/path/to/libxprobe-cupti.so python serve.py
```

CUPTI traces only graphs instantiated while `CUPTI_ACTIVITY_KIND_GRAPH_TRACE` is on, and on CUDA 12 turning it on while an untraced graph exists crashes that graph's next launch. So the Agent:

- installs a callback on `cuGraphInstantiate*` at startup and turns graph tracing on for the length of each instantiate call, so every graph is traced, including ones a framework captures later (a new shape under `torch.compile`, for example);
- turns graph tracing on only while a graph capture runs, and off at `STOP`. While it is on, CUPTI reports no kernel records for graph launches, so `cuda:graph_*` and `cuda:kernel_*` endpoints cannot share a capture; kernel captures on the same target still see every node;
- keeps its CUPTI subscriber for the process lifetime, as with NVTX, so torch.profiler and Nsight cannot attach to this target;
- refuses a graph capture with stop reason `8` (`XPROBE_CUPTI_STOP_GRAPH_TRACE_UNAVAILABLE`) when the target did not start this way. An Agent injected later cannot trace graphs the target already instantiated.

A forced flush with graph tracing on corrupted the target's heap: on CUDA 12.9 after about 12 million launches, and on CUDA 13.3 within minutes while another process shared the GPU. The Agent forces a flush only at `STOP`, after tracing is off. Under a replay loop the 32 KiB activity buffers fill quickly, so a snapshot's normal flush returns them. On CUDA 12 a normal flush stops returning graph records after a few buffers, so a snapshot fails the capture with stop reason `9` (`XPROBE_CUPTI_STOP_GRAPH_SNAPSHOT_UNSUPPORTED`): measure graph endpoints there with `--duration-ms` alone, without `--samples` or triggers. A graph still running at `STOP` is kept as a start without an end.

Each graph record carries the launch's correlation ID, so `cuda:runtime_api:cudaGraphLaunch:entry` → `cuda:graph_start` or `cuda:graph_end` pairs exactly, and `attributes.graph_id`.

Cost on an RTX 3060 Laptop GPU, replaying an empty-kernel graph:

| | Off | Graph tracing | Kernel tracing |
| --- | --- | --- | --- |
| Host time per 24-node replay, CUDA 12.9 | 33 µs | 37 µs | 54 µs |
| GPU span per 24-node replay (CUDA events), CUDA 12.9 | 28 µs | 35 µs | 46 µs |
| GPU span per 24-node replay (CUDA events), CUDA 13.3 | 32 µs | 38 µs | 50 µs |

Kernel tracing costs more because CUPTI timestamps every node, on the host inside `cudaGraphLaunch` and on the GPU. Any CUPTI client pays this; Nsight Systems traces whole graphs by default and [notes](https://docs.nvidia.com/nsight-systems/UserGuide/index.html) that its `node` mode "may cause significant runtime overhead". With CUPTI alone (no xprobe) on the same GPU and CUDA 12.9, a 2,000-node graph of empty kernels went from 0.16 to 1.00 ms per launch call and from 1.28 to 2.67 ms per replay; whole-graph tracing took 0.17 and 1.30 ms.

A graph instantiated with tracing on costs about the same per replay whether tracing is on or off (3–4 µs more per replay on CUDA 12.9, none measurable on 13.3).

### Aggregate mode

An aggregate `ARM` allocates a fixed `--max-groups` hash table instead of per-event records:
- Kernels group by `(name, device_id)`; memcpy by `(direction, src_memory, dst_memory, device_id)`; memset by `device_id`. Exact copy records carry the same source and destination memory kinds (`XPROBE_CUPTI_FEATURE_MEMORY_KINDS`), which the CLI writes as `attributes.src_memory` and `attributes.dst_memory`.
- Activity callbacks update count, min/max/total duration, and bytes in place.
- The CLI reads the table once at `STOP`; table saturation fails explicitly instead of silently sampling.

### Capture window edges

- Exact and ring captures exclude activity that ended before `ARM` and keep activity still running at `ARM` with its earlier start so overlapping work isn't hidden; aggregate mode excludes any activity that started before `ARM`.
- Every non-aggregate activity still running at `STOP` (`end_ns == 0` during forced flush) is written unconditionally without a timestamp and flagged `XPROBE_CUPTI_RECORD_START_UNKNOWN` (skipping the clock check) so the stream stays busy through capture end rather than looking idle. The CLI assigns the stream's last activity end, else the earliest known activity in the same clock domain across any stream, else capture start (host-monotonic records only; raw `cupti` records with no other known activity are dropped), and marks `attributes.start_unknown`; these records never become duration, gap, or latency endpoints.
- Records CUPTI could not time (zero start or end) count as dropped, from the capture's first record.

## Control and capture ABI

Defined in `cupti/include/xprobe/cupti_agent.h`:

### Control protocol v6 (`xprobe_cupti_control_request`, 1192 bytes)
- Native-endian request carrying magic (`XPCTRL\0`), version (`6`), command (`ARM`/`SNAPSHOT`/`STOP`/`CLOSE`), `record_capacity`, `record_offset`, `capture_mode` (`EXACT=0`, `AGGREGATE=1`, `RING=2`), `filter_count`, and up to 8 fixed `xprobe_cupti_filter` entries.
- Exact `ARM` requires offset 0; subsequent snapshots return records at/after `record_offset` followed by EOF. Aggregate mode uses offset 0 on every command.

### Ring mode (`--trigger-*`)
- Keeps the newest `record_capacity` exact records in a ring without stopping at the limit.
- Each slot carries its logical index and exclusive CAS ownership bits (`XPROBE_RING_WRITING` / `XPROBE_RING_READING`). Snapshots advance past overwritten/dropped slots before the first copied record, and stop to return earlier intact records if a gap appears mid-copy (leaving the gap for the next snapshot).
- The response header's `record_offset` is the first returned record; a value above the requested offset counts overwritten records. Sets `XPROBE_CUPTI_FEATURE_RING_RECORDS`.

### Capture ABI v4 (`xprobe_cupti_output_header`, 88 bytes)
- Followed by an optional device table (`XPROBE_CUPTI_FEATURE_DEVICE_TABLE`): count, entry size, and 96-byte `xprobe_cupti_device_entry` records mapping each CUDA ordinal to its GPU or MIG UUID, plus the `cuDeviceGetAttribute` limits theoretical occupancy needs (compute capability, SM count, threads, blocks, registers, and shared memory per SM) when `XPROBE_CUPTI_DEVICE_LIMITS` is set.
  - The CLI also reads 48-byte entries from older Agents (without limits); an older CLI rejects captures with new feature flags (`UnsupportedFeatureFlags`), so upgrade the CLI and Agent together.
  - The Agent reads UUIDs outside CUDA init and Agent locks without recording its own driver calls. If a `cuDeviceGetAttribute` call fails, that device omits limits and logs the attribute and CUDA status to the target's stderr once.
- Followed by an NVTX table when NVTX is routed (`XPROBE_CUPTI_FEATURE_NVTX_TABLE`): a 24-byte header with the domain count, entry size, and counts of unnamed and unknown-domain ranges, then 136-byte `xprobe_cupti_nvtx_domain_entry` records (domain ID, `name_complete`, name). `XPROBE_CUPTI_FEATURE_NVTX_ATTACHED` marks an online attach.
- Followed by a 16-byte clock table (`XPROBE_CUPTI_FEATURE_CLOCK_TABLE`): activity left out before `ARM` and after `STOP`.
- Followed by 200-byte exact records (`xprobe_cupti_record`) or aggregate records (`xprobe_cupti_aggregate_record`).
- Header tracks capture state, stop reason, capacity, observed/retained counts, Agent and CUPTI drops, unknown records, record sizes, feature flags, and payload offset (so the CLI rejects gaps, replays, or counter rollback).
- Capacity comes directly from `--max-events` / `--max-groups` (no `2^16` cap). Reaching the limit freezes capture and fails explicitly.
- If `STOP` fails to disable every callback/activity kind, it reports stop reason `5` (`XPROBE_CUPTI_STOP_CLEANUP_ERROR`) and keeps the socket open so the CLI returns `CLEANUP_FAILED` and retries `CLOSE`.
- Stop reasons `6` (another session owns the capture) and `7` (another CUPTI client holds the subscriber) are described in [One session at a time](#one-session-at-a-time); `8` and `9` in [CUDA Graph tracing](#cuda-graph-tracing); `10` to `12` in [NVTX ranges](#nvtx-ranges).

### Record semantics & clock normalization
- **Kernel resources** (`XPROBE_CUPTI_FEATURE_KERNEL_RESOURCES`): kernel start and end records pack registers per thread, static and dynamic shared memory per block, local memory per thread, and executed shared memory carveout into `callback_domain`, `callback_id`, and `runtime_correlation_id` (layout in `cupti_agent.h`), keeping record size and ABI version unchanged.
  - The CLI decodes them into `cuda.kernel_resources`. Values outside the packed widths omit resources; a carveout above 64 MiB or not in whole KiB is omitted.
  - CUPTI reports the allocated register count, and CUPTI 12.9 and 13.3 reported `localMemoryPerThread` as 0 for a kernel with 1 KiB of local memory per thread, so 0 does not rule out local memory.
- **Peer-to-peer copies**: collected via CUPTI `MEMCPY2` records (`XPROBE_CUPTI_FEATURE_PEER_MEMCPY`); they carry `stream_id` and no runtime correlation ID.
- **NVTX records**: carry 64-bit range ID, thread/process kind, `start_tid`, `name_complete`, and the domain ID in `block_z` (0 for the default domain). Thread ranges key on `(tid, domain handle, push_level)`, since each domain handle keeps its own push stack; process ranges key on `range_id` and may end on another thread.
- **Clock drift**: CUPTI's GPU timestamps can drift from `CLOCK_MONOTONIC` between its own calibrations; on an RTX 3060 Laptop GPU under WSL2 a GPU start fell up to 2.3 ms before its launch call after 2.7 s of capture. An `exact` pair whose GPU end precedes its host start is reported as `CLOCK_INVERTED_PAIRS` instead of a latency; GPU-only durations are unaffected.
- **Clock alignment**: activity timestamps normalize to `CLOCK_MONOTONIC`. On CUDA 13 the Agent registers a CUPTI timestamp callback at `ARM`, and at `STOP` gives CUPTI back the clock it used before if that was `CLOCK_REALTIME` or `CLOCK_MONOTONIC_RAW`; another profiler's own callback cannot be read back, so that profiler has to register it again. CUDA 12 stamps activity with the wall clock: the Agent measures its offset at `ARM` from the narrowest of 32 reads, and again at each snapshot and at `STOP`. If the offset moved by more than 0.1 ms, because the wall clock was set, the capture's activity counts as unaligned. The Agent sets `XPROBE_CUPTI_FEATURE_HOST_MONOTONIC_TIMESTAMPS` only after verifying an activity ended between `ARM` and the check, or a kernel started no earlier than its launch call. If alignment cannot be proven, GPU-only durations remain usable in raw `cupti` time (with a `CUPTI_CLOCK_UNALIGNED` warning) and cross CPU/GPU subtraction returns `CLOCK_ALIGNMENT_FAILED`. Because CUPTI provides no numeric error bound, normalized results emit `CLOCK_ERROR_UNAVAILABLE`.

## Hot-path rules

- `ARM` enables only the activity kinds and Runtime/Driver callback IDs needed by the validated endpoints.
- Callbacks and activity decoders check filters before reading time or writing records, and stop immediately once capacity is reached.
- Hot paths never allocate, perform file/socket I/O, symbolize names, or take blocking locks. Flushing and socket I/O run on the control thread.
- CUPTI Range Profiling metrics and replay passes are out of scope for this timeline collector.

## Upstream CUPTI behavior

Several runtime safeguards in the Agent isolate upstream NVIDIA CUPTI behavior across CUDA 12, 13.0.0, and 13.0.1+:

| Upstream CUPTI behavior | Affected versions | How xprobe handles it |
| --- | --- | --- |
| The first `cuptiSubscribe` in a process marks CUPTI subscribed before allocating its callback tables; a CUDA call on another thread in between dereferences a null pointer and crashes the process. Reproduces with CUPTI alone | CUDA 12.1, 12.2, 12.3 (not 12.0, or 12.4 and later) | None inside the Agent: the window is in `libcupti`. `validate` and `measure` warn `CUPTI_SUBSCRIBE_MAY_CRASH` before attaching. With three threads calling CUDA nonstop and no xprobe, about 2% of processes crashed on 12.1 (11 of 480) |
| `cuptiActivityDisable(CONCURRENT_KERNEL)` deadlocks if another thread is inside `cuGraphLaunch` | CUDA 12.x, 13.0.0 (`CUPTI < 13.0.1`) | Agent counts in-flight `cuGraphLaunch`, briefly holds new graph launches at API entry during `STOP` until clear, then disables kernel activity (warns `CUPTI_KERNEL_ACTIVITY_LEFT_ON` after 1 s). Direct disable on 13.0.1+. |
| `GRAPH_TRACE` only traces graphs instantiated while active; enabling it with an untraced graph crashes its next launch on CUDA 12 | All (crash on CUDA 12.x) | Startup `cuGraphInstantiate*` hook enables `GRAPH_TRACE` per instantiate call; late-injected Agents refuse `cuda:graph_*` with stop reason `8`. |
| Forced flush while `GRAPH_TRACE` is active corrupts heap; normal flush stops returning graph buffers on CUDA 12 | Forced flush: 12.9 & 13.3; normal flush: CUDA 12.x | 128 KiB buffers + normal flush during capture, forced flush only at `STOP` after disabling. CUDA 12 rejects mid-capture snapshots (stop reason `9`); use `--duration-ms`. |
| At the start of a kernel burst, a normal (not forced) flush can hand over a buffer whose record `cuptiActivityGetNextRecord` reports as `CUPTI_ERROR_INVALID_KIND`, and some kernel records arrive with zero start and end | Observed on CUDA 13.3 under WSL2 (about 1 in 8 bursts of 200,000 kernels, 26 of 200); the rate on native Linux is not known | The rest of that buffer is unreadable and counts as one dropped record; untimed records count as dropped from the capture's first record. Such a capture fails with `EVENTS_DROPPED`; it no longer fails outright or loses a record silently. At `STOP` the Agent's control thread prints how many buffers were affected to the target's stderr. A delayed normal buffer that arrives during `STOP`'s forced flush cannot be told apart from forced-flush output and is not counted |
| Periodic GPU-to-host timestamp normalization can drift from `CLOCK_MONOTONIC` (notably under WSL2/virtualization) | All | Exact cross-clock pairs where GPU start precedes host API entry are flagged as `CLOCK_INVERTED_PAIRS` (or `CLOCK_ALIGNMENT_FAILED` if none remain); GPU-only spans are unaffected. |

## Verification

- `just test-cupti-capture-stop` / `just test-cupti-capture-stop-cuda12`: the Agent against a stand-in CUPTI, without a GPU: `STOP` during a held-up callback, CUDA 12 clock calibration and a moved wall clock, and the clock given back on CUDA 13.
- `just test-cupti-live` / `just test-cupti-live-cuda12`: ABI and activity collection on CUDA 13 and 12.
- `just test-cupti-graph-stress-live` / `just test-cupti-graph-stress-live-cuda12`: repeated kernel captures against a tight CUDA Graph replay loop.
- `just test-cupti-graph-trace-live` / `just test-cupti-graph-trace-live-cuda12`: whole-graph tracing across re-instantiation APIs, 50 repeated captures, and CUDA 12 stop-only enforcement.
- `just test-injection-live` / `just test-injection-live-cuda12`: first-load injection, reactivation, and a second session refused while the first captures.
- `just test-multisource-live` / `just test-multisource-live-cuda12`: host + GPU orchestration and repeated `ARM`/`STOP`.
- `just benchmark-gpu` & `just benchmark-aggregate`: callback overhead, timestamp precision, and aggregate vs raw resource use.
