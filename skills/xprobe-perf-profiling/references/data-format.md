# Output formats, artifacts, and scripting recipes

Every `xprobe` command prints one JSON document to stdout when stdout is not a terminal (`schema_version` `"3.0"` or `"2.0"`). Full JSON Schemas live under `schemas/`. Use this page to parse results and write one-off Python/`jq` scripts on the first try.

## Stdout & artifact paths by mode

| Mode | Artifact file path in stdout JSON | Main inline data in stdout JSON |
| --- | --- | --- |
| Single-edge `measure` | `evidence.artifact.path` (Event JSONL) | `measurement.{latency_ns, samples}`, `quality`, `evidence.exemplars`, `evidence.pairs` (with `--evidence full`) |
| Graph `measure --spec` | `artifact.path` (also on each `edges[].evidence.artifact.path`) | `edges[].{name, measurement, quality, evidence}` |
| `--python-sample` | `artifact.path` (Python sample JSONL) | `inventory.{gil_hotspots, gil_released_proportion, gil_stack_groups, thread_stack_groups, native_waits}`, `quality`, `collection` |
| `--trigger-*` | `windows[].artifact.path` (one Event JSONL per window) | `trigger`, `observed`, `windows[].{fired, start_ns, end_ns, truncated, longest}`, `collection` |
| `--aggregate` | none (inline only) | `inventory.groups[]`, `quality`, `collection.{completeness, cuda_devices, dropped_activities, table_utilization}` |
| `--cpu-sample` | `artifact.path` (CPU sample JSONL) | `inventory.{hotspots, stack_groups}`, `symbolization.python_status`, `collection` |
| `--syscall-aggregate` | none (inline only) | `inventory.groups[]`, `collection` |
| `--triage` | per-source path string at `sources[].artifact` (or null) | `window_ms`, `elapsed_ms`, `sources[]`, `not_covered`, `threads`, `cgroup`, `cpu_hotspots`, `python_hotspots`, `gil_released_proportion`, `syscalls`, `gpu_activity`, `gpu_devices`, `cuda_devices`, `findings` |

Errors exit non-zero and print JSON (`ok: false`, `error.{code, message, details, hints}`), preserving any written artifact path in `details`.

## Event JSONL (`*.jsonl`)

One JSON object per line (`schema_version: "2.0"`). Concrete shapes for the main event kinds:

```json
{"schema_version":"2.0","session_id":"s1","event_id":"e1","sequence":1,"source":"cupti_activity","event_type":"gpu_kernel_start","pid":4242,"tid":0,"timestamp_raw":1000,"timestamp_ns":1000,"clock_domain":"cupti_normalized_to_host_monotonic","cuda":{"device_id":0,"context_id":1,"stream_id":7,"correlation_id":99,"kernel_name":"flash_fwd","grid":{"x":64,"y":1,"z":1},"block":{"x":128,"y":1,"z":1},"kernel_resources":{"registers_per_thread":96,"static_shared_memory_bytes":0,"dynamic_shared_memory_bytes":49152,"local_memory_per_thread_bytes":0,"shared_memory_executed_bytes":102400}},"host":null,"nvtx":null,"attributes":{}}
{"schema_version":"2.0","session_id":"s1","event_id":"e2","sequence":2,"source":"cupti_callback","event_type":"cuda_api_exit","pid":4242,"tid":4242,"timestamp_raw":950,"timestamp_ns":950,"clock_domain":"host_monotonic","cuda":{"correlation_id":99,"callback_domain":2,"callback_id":211},"host":null,"nvtx":null,"attributes":{"cuda_api_name":"cudaLaunchKernel","cuda_api_domain":"runtime_api"}}
{"schema_version":"2.0","session_id":"s1","event_id":"e3","sequence":3,"source":"ebpf","event_type":"syscall_exit","pid":4242,"tid":4242,"timestamp_raw":900,"timestamp_ns":900,"clock_domain":"host_monotonic","cuda":null,"host":{"probe_kind":"syscall","symbol":"futex","return_value":0,"arguments":[]},"nvtx":null,"attributes":{}}
```

Key details that trip up scripts:

- **`event_type` values**: `gpu_kernel_start|end`, `gpu_memcpy_start|end`, `gpu_memset_start|end`, `gpu_graph_start|end`, `cuda_api_entry|exit`, `nvtx_range_start|end`, `host_function_entry|exit`, `kernel_function_entry|exit`, `syscall_entry|exit`, `tracepoint`, `python_gc_start|end`, `marker`.
- **Where names live**: `cuda.kernel_name`, `cuda.memcpy_kind` (`HtoD|DtoH|DtoD|HtoH|PtoP|unknown`), `cuda.bytes`, **`attributes.cuda_api_name`** and **`attributes.cuda_api_domain`** (not inside `cuda`!), `nvtx.name` (plus `nvtx.range_kind`, `nvtx.range_id`, `nvtx.start_tid`, and `nvtx.domain` outside the default domain), `host.symbol_demangled` / `host.symbol` / `host.binary_path` / `host.return_value`.
- **Kernel names**: `cuda.kernel_name` is the mangled symbol, cut to 127 bytes; a cut name has `attributes.name_complete: false` and usually cannot be demangled. `name~` selectors also match the cut name, so anchor them on the start of the symbol (`name~^_ZN2at6native`), not its end.
- **CUDA Graph launches**: `gpu_graph_start|end` events (graph tracing only) carry `attributes.graph_id` and the launch's `cuda.correlation_id`, with no kernel name.
- **Kernel resources**: kernel start and end events have `cuda.kernel_resources` (`registers_per_thread`, `static_shared_memory_bytes`, `dynamic_shared_memory_bytes`, `local_memory_per_thread_bytes`, and `shared_memory_executed_bytes` when CUPTI reports the carveout) from CUPTI's kernel record, at no extra capture cost. `registers_per_thread` is the allocated count, which can exceed what `cudaFuncGetAttributes` reports (16 for a 14-register kernel). `local_memory_per_thread_bytes` above 0 means the kernel uses local memory (spilled registers or local arrays), but CUPTI 12.9 and 13.3 reported 0 for a kernel with 1 KiB of local memory per thread, so 0 does not rule out spills; check `-Xptxas -v` or `cuobjdump --dump-resource-usage` for that. Captures from older Agents have no `kernel_resources`.
- **Memcpy memory type**: each copy event has `attributes.src_memory` and `attributes.dst_memory` (`pageable`, `pinned`, `device`, `managed`, ...) next to `cuda.memcpy_kind` and `cuda.bytes`. `--aggregate` groups copies by the same fields.
- **GPU activity is two lines**: a `*_start` and `*_end` paired by `(kind, pid, cuda.device_id, cuda.context_id, cuda.stream_id, cuda.correlation_id, name)`. Records with `attributes.get("start_unknown")` were still running at STOP: they mark the stream busy through capture end and never give a duration, gap, or latency.
- **Clocks**: `host_monotonic` and `cupti_normalized_to_host_monotonic` both use `CLOCK_MONOTONIC` and compare directly with each other, with `--python-sample` timestamps, and across processes on the same host. Because CUPTI reports no numeric interpolation error bound, cross-process GPU-to-host comparisons can still have small millisecond-scale offsets. Raw `cupti` timestamps only compare within the same capture. Within identical timestamps, order by `sequence`.

## Capture manifest (`<artifact>.manifest.json`)

Written beside every Event JSONL (`schema_version: "1.0"`). Keep it beside the trace so `measure --input` and `analyze_trace.py` can verify completeness and map devices/clocks:

```json
{
  "schema_version": "1.0",
  "target": {"pid": 4242, "process_start_time": 987654},
  "window": {"start_ns": 1000000, "end_ns": 3000000},
  "selectors": ["cuda:kernel_end", "cuda:kernel_start"],
  "all_gpu_activity": true,
  "peer_copies": true,
  "dropped_records": 0,
  "unknown_records": 0,
  "record_limit_reached": null,
  "capture_failed": false,
  "cuda_devices": [{"device_id": 0, "uuid": "GPU-xxxx", "limits": {"compute_capability_major": 8, "compute_capability_minor": 6, "multiprocessor_count": 30, "warp_size": 32, "max_threads_per_multiprocessor": 1536, "max_blocks_per_multiprocessor": 16, "max_registers_per_multiprocessor": 65536, "max_registers_per_block": 65536, "max_shared_memory_per_multiprocessor": 102400, "max_shared_memory_per_block_optin": 101376, "reserved_shared_memory_per_block": 1024}}],
  "wall_clock": {
    "start": {"monotonic_ns": 1000000, "realtime_ns": 1730000000000000000, "uncertainty_ns": 500},
    "end":   {"monotonic_ns": 3000000, "realtime_ns": 1730000000002000000, "uncertainty_ns": 500}
  },
  "artifact": {"format": "jsonl", "events": 5000, "bytes": 1234567, "sha256": "..."}
}
```

- `all_gpu_activity: true` is required for trustworthy GPU idle time (otherwise filtered-out kernels look like idle).
- `cuda_devices` maps process-local `device_id` (affected by `CUDA_VISIBLE_DEVICES`) to physical `uuid` (or MIG `uuid` + `gpu_uuid`). Always group cross-process GPUs by UUID. `limits` holds the driver's `cuDeviceGetAttribute` values (for a MIG instance, the instance's), so they hold for any card model, including ones with unfamiliar names.

## CPU sample JSONL (`--cpu-sample`)

At `result["artifact"]["path"]`. Each frame line comes before the first stack that uses it, each stack line before its first sample; samples are in time order:

```json
{"address":4198400,"module_path":"/srv/app","build_id":"ab12","file_offset":4096,"symbol":"hot_loop","symbol_offset":16,"language":"native","source_path":null,"line":null}
{"stack":0,"addresses":[4198400]}
{"timestamp_ns":1001234,"pid":4242,"tid":4250,"cpu_ns":1001001,"stack":0}
```

- `timestamp_ns` is `CLOCK_MONOTONIC`; `cpu_ns` is the on-CPU time the sample stands for (its perf period).
- `addresses[0]` is the innermost frame. Read frame lines into `frames = {r["address"]: r}` and stack lines into `stacks = {r["stack"]: [frames[a] for a in r["addresses"]]}`, then join samples by `stack`.

## Python sample JSONL (`--python-sample`)

One line per sample at `result["artifact"]["path"]`:

```json
{"timestamp_ns":1001234,"pid":4242,"tid":4242,"gil":true,"truncated":false,"frames":[{"function":"step","file":"train.py","first_line":40},{"function":"main","file":"train.py","first_line":10}],"native":null}
{"timestamp_ns":1005000,"pid":4242,"tid":4248,"gil":false,"truncated":false,"frames":[{"function":"recv","file":"comm.py","first_line":12}],"native":{"syscall":"futex","module":"libc.so.6","symbol":"__futex_abstimed_wait_common"}}
```

- `timestamp_ns` is `CLOCK_MONOTONIC` (joins directly with Event JSONL).
- `frames[0]` is the **innermost** frame; `first_line` is where the function starts, not the executing line.
- `gil: true` = GIL-holder ticks (default 999 Hz); `gil: false` = all-thread sweep samples (up to 100 Hz, slower for many threads), with `native` populated when a swept thread was blocked in a syscall/native call.
- **Time**: `gil_stack_groups[]` gives `estimated_ns` and `gil_hotspots[]` gives `inclusive_estimated_ns` / `exclusive_estimated_ns` as GIL-holder wall time, `inventory.gil_released_estimated_ns` the time no thread held the GIL; `thread_stack_groups[]` and `native_waits[]` give `estimated_ns` as thread time summed over threads. Every sample is kept, so the whole window is covered.
- `collection` reports `gil_hz_requested`, `gil_hz_achieved`, `threads_hz_requested`, `threads_hz_achieved`, `sweep_reads_per_second` (set when sweeps adapt to the thread count), `elapsed_ns`, `threads`, `inconsistent_reads`, `tid_source`, and `wall_clock`.

## Inventory, measurement, triage, and quality fields

- **Exact / Graph**: `measurement.latency_ns.{min, mean, p50, p90, p95, p99, max}`, `measurement.samples.{matched, unmatched_start, unmatched_end, ambiguous, dropped}`, `quality.{verdict, issues}` (`good` or `caution`), `correlation.{method, confidence}`, `clock.{alignment, estimated_error_ns}`, `collection.{coverage, cupti, cuda_devices, wall_clock}`. `timed_out` stats are partial.
- **GPU `--aggregate`**: an aggregate that returns counted every activity, so `quality.verdict` is `good`; `NAME_TRUNCATED` (info) means kernels sharing a name cut at 127 bytes share a group. `collection.{completeness, dropped_activities, table_utilization, cuda_devices}` give the counts. `inventory.groups[]` entries have `activity` (`kernel|memcpy|memset`), `name`, `name_complete`, `memcpy_kind`, `src_memory`, `dst_memory` (`pageable` = staged sync copy), `device_id`, `count`, `total_bytes`, `duration_ns.{min, mean, max, total}`, `start_selector_hint`, `end_selector_hint`.
- **CPU `--cpu-sample`**: `inventory.hotspots[]` (`frame.{symbol, module_path, language, file_offset, build_id}`, `exclusive_proportion`, `inclusive_proportion`, `entry_selector_hint`, `return_selector_hint`), `inventory.stack_groups[]`, `symbolization.python_status` (`inactive`/`unsupported` means native frames only — use `--python-sample` for CPython 3.9–3.15), `collection.{completeness, lost_samples, truncated_stacks, threads_attached, threads_observed, groups, cpu_time_ns, elapsed_ns}`. Stack groups give `estimated_ns` and hotspots give `inclusive_estimated_ns` / `exclusive_estimated_ns` as on-CPU time.
- **Syscall `--syscall-aggregate`**: `inventory.groups[]` (`syscall_name`, `syscall_number`, `count`, `errors`, `duration_ns.{min, mean, max, total}`, `entry_selector_hint`, `exit_selector_hint`). Blocked time includes idle waiting.
- **Trigger `--trigger-*`**: `trigger.{kind, threshold_ns}`, `observed.{spans, over_threshold, longest}`, `windows[]` (`fired`, `start_ns`, `end_ns`, `truncated`, `longest`, `artifact`), `collection.{overwritten_records, dropped_records, lost_windows, revoked_windows}`. On timeout with no windows, fails with `TRIGGER_NOT_OBSERVED` and `details.longest_ns`.
- **Triage `--triage`**: `window_ms` is the `--duration-ms` window thread and cgroup counters span (each other source runs one of the same length after its own setup), `elapsed_ms` the whole command, `threads` (`window_ns`, `top_threads[]`), `cgroup`, `cpu_hotspots[]`, `python_hotspots[]`, `gil_released_proportion`, `syscalls[]`, `gpu_activity[]`, `gpu_devices[]`, `cuda_devices[]`, `sources[]` (with per-source `status` and `artifact`), `not_covered[]`, and `findings[]` (static heuristic hints — verify against raw inventories).

### Reading quality and collection diagnostics

- **`inconsistent_reads`** (`--python-sample`): stack reads discarded because the GIL holder or innermost frame changed mid-read. A frame that lives for a few microseconds changes during a read more often than a long-running one, so discarded GIL ticks under-count short-lived frames. GIL proportions are of `gil_ticks`, so the unattributed share is `1 - gil_released_proportion - sum(gil_stack_groups[].proportion)`; when the GIL is mostly released, compare it with `1 - gil_released_proportion`, the share a thread held the GIL. Above 5% of reads, `quality.issues` lists `PYTHON_READS_INCONSISTENT` as `info` with both shares; when more than half of the held ticks (at least 100) have no stack, it is `caution` and so is `quality.verdict`. Lock-free reads keep target perturbation near zero (well suited to stalls, GIL waits, and GPU bubbles) at the cost of under-counting sub-microsecond frames, whereas a stop-the-world sampler captures short frames without torn reads at the cost of pausing host threads and compressing apparent GPU wait time.
- **`AMBIGUOUS_PAIRS` / `UNMATCHED_EVENTS`**: under `stream-order`, overlapping activities on a stream or capture-edge boundaries commonly trigger these (`UNMATCHED_EVENTS` is `info` when unmatched `<= matched`, `caution` when `> matched`). Check `measurement.samples` counts to see if they are tiny edge artifacts or a real selector mismatch.
- **`CLOCK_INVERTED_PAIRS`** (warning and `caution` quality issue): `exact` pairs that share a correlation ID but whose GPU end precedes the host start, with `details.{inverted_pairs, max_inversion_ns}`. CUPTI's GPU timestamps drifted from `CLOCK_MONOTONIC` (observed up to about 1 ms per second); those pairs count as unmatched, and every cross-clock latency in the result carries at least `max_inversion_ns` of error. If every pair is inverted, `measure` fails with `CLOCK_ALIGNMENT_FAILED`. GPU-only spans (kernel or graph start → end) are unaffected.
- **`KERNEL_SELECTOR_MAY_NOT_MATCH`**: a kernel `name~` regex looks written from a demangled name or anchored at the end, which usually misses mangled names cut at 127 bytes; see "Kernel names" in [selectors.md](selectors.md). A kernel selector that matched nothing fails `NO_MATCHED_SAMPLES`, and its error details list selectors for the kernels the capture held (kernel_selector_hints).
- **`CUPTI_RECORDS_BEFORE_ARM`**: CUPTI's clock placed some activity before the capture, so it was left out; if nothing else is left, `measure` fails with `CLOCK_ALIGNMENT_FAILED`.
- **`CUPTI_SUBSCRIBE_MAY_CRASH`** (from xprobe validate, and on stderr before a live capture attaches): the target uses CUPTI 12.1 to 12.3 (12.1 ships with PyTorch cu121 builds). A bug inside NVIDIA's CUPTI library, not xprobe, can crash the process the first time any tool subscribes to CUPTI while other threads call CUDA. It is rare, and CUPTI 12.4 and later do not show it. Python, CPU, and syscall modes do not touch CUPTI, so they are unaffected; for a target that must not restart, measure a replica or tell the user about the risk first.
- **`CUPTI_CLOCK_UNALIGNED`**: GPU timestamps are on CUPTI's own clock, so they cannot be compared with host, CUDA API, or NVTX events (`CLOCK_ALIGNMENT_FAILED`). On CUDA 12 this happens when the wall clock is set during the capture; a GPU interval that spans the change is off by the same amount, so look for one outlier before trusting the maximum, or measure again.
- **`CUPTI_MEMORY_KIND_UNRECOGNIZED`**: CUPTI reported memory kinds this xprobe does not know (listed in the warning details), such as ones a newer CUPTI or platform adds; those copies are kept, with their source or destination memory reported as unknown.
- **`NVTX_ATTACHED_AFTER_START`**: the Agent attached to the target's NVTX libraries when capture started (no `NVTX_INJECTION64_PATH` at startup); ranges already open are not paired, pre-registered strings stay unnamed, and the Agent keeps its CUPTI subscriber for the process lifetime.
- **`NVTX_RANGES_UNNAMED`** (`details.unnamed_ranges`): NVTX ranges whose name could not be read (strings registered before attach, or wide strings); never matched by a `name~` selector.
- **`NVTX_DOMAIN_UNKNOWN`** (`details.unknown_domain_ranges`): NVTX ranges dropped because their domain was not recorded (over 255 domain names, a name over 127 bytes, or over 4096 domain handles).
- **`CUDA_GRAPH_NODES_TIMED`**: the capture recorded many kernels from single CUDA Graph launches (`details.{graph_launches, max_kernels_per_launch}`). CUPTI timed each node, which lengthens the launch call and the replay; kernel names and counts are unaffected, while launch time and gaps between nodes include that cost. See "CUDA Graph modes" in [selectors.md](selectors.md).
- **`CUPTI_KERNEL_ACTIVITY_LEFT_ON`** (warning on CUPTI < 13.0.1): a graph launch stayed inside the CUDA driver for 1 s during `STOP`, so kernel tracing remained on to avoid a CUPTI deadlock; run one short capture to turn it off before measuring unprofiled throughput.
- **`CLOCK_ERROR_UNAVAILABLE`**: informational (`info`, does not make `quality.verdict` `caution`). CUPTI reports no numeric interpolation error bound for `cupti_normalized_to_host_monotonic`.

## Bundled analyzer (`scripts/analyze_trace.py`)

Use it instead of rewriting interval-union or Event JSONL pairing logic by hand:

```bash
# Single trace: budgets, kernel launch geometry, short kernels, small/pageable copies, NVTX, stream gaps
scripts/analyze_trace.py trace.jsonl --sm-count 80 --comm-kernel 'nccl|custom_allreduce'

# Diff two separate captures (e.g. small vs large batch, eager vs compiled, before vs after an edit)
scripts/analyze_trace.py --diff base.jsonl candidate.jsonl --sm-count 80

# Vertical slice across the largest GPU idle gap (±2 ms) + concurrent Python and on-CPU stacks
scripts/analyze_trace.py trace.jsonl --slice-gap 1 --window-ms 2 --python-samples py.jsonl --cpu-samples cpu.jsonl

# Slice around slowest measured pair or explicit CLOCK_MONOTONIC timestamps
scripts/analyze_trace.py trace.jsonl --measurement res.json --slice-outlier 1
scripts/analyze_trace.py trace.jsonl --around 1000000:2000000 --python-samples py.jsonl

# Multi-rank / multi-process comparison on one host (budgets over shared window)
scripts/analyze_trace.py rank0.jsonl rank1.jsonl rank2.jsonl rank3.jsonl
```

Concrete single-trace output shape:

```json
{
  "analysis_version": "1.9",
  "capture": {"manifest": true, "all_gpu_activity": true, "window": {"start_ns": 1000, "end_ns": 3000}, "wall_clock_drift_ns": 0},
  "devices": [{"pid": 4242, "device_id": 0, "uuid": "GPU-...", "span": {"start_ns": 1000, "end_ns": 3000, "ns": 2000}, "busy_ns": 1500, "idle_ns": 500, "compute_ns": 1200, "communication_ns": 300, "communication_only_ns": 200, "transfer_ns": 100, "graph_ns": 0, "top_idle_gaps": [{"start_ns": 1400, "end_ns": 1900, "gap_ns": 500}], "top_compute_gaps": []}],
  "gpu": {"summed_activity_ns": 1600, "top_idle_gaps": [{"pid": 4242, "device_id": 0, "clock_domain": "cupti_normalized_to_host_monotonic", "start_ns": 1400, "end_ns": 1900, "gap_ns": 500, "after": "gemm", "before": "attn"}]},
  "kernels": {"duration": {"count": 10, "total_ns": 1200, "min_ns": 80, "p50_ns": 120, "p95_ns": 180, "max_ns": 200}, "busy_union_ns": 1200, "overlap_factor": 1.0, "short_kernels": {"threshold_ns": 10000, "count": 10, "total_ns": 1200, "count_share": 1.0, "time_share": 1.0}, "under_sm_grid": {"sm_count": 30, "sm_count_source": "manifest", "with_grid_count": 10, "count": 0, "total_ns": 0, "count_share": 0.0, "time_share": 0.0}, "theoretical_occupancy": {"estimated_count": 10, "estimated_time_share": 1.0, "time_share_by_limiter": {"registers": 1.0}, "unavailable": {}, "local_memory": {"count": 0, "total_ns": 0, "time_share": 0.0}}, "by_name": [{"name": "gemm", "selector_hint": {}, "launch_variants": [{"grid": {"x": 64, "y": 1, "z": 1}, "block": {"x": 128, "y": 1, "z": 1}, "grid_blocks": 64, "threads_per_block": 128, "resources": {"registers_per_thread": 255, "static_shared_memory_bytes": 0, "dynamic_shared_memory_bytes": 0, "local_memory_per_thread_bytes": 0}, "theoretical_occupancy": {"compute_capability": "8.6", "blocks_per_sm": 2, "warps_per_block": 4, "active_warps_per_sm": 8, "max_warps_per_sm": 48, "occupancy": 0.166667, "limited_by": ["registers"], "block_limits": {"warps": 12, "blocks": 16, "registers": 2, "shared_memory": 100}, "shared_memory_per_block_bytes": 1024, "shared_memory_per_sm_bytes": 102400, "shared_memory_per_sm_source": "device_maximum"}, "occupancy_unavailable": null, "duration": {}}]}]},
  "memcpy": {"duration": {}, "total_bytes": 0, "bandwidth_gbps": null, "small_copies": {"threshold_bytes": 1024, "count": 0, "total_bytes": 0, "total_ns": 0, "count_share": null, "time_share": null}, "by_kind": [], "by_memory": []},
  "graphs": {"duration": {"count": 0, "total_ns": 0}, "by_graph": []},
  "nvtx": {"paired_ranges": 0, "unmatched_starts": 0, "unmatched_ends": 0, "duration": {"count": 0, "total_ns": 0}, "by_name": []},
  "streams": [{"stream_id": 7, "gaps": {}, "top_gaps": [{"start_ns": 1400, "end_ns": 1900, "gap_ns": 500, "after": "gemm", "before": "attn", "other_streams_busy_ns": 0, "concurrent_other_streams": []}]}],
  "slice": {"start_ns": 1400, "end_ns": 1900, "events": [], "total_events": 12, "truncated": false, "python": {"samples": 40, "gil_samples": 30, "gil_stacks": [], "threads": {}, "native_waits": []}, "cpu": {"samples": 12, "cpu_ns": 12012012, "stacks": [{"frames": ["spin (app)"], "samples": 12, "cpu_ns": 12012012, "proportion": 1.0}], "threads": {"4250": 12012012}}},
  "warnings": []
}
```

- **Busy-GPU metrics**: `kernels.short_kernels` counts kernels under `--tiny-kernel-us` (default `10.0`), `kernels.under_sm_grid` counts kernels with `grid_blocks` below `--sm-count` (default: the manifest's SM count when every device shares one; `sm_count_source` says which), `memcpy.small_copies` counts copies up to `--small-memcpy-bytes` (default `1024`), `memcpy.by_memory` splits copies by `(kind, src_memory, dst_memory)` with `bandwidth_gbps`, and each entry in `streams[].top_gaps` reports `other_streams_busy_ns` and `concurrent_other_streams` (with `stream_id`, `name`, `grid_blocks`, `overlap_ns`) so you can distinguish whole-GPU idle from another stream saturating the device.
- **Theoretical occupancy**: each `launch_variants[]` entry includes `resources` and `theoretical_occupancy` (`blocks_per_sm`, `occupancy`, `limited_by` among `warps`, `blocks`, `registers`, `shared_memory`, and `block_limits`), matching the CUDA occupancy calculator from block size, `kernel_resources`, and manifest device `limits`.
  - Unused resources have a null block limit; `shared_memory_per_sm_source` notes whether the SM shared-memory cap came from CUPTI's executed carveout or the device maximum. Missing resources or limits are reported in `occupancy_unavailable`.
  - Thread block clusters and the CC 9.0+ named-barrier limit (unreported by CUPTI) are not modeled, so values on CC 9.0+ warp-specialized kernels are an upper bound. Many GEMM and attention kernels run near peak at low occupancy; low occupancy matters when paired with a long kernel and a tunable resource.
  - `kernels.theoretical_occupancy` sums kernel time by limiter (ties count under each limiter), and `local_memory` counts kernels with `local_memory_per_thread_bytes > 0` (CUPTI can report 0 for kernels that spill, so confirm with `-Xptxas -v` when relevant).
- **Two-trace diff (`--diff`)**: compares two separate captures without requiring overlapping clocks and returns `summary` deltas/ratios, `kernels.{added, removed, changed}`, `memcpy.by_memory`, and `nvtx.{added, removed, changed}` (top `--top-diff` entries per bucket, default `20`).
- **NVTX ranges**: `nvtx.by_name[]` pairs `nvtx_range_start`/`nvtx_range_end` in order and groups by `(domain, name, range_kind)`.
- `--slice-gap N` covers the **entire** N-th idle gap `[gap.start_ns - window_ms, gap.end_ns + window_ms]`; Event JSONL is capped by `--max-slice-events` (default 200), while `--python-samples` and `--cpu-samples` summarize every sample inside that full range (CPU stacks ranked by `cpu_ns`). To inspect one specific thread (`tid`) over a long gap, filter `py.jsonl` directly in Python.
- Whole CUDA Graph replays (`gpu_graph_start|end`) count as busy time: `devices[].graph_ns` is their union, kept out of `compute_ns` and `transfer_ns` because graph tracing reports no kernels inside them, and `graphs.by_graph[]` gives `graph_id`, `count`, `total_ns`, `p50_ns`, `p95_ns` per graph.
- Multi-trace mode (without `--diff`) adds `devices[].shares` (`busy`, `idle`, `compute`, `communication_only`) and `spread` (`compute_share`, `most_compute`, `most_communication_only`, `most_idle`).
- `--comm-kernel` defaults to `nccl` (unanchored, matching mangled names such as `_Z40ncclDevKernel_AllReduce...`); extend it for custom collectives (vLLM, TRT-LLM, FlashInfer, NVSHMEM/DeepEP).

## One-off script recipes & RSI loops

### 1. Pair GPU intervals & compute true device busy/idle

```python
import collections, json

def load_gpu_intervals(jsonl_path):
    starts, intervals = collections.defaultdict(collections.deque), []
    for line in open(jsonl_path):
        e = json.loads(line)
        t = e["event_type"]
        if not t.startswith("gpu_") or e.get("attributes", {}).get("start_unknown"):
            continue
        c = e["cuda"]
        kind = t.split("_")[1]  # kernel | memcpy | memset | graph
        name = c.get("kernel_name") or c.get("memcpy_kind") or kind
        key = (kind, e["pid"], c["device_id"], c["context_id"], c["stream_id"], c["correlation_id"], name)
        if t.endswith("_start"):
            starts[key].append(e)
        elif starts[key]:
            s = starts[key].popleft()
            intervals.append((s["timestamp_ns"], e["timestamp_ns"], kind, name, c["device_id"], c["stream_id"], s["clock_domain"]))
    return intervals

def merge_union(spans):  # [(start_ns, end_ns), ...] -> non-overlapping merged spans
    merged = []
    for s, e in sorted(spans):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged
```

### 2. Attribute copies to the API call and Python caller

`exact` pairs a CUDA API call with the copy it issued; the API record's `tid` and `timestamp_ns` then link it to the Python stack sampled on that thread just before the call:

```bash
xprobe measure --pid "$PID" --from cuda:runtime_api:cudaMemcpyAsync:entry --to cuda:memcpy_start \
  --match exact --duration-ms 2000 --events-out copy.jsonl
xprobe measure --pid "$PID" --python-sample --duration-ms 2000 --events-out py.jsonl   # concurrently
```

```python
import bisect, json
events = [json.loads(line) for line in open("copy.jsonl")]
calls = {e["cuda"]["correlation_id"]: e for e in events if e["event_type"] == "cuda_api_entry"}
samples = {}
for r in map(json.loads, open("py.jsonl")):
    samples.setdefault(r["tid"], []).append((r["timestamp_ns"], r))
for times in samples.values():
    times.sort(key=lambda item: item[0])
for copy in (e for e in events if e["event_type"] == "gpu_memcpy_start"):
    call = calls.get(copy["cuda"]["correlation_id"])
    if call is None:
        continue
    thread = samples.get(call["tid"], [])
    at = bisect.bisect_right([t for t, _ in thread], call["timestamp_ns"]) - 1
    python = thread[at][1] if at >= 0 else None   # nearest earlier sample: temporal, not causal
    # copy["cuda"]["bytes"], copy["cuda"]["memcpy_kind"], copy["timestamp_ns"] - call["timestamp_ns"]
```

### 3. Cross-process / cross-source timeline join (same host)

Run concurrent `xprobe measure --pid ...` captures (e.g., API/scheduler `--python-sample` + GPU worker Event JSONL, or two GPU ranks). All `host_monotonic`, `cupti_normalized_to_host_monotonic`, and Python sample `timestamp_ns` values share the host `CLOCK_MONOTONIC`:

```python
HOST_CLOCKS = {"host_monotonic", "cupti_normalized_to_host_monotonic"}
t0, t1 = gap_start_ns, gap_end_ns
py_in_gap = [r for r in map(json.loads, open("api_py.jsonl")) if t0 <= r["timestamp_ns"] <= t1]
main_tid_in_gap = [r for r in py_in_gap if r["tid"] == main_tid]
gpu_in_gap = [e for e in map(json.loads, open("worker_gpu.jsonl"))
              if e["clock_domain"] in HOST_CLOCKS and t0 <= e["timestamp_ns"] <= t1]
```

For traces from **different hosts**, clocks are unrelated: compare normalized shares (`idle_ns / span_ns`) or map each trace through its manifest `wall_clock` to UTC.

### 4. Convert `CLOCK_MONOTONIC` to UTC wall time (join with app logs)

```python
wc = json.load(open("trace.jsonl.manifest.json"))["wall_clock"]
def mono_to_utc_ns(t_ns):
    a = min((wc["start"], wc["end"]), key=lambda x: abs(t_ns - x["monotonic_ns"]))
    return a["realtime_ns"] + (t_ns - a["monotonic_ns"])
```

Check `abs((wc["end"]["realtime_ns"] - wc["end"]["monotonic_ns"]) - (wc["start"]["realtime_ns"] - wc["start"]["monotonic_ns"]))`: a large diff means wall clock drifted or stepped during capture.

### 5. Quantitative before/after diff in an RSI loop

Pin the exact same `--spec` (or CLI flags/bounds) before and after each optimization candidate:
- Guard every comparison: require `ok == True`, zero drops, `collection.lost_samples == 0` (CPU), no truncation `warnings`, and check `quality.verdict` (plus `all_gpu_activity == True` when comparing `idle_ns`).
- Compare directly on machine-readable metrics:
  - Latency edge: `measurement.latency_ns["p50"]` and `["p95"]`
  - GPU budget (`analyze_trace.py`): `devices[0]["compute_ns"]`, `devices[0]["idle_ns"]`, `devices[0]["communication_only_ns"]`, or `kernels["by_name"]` totals
  - Python GIL (`--python-sample`): `inventory["gil_released_proportion"]` and top `inventory["gil_hotspots"]`
  - Copy overhead (`--aggregate`): `inventory["groups"]` grouped by `(memcpy_kind, src_memory, dst_memory)`
