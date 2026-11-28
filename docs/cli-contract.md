# CLI reference

xprobe exposes four public commands: `doctor`, `discover`, `validate`, and `measure`.

## Common behavior

- When stdout is not a terminal, every command writes one versioned JSON document to stdout; on a terminal it prints a human-readable report. `--json` forces JSON and `--human` forces text (mutually exclusive).
- `--non-interactive` and `--no-color` are accepted for scripting compatibility (xprobe never prompts or colors output). Diagnostics and injection warnings go to stderr.
- Schema versions:
  - **`3.0`**: measurement, measurement-graph (spec, validate, result), GPU `--aggregate`, `--python-sample`, `--triage`, and `--trigger-*` results.
  - **`2.0`**: `doctor`, `discover`, single-edge `validate`/`MeasurementSpec`, `--cpu-sample`, `--syscall-aggregate`, errors, and Event JSONL lines.
  - **`1.0`**: capture manifests (`<artifact>.manifest.json`).
  - Unknown JSON fields and unsupported versions fail deserialization.

| Exit code | Meaning |
| --- | --- |
| `0` | Command succeeded and printed a result |
| `1` | Validation, collection, decode, export, cleanup, or internal error |
| `2` | Invalid CLI syntax (Clap) |
| `3` | Target missing, exited, or reused |
| `4` | Permission denied for inspection, eBPF, or ptrace |

Runtime errors conform to `schemas/error.schema.json` and carry a stable `code`, `message`, `recoverable`, `details`, and `hints`.

## `doctor`

```bash
xprobe doctor
```

Reports kernel/OS identity, BTF, BPF/perf permissions, lockdown, ptrace policy, NVIDIA driver, CUDA toolkit/driver, CUPTI libraries (each supported installed major and resolved path), namespaces, and capability booleans. `ok: true` means diagnostics completed, not that every collector is available.

Privilege checks read `CapEff` (effective capability set), not UID: root in a container without `CAP_BPF` and `CAP_PERFMON` (or `CAP_SYS_ADMIN`) reports eBPF restricted, and live injection needs `CAP_SYS_PTRACE` unless `ptrace_scope` allows same-user tracing.

## `discover`

```bash
xprobe discover --pid 4242 --limit 200
```

Queries NVML for active CUDA compute processes under process-tree root `--pid` without attaching, returning confirmed CUDA context holders (PID, procfs start time, parent PID, executable, command line, GPU UUIDs). `--limit` must be positive; `total_candidates` and `truncated` report output bounds. `discover` does not pick a worker or cover non-CUDA CPU/Python processes.

Because NVML lists processes across all containers sharing a GPU, PIDs invisible in the caller's PID namespace (or exited during inspection) emit `NVML_PROCESS_UNAVAILABLE` with `nvml_pids` instead of failing. When none are visible, `NVML_PID_NAMESPACE_MISMATCH` notes that NVML returned host PIDs — inside a container, pass the namespace-local PID directly to `validate`/`measure`. A failed NVML query or missing root PID returns an error.

## Selectors

Selectors are validated before any attachment:

```text
uprobe:<binary>:<symbol>:entry
uprobe:<binary>:<symbol>:return
uprobe:<binary>:symbol=<full-demangled-c++-signature>:entry
uprobe:<binary>:symbol=<full-demangled-c++-signature>:return
uprobe:<binary>:+0x<file-offset>:entry
uprobe:<binary>:+0x<file-offset>:return
syscall:<name>:entry
syscall:<name>:exit
tracepoint:<category>:<name>
python:gc_start
python:gc_end
cuda:runtime_api:<name>:entry|exit
cuda:driver_api:<name>:entry|exit
cuda:launch_api:entry|exit
cuda:kernel_start|kernel_end[:name~REGEX]
cuda:memcpy_start|memcpy_end[:kind=HtoD|DtoH|DtoD|HtoH|PtoP]
cuda:memset_start|memset_end
cuda:nvtx_range_start|nvtx_range_end:name~REGEX
```

- **Host C/C++**: `symbol=` handles `::` and punctuation in demangled C++ signatures, returning both the attachable mangled ELF name (`symbol`) and `symbol_demangled`. Does not resolve Python frames.
- **Syscalls & tracepoints**: Linux x86_64 syscalls filter PID and syscall number in BPF before reading the six scalar entry registers and scalar return value (pointer arguments are never dereferenced). Tracepoints record identity and timestamp only. Unsupported names fail explicitly.
- **CPython GC**: capability-based (`validate` inspects mapped Python/`libpython` ELF metadata for both `python:gc__start` and `python:gc__done` USDT markers). Records identity, timestamp, binary, provider, and marker name only.
- **CUDA launch**: `cuda:launch_api:entry|exit` matches Runtime (`cudaLaunchKernel`, `cudaLaunchKernelExC`, `cudaLaunchCooperativeKernel`) and Driver (`cuLaunchKernel`, `cuLaunchKernelEx`, `cuLaunchCooperativeKernel`) launch APIs in one endpoint (covering cuBLAS, Triton, and Driver callers; a Runtime call and its inner Driver call count once as the Runtime call; uses 2 of 8 Agent filters).
- **NVTX & kernel regex**: NVTX `name~REGEX` must reduce to one nonempty exact, prefix, suffix, or contains literal shorter than 128 bytes. Kernel regexes matching that rule filter in the CUPTI Agent hot path; more complex regexes filter in Rust after a broader capture.

## `validate`

```bash
xprobe validate --pid 4242 \
  --from 'cuda:launch_api:exit' \
  --to 'cuda:kernel_start:name~flash.*' \
  --match exact
```

Read-only check of target identity, probe resolution, CUDA filters, correlation compatibility, and runtime requirements (`schemas/validate.schema.json`).

- `--cpu-sample` checks target threads, perf-event access, and Python perf-map symbolization status.
- `--syscall-aggregate` checks the eBPF syscall aggregate path.
- `--spec graph.json` validates a measurement graph without `--pid` (`schemas/measurement-graph-validate.schema.json`, schema `3.0`), scoping issues to the graph, an endpoint, or an edge.
- `policy_recommendation` reports the strongest compatible policy, a machine-readable reason, and compatible alternatives without silently changing `--match`.
- `requirements.agent_activation` is `not_required`, `already_loaded`, `injection_required` (sets `target_mutation: true` and warns `TARGET_PROCESS_WILL_BE_MODIFIED`), or `startup_required` (NVTX selector without preloaded Agent — returns `valid: false`).
- Conflicting or unsupported CUDA majors (outside 12 and 13) return `UNSUPPORTED_CUDA_VERSION`.

### Correlation policies

| Policy | Behavior |
| --- | --- |
| `exact` | CUPTI correlation ID, NVTX range kind/ID, same-thread syscall entry/exit, or same-thread CPython GC start/end |
| `stack-nested` | Same-thread LIFO host function entry/return |
| `stream-order` | GPU activity end to the next kernel, copy, or memset start on the same device/context/stream; records all GPU activity (6 of 8 Agent filters, warns `STREAM_ORDER_CAPTURES_ALL_ACTIVITY`); overlapping ends, tied successors, or truncated names that cannot decide the selector are marked ambiguous |
| `first-after`, `nearest` | Temporal matching across unrelated sources (always warned as heuristic) |

## `measure`

Exactly one source mode is used: `--pid`, one or more `--input`, or `--spec`. Live runs require `--samples` or `--duration-ms`; offline `--input` correlates all events when neither is set. Defaults: `--timeout-ms 30000`, `--max-events 100000`.

### Common command forms

```bash
# Live CUDA launch-to-kernel latency
xprobe measure --pid 4242 \
  --from 'cuda:launch_api:exit' --to 'cuda:kernel_start:name~flash.*' \
  --match exact --samples 100 --timeout-ms 30000 --events-out /tmp/xprobe-events.jsonl

# Syscall duration
xprobe measure --pid 4242 \
  --from 'syscall:mmap:entry' --to 'syscall:mmap:exit' \
  --match exact --samples 100 --max-events 1000

# CPython GC duration
xprobe measure --pid 4242 \
  --from python:gc_start --to python:gc_end --match exact --samples 100 --max-events 1000

# NVTX range (target started with NVTX_INJECTION64_PATH)
xprobe measure --pid 4242 \
  --from 'cuda:nvtx_range_start:name~^forward$' \
  --to 'cuda:nvtx_range_end:name~^forward$' --match exact --samples 100 --max-events 1000

# CPU callchain hotspot inventory
xprobe measure --pid 4242 --cpu-sample --duration-ms 1000 \
  --frequency-hz 99 --max-samples 10000 --max-groups 256 --stack-depth 64 --max-threads 1024

# External CPython stacks & GIL holder
xprobe measure --pid 4242 --python-sample --duration-ms 2000

# Syscall totals inventory
xprobe measure --pid 4242 --syscall-aggregate --duration-ms 1000 \
  --max-groups 256 --max-inflight 1024

# GPU kernel/memcpy/memset totals inventory
xprobe measure --pid 4242 --from 'cuda:kernel_start' --to 'cuda:kernel_end' \
  --match exact --aggregate --duration-ms 1000 --max-groups 4096

# Same-window multi-source snapshot
xprobe measure --pid 4242 --triage --duration-ms 2000

# Offline re-correlation of saved captures
xprobe measure --input host.json --input cupti.bin \
  --from 'uprobe:/srv/app/server:request:entry' \
  --to 'cuda:kernel_start:name~flash.*' --match first-after --samples 100

# Versioned spec or measurement graph
xprobe measure --spec measurement.json
```

### Inventory & snapshot modes

- **`--cpu-sample`** (live, `--duration-ms`, schema `2.0`): PID-scoped userspace callchain sampling (defaults: 99 Hz, 10,000 samples, 256 groups, depth 64, 1,024 threads). Resolves ELF symbols and `/tmp/perf-<pid>.map` Python frames independently, reporting `python_status`, uprobe selector hints, lost samples, and truncation.
- **`--python-sample`** (live, `--duration-ms`, schema `3.0`): reads CPython 3.9–3.14 memory via `process_vm_readv` without perf events, eBPF, `-X perf`, or injection (needs ptrace access). Samples the GIL holder at `--python-hz` (default 2000) and all threads at `--python-threads-hz` (default 100), verifying offsets against `_Py_DebugOffsets` on 3.13+ (unsupported/free-threaded builds return `UNSUPPORTED_PYTHON_VERSION`). Discards racing reads (`inconsistent_reads`), reports blocked threads' `/proc/<pid>/task/<tid>/syscall` native waits, and writes every timestamped sample (`CLOCK_MONOTONIC`) to a JSONL artifact (`schemas/python-sample-record.schema.json`). Frames report `first_line` (function start), not current line.
- **`--syscall-aggregate`** (live, `--duration-ms`, schema `2.0`): PID-filtered BPF maps (`--max-inflight`, `--max-groups`) emitting per-syscall count, errors, min/mean/max/total duration, and selector hints. No per-call event stream or pointer values.
- **`--aggregate`** (live, `--duration-ms`, schema `3.0`): Agent-side aggregation (`--max-groups`, default 4,096) for one matching kernel, memcpy, or memset start/end pair. Kernel regex must reduce to a hot-path literal filter; names truncated at 127 bytes set `name_complete: false` with a prefix hint. Memcpy groups split by `src_memory` and `dst_memory` (`pageable`, `pinned`, `device`, `managed`, etc.).
- **`--triage`** (live, `--duration-ms`, schema `3.0`): concurrently collects procfs thread times, cgroup CPU throttling, CPU samples, external Python samples (when CPython), syscall aggregate, NVML device health, and CUDA kernel aggregate (may inject CUPTI). Writes full inventories to per-source artifacts, keeps top 5 entries inline, and attaches optional rule-based `findings` and `not_covered` notes. Unavailable or saturated sources become `unavailable` with `TRIAGE_SOURCE_UNAVAILABLE` rather than failing the whole run.

Inventory modes (`--cpu-sample`, `--syscall-aggregate`, `--aggregate`) do not write Event JSONL and cannot be passed to `--input` or `--events-out`.

### Live capture & CUDA Agent behavior

- Host endpoints attach all eBPF links before arming. Duration captures that hit `--max-events` fail with `EVENT_RATE_TOO_HIGH`.
- CUDA endpoints auto-select `--agent`, `XPROBE_CUPTI_AGENT_PATH`, `../lib/xprobe/cuda12|cuda13`, or the matching build path. Live injection requires Linux x86_64, a shared mount namespace, and ptrace permission, emits a stderr warning and `CUPTI_AGENT_INJECTED`, disables CUPTI on stop, and removes its private socket while leaving the `.so` mapped.
- NVTX thread ranges track `(tid, push_level)`; process ranges track `range_id` across threads (`start_tid`). Supports ASCII `PushA`/`StartA` and `Ex` forms (no wide/registered strings or CUPTI Range Profiling).

### Offline `--input` & capture manifests

- Accepts CUPTI ABI binary, host-capture JSON, or Event JSONL. Repeated `--input` files are merged after rejecting mixed targets (same PID with different start times) and duplicate event content.
- Live captures always write the full capture with mode `0600` (`--events-out PATH` or a private mode-`0700` temp directory), defaulting to JSONL (`--format chrome` writes Chrome Trace Event Format).
- Beside every Event JSONL, xprobe writes `<artifact>.manifest.json` (`schemas/capture-manifest.schema.json`, schema `1.0`) containing target identity, `CLOCK_MONOTONIC` window, selectors, `all_gpu_activity`, `peer_copies`, losses, `cuda_devices` UUIDs, `wall_clock` UTC start/end anchors (each bracketed by two monotonic reads with `uncertainty_ns`), size, and SHA-256.
- Offline `--input` verifies the manifest's size/SHA-256 and restores recorded losses and coverage. Without manifests, coverage is `unverified` (or `unverified_merge`), and `stream-order` falls back to heuristic with a caution.
- Even when correlation, clock, drop, or capacity errors occur after collection, the artifact is still written and its path is included in the JSON error (`TRACE_EXPORT_FAILED` preserves the original error code in `details`).

### Results (`schemas/measurement-result.schema.json`, schema `3.0`)

Includes `status`, `measurement.latency_ns` & `measurement.samples`, `quality` (`good` or `caution` with coded issues), `correlation`, `clock`, `collection` (completeness, CUPTI utilization/drops, `cuda_devices`, `wall_clock`), `evidence` (rank exemplars min/p50/p90/p99/max, artifact path, and with `--evidence full` all pairs), and `warnings`.

Error codes include `NO_MATCHED_SAMPLES`, `CLOCK_ALIGNMENT_FAILED`, `EVENT_RATE_TOO_HIGH`, `EVENTS_DROPPED`, `TRIGGER_NOT_OBSERVED`, `TARGET_EXITED`, `TARGET_REUSED`, and `CLEANUP_FAILED`. Structured `details` and `hints` carry machine-readable follow-up data.

### Triggered capture (`--trigger-*`)

```bash
xprobe measure --pid 4242 --trigger-idle-ms 10 --pre-ms 50 --post-ms 50 \
  --timeout-ms 300000 --max-events 400000 --events-out /tmp/spikes
```

Waits for rare slow spans using an in-Agent ring of `--max-events` records and writes `window-N.events.jsonl` plus manifest into `--events-out` (directory) for `--pre-ms` before to `--post-ms` after each firing span, up to `--windows` non-overlapping windows (default 1):

- `--trigger-idle-ms`: device runs no kernel, copy, or memset of the target on any stream.
- `--trigger-gap-ms`: gap between an activity end and the next kernel, copy, or memset on the same stream.
- `--trigger-duration-ms`: single kernel, copy, or memset duration.
- `--trigger-latency-ms`: `--from`/`--to` CUDA edge latency under `--match`.

Idle, gap, duration, and `stream-order` latency triggers record all GPU activity. A window that overlaps overwritten or dropped records is not written and counts in `lost_windows`. If a record read later shows activity inside an idle or gap window, the window is dropped and counts in `revoked_windows`, and capture keeps waiting for another span until the timeout. Latency and duration windows are written as they fired. `observed` counts every span seen, including those whose records the CLI no longer holds. If no window is written, timeout returns `TRIGGER_NOT_OBSERVED` with `longest_ns` in `details`; if every window lost records, it returns `EVENTS_DROPPED`. Emits `schemas/trigger-result.schema.json` (schema `3.0`).

## Measurement graphs

Measures 1–8 edges over 1–8 named endpoints from one capture (`schemas/measurement-graph-spec.schema.json`, schema `3.0`):

```json
{
  "schema_version": "3.0",
  "name": "request_path",
  "target": {"pid": 4242, "process_start_time": 123456},
  "endpoints": {
    "request": "uprobe:/srv/app/server:handle_request:entry",
    "launch_exit": "cuda:launch_api:exit",
    "kernel_start": "cuda:kernel_start:name~^flash",
    "kernel_end": "cuda:kernel_end:name~^flash"
  },
  "edges": [
    {"name": "request_to_launch", "from": "request", "to": "launch_exit",
     "match_policy": "first_after", "samples": 100},
    {"name": "launch_to_kernel", "from": "launch_exit", "to": "kernel_start",
     "match_policy": "exact", "samples": 100},
    {"name": "kernel_duration", "from": "kernel_start", "to": "kernel_end",
     "match_policy": "exact", "samples": 100}
  ],
  "duration_ms": null,
  "timeout_ms": 30000,
  "max_events": 20000
}
```

- `target.process_start_time` is optional (`measure` reads and verifies it around attach).
- Either every edge sets `samples` or the graph sets `duration_ms`; `max_events` caps the capture.
- Collectors attach once per unique endpoint: uprobes are unlimited; CUDA endpoints share 8 Agent filters; syscall, tracepoint, and USDT endpoints share 2 Linux slots.
- Each edge correlates independently (`schemas/measurement-graph-result.schema.json`, schema `3.0`). Any failing edge fails the command (with `details.edge`) while still writing the shared Event JSONL artifact for offline `measure --input`.
