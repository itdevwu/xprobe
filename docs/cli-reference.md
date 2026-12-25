# CLI reference

xprobe has four public commands:

| Command | What it does |
| --- | --- |
| `doctor` | Reports what this host and container allow xprobe to collect. |
| `discover` | Lists CUDA processes under a process tree without attaching. |
| `validate` | Checks a target and selectors read-only, before anything attaches. |
| `measure` | Collects, correlates, and writes results and artifacts. |

## Output

When stdout is not a terminal, every command writes one versioned JSON document to stdout. On a terminal it prints a readable report. `--json` and `--human` force one or the other and cannot be combined.

xprobe never prompts and never colors output; `--non-interactive` and `--no-color` are accepted for scripts that pass them. Diagnostics and injection warnings go to stderr.

A live `measure` first prints the defaults it used for options you did not set, as one stderr line such as `xprobe: defaults: --max-groups 256 --max-inflight 1024 --timeout-ms 30000`. `xprobe --help` lists every mode with an example; `xprobe measure --help` groups the options by mode.

| Schema version | Documents |
| --- | --- |
| **`3.0`** | Single-edge `measurement-result`, measurement-graph (`spec`, `validate`, `result`), GPU `--aggregate`, `--python-sample`, `--triage`, and `--trigger-*` results |
| **`2.0`** | `doctor`, `discover`, single-edge `validate` and `MeasurementSpec`, `--cpu-sample`, `--syscall-aggregate`, errors, and Event JSONL lines |
| **`1.0`** | Capture manifests (`<artifact>.manifest.json`) |

Unknown JSON fields and unsupported versions fail deserialization.

| Exit code | Meaning |
| --- | --- |
| `0` | Command succeeded and printed a result |
| `1` | Validation, collection, decode, export, cleanup, or internal error |
| `2` | Invalid CLI syntax (Clap) |
| `3` | Target missing, exited, or reused |
| `4` | Permission denied for inspection, eBPF, or ptrace |

Runtime errors follow `schemas/error.schema.json`: a stable `code`, a `message`, `recoverable`, and machine-readable `details` and `hints`.

## `doctor`

```bash
xprobe doctor
```

Reports kernel and OS identity, BTF, BPF and perf permissions, lockdown, ptrace policy, the NVIDIA driver, the CUDA toolkit and driver, each installed CUPTI major with its path, namespaces, and capability booleans. The CUDA driver check finds `libcuda.so` in `LD_LIBRARY_PATH` (as GPU containers such as Colab expose it), the linker cache, or `/usr/lib/wsl/lib`. `ok: true` means the diagnostics ran, not that every collector is available.

Privilege checks read `CapEff` (the effective capability set), not the UID. Root in a container without `CAP_BPF` and `CAP_PERFMON` (or `CAP_SYS_ADMIN`) reports eBPF as restricted. With them, `doctor` also loads xprobe's eBPF programs without attaching any, and reports the kernel's error when it refuses. Live injection needs `CAP_SYS_PTRACE` unless `ptrace_scope` allows tracing a process of the same user.

## `discover`

```bash
xprobe discover --pid 4242 --limit 200
```

Asks NVML for active CUDA compute processes under the process tree rooted at `--pid`, without attaching. Each result is a confirmed CUDA context holder with its PID, procfs start time, parent PID, executable, command line, and GPU UUIDs. `--limit` must be positive; `total_candidates` and `truncated` show whether the list was cut. `discover` does not choose a worker and does not list CPU-only or Python-only processes.

NVML lists processes from every container that shares a GPU:

- PIDs this PID namespace cannot see, or that exited during inspection, are reported in `nvml_pids` with `NVML_PROCESS_UNAVAILABLE` instead of failing the command.
- When none are visible, `NVML_PID_NAMESPACE_MISMATCH` notes that NVML returned host PIDs, and `procfs_hints` lists the processes at or below the root that map `libcuda` (`libcuda_mapped`) or hold `/dev/nvidia*` files open (`nvidia_device_fds`). Each loaded CUDA or opened a device, which does not show a CUDA context; pass the namespace-local PID to `validate` and `measure`.
- A failed NVML query or a missing root PID is an error.

## Selectors

Selectors are validated before anything attaches:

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
cuda:graph_start|graph_end
cuda:nvtx_range_start|nvtx_range_end:[domain=NAME:]name~REGEX
hip:runtime_api:<name>:entry|exit
hip:launch_api:entry|exit
hip:kernel_start|kernel_end[:name~REGEX]
hip:memcpy_start|memcpy_end[:kind=HtoD|DtoH|DtoD|HtoH|PtoP]
```

- **Host C/C++**: `symbol=` takes a full demangled C++ signature, including `::` and punctuation. Validation returns the mangled ELF name to attach (`symbol`) and `symbol_demangled`. Uprobes do not resolve Python frames.
- **Syscalls**: Linux x86_64 and aarch64, with the architecture's syscall names: aarch64 has no `open`, `poll`, `select`, `fork`, or `epoll_wait` (use `openat`, `ppoll`, `pselect6`, `clone`, `epoll_pwait`). BPF filters on PID and syscall number before it reads the six scalar entry registers or the scalar return value. Pointer arguments are never read.
- **Tracepoints** record identity and timestamp only. Unsupported names fail explicitly.
- **CPython GC**: chosen by what the target maps, not its process name. `validate` checks the Python or `libpython` ELF for both the `python:gc__start` and `python:gc__done` USDT markers. Records hold identity, timestamp, binary, provider, and marker name only.
- **CUDA launch**: `cuda:launch_api:entry|exit` matches the Runtime launch APIs (`cudaLaunchKernel`, `cudaLaunchKernelExC`, `cudaLaunchCooperativeKernel`) and the Driver ones (`cuLaunchKernel`, `cuLaunchKernelEx`, `cuLaunchCooperativeKernel`), so it covers cuBLAS, Triton, and Driver callers. A Runtime call and the Driver call inside it count once, as the Runtime call. It uses 2 of the 8 Agent filters.
- **CUDA Graphs**: two ways to profile replays depending on what you need (both can run in separate captures on the same target):

| Mode | Selectors | Startup setup | What it records | Notes |
| --- | --- | --- | --- | --- |
| Per-kernel | `cuda:kernel_*` | None (live attach) | Every kernel node inside each replay | Works with `--aggregate`, `stream-order`, `--samples`, triggers. CUPTI does extra work for every node it times, so replays run slower as node count grows (warning `CUDA_GRAPH_NODES_TIMED`) |
| Whole-graph | `cuda:graph_start\|graph_end` | `XPROBE_CUPTI_GRAPH_TRACE=1` + `CUDA_INJECTION64_PATH` | One pair per replay with `attributes.graph_id` | Replays run at close to normal speed; separate run from `cuda:kernel_*` and `stream-order` (CUPTI hides graph kernels while graph tracing is on); CUDA 12 CUPTI delivers graph records at stop (`--duration-ms` only; `validate` warns `GRAPH_RECORDS_AT_STOP_ONLY`), while CUDA 13 also supports `--samples` and triggers; keeps CUPTI subscriber for process lifetime |

  For `CUDA_INJECTION64_PATH` and `NVTX_INJECTION64_PATH` (both can be set together on one target), the Agent `.so` lives at `<env>/libexec/xprobe/cuda12|cuda13/libxprobe-cupti.so` (pip) or `~/.local/lib/xprobe/cuda12|cuda13/libxprobe-cupti.so` (archive). `--aggregate` covers `kernel`, `memcpy`, and `memset`; for per-graph summaries, capture with `--duration-ms` and pass the trace to `analyze_trace.py` (`graphs.by_graph`). See [CUDA Graph tracing](cupti-agent.md#cuda-graph-tracing).
- **NVTX and kernel names**: an NVTX `name~REGEX` must reduce to one nonempty exact, prefix, suffix, or contains literal shorter than 128 bytes. A kernel regex that reduces the same way is filtered in the CUPTI Agent's hot path; a more complex one is filtered in Rust after a broader capture.
- **Kernel selectors that may miss**: `cuda.kernel_name` is the mangled symbol, cut at 127 bytes, so a kernel `name~` regex containing `::` or spaces, or anchored at the end (`gemm$`, `^.*gemm$`), usually matches nothing; `validate` and `measure` warn `KERNEL_SELECTOR_MAY_NOT_MATCH`. A kernel selector that matches nothing fails with `details.kernel_selector_hints`, selectors for the kernels the capture holds, or a hint with the `--aggregate` command that lists them. Selectors copied from `start_selector_hint` match cut names and do not warn.
- **NVTX domains**: `domain=NAME:` before `name~` keeps ranges of one NVTX domain (`nvtxDomainCreateA`, NVTX3 C++ `domain`, the Python `nvtx` package's `domain=`); the domain name is shorter than 128 bytes and contains no `:`. Without it, ranges of every domain match. Ranges in the default domain have no `nvtx.domain`. The Agent filters by name only, so `--max-events` also counts ranges of that name in other domains.
- **NVTX without a restart**: `measure` attaches to a running target's NVTX libraries when capture starts (`NVTX_ATTACHED_AFTER_START`). Ranges already open are not paired, strings registered and domains created earlier have no name (`NVTX_RANGES_UNNAMED` or default domain), and stripped NVTX v3 libraries cannot be found — start the target with `NVTX_INJECTION64_PATH` set to the Agent when you need those. Once the Agent routes a target's NVTX (at startup or online), it keeps its CUPTI subscriber for the process lifetime, so `torch.profiler` and Nsight cannot attach afterwards. See [NVTX ranges](cupti-agent.md#nvtx-ranges).

- **HIP (experimental)**: `hip:` selectors measure AMD GPU processes on ROCm 7.0 or later through a separate Agent that release packages do not include yet. [ROCm Agent](rocm-agent.md) covers building it, how to attach, and its warnings.

## `validate`

```bash
xprobe validate --pid 4242 \
  --from 'cuda:launch_api:exit' \
  --to 'cuda:kernel_start:name~flash.*' \
  --match exact
```

A read-only check of target identity, probe resolution, CUDA filters, correlation, and runtime requirements (`schemas/validate.schema.json`).

- `--cpu-sample` checks target threads, perf-event access, and whether Python perf-map symbols are available.
- `--syscall-aggregate` checks the eBPF syscall aggregate path.
- `--spec graph.json` validates a measurement graph without `--pid` (`schemas/measurement-graph-validate.schema.json`, schema `3.0`). Each issue is scoped to the graph, an endpoint, or an edge.
- `policy_recommendation` gives the strongest compatible policy, a machine-readable reason, and the compatible alternatives. It never changes `--match` for you.
- `requirements.agent_activation` is one of:
  - `not_required`
  - `already_loaded`
  - `injection_required`: `measure` will inject the Agent; sets `target_mutation: true` and warns `TARGET_PROCESS_WILL_BE_MODIFIED`.
  - `startup_required`: a CUDA Graph selector needs the Agent loaded at startup; `valid: false`. With the Agent already loaded, a graph selector warns `GRAPH_TRACE_REQUIRED_AT_STARTUP`.
- An NVTX selector on a target that may not have started with `NVTX_INJECTION64_PATH` (the Agent is not loaded, or was injected) warns `NVTX_ATTACHED_AFTER_START`.
- The CUDA major comes from the target's loaded `libcupti` (by file name, or by SONAME for calendar-versioned files), or from its `libcudart` when no CUPTI is loaded. A `libcudart` of another major beside a loaded `libcupti` gives the warning `EXTRA_CUDA_RUNTIME`. A major other than 12 or 13 returns `UNSUPPORTED_CUDA_VERSION`.
- When the deciding library is mapped in two majors (for example a leftover `nvidia-cuda-cupti-cu12` wheel beside a CUDA 13 build), the `libcupti.so.N` the Agent links picks one: the Agent the target already maps, else `measure --agent` or `XPROBE_CUPTI_AGENT_PATH` (`validate` reads the variable too). The result warns `CUDA_MAJOR_FROM_AGENT`. With no Agent named, or one linking a major the target does not map, it returns `UNSUPPORTED_CUDA_VERSION` with `details.paths` (the mapped files) and hints; validation issues carry the same `details` and `hints`.

## Correlation policies

| Policy | Pairs |
| --- | --- |
| `exact` | A CUDA API call ↔ each kernel, copy, memset, or traced graph it issued (by CUPTI correlation ID; a `cudaGraphLaunch` pairs with every node it replays), same CUDA API entry ↔ exit, kernel/memcpy/memset/graph start ↔ end, NVTX range kind and ID, same-thread syscall entry and exit, or same-thread CPython GC start and end |
| `stack-nested` | Same-thread host function entry and return, innermost first |
| `stream-order` | A GPU activity end with the next kernel, copy, or memset start on the same device, context, and stream |
| `first-after`, `nearest` | By time across unrelated sources; always warned as heuristic |

`stream-order` records all GPU activity, uses 6 of the 8 Agent filters, and warns `STREAM_ORDER_CAPTURES_ALL_ACTIVITY`. Overlapping ends, tied successors, and names too truncated to decide the selector are marked ambiguous.

`exact` never pairs an end that precedes its start. When a CUDA API call and its GPU activity share a correlation ID but the GPU clock drifted behind the host clock, the pair counts as unmatched and the result warns `CLOCK_INVERTED_PAIRS` with the count and the largest inversion; if no pair is left, `measure` fails with `CLOCK_ALIGNMENT_FAILED`. Activity CUPTI's clock places before the capture is left out and warned as `CUPTI_RECORDS_BEFORE_ARM`; if nothing else is left, `measure` fails with `CLOCK_ALIGNMENT_FAILED`.

## `measure`

A run reads from exactly one source: `--pid` (live), one or more `--input` files (offline), or `--spec`. Live runs need `--samples` or `--duration-ms`, except `--trigger-*` (which conflicts with both and bounds by `--windows` and `--timeout-ms`). A duration ends the capture even when an edge has no pair yet, and the result then reports `NO_MATCHED_SAMPLES`. Offline `--input` correlates every event when neither is set. Defaults: `--timeout-ms 30000`, `--max-events 100000`.

### Examples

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

# NVTX range (torch.cuda.nvtx.range_push("forward") / range_pop())
xprobe measure --pid 4242 \
  --from 'cuda:nvtx_range_start:name~^forward$' \
  --to 'cuda:nvtx_range_end:name~^forward$' --match exact --samples 100 --max-events 1000

# NVTX range in one domain (nvtx.annotate("step", domain="serving"))
xprobe measure --pid 4242 \
  --from 'cuda:nvtx_range_start:domain=serving:name~^step$' \
  --to 'cuda:nvtx_range_end:domain=serving:name~^step$' --match exact --samples 100 --max-events 1000

# CUDA Graph replay time (target started with XPROBE_CUPTI_GRAPH_TRACE=1)
xprobe measure --pid 4242 --from 'cuda:graph_start' --to 'cuda:graph_end' \
  --match exact --duration-ms 2000

# CPU callchain hotspot inventory
xprobe measure --pid 4242 --cpu-sample --duration-ms 2000 \
  --max-groups 256 --stack-depth 64 --max-threads 1024 --events-out cpu-samples.jsonl

# External CPython stacks & GIL holder
xprobe measure --pid 4242 --python-sample --duration-ms 2000

# Syscall totals inventory
xprobe measure --pid 4242 --syscall-aggregate --duration-ms 1000 \
  --max-groups 256 --max-inflight 1024

# GPU kernel or memcpy totals inventory (one activity kind per run)
xprobe measure --pid 4242 --from 'cuda:kernel_start' --to 'cuda:kernel_end' \
  --match exact --aggregate --duration-ms 1000 --max-groups 4096
xprobe measure --pid 4242 --from 'cuda:memcpy_start' --to 'cuda:memcpy_end' \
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

### Latency results

`schemas/measurement-result.schema.json`, schema `3.0`:

- `status`
- `measurement.latency_ns` and `measurement.samples`
- `quality`: `good`, or `caution` with coded issues
- `correlation` and `clock`
- `collection`: completeness, CUPTI utilization and drops, `cuda_devices` (UUIDs and device `limits`), `wall_clock`
- `evidence`: exemplars at min, p50, p90, p99, and max, the artifact path, and every pair with `--evidence full`
- `warnings`

Error codes include `CUPTI_AGENT_BUSY`, `NO_MATCHED_SAMPLES`, `CLOCK_ALIGNMENT_FAILED`, `EVENT_RATE_TOO_HIGH`, `EVENTS_DROPPED`, `TRIGGER_NOT_OBSERVED`, `TARGET_EXITED`, `TARGET_REUSED`, and `CLEANUP_FAILED`.

### Inventories

Each inventory is a live mode that runs for `--duration-ms` and reports totals instead of pairs.

| Mode | Collects | Schema |
| --- | --- | --- |
| `--cpu-sample` | PID-scoped userspace callchains from perf events | `2.0` |
| `--python-sample` | CPython stacks and the GIL holder, read from outside the process | `3.0` |
| `--syscall-aggregate` | Per-syscall counts and durations in BPF maps | `2.0` |
| `--aggregate` | Agent-side totals for one kernel, memcpy, or memset start/end pair | `3.0` |

`--syscall-aggregate` and `--aggregate` write no Event JSONL, so their output cannot be passed to `--input` or `--events-out`.

**`--cpu-sample`** defaults to 999 Hz, depth 64, and 1,024 threads. Every sample is kept and written with its `CLOCK_MONOTONIC` time to `--events-out` (or a private file) as JSONL (`schemas/cpu-sample-record.schema.json`): each frame once before the first stack that uses it, each stack once before the first sample that uses it, then samples that name it. `--max-groups` (default 256) sets how many stack groups and hotspots are listed; every sample is counted. Each stack group gives `estimated_ns` and each hotspot gives `inclusive_estimated_ns` and `exclusive_estimated_ns` (on-CPU time summed from perf periods), and `collection.cpu_time_ns` the total. It resolves ELF symbols and `/tmp/perf-<pid>.map` Python frames separately; when `python_status` is `unsupported` (CPython <3.12) or `inactive` (no `-X perf`), use `--python-sample` instead.

**`--python-sample`** reads CPython 3.9–3.15 memory with `process_vm_readv`. It needs ptrace access but no perf events, eBPF, `-X perf`, or injection.

- It samples the GIL holder at `--python-hz` (default 999). By default it sweeps every thread up to 100 times a second, slower when the threads would take more than 6,400 stack reads a second (`collection.sweep_reads_per_second`); `--python-threads-hz N` fixes the sweep rate and `0` turns sweeps off. `collection` reports the requested and achieved rate of each.
- Every sample is kept: memory grows by a few dozen bytes per sample plus each distinct stack, and the JSONL is written as it is produced.
- On 3.13 and later it checks its offsets against `_Py_DebugOffsets`. Unsupported and free-threaded builds return `UNSUPPORTED_PYTHON_VERSION`.
- Reads that race with the interpreter are discarded and counted in `inconsistent_reads`. Short-lived frames race more often, so discarded reads under-count them. `quality.issues` notes this as `PYTHON_READS_INCONSISTENT` (`info`); the message gives the unattributed share of all GIL ticks and of the ticks a thread held the GIL, and `quality.verdict` is `caution` when more than half of the held ticks (at least 100) have no stack. Rate and TID warnings are listed there as `info` too.
- For blocked threads it reports native waits from `/proc/<pid>/task/<tid>/syscall`.
- Every sample is written with its `CLOCK_MONOTONIC` time to a JSONL artifact (`schemas/python-sample-record.schema.json`).
- Frames report `first_line`, the line where the function starts, not the current line.
- Every stack group and native wait has `estimated_ns`, and every hotspot has `inclusive_estimated_ns` and `exclusive_estimated_ns`. A GIL sample counts one average GIL tick (wall time of the GIL holder); a sweep sample counts the interval of its own sweep (thread time summed over threads).

**`--syscall-aggregate`** filters by PID in BPF maps sized by `--max-inflight` and `--max-groups`. It reports each syscall's count, errors, min, mean, max, and total duration, with selector hints. A call that does not fit in `--max-inflight` or `--max-groups` is counted in `SYSCALL_AGGREGATES_DROPPED`. It records no per-call events and no pointer values.

**`--aggregate`** groups in the Agent, up to `--max-groups` (default 4,096).

- The kernel regex must reduce to a literal the hot path can filter on.
- Names cut at 127 bytes set `name_complete: false` and give a prefix hint.
- Memcpy groups split by `src_memory` and `dst_memory` (`pageable`, `pinned`, `device`, `managed`, and others).
- An activity still running on the GPU when the capture stops is not counted.

### Triage

`--triage` runs for `--duration-ms` and collects, at the same time:

- procfs thread times and cgroup CPU throttling
- CPU samples, and external Python samples for a CPython target
- the syscall aggregate
- NVML device health
- the CUDA kernel aggregate, which may inject CUPTI

Full inventories go to one artifact per source, and the top 5 entries of each are kept inline. Thread and cgroup counters span exactly `--duration-ms` (`window_ms`); every other source runs a window of the same length after its own setup, alongside, and `elapsed_ms` is the whole command. Rule-based `findings` are leads to check against the inventories, and `not_covered` lists what the triage cannot answer. A source that is unavailable or saturated is marked `unavailable` with `TRIAGE_SOURCE_UNAVAILABLE` instead of failing the run. Schema `3.0`.

### Triggered capture

```bash
xprobe measure --pid 4242 --trigger-idle-ms 10 --pre-ms 50 --post-ms 50 \
  --timeout-ms 300000 --max-events 400000 --events-out /tmp/spikes
```

Waits for a rare slow span. Records stay in a ring of `--max-events` inside the Agent. For each span that fires, xprobe writes `window-N.events.jsonl` and its manifest into the `--events-out` directory, covering `--pre-ms` before the span to `--post-ms` after it. It writes up to `--windows` windows (default 1), which never overlap.

| Trigger | Fires when |
| --- | --- |
| `--trigger-idle-ms` | The device runs no kernel, copy, or memset of the target on any stream for this long |
| `--trigger-gap-ms` | The gap between an activity end and the next kernel, copy, or memset on the same stream reaches this |
| `--trigger-duration-ms` | One kernel, copy, or memset runs this long |
| `--trigger-latency-ms` | The `--from`/`--to` CUDA edge under `--match` reaches this |

Idle, gap, duration, and `stream-order` latency triggers record all GPU activity.

- A window that overlaps overwritten or dropped records is not written and counts in `lost_windows`.
- If a record read later shows activity inside an idle or gap window, that window is dropped and counts in `revoked_windows`. Capture keeps waiting for another span until the timeout.
- Latency and duration windows are written as they fired.
- `observed` counts every span seen, including those whose records the CLI no longer holds.
- If no window is written, the timeout returns `TRIGGER_NOT_OBSERVED` with `longest_ns` in `details`. If every window lost records, it returns `EVENTS_DROPPED`.

Results follow `schemas/trigger-result.schema.json` (schema `3.0`).

### Live capture and the CUDA Agent

- Host endpoints attach every eBPF link before arming. A duration capture that reaches `--max-events` fails with `EVENT_RATE_TOO_HIGH`.
- CUDA endpoints find the Agent from `--agent`, then `XPROBE_CUPTI_AGENT_PATH`, then `../lib/xprobe/cuda12|cuda13`, `../libexec/xprobe/cuda12|cuda13`, and `<exe_dir>/cuda12|cuda13` next to the CLI, then the matching build path. A preloaded `libxprobe-cupti.so` also reads `XPROBE_CUPTI_SOCKET` (control socket path) and, for standalone offline export, `XPROBE_CUPTI_OUTPUT` and `XPROBE_CUPTI_MAX_RECORDS`.
- One xprobe session owns the Agent at a time. While it runs, another `measure` on the same target fails with `CUPTI_AGENT_BUSY` and leaves the capture alone; combine edges into one measurement graph instead. If torch.profiler or an Nsight tool holds the target's CUPTI subscriber, `measure` fails with `CUPTI_NOT_AVAILABLE` and a hint naming them.
- Live injection needs Linux x86_64 or aarch64, the same mount namespace as the target, and ptrace permission. It runs on a target thread blocked in a system call, outside the dynamic loader, on the main stack or a guarded thread stack with at least 256 KiB free, and restores its stack and its general and floating-point/SIMD registers. On x86_64 that leaves out the upper halves of the AVX registers, so it prefers a thread blocked in a C library call, which keeps nothing there, and warns `CUPTI_AGENT_STARTED_OUTSIDE_LIBC` when it had to use another; a target with no such thread within `--timeout-ms`, or a stopped target, fails with `CUPTI_NOT_AVAILABLE`. A remote call still running at `--timeout-ms`, or one that faults, fails with `CLEANUP_FAILED`, since it may have left the target's loader locked: restart the target before profiling it again. It prints a warning to stderr and emits `CUPTI_AGENT_INJECTED`. On stop it disables CUPTI and removes its private socket while leaving the `.so` mapped (on CUPTI < 13.0.1 it briefly quiesces `cuGraphLaunch` while disabling kernel activity; see [Upstream CUPTI behavior](cupti-agent.md#upstream-cupti-behavior)). A later `measure` reuses the mapped Agent, even if its file was deleted. `validate` warns `CUPTI_AGENT_ALREADY_LOADED` with `agent_path` and `file_deleted` when a target holds an Agent; see [CUPTI Agent](cupti-agent.md) for what it keeps.
- NVTX thread ranges are tracked by `(tid, domain handle, push_level)` and process ranges by `range_id` across threads (`start_tid`). `PushA`/`StartA`, the `Ex` forms, and their `Domain` forms are supported, with ASCII or registered-string names; wide-string names, marks, and CUPTI Range Profiling are not.
- `NVTX_ATTACHED_AFTER_START`: the Agent attached the target's NVTX libraries when capture started (see above). `NVTX_RANGES_UNNAMED` (`details.unnamed_ranges`): ranges whose name the Agent could not read, never matched by a name selector. `NVTX_DOMAIN_UNKNOWN` (`details.unknown_domain_ranges`): ranges the Agent did not record because it did not record their domain (more than 255 domain names, a name over 127 bytes, or more than 4096 domain handles, as in a target that calls `nvtxDomainCreateA` for every range).

### Artifacts and offline input

- A live capture always writes the full capture with mode `0600`, to `--events-out PATH` or a private mode-`0700` temporary directory. The default format is JSONL; `--format chrome` requires `--events-out` and writes Chrome Trace Event Format without a `.manifest.json`, for Perfetto or `chrome://tracing`: paired start and end events become duration slices (kernels, copies, memsets, graphs, CUDA API calls, syscalls, functions, GC, NVTX ranges), each CUDA API call has a flow arrow to the GPU work it issued (matched by correlation ID or a copy's runtime correlation ID, on host time, and never to work that seems to start first), CPU threads and GPU streams get named tracks (`GPU <device> · pid <pid>` / `stream <id> · context <id>`, with GPU time not aligned to the host clock in its own process), every slice's `args` holds its start event in full plus `end_event_id`, and unpaired events stay instants with `args.unmatched`. Device-level gaps and same-stream gaps of at least 10 µs are drawn as derived `GPU idle` and `stream gap` slices; unless the capture recorded every GPU activity kind and lost none, the device-level slice is named `no captured GPU activity` instead. The layout is for viewing and may change in any release; analyze Event JSONL.
- Beside every Event JSONL, xprobe writes `<artifact>.manifest.json` (`schemas/capture-manifest.schema.json`, schema `1.0`) with the target identity, the `CLOCK_MONOTONIC` window, selectors, `all_gpu_activity`, `peer_copies`, losses, `cuda_devices` UUIDs and limits, `wall_clock` UTC start and end anchors (each between two monotonic reads, with `uncertainty_ns`), size, and SHA-256.
- If correlation, clock, drop, or capacity checks fail after collection, the artifact is still written and its path is in the JSON error. `TRACE_EXPORT_FAILED` keeps the original error code in `details`.
- `--input` accepts the CUPTI ABI binary, host-capture JSON, or Event JSONL. Several `--input` files are merged after rejecting mixed targets (one PID with different start times) and duplicate event content.
- With `--events-out` and no `--from`, `--to`, `--match`, or `--samples`, `measure --input A --input B --events-out PATH` merges saved captures of one or more processes into one artifact, Event JSONL or `--format chrome`, so ranks and API servers appear on one timeline in Perfetto; `--pid`, `--agent`, `--cupti-socket`, `--duration-ms`, and `--name` are refused there. Host-clock timestamps share `CLOCK_MONOTONIC` on one host: inputs whose wall-clock anchors put boot more than a second apart (another host or boot, or a stepped wall clock) fail with `TRACE_EXPORT_FAILED`, and inputs without anchors are merged with a note on stderr that they were not checked. Captures of one PID merge under the same rules as above, a merged multi-process JSONL splits back into its processes, and events are renumbered once across the output. A single re-exported JSONL input keeps its manifest; other outputs get none, and a stale one is removed. In a Chrome trace, a process captured more than once shows the time between its captures as `no captured GPU activity`, and GPU time not aligned to the host clock keeps its own process. The result is a `trace-export` document with the event count.
- Offline input checks each manifest's size and SHA-256 and restores the recorded losses and coverage. Without a manifest, coverage is `unverified` (or `unverified_merge` for merged files), and `stream-order` falls back to a heuristic with a caution.

## Measurement graphs

A graph measures 1–8 edges over 1–8 named endpoints from one capture (`schemas/measurement-graph-spec.schema.json`, schema `3.0`):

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

- `target.process_start_time` is optional; `measure` reads it and checks it around attach.
- Either every edge sets `samples`, or the graph sets `duration_ms`. `max_events` caps the capture.
- Collectors attach once per unique endpoint. Uprobes have no limit; CUDA endpoints share the 8 Agent filters; syscall, tracepoint, and USDT endpoints share 2 Linux slots.
- Each edge correlates on its own (`schemas/measurement-graph-result.schema.json`, schema `3.0`). Validation errors on any edge fail before collection with no artifact written; if an edge fails after collection has run, the command fails with `details.edge` while still writing the shared Event JSONL for offline `measure --input`.
