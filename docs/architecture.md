# Architecture

How xprobe is structured and how data moves through it.

## Overview

```text
human or AI agent
        |
        | doctor | discover | validate | measure
        | versioned JSON + raw JSONL
        v
xprobe CLI
        |
        +-- core:       procfs identity, ELF/symbol/layout resolution, validation, ptrace injection, clock anchors
        +-- collector:  PID-scoped eBPF, perf CPU sampling, external CPython reading, CUPTI Agent control & ABI
        +-- correlator: pairing policies, span evaluation, statistics, quality verdicts
        +-- exporter:   Event JSONL, capture manifests, Chrome Trace Event Format
        v
live Linux process or saved capture files
```

xprobe has no daemon and no persistent session API. Each foreground `measure` owns attachment, collection, correlation, logical CUPTI stop, and cleanup.

## Workspace layout

| Path | Role |
| --- | --- |
| `xprobe/cli` | Public commands (`doctor`, `discover`, `validate`, `measure`), rendering, exit codes, orchestration |
| `xprobe/core` | `doctor`, process identity, `discover`, ELF/USDT/Python layout resolution, `validate`, ptrace injection, wall-clock anchoring, triage rules |
| `xprobe/protocol` | Strict serde types and generated JSON Schemas (`schemas/`) |
| `xprobe/collector` | eBPF uprobes/syscalls/tracepoints/USDT, perf CPU sampling, external CPython sampling, CUPTI control protocol & ABI decoding |
| `xprobe/correlator` | Pairing policies, trigger span evaluation, statistics, quality verdicts |
| `xprobe/exporter` | Event JSONL, `.manifest.json`, and Chrome Trace Event Format |
| `bpf/` | PID-scoped eBPF programs (uprobe, USDT, syscall, tracepoint, syscall aggregate) |
| `cupti/` | Reusable in-process CUPTI callback, activity, ring, and aggregate Agent (`libxprobe-cupti.so`); `src/agent/common/` is shared with the ROCm Agent |
| `rocm/` | Experimental Agent for HIP processes on rocprofiler-sdk (`libxprobe-rocm.so`) |

## Process identity and discovery

- Target processes are identified by `(pid, /proc/<pid>/stat start_time)` and re-verified around metadata inspection and attach. Reuse returns `TARGET_REUSED`; exit returns `TARGET_EXITED`.
- `discover --pid ROOT` queries NVML for compute processes, verifies ancestry under `ROOT`, and returns confirmed CUDA context holders with process identity, parent PID, command line, and GPU UUIDs. When a container PID namespace hides NVML host PIDs, it also reports `procfs_hints` for processes mapping `libcuda` or holding `/dev/nvidia*` open. It does not attach or pick a worker for you.
- Multi-process and multi-GPU runs invoke one `measure` per PID; concurrent captures on the same host share `CLOCK_MONOTONIC` (and map GPUs by UUID via `cuda_devices`), while CLI correlation stays single-process.

## Symbol, probe, and layout resolution

- **Native ELF**: converts ELF virtual addresses through load segments to file offsets, then through `/proc/<pid>/maps` to runtime addresses (supporting executables, PIE, and shared libraries). `symbol=` is a syntax escape for C++ signatures containing `::`; both plain names and `symbol=` run the same three-step lookup (raw name across dynamic + full symbol tables, then demangled C++ match in dynamic symbols, then in the full symbol table).
- **CPU stacks**: resolves sampled instruction pointers from mapped ELF load segments and text-symbol tables (only loading modules that appear in samples). CPython frames are resolved separately from `/tmp/perf-<pid>.map` when active; native frames remain available otherwise.
- **CPython GC**: parses `.note.stapsdt` in the mapped interpreter or `libpython` and requires both `python:gc__start` and `python:gc__done` markers in one ELF.
- **External CPython layout**: built-in CPython 3.9–3.15 interpreter offsets are checked against `_Py_DebugOffsets` on 3.13+.

## Validation

`validate` is read-only. It resolves host/USDT/syscall probes, parses tracepoint and CUDA selectors, checks policy compatibility, and reports required capabilities. CUPTI activation is one of:

- `not_required`
- `already_loaded`
- `injection_required` — valid when semantic checks pass; sets `target_mutation: true` and emits `TARGET_PROCESS_WILL_BE_MODIFIED`.
- `startup_required` — a `cuda:graph_*` selector on a process that did not start with the Agent and graph tracing on; validation fails with an explicit issue because the Agent cannot trace graphs instantiated before it.

An NVTX selector needs no restart: validation warns `NVTX_ATTACHED_AFTER_START` because, unless the target started with `NVTX_INJECTION64_PATH`, the Agent attaches to its NVTX libraries when capture starts.

CPU sampling, syscall aggregation, and measurement graphs each have their own validation response shapes without attaching.

## Collection paths

### Host eBPF (`bpf/`, `xprobe/collector`)
- **Uprobes**: one PID-scoped `uprobe`/`uretprobe` per unique endpoint. With `--samples`, host collectors hand over events as they arrive and stop once enough pairs match, so calls already running at attach do not use up the count.
- **Syscalls**: shared raw `sys_enter`/`sys_exit` links filtering PID and up to two syscall numbers before reading the six scalar ABI registers (entry) and return value (exit), through the build architecture's `pt_regs` layout (x86_64 or arm64). Names and numbers come from one per-architecture table in `xprobe/core/src/syscalls.rs`. Pointer arguments are never dereferenced.
- **Tracepoints & CPython GC USDT**: record identity and timestamps only; both endpoint links attach before arming so setup events cannot leak in.
- **Syscall aggregate**: PID-filtered raw entry/exit programs aggregating into a fixed in-flight map and a per-CPU hash map (a full map counts the calls it could not hold), merged in userspace with selector hints.
- Rust ownership detaches all links on every return path.

### CPU and external Python sampling
- **`--cpu-sample`**: opens software CPU-clock perf events per target thread with `CLOCK_MONOTONIC` timestamps and periods, keeps every sample with an index into the distinct callchains, writes them as JSONL, and resolves native ELF + optional `/tmp/perf-<pid>.map` frames while keeping loss, truncation, and symbol-coverage counters visible.
- **`--python-sample`**: reads CPython 3.9–3.15 interpreter memory from outside the target via `process_vm_readv` (no perf events, eBPF, `-X perf`, or injection; needs ptrace access). Samples the GIL holder at `--python-hz` (default 999) and sweeps all threads up to 100 times a second within 6,400 stack reads a second (`--python-threads-hz` fixes the rate), keeps every sample, discards inconsistent reads, and reads `/proc/<pid>/task/<tid>/syscall` for blocked threads' native waits. Writes every timestamped sample (`CLOCK_MONOTONIC`) to a JSONL artifact.

### CUDA / CUPTI (`cupti/`, `xprobe/collector/src/cupti.rs`)
- Separate `libxprobe-cupti.so` builds link `libcupti.so.12` and `libcupti.so.13` from one source and ABI.
- Control protocol v6 sends `ARM`, `SNAPSHOT`, `STOP`, and `CLOSE` over a mode-0600 Unix socket with up to eight endpoint filters and three capture modes:
  - **Exact**: records matching events up to `--max-events` and returns contiguous deltas on `SNAPSHOT`/`STOP`.
  - **Aggregate**: updates a fixed `--max-groups` hash table in the Agent for kernel, memcpy (with `src_memory`/`dst_memory`), and memset summaries.
  - **Ring (`--trigger-*`)**: keeps the newest `--max-events` records in a ring protected by per-slot CAS ownership bits while the CLI evaluates device idle, stream gap, activity duration, or CUDA edge latency spans on each snapshot and writes `--pre-ms`/`--post-ms` windows around firing spans.
- Online injection uses Linux x86_64 or aarch64 ptrace (same mount namespace required) to remotely call `dlopen`, `dlsym`, and `xprobe_cupti_agent_start`:
  - **Thread choice**: the calls run on a thread stopped inside a system call, with its instruction pointer outside the dynamic loader, on the main thread's `[stack]` or a guarded pthread stack with at least 256 KiB below its stack pointer; a thread on a signal stack or a stack without a guard below it is skipped. The loader check is a heuristic: a thread blocked inside a library constructor or the allocator can still hold their locks. They never run on the Agent's own `xprobe-agent` thread, and a target in a group-stop is not injected. On aarch64, threads in a call that would restart its full timeout (a `nanosleep`, or a timed futex, `ppoll`, or `pselect6`) are chosen last.
  - **Remote state**: the strings the calls read (Agent path, socket path, symbol name) are written below the borrowed thread's stack pointer, so no remote allocation runs. Afterwards the overwritten stack bytes and every register are restored, including the floating-point/SIMD registers (`NT_PRFPREG`): on aarch64 that covers every vector register a system call preserves, and on x86_64 the SSE registers but not the upper halves of AVX registers. Signals that arrive meanwhile are delivered after detach, to the thread when it stopped for a signal and to the process otherwise, without their `siginfo` payload. A borrowed thread whose system call restarts through `restart_syscall` (a sleep with a timeout) may restart it with its full timeout.
  - **Failure**: a call still running at `--timeout-ms`, or one that faults before returning, is interrupted and reported as `CLEANUP_FAILED`. It may have stopped inside the dynamic loader with its lock held, so the target can hang on its next `dlopen` and should be restarted. Each restore step (stack, vector and general registers, ptrace attachment) is attempted even after one fails, and any failure is reported the same way.
  - `STOP`/`CLOSE` disable CUPTI logically without ever calling `dlclose`.
- Activity timestamps normalize to `CLOCK_MONOTONIC` when runtime alignment is verified; otherwise GPU-only spans stay in the `cupti` clock and cross CPU/GPU subtraction fails with `CLOCK_ALIGNMENT_FAILED`.
- NVTX ranges are routed either from startup (`NVTX_INJECTION64_PATH`) or by attaching the target's NVTX libraries when capture starts, which cannot name strings or domains registered before then; see [NVTX ranges](cupti-agent.md#nvtx-ranges).
- Whole-graph CUDA Graph tracing requires the Agent at startup with `XPROBE_CUPTI_GRAPH_TRACE=1`, so it can trace every graph the target instantiates; see [CUDA Graph tracing](cupti-agent.md#cuda-graph-tracing).

### HIP / rocprofiler-sdk (`rocm/`)
An experimental second Agent records HIP calls, kernels, and copies of AMD GPU processes for `hip:` selectors. It uses the CUPTI Agent's control protocol, capture storage, and record format, so injection, decoding, correlation, and export are the same code. See [ROCm Agent](rocm-agent.md).

### Triage snapshot (`--triage`)
Runs procfs `schedstat`, cgroup `cpu.stat`, CPU sampling, external Python sampling (when CPython), syscall aggregate, NVML device health, and CUDA kernel aggregate concurrently in one window. Each full inventory is written to its own artifact; rule-based `findings` in `xprobe/core/src/triage.rs` are optional hints over those summaries.

## Correlation, manifests, and schemas

Single-edge and measurement-graph live runs share one capture loop (attach, poll, timeout, CUPTI stop, cleanup, artifact write). A graph validates once and correlates each edge independently without implying cross-edge causality.

| Policy | Pairing | Confidence |
| --- | --- | --- |
| `exact` | CUDA API ↔ the kernel, copy, or memset it issued (CUPTI correlation ID), same CUDA API entry ↔ exit, kernel/memcpy/memset start ↔ end, NVTX range ID, or same-thread syscall/CPython GC | exact |
| `first-after` | First unused end at or after each start | heuristic |
| `nearest` | Nearest unused end by timestamp | heuristic |
| `stack-nested` | Per-thread LIFO host entry/return | high |
| `stream-order` | Activity end to next kernel, copy, or memset start on the same device/context/stream | high |

Live event captures write Event JSONL plus `<artifact>.manifest.json` (schema `1.0`) recording target identity, `CLOCK_MONOTONIC` window, `wall_clock` UTC anchors (`xprobe/core/src/clock.rs`), `all_gpu_activity`, `cuda_devices` UUIDs and device limits, losses, and SHA-256 (`--format chrome` requires `--events-out` and writes no manifest). Offline `measure --input` verifies the manifest and re-correlates deterministically.

### Schema versions & errors
- **Schema `3.0`**: `MeasurementResult`, `AggregateInventoryResult`, `MeasurementGraphSpec`/`ValidationResult`/`Result`, `PythonSampleResult`, `TriageResult`, `TriggerResult`.
- **Schema `2.0`**: `Event` JSONL, `MeasurementSpec`, `CapabilityReport`, `DiscoveryResult`, `ValidationResult`, CPU sample & syscall aggregate results, `ErrorResponse`.
- **Schema `1.0`**: `CaptureManifest`.
- Unknown JSON fields and unsupported schema versions fail deserialization. Malformed data, I/O errors, target exit/reuse, drops, and cleanup failures return explicit JSON errors rather than partial success.
