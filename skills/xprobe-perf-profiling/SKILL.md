---
name: xprobe-perf-profiling
description: Profile live Linux CPU, CPython (stacks & GIL), syscall, and NVIDIA CUDA/PyTorch/vLLM workloads with xprobe. Use to investigate GPU idle bubbles, busy-GPU inefficiency (short-kernel overhead, small grids, cross-stream blocking, low-bandwidth or pageable copies), Python GIL contention, CPU hotspots, syscall stalls, tail latency spikes, multi-GPU/multi-process stragglers, or before/after and cross-regime trace diffs; to write one-off Python/jq scripts over xprobe JSON/JSONL traces; or to embed profiling into automated performance optimization and RSI loops.
---

# Profile Linux & ML workloads with xprobe

`xprobe` profiles live Linux CPU, Python, syscall, and CUDA processes (or re-analyzes saved traces). If `xprobe` is not installed yet (or lacks a selector/flag below), install or upgrade with `pip install -U xprobe` (Linux x86_64, glibc ≥ 2.28). When stdout is piped, every command writes one JSON document to stdout alongside raw JSONL artifacts. Run `xprobe --help` and `xprobe measure --help` for full modes, selectors, policies, and flags.

## Pick a mode

| Need | Command | Notes |
| --- | --- | --- |
| Check host/container permissions | `xprobe doctor` | Read-only; run first when eBPF, perf, ptrace, or CUPTI access is unknown |
| List CUDA PIDs under a root | `xprobe discover --pid "$ROOT"` | Uses NVML; inside containers (`NVML_PID_NAMESPACE_MISMATCH`) check `procfs_hints` (`libcuda` / `/dev/nvidia*`) |
| Check selectors or CUPTI Agent status | `xprobe validate --pid "$PID" --from A --to B --match exact` | Read-only; reports `requirements.agent_activation` (`already_loaded` vs `injection_required`) |
| Python stacks, GIL & native waits | `xprobe measure --pid "$PID" --python-sample --duration-ms 2000` | CPython 3.9–3.14; ptrace only (no eBPF/perf/injection); sweeps slow down automatically on high-thread processes |
| Native CPU callchain hotspots | `xprobe measure --pid "$PID" --cpu-sample --duration-ms 2000 --events-out cpu.jsonl` | Needs perf events; 999 Hz; writes every timestamped sample to JSONL |
| Syscall count & duration totals | `xprobe measure --pid "$PID" --syscall-aggregate --duration-ms 2000` | Needs eBPF |
| GPU kernel totals | `xprobe measure --pid "$PID" --from cuda:kernel_start --to cuda:kernel_end --match exact --aggregate --duration-ms 2000` | Aggregates **one** activity kind per run; low overhead, good for checking kernel names and rate |
| GPU memcpy totals (pageable vs pinned) | `xprobe measure --pid "$PID" --from cuda:memcpy_start --to cuda:memcpy_end --match exact --aggregate --duration-ms 2000` | Splits by `src_memory`/`dst_memory` (also present on Event JSONL copy records); use `cuda:memset_*` for memset |
| Exact A → B latency + Event JSONL | `xprobe measure --pid "$PID" --from cuda:launch_api:exit --to cuda:kernel_start --match exact --samples 200` | `exact` pairs any CUDA API with every kernel, copy, memset, or traced graph it issued; for CUDA Graph replays use `cuda:runtime_api:cudaGraphLaunch:entry` (see [selectors.md](references/selectors.md)) |
| NVTX v2/v3 range timing | `xprobe measure --pid "$PID" --from 'cuda:nvtx_range_start:name~^step$' --to 'cuda:nvtx_range_end:name~^step$' --match exact --duration-ms 2000` | Attaches live without restart; prefix `domain=NAME:` for one domain; summarize with `analyze_trace.py` (`nvtx.by_name`) |
| Whole CUDA Graph replay (low overhead) | `xprobe measure --pid "$PID" --from cuda:graph_start --to cuda:graph_end --match exact --duration-ms 2000` | One pair per replay (`attributes.graph_id`); needs `XPROBE_CUPTI_GRAPH_TRACE=1` + `CUDA_INJECTION64_PATH` at startup; summarize with `analyze_trace.py` |
| Full GPU timeline / stream gaps / idle | `xprobe measure --pid "$PID" --from cuda:kernel_end --to cuda:kernel_start --match stream-order --duration-ms 500 --events-out trace.jsonl` | Captures all GPU activity (`all_gpu_activity: true`); start short (500 ms) or check `--aggregate` first to avoid `EVENT_RATE_TOO_HIGH` |
| Up to 8 edges in one capture | `xprobe measure --spec graph.json` | Shares one capture and 8 CUPTI filters |
| Wait for rare GPU bubble / gap / spike | `xprobe measure --pid "$PID" --trigger-idle-ms 10 --pre-ms 50 --post-ms 50 --events-out spikes` | In-Agent ring; writes `window-N.events.jsonl` |
| Re-correlate saved Event JSONL offline | `xprobe measure --input trace.jsonl --from A --to B --match exact` | No live attach needed |
| Same-window cgroup / thread / NVML snapshot | `xprobe measure --pid "$PID" --triage --duration-ms 2000` | Read raw inventories; `findings` are rule-based leads to check |

## What xprobe data can answer

Do not stop at "GPU busy% looks high" or "no large idle gaps." Treat `xprobe` captures as structured data across three open lenses, chosen to fit your workload rather than a fixed script:

- **Idle & stalls**: GPU idle bubbles (`devices[].top_idle_gaps`), blocked host threads (`native_waits`, GIL contention, syscalls), pageable/synchronous copies (`memcpy.by_memory`), rare tail spikes (`--trigger-*`), and multi-rank stragglers (multi-trace `analyze_trace.py`).
- **Busy-GPU efficiency**: a 95–99% busy GPU can still waste time on tiny kernels, small grids that under-fill SMs, low-bandwidth or fragmented copies, or an auxiliary stream hogging SMs while a main compute stream stalls. `scripts/analyze_trace.py` reports `kernels.overlap_factor`, `kernels.short_kernels`, `kernels.under_sm_grid` (when you pass `--sm-count N`), per-kernel `launch_variants` (`grid_blocks`, `threads_per_block`), `memcpy.small_copies` and `memcpy.by_memory` (`bandwidth_gbps`), and `streams[].top_gaps` with `other_streams_busy_ns` and `concurrent_other_streams`. Combine these measurements with your workload's tensor shapes, hardware specs, and source code to judge whether a kernel or transfer is reasonable.
- **Cross-regime & before/after diffs**: fallback paths, implicit copies, and threshold switches often appear only at specific batch sizes, input shapes, or configs. Capture short comparable windows (`500 ms` is usually plenty for steady loops) and run `scripts/analyze_trace.py --diff base.jsonl candidate.jsonl` to surface added/removed kernels, copy changes, and NVTX shifts.

## Combining captures & avoiding observation distortion

Because concurrent captures on one host share `CLOCK_MONOTONIC`, combining two simple modes often answers questions no single capture can. Examples of what combinations unlock (inspect `xprobe measure --help`, `validate`, and the references below to design captures for your target):

- **GPU timeline + host Python/CPU stacks**: run `stream-order` alongside `--python-sample` and/or `--cpu-sample` on the same worker, then slice any GPU idle gap with `scripts/analyze_trace.py trace.jsonl --slice-gap 1 --python-samples py.jsonl --cpu-samples cpu.jsonl` to see what the host was executing or blocked on during the bubble (for samples from a separate upstream API/scheduler PID, join by `CLOCK_MONOTONIC` in Python as in [pytorch.md](references/pytorch.md)).
- **Rare GPU trigger + concurrent host sampling**: wait on `--trigger-idle-ms` / `--trigger-gap-ms` while collecting Python or CPU samples, then pass the triggered window's timestamps to `scripts/analyze_trace.py window-1.events.jsonl --around START:END --python-samples py.jsonl`.
- **Multi-rank / multi-process comparison**: run concurrent `stream-order` captures across ranks on one host and pass all traces to `scripts/analyze_trace.py rank0.jsonl rank1.jsonl ...` (extend `--comm-kernel` for non-NCCL collectives) to compare compute, comm-only, and idle shares over their shared window.
- **Isolate CUPTI overhead on large CUDA Graphs**: kernel-level CUPTI tracing (`stream-order` / `cuda:kernel_*`) on graphs with hundreds or thousands of nodes adds measurable host overhead inside `cuGraphLaunch` / `CUDAGraph.replay()`, which can look like a fake host sync gap. Before diagnosing a host stall around graph replay, check an unprofiled latency baseline, use whole-graph `cuda:graph_start|graph_end` for replay timing, or run `--python-sample` / `--cpu-sample` **without `--cuda`** for clean host CPU attribution.

## References & bundled analyzer

- **Analyzer**: run `scripts/analyze_trace.py` **from this skill's directory** (not the target repo CWD) instead of hand-writing Event JSONL pairing code. It computes per-GPU busy/idle/compute/comm/transfer/graph budgets, kernel launch geometry (`grid_blocks`, `threads_per_block`), `overlap_factor`, `short_kernels`, `--sm-count` `under_sm_grid`, `memcpy` bandwidth and `by_memory` / `small_copies`, `nvtx` range totals, per-stream gaps with concurrent other-stream activity, vertical slices with Python/CPU stacks, two-trace `--diff`, and concurrent multi-rank comparisons.
- **Data shapes & scripts**: read [data-format.md](references/data-format.md) for stdout keys, artifact paths, Event/CPU/Python JSONL layouts, `analyze_trace.py` fields, safe pairing keys, API-to-Python joins, clock conversion, and quality/warning codes.
- **PyTorch targets**: read [pytorch.md](references/pytorch.md) for eager, `torch.compile`/Triton, CUDA Graph replay (per kernel and whole-graph), `emit_nvtx`, training steps (autograd thread & pageable/sync copies), and two-process prefill/decode serving artifacts and recipes.
- **Selectors, policies, tuning & graphs**: read [selectors.md](references/selectors.md) and `examples/` (`request-path-graph.json`, `kernel-duration.json`).

## Runtime limits & common pitfalls

- **Scope & CUDA collector**: profile only the user-specified target PID; never alter system services, kernel settings, or host permissions (report `xprobe doctor` output instead). Check `xprobe validate` first; live CUDA `measure` loads `libxprobe-cupti.so` into the target, disables callbacks on stop, and reuses the mapped library on later runs (`CUPTI_AGENT_ALREADY_LOADED`), even if its file on disk was removed.
- **Multi-process targets & PID choice**: `discover` lists CUDA workers only, not API/scheduler/dataloader PIDs. Don't pass a non-CUDA parent or API PID to GPU modes (`CUDA_CONTEXT_NOT_FOUND`); locate host PIDs with `ps` and run concurrent captures when both sides matter.
- **Containers**: run `xprobe` in the target's PID and mount namespaces so ptrace, procfs, and the Agent `.so` path resolve inside the same view.
- **One CUDA session / subscriber per PID**: two concurrent CUDA `measure` runs on one PID fail with `CUPTI_AGENT_BUSY` (combine edges in a graph; `--python-sample` and `--cpu-sample` can run concurrently with CUDA `measure`). `torch.profiler` without `TEARDOWN_CUPTI=1` keeps the CUPTI subscriber for the process lifetime (`CUPTI_NOT_AVAILABLE`); with `TEARDOWN_CUPTI=1`, xprobe and `torch.profiler` can take turns — unless the target routed NVTX or whole-graph tracing (both keep xprobe's subscriber for the process lifetime).
- **NVTX (live attach vs startup)**: `measure` attaches to a running target's NVTX libraries when capture starts (`NVTX_ATTACHED_AFTER_START`), so `torch.cuda.nvtx` and ASCII names work without a restart. Strings registered or domains created before capture starts stay unnamed (`NVTX_RANGES_UNNAMED` / default domain), and stripped NVTX v3 libraries cannot be found — start the target with `NVTX_INJECTION64_PATH` set to the Agent when those matter.
- **CUDA Graph whole-graph tracing**: `cuda:graph_start|graph_end` needs `XPROBE_CUPTI_GRAPH_TRACE=1` and `CUDA_INJECTION64_PATH` at startup (can be set alongside `NVTX_INJECTION64_PATH`; Agent `.so` is under `<env>/libexec/xprobe/cuda12|cuda13` or `~/.local/lib/xprobe/cuda12|cuda13`). Capture `cuda:graph_*` separately from `cuda:kernel_*` and `stream-order` (CUPTI reports one or the other); on CUDA 12 CUPTI delivers graph records at stop (`--duration-ms`), while CUDA 13 also supports `--samples` and triggers.
- **Duration, sample & clock rules**: live `measure` needs `--samples` or `--duration-ms` (inventories: `--duration-ms` only; `--trigger-*`: `--windows` / `--timeout-ms`). Never mix PIDs in `measure --input` or subtract raw `cupti` timestamps from host timestamps.
- **Check completeness**: `status == "completed"` can still hide drops, unnamed NVTX ranges, or clock drift. Check `warnings`, `dropped == 0`, `quality.verdict` (`NAME_TRUNCATED` on `--aggregate`; `CLOCK_INVERTED_PAIRS` / `CUPTI_RECORDS_BEFORE_ARM` on CUPTI clock drift — GPU-only `start → end` spans are unaffected), `collection.lost_samples == 0`, and `all_gpu_activity == true` for GPU idle time.
