---
name: xprobe-perf-profiling
description: Profile live Linux CPU, CPython (stacks & GIL), syscall, and NVIDIA CUDA/PyTorch/vLLM workloads with xprobe. Use to find GPU idle bubbles, slow kernels, memory copy bottlenecks, Python GIL contention, CPU hotspots, syscall stalls, tail latency spikes, or multi-GPU/multi-process stragglers; to write one-off Python/jq analysis scripts over xprobe JSON/JSONL traces; or to embed profiling into automated performance optimization and RSI loops.
---

# Profile Linux & ML workloads with xprobe

`xprobe` profiles live Linux CPU, Python, syscall, and CUDA processes (or re-analyzes saved traces). When stdout is piped, every command writes one JSON document to stdout alongside raw JSONL artifacts. Run `xprobe <command> --help` for full flags.

## Pick a mode

| Need | Command | Notes |
| --- | --- | --- |
| Check host/container permissions | `xprobe doctor` | Read-only; run first when eBPF, perf, ptrace, or CUPTI access is unknown |
| List CUDA PIDs under a root | `xprobe discover --pid "$ROOT"` | Uses NVML; inside containers (`NVML_PID_NAMESPACE_MISMATCH`), scan `ps` or `/proc/*/maps` (`libcuda`) |
| Check selectors or injection state | `xprobe validate --pid "$PID" --from A --to B --match exact` | Read-only; reports `requirements.agent_activation` (`already_loaded` vs `injection_required`) |
| Python stacks, GIL & native waits | `xprobe measure --pid "$PID" --python-sample --duration-ms 2000` | CPython 3.9–3.14; ptrace only (no eBPF/perf/injection); lower `--python-threads-hz` if target has >64 threads |
| Native CPU callchain hotspots | `xprobe measure --pid "$PID" --cpu-sample --duration-ms 2000 --frequency-hz 999 --max-groups 2048` | Needs perf events; default 99 Hz / 256 groups is too sparse for short windows |
| Syscall count & duration totals | `xprobe measure --pid "$PID" --syscall-aggregate --duration-ms 2000` | Needs eBPF |
| GPU kernel totals | `xprobe measure --pid "$PID" --from cuda:kernel_start --to cuda:kernel_end --match exact --aggregate --duration-ms 2000` | Aggregates **one** activity kind per run |
| GPU memcpy totals (pageable vs pinned) | `xprobe measure --pid "$PID" --from cuda:memcpy_start --to cuda:memcpy_end --match exact --aggregate --duration-ms 2000` | Groups by `src_memory`/`dst_memory` (`pageable` vs `pinned`), which every copy event also carries; use `cuda:memset_*` for memset |
| Exact A → B latency + Event JSONL | `xprobe measure --pid "$PID" --from cuda:launch_api:exit --to cuda:kernel_start --match exact --samples 200` | `exact` pairs any CUDA API with the kernel, copy, or memset it issued, an API's entry/exit, or an activity's start/end (see [selectors.md](references/selectors.md)) |
| Full GPU timeline / stream gaps / idle | `xprobe measure --pid "$PID" --from cuda:kernel_end --to cuda:kernel_start --match stream-order --duration-ms 2000 --events-out trace.jsonl` | Captures all GPU activity (`all_gpu_activity: true`) |
| Up to 8 edges in one capture | `xprobe measure --spec graph.json` | Shares one capture and 8 CUPTI filters |
| Wait for rare GPU bubble / gap / spike | `xprobe measure --pid "$PID" --trigger-idle-ms 10 --pre-ms 50 --post-ms 50 --events-out spikes` | In-Agent ring; writes `window-N.events.jsonl` |
| Re-correlate saved Event JSONL offline | `xprobe measure --input trace.jsonl --from A --to B --match exact` | No live attach needed |
| Same-window cgroup / thread / NVML snapshot | `xprobe measure --pid "$PID" --triage --duration-ms 2000` | Actual `window_ms` exceeds `--duration-ms` (includes attach); read raw inventories instead of static `findings` |

## Analyze outputs & build scripts

- **Standard GPU analysis**: run `scripts/analyze_trace.py trace.jsonl` for per-GPU busy/idle/compute/comm budgets, top idle and stream gaps, vertical slices (`--slice-gap`, `--slice-outlier`, `--around`, `--python-samples`), and multi-rank comparison (`scripts/analyze_trace.py rank0.jsonl rank1.jsonl ...`).
- **One-off scripts & RSI loops**: read [data-format.md](references/data-format.md) for stdout keys, artifact paths, JSONL shapes, `analyze_trace.py` output fields, Python time-conversion formulas, API-to-Python-caller joins, cross-process alignment, and quality codes.
- **Selectors, policies, tuning & graphs**: read [selectors.md](references/selectors.md) and `examples/` (`request-path-graph.json`, `kernel-duration.json`).

## Runtime limits & validity checks

- **CUPTI injection & install path**: live CUDA capture injects `libxprobe-cupti.so` via ptrace, disables callbacks on stop, and leaves the `.so` mapped (never calls `dlclose`). Do not delete or move the xprobe install directory or venv while an injected process is running, or later attaches fail until the target restarts. Check state with `xprobe validate` or `grep libxprobe-cupti /proc/$PID/maps`.
- **One CUDA session per PID**: running two CUDA `measure` commands on the same PID fails with `CUPTI_AGENT_BUSY`; combine edges in a graph instead. `--python-sample` can run concurrently with CUDA `measure`.
- **Containers & NVTX**: run `xprobe` inside the target's PID and mount namespaces. NVTX ranges require `NVTX_INJECTION64_PATH` before the target's first NVTX call.
- **Duration & sample bounds**: live `measure` requires `--samples` or `--duration-ms`. Inventory modes (`--aggregate`, `--cpu-sample`, `--python-sample`, `--syscall-aggregate`, `--triage`) accept `--duration-ms` only.
- **Cross-process & clocks**: run concurrent `measure --pid` captures across processes or ranks. On one host, `host_monotonic`, `cupti_normalized_to_host_monotonic`, and `--python-sample` share `CLOCK_MONOTONIC`. Never mix PIDs in `measure --input` or subtract raw `cupti` timestamps from host timestamps.
- **Check completeness before trusting numbers**: `status == "completed"` can still hide truncation or drops. Verify:
  - `warnings` is empty (or explicitly understood)
  - `--python-sample`: `collection.over_capacity == 0` (no `PYTHON_SAMPLES_OVER_CAPACITY`)
  - `--cpu-sample`: `collection.lost_samples == 0` (no `CPU_GROUP_CAPACITY_REACHED`)
  - Exact / graph / trigger: `dropped == 0`, check `quality.verdict`, and require `all_gpu_activity == true` when reporting GPU idle time
  - `--aggregate` (no `quality` object): check `collection.completeness`, `dropped_activities == 0`, and `table_utilization`
