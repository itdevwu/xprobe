---
name: xprobe-perf-profiling
description: Profile live Linux CPU, CPython (stacks & GIL), syscall, and NVIDIA CUDA/PyTorch/vLLM workloads with xprobe. Use to find GPU idle bubbles, slow kernels, memory copy bottlenecks, Python GIL contention, CPU hotspots, syscall stalls, tail latency spikes, or multi-GPU/multi-process stragglers; to write one-off Python/jq analysis scripts over xprobe JSON/JSONL traces; or to embed profiling into automated performance optimization and RSI loops.
---

# Profile Linux & ML workloads with xprobe

`xprobe` profiles live Linux CPU, Python, syscall, and CUDA processes (or re-analyzes saved traces) and emits strict JSON to stdout whenever stdout is not a terminal, plus raw JSONL event/sample artifacts. Run `xprobe <command> --help` for full flags.

## Commands

| Need | Command |
| --- | --- |
| Check eBPF, ptrace, NVIDIA, CUDA/CUPTI | `xprobe doctor` |
| List CUDA context holders under a PID | `xprobe discover --pid "$ROOT"` |
| Dry-run selectors, symbols, or injection | `xprobe validate --pid "$PID" --from A --to B --match exact` |
| Python stacks & GIL holder (CPython 3.9–3.14) | `xprobe measure --pid "$PID" --python-sample --duration-ms 2000` |
| Native CPU callchain hotspots | `xprobe measure --pid "$PID" --cpu-sample --duration-ms 2000` |
| Syscall count & duration totals | `xprobe measure --pid "$PID" --syscall-aggregate --duration-ms 2000` |
| GPU kernel / memcpy / memset totals | `xprobe measure --pid "$PID" --from cuda:kernel_start --to cuda:kernel_end --match exact --aggregate --duration-ms 2000` |
| Exact A → B latency (with Event JSONL) | `xprobe measure --pid "$PID" --from cuda:launch_api:exit --to cuda:kernel_start --match exact --samples 200` |
| Full GPU timeline / stream gaps / idle | `xprobe measure --pid "$PID" --from cuda:kernel_end --to cuda:kernel_start --match stream-order --duration-ms 2000 --events-out trace.jsonl` |
| Up to 8 edges in one capture | `xprobe measure --spec graph.json` |
| Wait for rare GPU bubble / gap / spike | `xprobe measure --pid "$PID" --trigger-idle-ms 10 --pre-ms 50 --post-ms 50 --events-out spikes` |
| Re-correlate a saved Event JSONL offline | `xprobe measure --input trace.jsonl --from A --to B --match exact` |
| Same-window cgroup / thread / NVML snapshot | `xprobe measure --pid "$PID" --triage --duration-ms 2000` |

With `--triage`, read the raw inline inventories (`threads`, `cgroup`, `gpu_devices`, `cpu_hotspots`, `python_hotspots`, `syscalls`, `gpu_activity`) rather than relying on its static `findings` ranking.

## Analyze outputs & build scripts

- **Standard GPU analysis**: run `scripts/analyze_trace.py trace.jsonl` for per-GPU busy/idle/compute/comm budgets, top idle and stream gaps, kernel/memcpy stats, vertical time slices (`--slice-gap`, `--slice-outlier`, `--around`, `--python-samples`), or multi-rank comparison (`scripts/analyze_trace.py rank0.jsonl rank1.jsonl ...`).
- **Custom one-off scripts & RSI loops**: read [data-format.md](references/data-format.md) before writing Python/`jq` scripts. It gives the exact stdout keys, artifact file paths per mode, real JSONL line shapes, pairing keys, clock conversion math, and ready patterns for cross-source, cross-process, log-aligned, and before/after RSI comparisons.
- **Selectors, policies, and graph specs**: see [selectors.md](references/selectors.md) and the two templates under `examples/` (`request-path-graph.json`, `kernel-duration.json`).

## Hard constraints

- **Missing CLI / containers**: if `xprobe` is absent, install with `pip install xprobe` (or check `xprobe doctor`). A host process cannot inject CUPTI into a container with a different mount namespace; run `xprobe` inside the target's PID and mount namespaces.
- **CUDA injection & NVTX**: live CUDA capture attaches via ptrace and leaves the CUPTI `.so` mapped (logically disabled after stop). NVTX ranges require `NVTX_INJECTION64_PATH` set before the target's first NVTX call.
- **Process discovery**: `discover` lists NVML CUDA context holders only; locate pure CPU/Python/gateway PIDs with `ps` or workload metadata.
- **Flag bounds**: live `measure` requires `--samples` or `--duration-ms`. Inventory modes (`--aggregate`, `--cpu-sample`, `--python-sample`, `--syscall-aggregate`, `--triage`) accept `--duration-ms` only.
- **Cross-process & clocks**: run concurrent `xprobe measure --pid ...` commands to profile multiple processes or ranks. On one host, `host_monotonic`, `cupti_normalized_to_host_monotonic`, and Python sample `timestamp_ns` share `CLOCK_MONOTONIC` and can be joined directly in Python (or compared with `scripts/analyze_trace.py`). Never pass mixed-PID artifacts to `measure --input`, and never subtract raw `cupti` timestamps from host timestamps.
- **Accounting**: a single-stream gap is not GPU idle time, and summed concurrent kernel durations are not wall time. Always check `quality.verdict`, `dropped`, and `all_gpu_activity` before acting on numbers.
