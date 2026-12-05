# Precision and overhead benchmarks

## Sample measurements

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/xprobe-bench-dark.svg">
    <img alt="Measured xprobe profiling overhead across Python external sampling, CPU sampling, uprobes, CUPTI, perf, and py-spy" src="assets/xprobe-bench-light.svg" width="880">
  </picture>
</p>

One run on WSL2 with an RTX 3060 Laptop GPU (xprobe 0.7), measured as the ratio of target throughput without vs. with profiling over 2 s per case (lower is better; `1.00` = zero overhead):

| Collector | Workload | Throughput ratio | Event / sample rate |
| --- | --- | --- | --- |
| CUPTI callbacks + activity | Paced kernels | 1.0005 | ~6,800 events/s |
| CUPTI callbacks + activity | Empty-launch stress | 1.285 | ~2.7 µs per launch |
| Uprobe entry + return | Native function | 1.042 | ~1,300 pairs/s |
| CPU sampling (`--cpu-sample`) | Native | 1.011 | 199 Hz |
| CPU sampling (`--cpu-sample`) | CPython 3.12 (`-X perf`) | 1.027 | 199 Hz |
| CPython GC USDT | CPython 3.12 | 1.020 | GC lifecycles |
| External Python sampling (32-frame stack) | CPython 3.10 | 0.991 | Captured at 2,000 Hz GIL (current default: 999 Hz), p50 read 68 µs |
| External Python sampling (32-frame stack) | CPython 3.12 | 0.984 | Captured at 2,000 Hz GIL (current default: 999 Hz), p50 read 39 µs |
| `perf record` | Native | 1.009 | 199 Hz |
| `py-spy record` (default, pauses target) | CPython 3.12 | 1.184 | 199 Hz |

Per-event cost varies with kernel version, virtualization, and workload shape; re-run on your target host before drawing conclusions.

## Running the benchmarks

Profilers never coexist in the same target process, and every suite emits one JSON report.

### CPU and Python (`just benchmark-cpu` / `just benchmark-cpu-host`)

```bash
just benchmark-cpu
```

Runs inside a pinned capability-limited container (`just benchmark-cpu-host` runs directly on a Linux host with `perf`, `py-spy`, CPython 3.12+ `-X perf`, and perf/eBPF permissions). Compares baseline, xprobe CPU sampling, syscall aggregate, exact uprobe/GC USDT (using inventory selector hints), `perf`, and `py-spy`. Reports throughput, collector CPU/RSS, target RSS, artifact size, sample loss, and symbol coverage, failing on drops or missing symbols.

### External CPython sampler (`just benchmark-python-sampling`)

```bash
just benchmark-python-sampling
```

Runs a 32-frame hot Python leaf in `python:3.10` and `python:3.12` containers (3 runs each, baseline vs. `--python-sample` defaults, currently 999 Hz) and checks the median throughput ratio against the `1.02` target along with achieved GIL Hz, discarded reads, and read latency. CPython <3.11 reads one frame per syscall; 3.11+ reads the contiguous frame stack at once.

### GPU callback overhead and timing precision (`just benchmark-gpu`)

```bash
just benchmark-gpu
```

Compares CUPTI kernel duration against an independent CUDA Event timer (fails above `max(250 µs, 10%)`), and measures host wall time with vs. without the CUPTI Agent on 5×1,000 empty launches (high-rate stress) and 5×200 ~1 ms paced kernels (checked against `<2%` overhead when `<10,000 events/s`; `25x` ceiling catches broken instrumentation). Keep the complete JSON output (includes GPU model, driver, compute capability, and drop counters).

### Aggregate vs. raw GPU capture (`just benchmark-aggregate`)

```bash
just benchmark-aggregate
```

Captures one high-rate two-kernel CUDA target first as raw exact events and then into a 4-slot aggregate table. Verifies zero drops, exact 2-group retention without table saturation, and lower collector CPU, collector peak RSS (`wait4`), target RSS growth (procfs), and artifact size for aggregate mode.

### Multi-process CUDA workers (`just benchmark-multiprocess`)

```bash
just benchmark-multiprocess
```

Spawns 1, 2, and 4 CUDA workers, discovers them via `discover`, gathers selector hints from one worker, validates all workers, and runs concurrent per-worker specs. Fails on identity mismatch, missing injection warnings, path reuse, non-overlapping windows, or drops, and reports per-worker overhead and timing.

### PyTorch end-to-end (`just benchmark-pytorch`)

```bash
just benchmark-pytorch
```

Measures warmed-up `torch.mm` + stream synchronization across a baseline process, a preloaded Agent process measured idle and under active xprobe capture, and a separate `torch.profiler` process (so CUPTI subscribers never collide). Reports throughput ratios (against the `1.05` target and `25x` ceiling), sample quality, drops, and buffer utilization.
