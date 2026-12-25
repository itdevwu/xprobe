<div align="center">
  <h1>
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xprobe-wordmark-dark.svg">
      <img src="docs/assets/xprobe-wordmark-light.svg" alt="xprobe" width="240">
    </picture>
  </h1>
  <p><strong>Minimizing friction on the path to RSI.</strong></p>
  <p>Live Linux CPU, Python, syscall, and CUDA profiler for AI agents and engineers.</p>
  <p>
    <a href="https://github.com/itdevwu/xprobe/actions/workflows/ci.yml"><img alt="CI status" src="https://img.shields.io/github/actions/workflow/status/itdevwu/xprobe/ci.yml?branch=master&amp;style=for-the-badge&amp;label=CI"></a>
    <a href="https://github.com/itdevwu/xprobe/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/itdevwu/xprobe?style=for-the-badge&amp;sort=semver"></a>
    <a href="LICENSE"><img alt="Apache-2.0 license" src="https://img.shields.io/github/license/itdevwu/xprobe?style=for-the-badge&amp;label=License"></a>
    <a href="#-support"><img alt="CUDA 12.x and 13.x" src="https://img.shields.io/badge/CUDA-12.x%20%7C%2013.x-76B900?style=for-the-badge&amp;logo=nvidia&amp;logoColor=white"></a>
  </p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xprobe-flow-dark.svg">
    <img alt="Live xprobe captures align a GPU idle bubble with Python GIL stacks on CLOCK_MONOTONIC, feed JSONL into an agent script, and verify an RSI optimization loop" src="docs/assets/xprobe-flow-light.svg" width="880">
  </picture>
</p>

<p align="center"><sub>Illustrative RSI loop: live GPU bubble + Python GIL capture aligned on <code>CLOCK_MONOTONIC</code>, sliced in JSONL, patched, and re-verified.</sub></p>

## ⚡ Why xprobe?

xprobe attaches to a running Linux process and puts its CPU, CPython, syscall, and CUDA activity on one `CLOCK_MONOTONIC` timeline. Every command prints JSON, so a script or an AI agent can read the result directly and run the next experiment, which is what a recursive self-improvement (RSI) loop needs.

| Capability | `xprobe` | `perf` | `py-spy` | `nsys` | `torch.profiler` |
| --- | :---: | :---: | :---: | :---: | :---: |
| Attach to a running process | ✅<sup>1</sup> | ✅ | ✅ | ❌ | ⚠️<sup>2</sup> |
| CUDA kernels and copies | ✅ | ❌ | ❌ | ✅ | ✅ |
| CUDA API call → GPU work correlation | ✅ | ❌ | ❌ | ✅ | ✅ |
| Python stacks without code changes | ✅ | ⚠️<sup>3</sup> | ✅ | ⚠️<sup>4</sup> | ❌ |
| GIL holder | ✅ | ❌ | ✅ | ❌ | ❌ |
| Native CPU stacks | ✅ | ✅ | ⚠️<sup>5</sup> | ✅ | ❌ |
| Syscall timing | ✅ | ✅ | ❌ | ⚠️<sup>6</sup> | ❌ |
| CPU, Python, syscall, and GPU on one clock | ✅ | ❌ | ❌ | ✅ | ⚠️ |
| Capture around a rare GPU idle gap, stream gap, or latency spike | ✅ | ❌ | ❌ | ❌ | ❌ |
| JSON result from every run | ✅ | ⚠️ | ⚠️ | ⚠️ | ⚠️ |
| Multi-process and multi-GPU alignment | ✅ | ⚠️ | ❌ | ✅ | ⚠️ |
| Timeline GUI | ✅<sup>7</sup> | ⚠️ | ⚠️ | ✅ | ✅ |
| Theoretical occupancy and grid size per kernel | ✅<sup>8</sup> | ❌ | ❌ | ✅ | ✅ |
| GPU hardware counters | ❌<sup>9</sup> | ❌ | ❌ | ⚠️ | ❌ |

<sub>⚠️ needs an extra step or covers part of it. 1. Whole-graph CUDA Graph timing needs the Agent loaded at startup, and NVTX strings registered before the attach stay unnamed. 2. With `KINETO_USE_DAEMON` set when the process starts. 3. CPython 3.12+ started with `-X perf`. 4. When `nsys` launches the process. 5. With `--native`. 6. OS runtime library calls. 7. `--format chrome` opens in Perfetto with kernel, copy, API, and NVTX slices, launch arrows, and idle gaps. 8. From the Skill's `analyze_trace.py`, using each kernel's registers and shared memory and the device limits. 9. Use `ncu`.</sub>

## 📦 Install

### CLI (Linux x86_64 / aarch64, glibc ≥ 2.28)

```bash
pip install xprobe
```

Ships the CLI plus CUDA 12 and CUDA 13 CUPTI Agents (zero Python dependencies). For the standalone archive installer (no Python required), custom prefixes, upgrades, and verification, see [Installation](docs/installation.md).

### AI Agent Skill (Claude Code, Codex, Cursor)

```bash
npx skills add itdevwu/xprobe
```

Installs the [`xprobe-perf-profiling`](skills/xprobe-perf-profiling/SKILL.md) skill from [skills.sh](https://skills.sh) with artifact layouts, scripting recipes, and the bundled `analyze_trace.py` analyzer. To pin a release, see [Installation](docs/installation.md#ai-agent-skill).

## 📊 Measured overhead

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xprobe-bench-dark.svg">
    <img alt="Measured xprobe profiling overhead across Python external sampling, CPU sampling, uprobes, CUPTI, perf, and py-spy" src="docs/assets/xprobe-bench-light.svg" width="880">
  </picture>
</p>

<p align="center"><sub>2 s runs per case; lower is better (1.00x = zero overhead). See <a href="docs/benchmarks.md">Benchmarks</a> for full methodology, stress numbers, and reproducible recipes.</sub></p>

## 🚀 Quick examples

```bash
# 1. Sample CPython 3.9–3.15 stacks & GIL holder from outside the process (no -X perf)
xprobe measure --pid 4242 --python-sample --duration-ms 2000

# 2. Aggregate GPU kernels or memcpy (memcpy splits by pageable vs pinned)
xprobe measure --pid 4242 --from cuda:kernel_start --to cuda:kernel_end \
  --match exact --aggregate --duration-ms 2000
xprobe measure --pid 4242 --from cuda:memcpy_start --to cuda:memcpy_end \
  --match exact --aggregate --duration-ms 2000

# 3. Measure exact latency from a CUDA API call to the GPU work it issued
xprobe measure --pid 4242 --from cuda:launch_api:exit \
  --to 'cuda:kernel_start:name~flash.*' --match exact --samples 200

# 4. Wait for a rare >=10 ms GPU idle bubble and keep ±50 ms of context around it
xprobe measure --pid 4242 --trigger-idle-ms 10 --pre-ms 50 --post-ms 50 \
  --timeout-ms 300000 --events-out spikes
```

### Pipe into one-off scripts & RSI loops

When stdout is piped, every command emits one JSON object alongside raw trace files and a `.manifest.json` (`CLOCK_MONOTONIC` window, UTC `wall_clock` anchors, and `cuda_devices` UUIDs and limits):

```bash
# Capture once, diff metrics across iterations, or join traces in Python
before=$(xprobe measure --spec kernel.json | jq '.measurement.latency_ns.p95')
# ... apply change ...
after=$(xprobe measure --spec kernel.json | jq '.measurement.latency_ns.p95')

# Slice a GPU bubble alongside concurrent Python & CPU samples, or compare multi-GPU ranks
skills/xprobe-perf-profiling/scripts/analyze_trace.py trace.jsonl \
  --slice-gap 1 --python-samples py.jsonl --cpu-samples cpu.jsonl
skills/xprobe-perf-profiling/scripts/analyze_trace.py rank0.jsonl rank1.jsonl rank2.jsonl rank3.jsonl
```

Because concurrent captures on one host share `CLOCK_MONOTONIC`, you can also join traces across different processes (for example, an API/scheduler process and its GPU workers) in a few lines of Python, or re-correlate saved Event JSONL offline with `xprobe measure --input`.

## 🛠️ Commands & runtime notes

| Command | Purpose |
| --- | --- |
| `doctor` | Check local eBPF, ptrace, NVIDIA driver, CUDA, and CUPTI availability |
| `discover` | List NVML-confirmed CUDA context holders under a process-tree root |
| `validate` | Dry-run selectors, policies, or graph specs without attaching |
| `measure` | Capture latency pairs, measurement graphs, inventories, triggers, or offline `--input` traces |

- **Live CUDA attach**: `measure --pid` loads the matching CUDA 12 or 13 CUPTI Agent via ptrace (same mount namespace and ptrace permission required), stops collection logically, and leaves the `.so` mapped for reuse.
- **NVTX ranges**: attaches live to running NVTX libraries (ASCII names work without a restart; pre-registered strings and pre-existing domains need `NVTX_INJECTION64_PATH` at startup).
- **CUDA Graph replays**: `cuda:graph_start|graph_end` times each replay as a whole at low overhead; requires `XPROBE_CUPTI_GRAPH_TRACE=1` and `CUDA_INJECTION64_PATH` at startup.
- **Clocks**: GPU-only spans work on all supported CUDA majors; cross CPU/GPU subtraction checks runtime clock alignment and returns `CLOCK_ALIGNMENT_FAILED` if unaligned.

## 📋 Support

| Surface | Support |
| --- | --- |
| Platform | Linux x86_64 and aarch64, glibc 2.28+ (RHEL 8, Ubuntu 20.04, Debian 11, and newer), CUDA/CUPTI 12.x & 13.x |
| Python | External CPython 3.9–3.15 stacks, GIL holder, blocked native waits, and GC USDT |
| CPU & Linux | PID-scoped perf callchains (ELF + perf-map), uprobes (symbol/C++/offset), syscalls, tracepoints |
| GPU & CUDA | Runtime/Driver APIs (`cuda:launch_api`), kernels (registers, shared/local memory), memcpy (`pageable`/`pinned`), memset, whole CUDA Graphs (`cuda:graph_start\|graph_end`), NVTX v2/v3 ranges with domains |
| Modes | Exact pairs, 8-edge measurement graphs, coarse aggregates, triggered ring capture, `--triage` snapshot |
| Correlation | `exact`, `stack-nested`, `stream-order`, `first-after`, `nearest` |

## 🧪 Datasets

- **[AI Optimizing AI Infra](https://huggingface.co/datasets/itdevwu/ai-optimizing-ai-infra)** (CC BY 4.0) — 30 untrimmed CPU and GPU performance engineering sessions in [ATIF-v1.6](https://github.com/laude-institute/harbor) across vLLM, SGLang, PyTorch, Diffusers, Triton, and host eBPF/Python workloads ([Report](https://docs.itdevwu.com/xprobe/reports/ai-optimizing-ai-infra.html)).

## 📚 Documentation

Full documentation: [English](https://docs.itdevwu.com/en/xprobe) · [中文](https://docs.itdevwu.com/xprobe)

- [Installation](docs/installation.md)
- [CLI reference](docs/cli-reference.md)
- [Agent integration](docs/agent-integration.md)
- [Architecture](docs/architecture.md)
- [CUPTI agent and injection](docs/cupti-agent.md)
- [ROCm agent (experimental)](docs/rocm-agent.md)
- [Benchmarks](docs/benchmarks.md)
- [Compatibility](docs/compatibility.md)
- [Datasets (Hugging Face)](https://huggingface.co/datasets/itdevwu/ai-optimizing-ai-infra)
- [Development and hardware tests](docs/development.md)
- [Releasing](docs/releasing.md)
- [JSON Schemas](schemas/)

Licensed under Apache-2.0. README visuals embed subsets of [Maple Mono](https://github.com/subframe7536/maple-font) and [Geist](https://vercel.com/font) (SIL OFL-1.1).
