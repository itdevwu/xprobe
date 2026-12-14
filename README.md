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

Traditional profilers are built for human eyes and GUIs: bulky traces, slow exports, heavy overhead, and noise that burns an agent's context window. Recursive self-improvement (RSI) needs the opposite — a live, low-friction sensor that emits compact, script-ready data on one shared timeline and turns profiling into a fast, honest feedback loop.

| Capability | `xprobe` | `perf` / `uprobe` | `py-spy` | `nsys` | `torch.profiler` |
| --- | :---: | :---: | :---: | :---: | :---: |
| Live attach to running processes (no launch wrapper) | ✅<sup>1</sup> | ✅ | ✅ | ⚠️ | ❌ |
| CPU + CPython GIL + syscall + CUDA on one `CLOCK_MONOTONIC` | ✅ | ❌ | ❌ | ⚠️ | ⚠️ |
| Wait & trigger on rare GPU idle bubbles / stream gaps / spikes | ✅ | ❌ | ❌ | ❌ | ❌ |
| Direct JSON / JSONL output for one-off scripts & RSI loops | ✅ | ❌ | ⚠️ | ❌ | ⚠️ |
| Multi-process & multi-GPU timeline alignment / rank budgets | ✅ | ⚠️ | ❌ | ✅ | ⚠️ |
| Visual GUI / kernel roofline & hardware counters | ⚠️<sup>2</sup> | ❌ | ❌ | ✅ | ✅ |

<sub>1. CPU, CPython stacks/GIL, syscalls, uprobes, CUDA kernels/copies/APIs, and NVTX ranges attach live (NVTX strings and domains registered before the attach stay unnamed); whole-graph CUDA Graph timing requires the Agent at startup.<br>2. `--format chrome` opens as a timeline in Perfetto or `chrome://tracing`, with each kernel's grid, block, registers, and shared/local memory in its args; for hardware counters and roofline inside one kernel, use `ncu`.</sub>

## 📦 Install

### CLI (Linux x86_64, glibc ≥ 2.28)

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
# 1. Sample CPython 3.9–3.14 stacks & GIL holder from outside the process (no -X perf)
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

When stdout is piped, every command emits one JSON object alongside raw trace files and a `.manifest.json` (`CLOCK_MONOTONIC` window, UTC `wall_clock` anchors, and `cuda_devices` GPU UUIDs):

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

- **Live CUDA attach**: `measure --pid` automatically loads the matching CUDA 12 or 13 CUPTI Agent via ptrace (requires same mount namespace and ptrace permission), reports the injection on stderr and in JSON, disables collection on stop, and leaves the `.so` mapped for safe reuse.
- **NVTX ranges**: `measure` attaches to a running target's NVTX libraries, so `torch.cuda.nvtx` and ASCII names work without a restart. Strings registered (the Python `nvtx` package, NVTX3 `registered_string`) and domains created before the attach have no name; to name them, start the target with `NVTX_INJECTION64_PATH` set to the Agent.
- **CUDA Graph replays**: `cuda:graph_start|graph_end` time each replay as a whole at a fraction of kernel tracing's cost; start the target with `XPROBE_CUPTI_GRAPH_TRACE=1` and `CUDA_INJECTION64_PATH` set to the Agent, since CUPTI traces only graphs instantiated after it starts.
- **Clock safety**: GPU-only durations work on all supported CUDA majors; cross CPU/GPU subtraction enforces runtime clock alignment and returns `CLOCK_ALIGNMENT_FAILED` instead of silently mixing unaligned clocks.

## 📋 Support

| Surface | Support |
| --- | --- |
| Platform | Linux x86_64, glibc 2.28+ (RHEL 8, Ubuntu 20.04, Debian 11, and newer), CUDA/CUPTI 12.x & 13.x |
| Python | External CPython 3.9–3.14 stacks, GIL holder, blocked native waits, and GC USDT |
| CPU & Linux | PID-scoped perf callchains (ELF + perf-map), uprobes (symbol/C++/offset), syscalls, tracepoints |
| GPU & CUDA | Runtime/Driver APIs (`cuda:launch_api`), kernels (registers, shared/local memory), memcpy (`pageable`/`pinned`), memset, whole CUDA Graphs (`cuda:graph_start\|graph_end`), NVTX v2/v3 ranges with domains |
| Modes | Exact pairs, 8-edge measurement graphs, coarse aggregates, triggered ring capture, `--triage` snapshot |
| Correlation | `exact`, `stack-nested`, `stream-order`, `first-after`, `nearest` |

## 🧪 Datasets

- **[AI Optimizing AI Infra](https://huggingface.co/datasets/itdevwu/ai-optimizing-ai-infra)** (CC BY 4.0) — 30 untrimmed CPU and GPU performance engineering sessions in [ATIF-v1.6](https://github.com/laude-institute/harbor) across vLLM, SGLang, PyTorch, Diffusers, Triton, and host eBPF/Python workloads, captured across multiple coding-agent harnesses ([interactive report](https://docs.itdevwu.com/xprobe/reports/ai-optimizing-ai-infra.html) · [Hugging Face](https://huggingface.co/datasets/itdevwu/ai-optimizing-ai-infra)).

## 📚 Documentation

Full documentation: [English](https://docs.itdevwu.com/en/xprobe) · [中文](https://docs.itdevwu.com/xprobe)

- [Installation](docs/installation.md)
- [CLI reference](docs/cli-reference.md)
- [Agent integration](docs/agent-integration.md)
- [Architecture](docs/architecture.md)
- [CUPTI agent and injection](docs/cupti-agent.md)
- [Benchmarks](docs/benchmarks.md)
- [Datasets (Hugging Face)](https://huggingface.co/datasets/itdevwu/ai-optimizing-ai-infra)
- [Development and hardware tests](docs/development.md)
- [Releasing](docs/releasing.md)
- [JSON Schemas](schemas/)

Implemented behavior is defined by code, tests, and schemas. Licensed under Apache-2.0. README visuals embed subsets of [Maple Mono](https://github.com/subframe7536/maple-font) and [Geist](https://vercel.com/font) (SIL OFL-1.1).
