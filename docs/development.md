# Development and hardware tests

## Toolchain

Rust is pinned in `rust-toolchain.toml` (update it only in a dedicated commit). Native build dependencies live in the checked-in Mamba environment:

```bash
mamba env create --file environment.yml
mamba activate xprobe-dev
just build
just test
```

`xprobe-dev` provides Clang, CMake, Ninja, pkg-config, Just, Python, `perf`, `py-spy`, and the autotools needed for vendored `libbpf`/`libelf`/`zlib` (a system C compiler and Linux UAPI headers are also needed). CUDA is not installed in `xprobe-dev`; CI builds CUDA 12 and 13 Agents in pinned NVIDIA devel images, checks SONAMEs, and rejects build-time RPATHs. Local GPU tests run through Docker + NVIDIA Container Toolkit.

For release packaging and verification, see [Releasing](releasing.md).

## Test recipes

Run `just --list` for the complete list. Key suites:

| Recipe | What it tests | Notes |
| --- | --- | --- |
| `just test` | Rust unit/integration tests, CTest, CLI/Skill checks, `analyze_trace.py` fixtures | Offline, no GPU |
| `just lint-commits` | Commit titles fit in 72 characters and follow emoji conventional commits; bodies wrap at 80 | Checks `origin/master..HEAD`; CI runs it on branches and pull requests, and `gitlint install-hook` runs it on each commit |
| `just audit` | Locked Rust dependencies against the RustSec advisories | Needs `cargo-audit` (`cargo install cargo-audit`); the Audit workflow runs it when `Cargo.lock` changes and every week |
| `just test-interface` | Public CLI shape, schemas, Skill links/flags/fields, analyzer fixtures | Run after CLI/schema/docs/Skill edits |
| `just test-skill-install` | Real `npx skills` copy into isolated Codex, Claude Code, and Cursor homes | Needs Node.js |
| `just test-install` | Archive install/uninstall, glibc 2.28 check, wheel script syntax & SBOM checks (full wheel build/test runs in CI/release) | Offline |
| `just test-bpf` | Compiles BPF objects without attaching | Offline |
| `just test-bpf-live` | Live uprobe, syscall, tracepoint, CPython GC USDT, syscall aggregate | Docker (`BPF`/`PERFMON`/`SYS_ADMIN`/`SYS_RESOURCE`, no `--privileged`) |
| `just test-cpu-live` | Live CPU sampling (native + CPython 3.12+ `-X perf`) | Host with sibling perf permission |
| `just test-python-sample-live` | External CPython 3.9–3.15 stack/GIL/native-wait sampler | Docker (`python:3.9`–`3.15`) + ptrace access |
| `just gpu-smoke` | Docker + NVIDIA runtime check (pinned CUDA 13.3 base image) | Needs GPU |
| `just test-cupti-live` / `-cuda12` / `-cuda12-min` | Live CUPTI ABI, kernel/memcpy/memset, and CUDA 12.0 min-compat | Pinned CUDA 13.3 / 12.9 / 12.0 images |
| `just test-nvtx-live` / `-cuda12` | NVTX from startup injection and from online attach: nested/process ranges, registered strings, domains and `domain=`, truncation, logical stop reuse | Pinned CUDA 13 / 12 images + ptrace access |
| `just test-injection-live` / `-cuda12` | Live ptrace injection, stop, and reactivation twice | Adds `SYS_PTRACE`, no `--privileged` |
| `just test-short-capture-live` / `-cuda12` | Captures shorter than the Agent takes to stop, the target's speed while `--samples` polls it, and `--samples` on a GPU that is never idle | Pinned CUDA 13.3 / 12.9 images |
| `just test-rocm-agent [image] [flags]` | The ROCm Agent against a stand-in rocprofiler-sdk: every record kind and capture mode, late start, exit, and an SDK that refuses; flags such as `"-O1 -fsanitize=thread"` build it with a sanitizer | Docker (ROCm 7.2.4 image by default); no GPU |
| `just test-rocm-inject-live [image]` | Injects the ROCm Agent into a process calling a real HIP runtime, alone and beside another rocprofiler-sdk tool | Docker (ROCm image) + ptrace access; no GPU |
| `just test-inject-agent-live` | Injects a real CUDA 13 Agent into a process without CUDA: control socket, ARM without a driver, cleanup | Docker to build the Agent; no GPU (x86_64 or aarch64) |
| `just test-cupti-graph-stress-live` / `-cuda12` | Repeated kernel captures against a tight CUDA Graph replay loop; the target must keep running | Pinned CUDA 13.3 / 12.9 images |
| `just test-cupti-graph-trace-live` / `-cuda12` | Whole-graph captures against a replay loop that instantiates new graphs between captures: exact graph and launch pairs, a kernel capture on the same target, 50 repeated captures, CUDA 12 refusing snapshots, and an untraced target refused | Pinned CUDA 13.3 / 12.9 images |
| `just test-multisource-live` / `-cuda12` | Combined host uprobe + CUPTI capture and repeated `ARM`/`STOP` | Needs GPU + BPF |
| `just test-trigger-live` | Live ring capture for stream gap and device idle triggers (duration/latency covered by unit tests) | Needs GPU |
| `just test-pytorch-symbols` | Real CPython / native extension / `libtorch` C++ symbol resolution | Set `PYTORCH_PYTHON=/path/to/python` |
| `just test-pytorch-profiler-live` | xprobe and torch.profiler take turns on one target: captures work again after torch.profiler releases CUPTI and fail with `CUPTI_NOT_AVAILABLE` while it holds the subscriber | Pinned PyTorch image |
| `just test-pytorch-live` / `test-pytorch-cuda-live` / `test-triage-live` | Live PyTorch eager, compiled Triton, transfers, NVTX (startup and online attach), and triage | Uses pinned PyTorch image, or set `PYTORCH_ENV` to mount local env |

Benchmark recipes (`benchmark-cpu`, `benchmark-cpu-host`, `benchmark-python-sampling`, `benchmark-gpu`, `benchmark-aggregate`, `benchmark-multiprocess`, `benchmark-pytorch`) are documented in [Benchmarks](benchmarks.md).

## Host GPU checks

When inspecting a local NVIDIA host outside a restricted sandbox:

```bash
nvidia-smi
xprobe doctor
```

Record the actual GPU model, driver version, compute capability, and memory from live output rather than assuming from machine specs.

## Container rules for live tests

- Pin concrete image tags and digests in `justfile` for CUDA, BPF, and PyTorch live tests; never use floating `latest`.
- Mount the workspace read-only and compile fixtures in container-local temp directories.
- Grant only the minimum capabilities a test needs (`SYS_PTRACE` for injection; `BPF`/`PERFMON`/`SYS_ADMIN`/`SYS_RESOURCE` for eBPF); never use `--privileged`.
- Keep target and collector in the same container PID and mount namespaces.
- CUDA fixtures query the actual GPU compute capability and compile matching SASS to avoid PTX JIT skew.
