# Selectors, policies, specs, and tuning

Prefer selector hints emitted by xprobe (`*_selector_hint` in inventories, `selector_hint` in `analyze_trace.py`). Use `xprobe validate` when a hand-written selector or policy is uncertain.

## Selector syntax

| Source | Selector |
| --- | --- |
| Native function | `uprobe:<binary>:<symbol>:entry\|return` |
| C++ signature with `::` | `uprobe:<binary>:symbol=<full-demangled-signature>:entry\|return` |
| Stripped / local offset | `uprobe:<binary>:+0x<file-offset>:entry\|return` |
| Syscall | `syscall:<name>:entry\|exit` (uses the host arch's syscall names: e.g. `openat`, `ppoll`, `epoll_pwait` on aarch64) |
| Kernel tracepoint | `tracepoint:<category>:<name>` (identity + timestamp only) |
| CPython GC | `python:gc_start`, `python:gc_end` (requires USDT markers in mapped Python/`libpython`) |
| CUDA Runtime / Driver API | `cuda:runtime_api\|driver_api:<name>:entry\|exit` |
| Any kernel launch API | `cuda:launch_api:entry\|exit` (covers Runtime & Driver launches, including cuBLAS/Triton; uses 2 Agent filters) |
| GPU activity | `cuda:kernel_start\|kernel_end[:name~REGEX]`, `cuda:memcpy_start\|memcpy_end[:kind=HtoD\|DtoH\|DtoD\|HtoH\|PtoP]`, `cuda:memset_start\|memset_end` |
| CUDA Graph launch (whole replay) | `cuda:graph_start\|graph_end` (target started with `XPROBE_CUPTI_GRAPH_TRACE=1` and `CUDA_INJECTION64_PATH`) |
| NVTX range | `cuda:nvtx_range_start\|nvtx_range_end:[domain=NAME:]name~REGEX` (`domain=` keeps one NVTX domain; default-domain ranges have no `nvtx.domain`) |

### Kernel names

`cuda.kernel_name` is the mangled symbol, cut at 127 bytes. A `name~` regex typed from a profiler's demangled name (`at::native::...`) usually matches nothing, and one anchored at the end (`gemm$`, `^.*gemm$`) misses every name that was cut; `validate` and `measure` (live, `--spec`, and `--input`) warn `KERNEL_SELECTOR_MAY_NOT_MATCH` for both. `start_selector_hint` from a kernel `--aggregate` is anchored at the start of the recorded name, so it matches cut names too. When a kernel selector matches nothing, the error lists `kernel_selector_hints` for the kernels that ran, if any did. Kernels whose names share the first 127 bytes share one hint; `cuda.grid` and `cuda.block` in Event JSONL, or NVTX ranges around them (`emit_nvtx` in [pytorch.md](pytorch.md)), tell them apart.

### Resolving native symbols & offsets

```bash
readlink -f "/proc/$PID/exe"
grep -F ' r-xp ' "/proc/$PID/maps"
readelf -Ws /path/to/object
nm -D --defined-only --demangle /path/to/object
```

Use file offsets (not runtime virtual addresses) for `+0x<offset>`. Re-validate C++ signatures, offsets, and generated kernel names across builds. JIT-generated CPU code without a file-backed ELF cannot be a uprobe target.

## Match policies

| Policy | Pairs | Confidence |
| --- | --- | --- |
| `exact` | Same CUPTI `correlation_id` (any CUDA API ↔ the kernel, copy, memset, or traced graph it issued), same CUDA API entry ↔ exit, kernel/memcpy/memset/graph start ↔ end, NVTX range ID, syscall entry ↔ exit per thread, CPython GC start ↔ end | exact |
| `stack-nested` | Entry ↔ return of one host function per thread | high |
| `stream-order` | Activity end ↔ next kernel/copy/memset start on the same stream (records **all** GPU activity; uses 6 of 8 Agent filters) | high |
| `first-after`, `nearest` | Unrelated sources (e.g. host uprobe ↔ GPU kernel) | heuristic |

`validate` returns `policy_recommendation` with compatible alternatives; `measure` never overrides `--match` silently.

**API ↔ GPU activity**: a kernel, copy, or memset carries the `correlation_id` of the outermost API call that issued it, so `cuda:runtime_api:cudaMemcpyAsync:entry` → `cuda:memcpy_start` pairs exactly. A Driver API endpoint matches only work issued through the Driver API directly (`validate` warns `DRIVER_API_CORRELATION`). One call that issues several activities, such as `cudaGraphLaunch` replaying a CUDA Graph, pairs with each of them. With graph tracing, `cuda:runtime_api:cudaGraphLaunch:entry` → `cuda:graph_end` pairs once per replay.

### CUDA Graph modes

- **Per-kernel breakdown (`cuda:kernel_*`)**: attaches live with no startup env vars; records every kernel inside each replay, and CUPTI spends extra time on each one (table below).
- **Whole-graph timing (`cuda:graph_start|graph_end`)**: one pair per replay with `attributes.graph_id`, much lower overhead in decode loops. Start the target with `XPROBE_CUPTI_GRAPH_TRACE=1` and `CUDA_INJECTION64_PATH` pointing to `libxprobe-cupti.so` (`<env>/libexec/xprobe/cuda12|cuda13/` for pip, `~/.local/lib/xprobe/cuda12|cuda13/` for the archive; can be set alongside `NVTX_INJECTION64_PATH`). Because CUPTI reports either whole-graph records or per-node kernels, capture `cuda:graph_*` separately from `cuda:kernel_*` and `stream-order` (`validate` rejects the mix). On CUDA 12, CUPTI delivers graph records at stop only — use `--duration-ms` (`validate` warns `GRAPH_RECORDS_AT_STOP_ONLY`; CUDA 13 also supports `--samples` and triggers). `--aggregate` covers `kernel`/`memcpy`/`memset` only; for per-graph summaries, pass the `--duration-ms` trace to `analyze_trace.py` (`devices[].graph_ns`, `graphs.by_graph`).

Per-node timing is work CUPTI does for each node, whichever tool asks for it. Measured with CUPTI alone, without xprobe, on an RTX 3060 Laptop GPU with 1-thread kernels (p50; launch call / launch to completion):

| Graph | CUPTI off | Whole-graph | Every node |
| --- | --- | --- | --- |
| 256 empty kernels, CUDA 12.9 | 0.03 / 0.22 ms | 0.03 / 0.22 ms | 0.12 / 0.41 ms |
| 2,000 empty kernels, CUDA 12.9 | 0.16 / 1.28 ms | 0.17 / 1.30 ms | 1.00 / 2.67 ms |
| 2,000 kernels of about 2 µs, CUDA 12.9 | 0.19 / 5.35 ms | 0.19 / 5.37 ms | 1.18 / 6.89 ms |
| 2,000 kernels of about 2 µs, CUDA 13.3 | 0.36 / 5.54 ms | 0.25 / 5.44 ms | 1.51 / 7.18 ms |

That is about 0.5 µs of launch time and 0.8 µs of replay time per node, so long kernels hide it and short ones do not. Other GPUs and drivers will differ.

## JSON specs & measurement graphs

For single-edge or repeatable RSI specs (`schema_version: "2.0"`), see [examples/kernel-duration.json](../examples/kernel-duration.json).

To capture up to 8 related edges in **one** capture (`schema_version: "3.0"`), use a measurement graph ([examples/request-path-graph.json](../examples/request-path-graph.json)):

```json
{
  "schema_version": "3.0",
  "name": "request_path",
  "target": {"pid": 1234, "process_start_time": 987654},
  "endpoints": {
    "request": "uprobe:/srv/app/server:request_begin:entry",
    "launch_exit": "cuda:launch_api:exit",
    "kernel_start": "cuda:kernel_start:name~^vector_add",
    "kernel_end": "cuda:kernel_end:name~^vector_add"
  },
  "edges": [
    {"name": "request_to_launch", "from": "request", "to": "launch_exit", "match_policy": "first_after", "samples": 100},
    {"name": "launch_to_kernel", "from": "launch_exit", "to": "kernel_start", "match_policy": "exact", "samples": 100},
    {"name": "kernel_duration", "from": "kernel_start", "to": "kernel_end", "match_policy": "exact", "samples": 100}
  ],
  "duration_ms": null,
  "timeout_ms": 30000,
  "max_events": 4000
}
```

Graph rules:
- `target.process_start_time` may be omitted (`measure` reads and verifies it around attach).
- 1–8 endpoints and 1–8 edges; either every edge sets `samples` or the graph sets `duration_ms`.
- Endpoint slot limits: uprobe endpoints are unlimited; CUDA endpoints share 8 CUPTI Agent filters; syscall, tracepoint, and USDT endpoints share 2 Linux collector slots.
- **Failure behavior**: validation errors (invalid selector or incompatible `match_policy` on any edge) fail *before* collection with no artifact written. Once collection has run, any post-collection edge failure still writes the shared Event JSONL artifact so remaining edges can be re-correlated offline with `measure --input`.

## Parameter tuning & overhead limits

- **`--python-sample` rates**: the GIL holder is sampled at 999 Hz. All-thread sweeps run up to 100 times a second and slow down to stay within 6,400 stack reads a second, so 640 threads sweep about 10 times a second; `collection.threads_hz_achieved` shows the rate reached. Set `--python-threads-hz` for a fixed rate, or `0` to sample only the GIL holder. Every sample is kept.
- **`--cpu-sample` rate & lists**: samples each thread's on-CPU time at 999 Hz and keeps every sample; `--max-groups` only sets how many groups and hotspots are listed. If `symbolization.python_status` is `unsupported` (CPython <3.12) or `inactive` (3.12+ without `-X perf`), use `--python-sample` instead.
- **Agent hot-path filtering**: kernel and NVTX `name~REGEX` expressions run inside the CUPTI Agent when they reduce to a literal exact, prefix (`^foo.*`), suffix (`.*foo$`), or contains (`.*foo.*`) shorter than 128 bytes. Complex kernel regexes fall back to CLI filtering after a broader capture and hit `--max-events` much faster; NVTX selectors accept only those literal forms (complex NVTX regexes fail validation with `INVALID_EVENT_SELECTOR`). Escape regex metacharacters. If an aggregate group has `name_complete: false`, keep its truncated prefix without `$`.
- **Uprobe cost**: uprobes trap into the kernel on every call (costlier on VMs/WSL2). Avoid uprobes on functions called tens of thousands of times per second; measure a coarser caller or use `--cpu-sample` / `--syscall-aggregate`.
- **Kernel activity cost**: a `name~` filter in the Agent cuts kernel records, not the per-launch CUPTI cost; see "Match the capture technique" in SKILL.md for lighter boundaries.
- **High-rate GPU workloads**: `stream-order` and `--trigger-*` record all GPU activity. Size `--max-events` from an `--aggregate` count (`~2 * activities * duration_s` plus headroom), keep `--duration-ms` short, or bound hot paths with `--samples`. On `EVENT_RATE_TOO_HIGH`, narrow the selector or shorten the window before raising `--max-events`.
