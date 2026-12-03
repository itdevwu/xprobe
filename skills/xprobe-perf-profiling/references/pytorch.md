# PyTorch in xprobe artifacts

What PyTorch leaves in Event JSONL and `--python-sample` JSONL, how those records join, and short recipes that each produce one kind of evidence. Every statement and recipe here is checked against real captures of PyTorch 2.8, CUDA 12.9, and Triton 3.3 in eager mode, under `torch.compile`, as a CUDA Graph replay, and under `emit_nvtx` (`tests/agent-contract/fixtures/pytorch/`).

## What each mode leaves

**Kernel names.** `cuda.kernel_name` is the mangled C++ symbol. ATen and cuBLAS names are long templates, so most arrive cut to 127 bytes with `attributes.name_complete: false` and do not demangle; the leading namespaces survive (`_ZN2at6native…` for ATen, `_ZN7cutlass…` and `_ZN8cublasLt…` for cuBLAS). `readable()` below decodes them.

**Eager.** Each ATen op launches its own kernels. Elementwise ops share `at::native::vectorized_elementwise_kernel` (`relu` runs as `aten::clamp_min`); the functor sits in the template arguments and is often cut. `LayerNorm` runs `vectorized_layer_norm_kernel`; `Linear` runs a cutlass GEMM, sometimes followed by `cublasLt::splitKreduce_kernel`. ATen launches through the Runtime API (`cudaLaunchKernel`) and cuBLAS through the Driver API (`cuLaunchKernel`); `cuda:launch_api` covers both.

**`torch.compile`.** Inductor's Triton kernels are named `triton_<kind>_fused_<ops>_<n>`, for example `triton_per_fused_native_layer_norm_relu_0`. `<kind>` is `poi` (pointwise), `per` (persistent reduction), `red` (reduction), or `tem` (template). `<ops>` are ATen op names joined by `_`; op names contain `_` too, so the list cannot be split exactly. Triton launches through `cuLaunchKernel`. Matrix multiplies stay cuBLAS kernels. Python stacks show `CompiledFxGraph.__call__` and `call` frames, not `Module.forward`.

**CUDA Graph replay.** One `cudaGraphLaunch` runs every node, with no per-kernel launch call. Each replayed kernel carries the launch's `cuda.correlation_id`, so `--from cuda:runtime_api:cudaGraphLaunch:entry --to cuda:kernel_start --match exact` pairs the launch with each kernel. Python stacks show `CUDAGraph.replay`.

**NVTX.** PyTorch emits ranges only inside `torch.autograd.profiler.emit_nvtx()` (or your own `torch.cuda.nvtx.range_push`), and xprobe sees them only when the target started with `NVTX_INJECTION64_PATH` set. Range names are `aten::<op>, op_id = <n>` (older releases: `seq = <n>`), as nested thread ranges. One forward emits many small ranges (`aten::empty`, `aten::view`) besides the ops that launch kernels.

**Python.** `--python-sample` frames show `Module._call_impl` and the module's `forward` (`Linear.forward`, `Block.forward`). The GIL is free while the target waits on CUDA, so a GPU-bound loop gives few GIL samples; `gil_released_proportion` reports how often.

## How records join

| Join | Key | Exactness |
| --- | --- | --- |
| Launch call ↔ kernel, copy, memset | `cuda.correlation_id` | exact |
| `cudaGraphLaunch` ↔ each replayed kernel | `cuda.correlation_id` | exact |
| Kernel ↔ ATen op | launch call's `timestamp_ns` inside the innermost `aten::` range on the same `tid` | host-clock containment on one thread |
| Launch call ↔ Python frame | nearest Python sample on the same `tid` | temporal; bounded by the sample interval (about 1 ms at 999 Hz) and by when the thread holds the GIL |
| Any artifact ↔ logs | manifest `wall_clock` | `WALL_CLOCK_DRIFT` reports the error |

## Recipes

Each block reads `EVENTS` (Event JSONL) and, where named, `SAMPLES` (`--python-sample` JSONL), and leaves its answer in `result`. Run the first block before the others.

```python
import bisect, collections, json, re

def load(path):
    return [json.loads(line) for line in open(path)]

def readable(name):
    """Leading identifiers of a mangled name: at::native::vectorized_elementwise_kernel."""
    if not name.startswith("_ZN"):
        return name
    parts, at = [], 3
    while (length := re.match(r"\d+", name[at:])) is not None:
        start = at + len(length.group())
        end = start + int(length.group())
        if end > len(name):          # cut inside this identifier
            break
        parts.append(name[start:end])
        at = end
    return "::".join(parts) or name

def family(name):
    if name.startswith("triton_"):
        return "triton"
    if name.startswith(("_ZN2at6native", "_ZN2at4cuda")):
        return "aten"
    if "cutlass" in name or "cublas" in name or "gemm" in name:
        return "cublas"
    return "other"

events = load(EVENTS)
result = sorted({family(e["cuda"]["kernel_name"]) for e in events if e["event_type"] == "gpu_kernel_start"})
```

### GPU time per kernel

```python
open_starts, by_kernel = collections.defaultdict(list), collections.Counter()
for event in sorted(events, key=lambda e: (e["timestamp_ns"], e["sequence"])):
    cuda = event["cuda"] or {}
    key = (cuda.get("correlation_id"), cuda.get("stream_id"), cuda.get("kernel_name"))
    if event["event_type"] == "gpu_kernel_start":
        open_starts[key].append(event["timestamp_ns"])
    elif event["event_type"] == "gpu_kernel_end" and open_starts[key]:
        started = open_starts[key].pop(0)
        by_kernel[readable(cuda["kernel_name"])] += event["timestamp_ns"] - started
result = by_kernel.most_common()
```

### Triton kernels by kind and fused ops

```python
result = collections.Counter(
    match.group(1, 2)
    for event in events
    if event["event_type"] == "gpu_kernel_start"
    and (match := re.match(r"triton_([a-z]+)_fused_(.+)_\d+$", event["cuda"]["kernel_name"]))
)
```

### Kernels per CUDA Graph replay

```python
launches = {e["cuda"]["correlation_id"]: e for e in events
            if e["event_type"] == "cuda_api_entry" and e["attributes"]["cuda_api_name"] == "cudaGraphLaunch"}
replays = collections.defaultdict(list)
for event in events:
    if event["event_type"] == "gpu_kernel_start" and event["cuda"]["correlation_id"] in launches:
        replays[event["cuda"]["correlation_id"]].append(event)
result = collections.Counter(len(kernels) for kernels in replays.values())
```

### ATen op behind each kernel (`emit_nvtx`)

```python
stacks, op_of_call = collections.defaultdict(list), {}
for event in sorted(events, key=lambda e: (e["timestamp_ns"], e["sequence"])):
    if event["event_type"] == "nvtx_range_start":
        stacks[event["tid"]].append(event["nvtx"]["name"].split(",")[0])
    elif event["event_type"] == "nvtx_range_end" and stacks[event["tid"]]:
        stacks[event["tid"]].pop()
    elif event["event_type"] == "cuda_api_entry" and stacks[event["tid"]]:
        op_of_call[event["cuda"]["correlation_id"]] = stacks[event["tid"]][-1]
result = collections.Counter(
    (op_of_call[e["cuda"]["correlation_id"]], family(e["cuda"]["kernel_name"]))
    for e in events
    if e["event_type"] == "gpu_kernel_start" and e["cuda"]["correlation_id"] in op_of_call
)
```

### Python frame behind each launch call

Temporal: the nearest earlier sample on the calling thread, within one sample interval.

```python
INTERVAL_NS = 1_001_001   # one tick at the default 999 Hz
threads = collections.defaultdict(list)
for sample in load(SAMPLES):
    if sample["frames"]:
        threads[sample["tid"]].append((sample["timestamp_ns"], sample["frames"][0]["function"]))
for thread in threads.values():
    thread.sort()
times = {tid: [time for time, _ in thread] for tid, thread in threads.items()}
result = collections.Counter()
for call in (e for e in events if e["event_type"] == "cuda_api_entry"):
    at = bisect.bisect_right(times.get(call["tid"], []), call["timestamp_ns"]) - 1
    if at >= 0 and call["timestamp_ns"] - threads[call["tid"]][at][0] <= INTERVAL_NS:
        result[threads[call["tid"]][at][1]] += 1
```
