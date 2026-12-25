# rocprofiler-sdk notes

What the [ROCm Agent](rocm-agent.md) relies on in rocprofiler-sdk, how that differs between ROCm releases, and what is still open. It was read from the sources of each release; the "Checked" column says what was also run.

## Why rocprofiler-sdk

ROCm has had several tracing libraries. roctracer and rocprofiler (v1/v2) are deprecated; rocprofiler-sdk replaces both, and `rocprofv3`, PyTorch's Kineto, and JAX's XLA use it.

| CUPTI | rocprofiler-sdk |
| --- | --- |
| `cuptiSubscribe` | `rocprofiler_configure`, called once per tool during configuration |
| Callback API, Runtime domain | Callback tracing, `HIP_RUNTIME_API` |
| Activity API | Buffer tracing, `KERNEL_DISPATCH` and `MEMORY_COPY` |
| Correlation ID | Internal correlation ID |
| External correlation ID | External correlation ID, supplied by a callback when work is submitted |
| `cuptiGetTimestamp` | `rocprofiler_get_timestamp` (`CLOCK_BOOTTIME`) |
| Activity record names the kernel | Record has a kernel ID; the name arrives when its code object loads |
| Activity record has the stream | Record has the HSA queue; the stream is reported around each HIP call |

HIP and HSA register their function tables with rocprofiler-register (`librocprofiler-register.so.0`). The SDK wraps functions in these tables, so it needs no hooks in the target's code.

## Late start

A tool is normally configured before HIP starts. For a running target, the Agent does this on its control thread:

1. It opens the target's own `librocprofiler-register.so.0` with `RTLD_GLOBAL`. HIP loaded by a Python extension keeps the library in a local scope, where the SDK's lookup misses it.
2. It loads `librocprofiler-sdk.so.1` from beside the target's ROCm libraries.
3. It calls `rocprofiler_force_configure`.
4. It calls `rocprofiler_register_invoke_nonpropagated_registrations`, which hands the SDK the tables it has not seen. From SDK 1.3.0 on, step 3 already did this and nothing is left. The similar `rocprofiler_register_invoke_all_registrations` delivers every table again, which aborts the target before SDK 1.4.

AMD's own `rocprofv3 --attach` instead expects `ROCP_TOOL_ATTACH=1` at startup, which loads a small library (`librocprofiler-sdk-attach.so`) when HSA starts, to keep queues and code objects for a later tool. The Agent gets them from it too.

`ROCPROFILER_REGISTER_ENABLED=0` in the target turns table registration off, and with it every way to trace HIP calls.

## Releases

| ROCm | SDK | Late start | Second tool after start | Existing queues | Checked |
| --- | --- | --- | --- | --- | --- |
| 6.2–6.4 | 0.4–0.6 | — | — | — | Refused: other record layout, no table replay |
| 7.0 | 1.0.0 | Yes | No | No | HIP calls (7.0.0, 7.0.2) |
| 7.1 | 1.0.0 | Yes | No | No | HIP calls |
| 7.2 | 1.1.0 | Yes | No | No | HIP calls (7.2.4) |
| 7.13–10.0 | 1.3.0–1.3.5 | Yes | No | No | Source only |
| 10.1, 10.2 | 1.4.1, 1.4.2 | Yes | Yes | No | HIP calls (10.2) |
| 10.3 | 1.5.2 | Yes | Yes | Yes, unless another tool collects counters or thread traces | Source only |

The records and structures the Agent uses did not change between SDK 1.0.0 and 1.5.2; new enum values were only added at the end. The version comes from `rocprofiler_get_version`, not from the ROCm release.

## Behaviour the Agent works around

- **Kernel names.** A kernel whose code object loaded before the SDK has ID 0. When the Agent starts late it reads the name from the launch call's arguments (`hipKernelNameRefByPtr`, `hipKernelNameRef`) and passes it on with the submission. Kernels HIP starts itself stay `unknown_kernel`.
- **Streams.** A record's queue is not its stream: HIP maps many streams onto a few queues. The Agent keeps the stream the SDK reports for the HIP call in progress on each thread and attaches it when that call submits work. SDK 1.0.0 (ROCm 7.0 and 7.1) cannot be asked for streams in a running target: for a stream created earlier it throws through the HIP call, which kills the target (7.0.0), or locks up the calling thread (7.0.2 to 7.1). There the Agent leaves stream tracing off.
- **Waiting at STOP.** Flushing a buffer delivers only finished work, and the SDK has no "wait for everything" call before 1.6.0 (`rocprofiler_synchronize_context`). The Agent counts what was submitted and what came back, and flushes for up to 1 s until they agree.
- **Exit.** The SDK aborts the process when a buffer is flushed after its threads are gone. The Agent's finalizer waits until its control thread has left the SDK.
- **Drop counts** in buffer callbacks only grow; the Agent records the difference.
- **Copies between two GPUs** can arrive labelled as host copies; the Agent decides by the two agents.
- **`ROCP_TOOL_LIBRARIES=a:b`** loads only `a` before SDK 1.5.2 (ROCm 10.3); `a:b:` loads both in every release.
- **Table handover** is refused while another thread is registering a runtime, up to ROCm 7.13. The Agent tries again, also at the next capture.

Kernels queued before a capture starts are never reported, unlike CUPTI, which reports work already running.

## Problems in the SDK itself

Reported upstream or visible in the source, and not something a tool can avoid:

- HIP graph replay can deadlock with dispatch tracing on ([rocm-systems#15893](https://github.com/ROCm/rocm-systems/issues/15893)).
- Queues with a CU mask are leaked when wrapped ([rocm-systems#17284](https://github.com/ROCm/rocm-systems/issues/17284)).
- From ROCm 7.14 on, a thread that rings a queue's doorbell also processes packets other threads have just written there. When threads launch at the same time on streams that share a queue, a kernel can get the other thread's correlation ID, stream, and thread.
- A `dlopen` on one thread can deadlock with a code object loading on another before SDK 1.6.0.

## Open questions

These need an AMD GPU:

- Kernel and copy records end to end: `exact` pairs, stream numbers, device numbers with `HIP_VISIBLE_DEVICES` and partitioned GPUs, and copy directions.
- Kernels after a late start on ROCm 10.3, and with `ROCP_TOOL_ATTACH=1`.
- Overhead at high launch rates.
- PyTorch and JAX targets, with and without their own profiler running.

These need a decision before a release:

- **Names.** HIP events currently reuse `cuda_api_entry`, the `cuda` payload, and `attributes.cuda_api_name`, so existing readers and `analyze_trace.py` work unchanged. Neutral names would be clearer but change schema 2.0.
- **Packaging.** One Agent covers ROCm 7.0 to 10.x; it would be built in one ROCm image and shipped beside the CUDA ones.

Worth adding later: ROCTx ranges (`MARKER_CORE_API`), HIP graph replays, and HIP events, all of which the SDK can report.
