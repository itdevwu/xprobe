# ROCm Agent (experimental)

`libxprobe-rocm.so` is the AMD counterpart of the [CUPTI Agent](cupti-agent.md): it runs inside a HIP process and records HIP Runtime calls, kernels, and copies through rocprofiler-sdk, AMD's equivalent of CUPTI. `xprobe measure --pid` injects and drives it the same way.

The Agent has been tested against real ROCm 7.0, 7.1, 7.2, and 10.2 libraries on a machine without an AMD GPU, where HIP calls can be measured but no kernel or copy runs. Kernel and copy records have only been tested against a stand-in SDK, so compare them with `rocprofv3` before relying on them; `validate` and `measure` warn `ROCM_SUPPORT_EXPERIMENTAL`. Release packages do not contain the Agent; [build it](#build) against the target's ROCm.

How the Agent deals with differences between ROCm releases is in [rocprofiler-sdk notes](rocm-sdk-notes.md).

## Requirements

- Linux x86_64, ROCm 7.0 or later in the target's environment, with its `rocprofiler-sdk` package. ROCm 6 ships rocprofiler-sdk 0.x, whose records have another layout.
- `libdw.so.1`, which rocprofiler-sdk needs and AMD's `rocm/dev-ubuntu` images leave out (`apt install libdw1`).
- For a running target, the ptrace access and shared mount namespace of [CUPTI injection](cupti-agent.md#measurement-lifecycle).

## Build

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DXPROBE_BUILD_ROCM=ON
cmake --build build
```

This needs the HIP, rocprofiler-sdk, and rocprofiler-register headers. The Agent links none of them: it loads the SDK the target already has, so one build serves ROCm 7.0 to 10.x.

`measure` looks for the Agent in `--agent`, then `XPROBE_ROCM_AGENT_PATH`, then `../lib/xprobe/rocm`, `../libexec/xprobe/rocm`, and `rocm` next to the CLI, then `build/rocm`.

## Selectors

```text
hip:runtime_api:<name>:entry|exit
hip:launch_api:entry|exit
hip:kernel_start|kernel_end[:name~REGEX]
hip:memcpy_start|memcpy_end[:kind=HtoD|DtoH|DtoD|HtoH|PtoP]
```

```bash
# From the launch call to the kernel starting on the GPU
xprobe measure --pid 4242 --from hip:launch_api:entry --to hip:kernel_start \
  --match exact --samples 200 --json

# Time per kernel name
xprobe measure --pid 4242 --from hip:kernel_start --to hip:kernel_end \
  --match exact --aggregate --duration-ms 1000 --json
```

They work like their `cuda:` counterparts, including `exact` and `stream-order` matching, `--aggregate`, triggers, and measurement graphs. `--trigger-gap-ms`, `--trigger-idle-ms`, and `--trigger-duration-ms` watch HIP activity when the target has loaded HIP and not CUDA. One measurement cannot combine `cuda:` and `hip:` endpoints.

HIP has no driver API, and rocprofiler-sdk does not report memsets, which HIP runs as kernels. HIP graph replays and ROCTx ranges are not traced yet.

## Attaching

| Way | Sees kernels on existing HSA queues | Names every kernel |
| --- | --- | --- |
| Inject into a running target | ROCm 10.3 and later | Those started by a HIP launch call |
| `ROCP_TOOL_ATTACH=1` when the target starts, then inject (ROCm 7.1 and later) | Yes | Yes |
| `ROCP_TOOL_LIBRARIES=/path/to/libxprobe-rocm.so` when the target starts | Yes | Yes |

rocprofiler-sdk sees a kernel only when it wrapped the HSA queue the kernel goes through. HIP creates a few queues early and reuses them, so before ROCm 10.3 a target that is already warm can produce HIP calls but no kernels (`ROCM_EXISTING_QUEUES_MISSED`).

`ROCP_TOOL_LIBRARIES` can name several tools, separated by colons. Before ROCm 10.3 the SDK ignores the last name of such a list, so end it with a colon: `ROCP_TOOL_LIBRARIES=/path/a.so:/path/libxprobe-rocm.so:`.

## Together with PyTorch or JAX profiling

ROCm builds of PyTorch (Kineto) and JAX (XLA) register their own tool with rocprofiler-sdk when they load. Before SDK 1.4.1 (ROCm 10.1), the SDK accepts no tool after the first, so injecting the Agent then fails with `ROCM_NOT_AVAILABLE`; `validate` warns `ROCM_SDK_IN_USE` when the target has the SDK loaded. With `ROCP_TOOL_LIBRARIES` set to the Agent at startup, the SDK takes both.

The limit works in both directions: in a process where the Agent was injected first, a tool that registers later is refused, and torch.profiler may then produce a trace without GPU activity.

## What the records mean

- **Events** use the fields of CUDA events. `source` is `rocprofiler_callback` or `rocprofiler_buffer`, and HIP calls have `attributes.cuda_api_domain` set to `hip_runtime_api`. `hipLaunchKernel_spt` and other per-thread-stream variants go by the plain name.
- **Device**: HIP's device number, matched by PCI address, so it follows `HIP_VISIBLE_DEVICES`.
- **Stream**: the HIP stream of the call that submitted the work; 0 is the default stream. Work submitted outside a HIP call that takes a stream has none. On ROCm 7.0 and 7.1 a kernel's stream is its HSA queue, which several streams share, and copies have none ([why](rocm-sdk-notes.md)).
- **Context**: always 0; HIP has no contexts.
- **Kernel size**: `grid` is in work-groups, as for CUDA. rocprofiler-sdk's own dispatch grid is in work-items.
- **Copies**: HIP runs small copies (16 KiB and below by default) and some others as kernels named `__amd_rocclr_copyBuffer` and similar. These appear as kernels, not copies. Before ROCm 7.14, 2D and 3D copies from or to the host are labelled `DtoD`, and copies HSA runs as a batch are not recorded before ROCm 10.2.
- **Time**: GPU timestamps are converted to `CLOCK_MONOTONIC`. When the machine suspends during a capture they are reported as unaligned, and spans between CPU and GPU fail with `CLOCK_ALIGNMENT_FAILED`.

## Warnings

| Code | Meaning |
| --- | --- |
| `ROCM_SUPPORT_EXPERIMENTAL` | Kernel and copy records have not been checked on an AMD GPU |
| `ROCM_AGENT_INJECTED` | `measure` loaded the Agent into the running target |
| `ROCM_AGENT_ALREADY_LOADED` | The target already holds the Agent, which `measure` reuses |
| `ROCM_SDK_NOT_FOUND` | No rocprofiler-sdk beside the target's ROCm libraries |
| `ROCM_EXISTING_QUEUES_MISSED` | Kernels on queues older than the Agent may be missing |
| `ROCM_SDK_IN_USE` | The target loaded rocprofiler-sdk, probably for another tool, which may keep the Agent out |
| `ROCM_ACTIVITY_UNFINISHED` | Kernels or copies had not finished 1 s after the capture stopped and are left out. Copies HSA refuses, which HIP then does another way, count too |
| `ROCM_CLOCK_UNALIGNED` | GPU timestamps cannot be compared with CPU ones, as after a suspend |
| `ROCM_KERNELS_UNNAMED` | Some kernels are recorded as `unknown_kernel`, which name selectors cannot match |

When the Agent cannot start, `measure` fails with `ROCM_NOT_AVAILABLE`; the target's stderr has the SDK's own error.

## Effect on the target

- While a capture runs, the SDK allocates a small object for every traced HIP call and dispatch, and some releases never free it. Keep captures short in long-lived processes.
- After a capture, the SDK stays loaded and keeps wrapping HIP and HSA calls. A HIP call then takes about 35 ns longer on ROCm 7.0 and 7.2.4 and 90 ns longer on 10.2 (`hipGetDeviceCount`, 50–60 ns before). The Agent stops its own tracing but, like the CUPTI Agent, is never unloaded.
- `rocprofiler_force_configure` sets `ROCPROFILER_REGISTER_FORCE_LOAD` in the target's environment, so child processes that use HIP load the SDK too.
- With `ROCP_TOOL_LIBRARIES`, a target aborts at startup when the SDK cannot be loaded, for example without `libdw.so.1`. Injecting into the same target fails without harming it.
