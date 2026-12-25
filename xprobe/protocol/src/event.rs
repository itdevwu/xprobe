use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SchemaVersion;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Ebpf,
    CuptiCallback,
    CuptiActivity,
    /// A HIP Runtime call, reported by rocprofiler-sdk.
    RocprofilerCallback,
    /// AMD GPU activity, reported by rocprofiler-sdk.
    RocprofilerBuffer,
    Marker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    HostFunctionEntry,
    HostFunctionExit,
    KernelFunctionEntry,
    KernelFunctionExit,
    Tracepoint,
    SyscallEntry,
    SyscallExit,
    CudaApiEntry,
    CudaApiExit,
    GpuKernelStart,
    GpuKernelEnd,
    GpuMemcpyStart,
    GpuMemcpyEnd,
    GpuMemsetStart,
    GpuMemsetEnd,
    /// A whole CUDA Graph launch, traced when the target started with
    /// `XPROBE_CUPTI_GRAPH_TRACE=1`.
    GpuGraphStart,
    GpuGraphEnd,
    NvtxRangeStart,
    NvtxRangeEnd,
    PythonGcStart,
    PythonGcEnd,
    Marker,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClockDomain {
    HostMonotonic,
    Cupti,
    CuptiNormalizedToHostMonotonic,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: SchemaVersion,
    pub session_id: String,
    pub event_id: String,
    pub sequence: u64,
    pub source: EventSource,
    pub event_type: EventType,
    pub pid: u32,
    pub tid: u32,
    pub cpu: Option<u32>,
    pub timestamp_raw: u64,
    pub timestamp_ns: u64,
    pub clock_domain: ClockDomain,
    pub timestamp_error_ns: Option<u64>,
    pub process_start_time: Option<u64>,
    pub host: Option<HostEvent>,
    pub cuda: Option<CudaEvent>,
    #[serde(default)]
    pub nvtx: Option<NvtxEvent>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HostProbeKind {
    Uprobe,
    Uretprobe,
    Kprobe,
    Kretprobe,
    Tracepoint,
    Syscall,
    Usdt,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostEvent {
    pub probe_kind: HostProbeKind,
    pub binary_path: Option<String>,
    pub build_id: Option<String>,
    pub symbol: Option<String>,
    #[serde(default)]
    pub symbol_demangled: Option<String>,
    pub offset: Option<u64>,
    pub return_value: Option<i64>,
    #[serde(default)]
    pub arguments: Vec<ArgumentValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArgumentValue {
    pub index: u16,
    pub abi_type: String,
    pub value: Option<Value>,
    pub read_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CudaEvent {
    pub device_id: Option<u32>,
    pub context_id: Option<u32>,
    pub stream_id: Option<u64>,
    pub correlation_id: Option<u32>,
    pub runtime_correlation_id: Option<u32>,
    pub callback_domain: Option<u32>,
    pub callback_id: Option<u32>,
    pub kernel_name: Option<String>,
    pub kernel_name_mangled: Option<String>,
    pub start_ns: Option<u64>,
    pub end_ns: Option<u64>,
    pub grid: Option<Dim3>,
    pub block: Option<Dim3>,
    pub bytes: Option<u64>,
    pub memcpy_kind: Option<MemcpyKind>,
    /// A kernel's registers, shared and local memory as CUPTI reported them,
    /// on kernel start and end events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_resources: Option<KernelResources>,
}

/// What one kernel launch used, from its CUPTI kernel activity record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelResources {
    pub registers_per_thread: u32,
    /// Static shared memory per block, in bytes.
    pub static_shared_memory_bytes: u32,
    /// Dynamic shared memory per block requested at launch, in bytes.
    pub dynamic_shared_memory_bytes: u32,
    /// Local memory per thread, in bytes; nonzero when the compiler placed
    /// data in local memory, such as spilled registers or local arrays.
    pub local_memory_per_thread_bytes: u32,
    /// The shared memory carveout per SM the launch ran with, in bytes, when
    /// CUPTI reported it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_memory_executed_bytes: Option<u32>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum NvtxRangeKind {
    Thread,
    Process,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NvtxEvent {
    pub name: String,
    pub name_complete: bool,
    pub range_kind: NvtxRangeKind,
    pub range_id: u64,
    pub start_tid: u32,
    /// The NVTX domain the range belongs to; absent for the default domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dim3 {
    pub x: u32,
    pub y: u32,
    pub z: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum MemcpyKind {
    #[serde(rename = "HtoD")]
    HostToDevice,
    #[serde(rename = "DtoH")]
    DeviceToHost,
    #[serde(rename = "DtoD")]
    DeviceToDevice,
    #[serde(rename = "HtoH")]
    HostToHost,
    #[serde(rename = "PtoP")]
    PeerToPeer,
    #[serde(rename = "unknown")]
    Unknown,
}

/// Host or device memory behind one side of a copy (`CUpti_ActivityMemoryKind`).
/// Pageable host memory forces staged, synchronous transfers; pinned memory
/// allows direct DMA.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    Unknown,
    Pageable,
    Pinned,
    Device,
    Array,
    Managed,
    DeviceStatic,
    ManagedStatic,
}

/// CUDA API functions that launch kernels, as `(callback domain, name)`.
///
/// `cuda:launch_api:entry|exit` matches any of them, so `PyTorch` eager kernels
/// launched through the Runtime API (`cuBLAS`, `cuDNN`, `ATen`) and Triton kernels
/// launched through the Driver API pair with their kernels in one selector.
pub const CUDA_LAUNCH_APIS: [(&str, &str); 6] = [
    ("runtime_api", "cudaLaunchKernel"),
    ("runtime_api", "cudaLaunchKernelExC"),
    ("runtime_api", "cudaLaunchCooperativeKernel"),
    ("driver_api", "cuLaunchKernel"),
    ("driver_api", "cuLaunchKernelEx"),
    ("driver_api", "cuLaunchCooperativeKernel"),
];

/// API domain of HIP Runtime calls, as `runtime_api` is CUDA's.
pub const HIP_RUNTIME_API: &str = "hip_runtime_api";
/// What `hip:launch_api` resolves to.
pub const HIP_LAUNCH_API: &str = "hip_launch_api";

/// Whether a HIP Runtime function launches kernels: `hipLaunchKernel`,
/// `hipModuleLaunchKernel`, `hipExtLaunchKernel`, their cooperative and
/// multi-device forms, and `hipLaunchByPtr`. By shape rather than by list,
/// since ROCm releases add variants.
fn is_hip_launch_api(name: &str) -> bool {
    name == "hipLaunchByPtr"
        || (name.starts_with("hip") && name.contains("Launch") && name.contains("Kernel"))
}

/// Whether an event is a HIP call or AMD GPU activity.
#[must_use]
pub fn is_rocm_event(event: &Event) -> bool {
    matches!(
        event.source,
        EventSource::RocprofilerCallback | EventSource::RocprofilerBuffer
    )
}

/// Whether a CUDA or HIP API call launches a kernel, including CUDA's `_ptsz`
/// per-thread default stream variants.
#[must_use]
pub fn is_cuda_launch_api(domain: &str, name: &str) -> bool {
    if domain == HIP_RUNTIME_API {
        return is_hip_launch_api(name);
    }
    let name = name.strip_suffix("_ptsz").unwrap_or(name);
    CUDA_LAUNCH_APIS
        .iter()
        .any(|(launch_domain, launch_name)| *launch_domain == domain && *launch_name == name)
}

/// Which end of a GPU activity (kernel, copy, or memset) an event marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityBoundary {
    Start,
    End,
}

/// The activity boundary an event type marks, if it is GPU activity.
#[must_use]
pub const fn activity_boundary(event_type: &EventType) -> Option<ActivityBoundary> {
    match event_type {
        EventType::GpuKernelStart
        | EventType::GpuMemcpyStart
        | EventType::GpuMemsetStart
        | EventType::GpuGraphStart => Some(ActivityBoundary::Start),
        EventType::GpuKernelEnd
        | EventType::GpuMemcpyEnd
        | EventType::GpuMemsetEnd
        | EventType::GpuGraphEnd => Some(ActivityBoundary::End),
        _ => None,
    }
}

/// Longest CUDA kernel name a CUPTI Agent record holds, in bytes. A name of
/// this length may have been truncated.
pub const CUDA_RECORD_NAME_MAX_BYTES: usize = 127;

/// Event attribute of a GPU activity start that was still running when the
/// capture stopped and whose start CUPTI did not report. Its timestamp is a
/// lower bound: the end of the previous activity on its stream.
pub const START_UNKNOWN_ATTRIBUTE: &str = "start_unknown";

/// Attributes of a copy's source and destination memory: a [`MemoryKind`]
/// such as `pageable` or `pinned`.
pub const SRC_MEMORY_ATTRIBUTE: &str = "src_memory";
pub const DST_MEMORY_ATTRIBUTE: &str = "dst_memory";

/// Event attribute of a CUDA Graph launch: the graph's ID.
pub const GRAPH_ID_ATTRIBUTE: &str = "graph_id";

/// Event attribute set to `false` on a kernel whose name was cut to
/// [`CUDA_RECORD_NAME_MAX_BYTES`].
pub const NAME_COMPLETE_ATTRIBUTE: &str = "name_complete";

/// Split an NVTX selector filter `[domain=NAME:]name~REGEX` into the name
/// filter and the domain, if any. The domain comes first and ends at the
/// first `:`, so the regular expression may contain `:` (`aten::mm`) and a
/// domain name may not.
#[must_use]
pub fn split_nvtx_domain(filter: &str) -> (&str, Option<&str>) {
    filter
        .strip_prefix("domain=")
        .map_or((filter, None), |rest| match rest.split_once(':') {
            Some((domain, name)) => (name, Some(domain)),
            None => ("", Some(rest)),
        })
}

/// Whether an activity start's time is only a lower bound; see
/// [`START_UNKNOWN_ATTRIBUTE`].
#[must_use]
pub fn start_unknown(event: &Event) -> bool {
    event
        .attributes
        .get(START_UNKNOWN_ATTRIBUTE)
        .is_some_and(|value| value == &serde_json::Value::Bool(true))
}
