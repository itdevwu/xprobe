use std::{error::Error, fmt, io, path::PathBuf, str};

use xprobe_protocol::{ClockDomain, Event, MemcpyKind, MemoryKind};

mod control;
mod decode;
mod filter;

pub use self::{
    control::{arm, close, snapshot, stop},
    decode::decode_capture,
};

pub use filter::{
    CuptiFilterError, all_activity_filters, bounded_name_filter, event_filter, event_filters,
};

const OUTPUT_MAGIC: &[u8; 8] = b"XPCUPTI\0";
const CONTROL_MAGIC: &[u8; 8] = b"XPCTRL\0\0";
const CONTROL_VERSION: u32 = 6;
const ABI_VERSION: u32 = 4;
const HEADER_SIZE: usize = 88;
const HEADER_SIZE_U32: u32 = 88;
const RECORD_SIZE: usize = 200;
const RECORD_SIZE_U32: u32 = 200;
const CONTROL_SIZE: usize = 1192;
const FILTER_SIZE: usize = 144;
/// Endpoint filters one ARM can carry; matches `XPROBE_CUPTI_FILTER_COUNT`.
pub const CUPTI_FILTER_COUNT: usize = 8;
pub const CUPTI_NAME_CAPACITY: usize = 128;
const _: () = assert!(CUPTI_NAME_CAPACITY == xprobe_protocol::CUDA_RECORD_NAME_MAX_BYTES + 1);
const FEATURE_HOST_MONOTONIC_TIMESTAMPS: u32 = 1 << 0;
const FEATURE_TRANSFER_RECORDS: u32 = 1 << 1;
const FEATURE_AGGREGATE_RECORDS: u32 = 1 << 2;
const FEATURE_NVTX_RECORDS: u32 = 1 << 3;
const FEATURE_MEMORY_KINDS: u32 = 1 << 4;
const FEATURE_PEER_MEMCPY: u32 = 1 << 5;
const FEATURE_RING_RECORDS: u32 = 1 << 6;
const FEATURE_DEVICE_TABLE: u32 = 1 << 7;
const FEATURE_GRAPH_TRACE: u32 = 1 << 8;
const FEATURE_KERNEL_ACTIVITY_ON: u32 = 1 << 9;
const FEATURE_NVTX_TABLE: u32 = 1 << 10;
const FEATURE_NVTX_ATTACHED: u32 = 1 << 11;
const FEATURE_CLOCK_TABLE: u32 = 1 << 12;
const FEATURE_KERNEL_RESOURCES: u32 = 1 << 13;
/// The ROCm Agent sent the capture.
const FEATURE_ROCM: u32 = 1 << 14;
const FEATURE_ROCM_QUEUES_MISSED: u32 = 1 << 15;
const FEATURE_ROCM_UNFINISHED: u32 = 1 << 16;
const FEATURE_ROCM_UNNAMED: u32 = 1 << 17;
const CLOCK_TABLE_SIZE: usize = 16;
/// NVTX table: domain count, entry size, unnamed-range count, then entries.
const NVTX_TABLE_HEADER: usize = 24;
const NVTX_DOMAIN_ENTRY_SIZE: usize = 136;
const MAX_NVTX_DOMAINS: usize = 255;
/// Domain ID of a range whose domain the Agent's table never saw.
/// Device table: count and entry size, then the entries: 48 bytes, or 96
/// with the device limits.
const DEVICE_TABLE_HEADER: usize = 8;
const DEVICE_ENTRY_SIZE: usize = 48;
const DEVICE_ENTRY_SIZE_WITH_LIMITS: usize = 96;
const DEVICE_MIG: u32 = 1;
const DEVICE_LIMITS: u32 = 2;
/// `callback_domain` bit of an activity start whose time CUPTI did not
/// report.
const START_UNKNOWN: u32 = 1;
/// `callback_domain` bit of a kernel record that carries its resources.
const RECORD_KERNEL_RESOURCES: u32 = 2;
use xprobe_protocol::start_unknown;

/// Give each activity that was running at STOP with an unknown start the
/// latest end on its stream in `events` or `earlier`, the earliest it can
/// have started; without one, the earliest activity time of its clock, or
/// for host-clock records `floor`, where the capture began. One with nothing
/// to place it by is dropped.
pub fn place_unknown_starts(events: &mut Vec<Event>, earlier: &[Event], floor: Option<u64>) {
    let stream = |event: &Event| {
        event.cuda.as_ref().map(|cuda| {
            (
                event.pid,
                cuda.device_id,
                cuda.context_id,
                cuda.stream_id,
                event.clock_domain.clone(),
            )
        })
    };
    let known = |event: &&Event| {
        xprobe_protocol::activity_boundary(&event.event_type).is_some() && !start_unknown(event)
    };
    let mut placed = Vec::new();
    for (index, event) in events.iter().enumerate() {
        if !start_unknown(event) {
            continue;
        }
        let key = stream(event);
        let previous_end = earlier
            .iter()
            .chain(events.iter())
            .filter(known)
            .filter(|other| {
                xprobe_protocol::activity_boundary(&other.event_type)
                    == Some(xprobe_protocol::ActivityBoundary::End)
                    && stream(other) == key
            })
            .map(|other| other.timestamp_ns)
            .max();
        let earliest = || {
            earlier
                .iter()
                .chain(events.iter())
                .filter(known)
                .filter(|other| other.clock_domain == event.clock_domain)
                .map(|other| other.timestamp_ns)
                .min()
        };
        let floor = floor.filter(|_| event.clock_domain != ClockDomain::Cupti);
        placed.push((index, previous_end.or_else(earliest).or(floor)));
    }
    let mut dropped = Vec::new();
    for (index, time) in placed {
        match time {
            Some(time) => {
                events[index].timestamp_ns = time;
                events[index].timestamp_raw = time;
                if let Some(cuda) = events[index].cuda.as_mut() {
                    cuda.start_ns = Some(time);
                }
            }
            None => dropped.push(index),
        }
    }
    for index in dropped.into_iter().rev() {
        events.remove(index);
    }
    events.sort_by_key(|event| event.timestamp_ns);
}
const MAX_DEVICES: usize = 64;
const SUPPORTED_FEATURES: u32 = FEATURE_DEVICE_TABLE
    | FEATURE_HOST_MONOTONIC_TIMESTAMPS
    | FEATURE_TRANSFER_RECORDS
    | FEATURE_AGGREGATE_RECORDS
    | FEATURE_NVTX_RECORDS
    | FEATURE_MEMORY_KINDS
    | FEATURE_PEER_MEMCPY
    | FEATURE_RING_RECORDS
    | FEATURE_GRAPH_TRACE
    | FEATURE_KERNEL_ACTIVITY_ON
    | FEATURE_NVTX_TABLE
    | FEATURE_NVTX_ATTACHED
    | FEATURE_CLOCK_TABLE
    | FEATURE_KERNEL_RESOURCES
    | FEATURE_ROCM
    | FEATURE_ROCM_QUEUES_MISSED
    | FEATURE_ROCM_UNFINISHED
    | FEATURE_ROCM_UNNAMED;
const UNKNOWN_U32: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CuptiRecordKind {
    CudaApiEntry = 1,
    CudaApiExit = 2,
    GpuKernelStart = 3,
    GpuKernelEnd = 4,
    GpuMemcpyStart = 5,
    GpuMemcpyEnd = 6,
    GpuMemsetStart = 7,
    GpuMemsetEnd = 8,
    NvtxRangeStart = 9,
    NvtxRangeEnd = 10,
    GpuGraphStart = 11,
    GpuGraphEnd = 12,
}

impl CuptiRecordKind {
    /// Whether the kind is a kernel, copy, memset, or graph boundary.
    #[must_use]
    pub const fn is_activity(self) -> bool {
        matches!(
            self,
            Self::GpuKernelStart
                | Self::GpuKernelEnd
                | Self::GpuMemcpyStart
                | Self::GpuMemcpyEnd
                | Self::GpuMemsetStart
                | Self::GpuMemsetEnd
                | Self::GpuGraphStart
                | Self::GpuGraphEnd
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CuptiApiDomain {
    Any = 0,
    Driver = 1,
    Runtime = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CuptiMemcpyKind {
    Any = 0,
    HostToDevice = 1,
    DeviceToHost = 2,
    DeviceToDevice = 3,
    HostToHost = 4,
    PeerToPeer = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CuptiCaptureMode {
    Exact = 0,
    Aggregate = 1,
    /// Exact records kept in a ring of the newest `record_capacity`.
    Ring = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CuptiNameFilter {
    Any,
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuptiEventFilter {
    pub record_kind: CuptiRecordKind,
    pub api_domain: CuptiApiDomain,
    pub memcpy_kind: CuptiMemcpyKind,
    pub name: CuptiNameFilter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuptiArmConfig {
    pub record_capacity: u64,
    pub capture_mode: CuptiCaptureMode,
    pub filters: Vec<CuptiEventFilter>,
}

impl CuptiArmConfig {
    /// Whether the capture asks for both whole-graph and kernel records. With
    /// graph tracing on, CUPTI reports no kernels of graph launches, so the
    /// Agent refuses such a capture.
    #[must_use]
    pub fn mixes_graph_and_kernel(&self) -> bool {
        let has = |kinds: [CuptiRecordKind; 2]| {
            self.filters
                .iter()
                .any(|filter| kinds.contains(&filter.record_kind))
        };
        has([CuptiRecordKind::GpuGraphStart, CuptiRecordKind::GpuGraphEnd])
            && has([
                CuptiRecordKind::GpuKernelStart,
                CuptiRecordKind::GpuKernelEnd,
            ])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CuptiAggregateActivity {
    Kernel,
    Memcpy,
    Memset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuptiAggregateGroup {
    pub activity: CuptiAggregateActivity,
    pub name: Option<String>,
    pub name_complete: Option<bool>,
    pub device_id: Option<u32>,
    pub memcpy_kind: Option<MemcpyKind>,
    pub src_memory: Option<MemoryKind>,
    pub dst_memory: Option<MemoryKind>,
    pub count: u64,
    pub total_duration_ns: u64,
    pub min_duration_ns: u64,
    pub max_duration_ns: u64,
    pub total_bytes: Option<u64>,
}

/// Kernel activity after STOP. CUPTI before 13.0.1 turns it off only while
/// no CUDA Graph launch is inside the driver; when one stays, it is left on
/// until the next capture turns it off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelActivityAfterStop {
    Off,
    LeftOn,
}

/// Activity the capture left out because CUPTI's clock placed it before ARM
/// or after STOP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CuptiClockReport {
    pub records_before_arm: u64,
    pub records_after_stop: u64,
}

/// How NVTX calls reach the Agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvtxRouting {
    /// The Agent records no NVTX ranges.
    Inactive,
    /// The target started with `NVTX_INJECTION64_PATH` set to the Agent.
    Startup,
    /// The Agent attached the target's NVTX libraries at ARM: ranges opened,
    /// strings registered, and domains created before then are missing or
    /// unnamed.
    AttachedAfterStart,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CuptiCapture {
    pub nvtx_routing: NvtxRouting,
    /// Whether kernel activity is still enabled after this capture stopped.
    pub kernel_activity_after_stop: KernelActivityAfterStop,
    /// NVTX ranges the capture saw without a readable name: a registered
    /// string registered before the Agent saw it, or a wide-character name.
    pub nvtx_unnamed_ranges: u64,
    /// NVTX ranges the Agent did not record because it did not record their
    /// domain (too many domains or handles, or a name over 127 bytes).
    pub nvtx_unknown_domain_ranges: u64,
    /// Activity left out by time.
    pub clock: CuptiClockReport,
    /// Peer-to-peer copies (CUPTI `MEMCPY2`) were captured with other copies.
    pub peer_memcpy_captured: bool,
    /// Records came from a ring; a larger `record_offset` than requested
    /// means the records in between were overwritten unread.
    pub ring: bool,
    pub record_offset: u64,
    pub state: CuptiCaptureState,
    pub stop_reason: CuptiStopReason,
    /// Set when the ROCm Agent made the capture.
    pub rocm: Option<RocmCaptureGaps>,
    pub record_capacity: u64,
    pub observed_records: u64,
    pub agent_dropped_records: u64,
    pub cupti_dropped_records: u64,
    pub dropped_records: u64,
    pub unknown_records: u64,
    /// CUPTI memory kinds this xprobe does not know, which decode as
    /// unknown; a newer CUPTI may add some.
    pub unrecognized_memory_kinds: Vec<u32>,
    /// The UUID behind each CUDA device ordinal; empty when the Agent's
    /// driver did not report them.
    pub devices: Vec<xprobe_protocol::CudaDevice>,
    pub events: Vec<Event>,
    pub aggregate_groups: Vec<CuptiAggregateGroup>,
}

/// What a ROCm capture knows it lacks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RocmCaptureGaps {
    /// Kernels on HSA queues that existed before the Agent.
    pub queues_missed: bool,
    /// Kernels or copies still running 1 s after STOP.
    pub unfinished: bool,
    /// The names of some kernels, recorded as `unknown_kernel`.
    pub unnamed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CuptiCaptureState {
    Idle,
    Active,
    LimitReached,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CuptiStopReason {
    None,
    Requested,
    RecordLimit,
    CuptiError,
    OutputError,
    /// STOP could not disable every callback or activity kind.
    CleanupError,
    /// Another xprobe session owns the capture; the Agent did nothing.
    SessionBusy,
    /// Another CUPTI client holds the process's CUPTI subscriber.
    SubscriberConflict,
    /// Graph records were asked for, but the target did not start with
    /// `XPROBE_CUPTI_GRAPH_TRACE=1`.
    GraphTraceUnavailable,
    /// A CUDA Graph capture on CUDA 12 was asked for a snapshot; there graph
    /// records arrive only at STOP.
    GraphSnapshotUnsupported,
    /// NVTX ranges were asked for, but no NVTX library is routed to the Agent
    /// and none it could attach is loaded.
    NvtxUnavailable,
    /// CUPTI refused to attach a loaded NVTX library.
    NvtxAttachFailed,
    /// `NVTX_INJECTION64_PATH` loads another NVTX tool.
    NvtxOtherTool,
    /// ROCm: the target's ROCm has no usable rocprofiler-sdk.
    RocmSdkUnavailable,
    /// ROCm: rocprofiler-sdk refused the Agent's configuration.
    RocmSdkRefused,
    /// ROCm: another tool initialized a rocprofiler-sdk that takes no more.
    RocmSdkInUse,
    /// ROCm: no HIP function has a selected name.
    RocmUnknownApi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CuptiDecodeError {
    HeaderTooShort {
        actual: usize,
    },
    InvalidMagic,
    UnsupportedAbi(u32),
    UnsupportedFeatureFlags(u32),
    InvalidHeaderSize {
        version: u32,
        actual: u32,
        expected: u32,
    },
    InvalidRecordSize(u32),
    InvalidDeviceTable(&'static str),
    InvalidNvtxTable(&'static str),
    InvalidClockTable,
    CaptureLengthOverflow,
    InvalidCaptureLength {
        expected: usize,
        actual: usize,
    },
    UnknownRecordKind {
        index: usize,
        kind: u32,
    },
    InvalidName {
        index: usize,
    },
    InvalidTimestamp {
        index: usize,
        kind: u32,
    },
    InvalidNvtxRecord {
        index: usize,
        message: &'static str,
    },
    InvalidAggregateRecord {
        index: usize,
        message: &'static str,
    },
    InvalidCaptureState(u32),
    InvalidStopReason(u32),
    InvalidCounters {
        offset: u64,
        records: u64,
        capacity: u64,
        observed: u64,
    },
    CounterOverflow,
}

impl fmt::Display for CuptiDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooShort { actual } => write!(
                formatter,
                "CUPTI capture header requires at least {HEADER_SIZE} bytes, found {actual}"
            ),
            Self::InvalidMagic => formatter.write_str("CUPTI capture magic is invalid"),
            Self::UnsupportedAbi(version) => {
                write!(
                    formatter,
                    "unsupported CUPTI capture ABI version {version}: the Agent in the target comes from an incompatible xprobe release; restart the target to load this release's Agent"
                )
            }
            Self::UnsupportedFeatureFlags(flags) => {
                write!(
                    formatter,
                    "unsupported CUPTI capture feature flags {flags:#x}: the Agent in the target is newer than this xprobe; upgrade xprobe"
                )
            }
            Self::InvalidHeaderSize {
                version,
                actual,
                expected,
            } => {
                write!(
                    formatter,
                    "CUPTI capture ABI {version} header size is {actual}, expected {expected}"
                )
            }
            Self::InvalidDeviceTable(problem) => {
                write!(
                    formatter,
                    "CUPTI capture device table is invalid: {problem}"
                )
            }
            Self::InvalidNvtxTable(problem) => {
                write!(formatter, "CUPTI capture NVTX table is invalid: {problem}")
            }
            Self::InvalidClockTable => {
                write!(formatter, "CUPTI capture clock table is truncated")
            }
            Self::InvalidRecordSize(size) => {
                write!(
                    formatter,
                    "CUPTI capture record size is {size}, expected {RECORD_SIZE}"
                )
            }
            Self::CaptureLengthOverflow => {
                formatter.write_str("CUPTI capture record count exceeds addressable memory")
            }
            Self::InvalidCaptureLength { expected, actual } => write!(
                formatter,
                "CUPTI capture requires {expected} bytes, found {actual}"
            ),
            Self::UnknownRecordKind { index, kind } => {
                write!(formatter, "CUPTI record {index} has unknown kind {kind}")
            }
            Self::InvalidName { index } => {
                write!(formatter, "CUPTI record {index} name is not valid UTF-8")
            }
            Self::InvalidTimestamp { index, kind } => {
                write!(
                    formatter,
                    "CUPTI record {index} of kind {kind} has a zero timestamp"
                )
            }
            Self::InvalidNvtxRecord { index, message } => {
                write!(formatter, "CUPTI NVTX record {index} is invalid: {message}")
            }
            Self::InvalidAggregateRecord { index, message } => {
                write!(
                    formatter,
                    "CUPTI aggregate record {index} is invalid: {message}"
                )
            }
            Self::InvalidCaptureState(state) => {
                write!(formatter, "CUPTI capture state {state} is invalid")
            }
            Self::InvalidStopReason(reason) => {
                write!(formatter, "CUPTI capture stop reason {reason} is invalid")
            }
            Self::InvalidCounters {
                offset,
                records,
                capacity,
                observed,
            } => write!(
                formatter,
                "CUPTI capture counters are inconsistent: offset={offset}, records={records}, \
                 capacity={capacity}, observed={observed}"
            ),
            Self::CounterOverflow => {
                formatter.write_str("CUPTI capture diagnostic counters overflowed")
            }
        }
    }
}

impl Error for CuptiDecodeError {}

#[derive(Debug)]
pub enum CuptiSnapshotError {
    InvalidControl(String),
    Connect {
        path: PathBuf,
        source: io::Error,
    },
    Configure(io::Error),
    Write(io::Error),
    Read(io::Error),
    Decode(CuptiDecodeError),
    /// Another xprobe session owns the Agent's capture.
    SessionBusy,
}

impl fmt::Display for CuptiSnapshotError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidControl(message) => formatter.write_str(message),
            Self::Connect { path, source } => {
                write!(
                    formatter,
                    "failed to connect to {}: {source}",
                    path.display()
                )
            }
            Self::Configure(source) => {
                write!(
                    formatter,
                    "failed to configure CUPTI snapshot socket: {source}"
                )
            }
            Self::Write(source) => write!(formatter, "failed to request CUPTI snapshot: {source}"),
            Self::Read(source) => write!(formatter, "failed to read CUPTI snapshot: {source}"),
            Self::Decode(source) => write!(formatter, "failed to decode CUPTI snapshot: {source}"),
            Self::SessionBusy => {
                formatter.write_str("the Agent in the target is serving another xprobe session")
            }
        }
    }
}

impl Error for CuptiSnapshotError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidControl(_) | Self::SessionBusy => None,
            Self::Connect { source, .. }
            | Self::Configure(source)
            | Self::Write(source)
            | Self::Read(source) => Some(source),
            Self::Decode(source) => Some(source),
        }
    }
}

#[cfg(test)]
mod tests;
