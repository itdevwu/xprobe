use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    str,
    time::Duration,
};

use serde_json::Value;
use xprobe_protocol::{
    ClockDomain, CudaEvent, Dim3, Event, EventSource, EventType, MemcpyKind, MemoryKind, NvtxEvent,
    NvtxRangeKind, SchemaVersion,
};

mod filter;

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
const CLOCK_TABLE_SIZE: usize = 16;
/// NVTX table: domain count, entry size, unnamed-range count, then entries.
const NVTX_TABLE_HEADER: usize = 24;
const NVTX_DOMAIN_ENTRY_SIZE: usize = 136;
const MAX_NVTX_DOMAINS: usize = 255;
/// Domain ID of a range whose domain the Agent's table never saw.
/// Device table: count and entry size, then 32-byte entries.
const DEVICE_TABLE_HEADER: usize = 8;
const DEVICE_ENTRY_SIZE: usize = 48;
const DEVICE_MIG: u32 = 1;
/// `callback_domain` of an activity start whose time CUPTI did not report.
const START_UNKNOWN: u32 = 1;
use xprobe_protocol::{
    DST_MEMORY_ATTRIBUTE, GRAPH_ID_ATTRIBUTE, NAME_COMPLETE_ATTRIBUTE, SRC_MEMORY_ATTRIBUTE,
    START_UNKNOWN_ATTRIBUTE, start_unknown,
};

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
    | FEATURE_CLOCK_TABLE;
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
    pub record_capacity: u64,
    pub observed_records: u64,
    pub agent_dropped_records: u64,
    pub cupti_dropped_records: u64,
    pub dropped_records: u64,
    pub unknown_records: u64,
    /// The UUID behind each CUDA device ordinal; empty when the Agent's
    /// driver did not report them.
    pub devices: Vec<xprobe_protocol::CudaDevice>,
    pub events: Vec<Event>,
    pub aggregate_groups: Vec<CuptiAggregateGroup>,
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
    InvalidMemcpyRecord {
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
                write!(formatter, "unsupported CUPTI capture ABI version {version}")
            }
            Self::UnsupportedFeatureFlags(flags) => {
                write!(
                    formatter,
                    "unsupported CUPTI capture feature flags {flags:#x}"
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
            Self::InvalidMemcpyRecord { index, message } => {
                write!(
                    formatter,
                    "CUPTI memcpy record {index} is invalid: {message}"
                )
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
            Self::SessionBusy => formatter
                .write_str("the CUPTI Agent in the target is serving another xprobe session"),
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

/// Arm a bounded capture with filters for the two measurement endpoints.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the configuration is invalid or the
/// request cannot be sent or decoded.
pub fn arm(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    config: &CuptiArmConfig,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 1, 0, Some(config))
}

/// Request one immutable capture snapshot from a running CUPTI agent.
///
/// The agent flushes pending activity records and sends one ABI capture before
/// closing the socket.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the socket cannot be connected or read,
/// or when the agent sends an invalid capture.
pub fn snapshot(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    record_offset: u64,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 2, record_offset, None)
}

/// Request a final snapshot and logically disable a running CUPTI agent.
///
/// The shared object remains mapped so a later measurement can reactivate it.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the request cannot be sent or decoded.
pub fn stop(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    record_offset: u64,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 3, record_offset, None)
}

/// Stop capture and close the Agent control socket.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the request cannot be sent or decoded.
pub fn close(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    record_offset: u64,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 4, record_offset, None)
}

fn request(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    command: u32,
    record_offset: u64,
    config: Option<&CuptiArmConfig>,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    let control = encode_control(command, record_offset, config)?;
    let mut stream =
        UnixStream::connect(socket_path).map_err(|source| CuptiSnapshotError::Connect {
            path: socket_path.to_owned(),
            source,
        })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(CuptiSnapshotError::Configure)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(CuptiSnapshotError::Configure)?;
    stream
        .write_all(&control)
        .map_err(CuptiSnapshotError::Write)?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(CuptiSnapshotError::Write)?;
    let mut bytes = Vec::new();
    read_snapshot(&mut stream, &mut bytes)?;
    let capture = decode_capture(&bytes, session_id).map_err(CuptiSnapshotError::Decode)?;
    if capture.stop_reason == CuptiStopReason::SessionBusy {
        return Err(CuptiSnapshotError::SessionBusy);
    }
    Ok(capture)
}

fn encode_control(
    command: u32,
    record_offset: u64,
    config: Option<&CuptiArmConfig>,
) -> Result<[u8; CONTROL_SIZE], CuptiSnapshotError> {
    let mut control = [0_u8; CONTROL_SIZE];
    control[..8].copy_from_slice(CONTROL_MAGIC);
    control[8..12].copy_from_slice(&CONTROL_VERSION.to_ne_bytes());
    control[12..16].copy_from_slice(&command.to_ne_bytes());
    control[24..32].copy_from_slice(&record_offset.to_ne_bytes());
    let Some(config) = config else {
        return Ok(control);
    };
    if config.record_capacity == 0 {
        return Err(CuptiSnapshotError::InvalidControl(
            "CUPTI record capacity must be positive".to_owned(),
        ));
    }
    if config.filters.is_empty() || config.filters.len() > CUPTI_FILTER_COUNT {
        return Err(CuptiSnapshotError::InvalidControl(format!(
            "CUPTI capture requires between one and {CUPTI_FILTER_COUNT} endpoint filters, found {}",
            config.filters.len()
        )));
    }
    if record_offset != 0 {
        return Err(CuptiSnapshotError::InvalidControl(
            "CUPTI ARM record offset must be zero".to_owned(),
        ));
    }
    control[16..24].copy_from_slice(&config.record_capacity.to_ne_bytes());
    control[32..36].copy_from_slice(&(config.capture_mode as u32).to_ne_bytes());
    let filter_count = u32::try_from(config.filters.len()).expect("filter count is bounded");
    control[36..40].copy_from_slice(&filter_count.to_ne_bytes());
    for (index, filter) in config.filters.iter().enumerate() {
        let offset = 40 + index * FILTER_SIZE;
        control[offset..offset + 4].copy_from_slice(&(filter.record_kind as u32).to_ne_bytes());
        control[offset + 4..offset + 8].copy_from_slice(&(filter.api_domain as u32).to_ne_bytes());
        control[offset + 8..offset + 12]
            .copy_from_slice(&(filter.memcpy_kind as u32).to_ne_bytes());
        let (name_match, name) = match &filter.name {
            CuptiNameFilter::Any => (0_u32, ""),
            CuptiNameFilter::Exact(name) => (1, name.as_str()),
            CuptiNameFilter::Prefix(name) => (2, name.as_str()),
            CuptiNameFilter::Suffix(name) => (3, name.as_str()),
            CuptiNameFilter::Contains(name) => (4, name.as_str()),
        };
        let name_bytes = name.as_bytes();
        if name_bytes.len() >= CUPTI_NAME_CAPACITY || name_bytes.contains(&0) {
            return Err(CuptiSnapshotError::InvalidControl(format!(
                "CUPTI filter name must be a NUL-free string shorter than {CUPTI_NAME_CAPACITY} bytes"
            )));
        }
        control[offset + 12..offset + 16].copy_from_slice(&name_match.to_ne_bytes());
        control[offset + 16..offset + 16 + name_bytes.len()].copy_from_slice(name_bytes);
    }
    Ok(control)
}

fn read_snapshot(reader: &mut impl Read, bytes: &mut Vec<u8>) -> Result<(), CuptiSnapshotError> {
    reader
        .read_to_end(bytes)
        .map_err(CuptiSnapshotError::Read)?;
    Ok(())
}

/// Decode an xprobe CUPTI binary capture into versioned protocol events.
///
/// The capture header advertises timestamp and record capabilities with
/// feature flags. GPU activity uses the host monotonic clock when the
/// corresponding feature is set; otherwise it remains in CUPTI's clock.
///
/// # Errors
///
/// Returns [`CuptiDecodeError`] when the capture header, size, record kind, or
/// bounded name does not match a supported ABI.
pub fn decode_capture(bytes: &[u8], session_id: &str) -> Result<CuptiCapture, CuptiDecodeError> {
    let feature_flags = check_header(bytes)?;
    let state = decode_capture_state(read_u32(bytes, 24))?;
    let stop_reason = decode_stop_reason(read_u32(bytes, 28))?;
    let record_count_raw = read_u64(bytes, 32);
    let record_capacity = read_u64(bytes, 40);
    let observed_records = read_u64(bytes, 48);
    let record_offset = read_u64(bytes, 80);
    let ring = feature_flags & FEATURE_RING_RECORDS != 0;
    check_record_counters(
        record_offset,
        record_count_raw,
        record_capacity,
        observed_records,
        ring,
    )?;
    let record_count =
        usize::try_from(record_count_raw).map_err(|_| CuptiDecodeError::CaptureLengthOverflow)?;
    let (devices, payload_start) = if feature_flags & FEATURE_DEVICE_TABLE != 0 {
        decode_device_table(bytes)?
    } else {
        (Vec::new(), HEADER_SIZE)
    };
    let nvtx = if feature_flags & FEATURE_NVTX_TABLE != 0 {
        decode_nvtx_table(bytes, payload_start)?
    } else {
        NvtxTable {
            domains: BTreeMap::new(),
            unnamed_ranges: 0,
            unknown_domain_ranges: 0,
            end: payload_start,
        }
    };
    let (clock, payload_start) = if feature_flags & FEATURE_CLOCK_TABLE != 0 {
        decode_clock_table(bytes, nvtx.end)?
    } else {
        (CuptiClockReport::default(), nvtx.end)
    };
    let payload_size = record_count
        .checked_mul(RECORD_SIZE)
        .ok_or(CuptiDecodeError::CaptureLengthOverflow)?;
    let expected_size = payload_start
        .checked_add(payload_size)
        .ok_or(CuptiDecodeError::CaptureLengthOverflow)?;
    if bytes.len() != expected_size {
        return Err(CuptiDecodeError::InvalidCaptureLength {
            expected: expected_size,
            actual: bytes.len(),
        });
    }

    let aggregate = feature_flags & FEATURE_AGGREGATE_RECORDS != 0;
    if aggregate && record_offset != 0 {
        return Err(CuptiDecodeError::InvalidCounters {
            offset: record_offset,
            records: record_count_raw,
            capacity: record_capacity,
            observed: observed_records,
        });
    }
    let (events, aggregate_groups) = decode_payload(
        &bytes[payload_start..],
        record_count,
        record_offset,
        session_id,
        feature_flags,
        &nvtx.domains,
    )?;

    let agent_dropped_records = read_u64(bytes, 56);
    let cupti_dropped_records = read_u64(bytes, 64);
    let dropped_records = agent_dropped_records
        .checked_add(cupti_dropped_records)
        .ok_or(CuptiDecodeError::CounterOverflow)?;
    Ok(CuptiCapture {
        nvtx_routing: nvtx_routing(feature_flags),
        nvtx_unnamed_ranges: nvtx.unnamed_ranges,
        nvtx_unknown_domain_ranges: nvtx.unknown_domain_ranges,
        clock,
        kernel_activity_after_stop: if feature_flags & FEATURE_KERNEL_ACTIVITY_ON != 0 {
            KernelActivityAfterStop::LeftOn
        } else {
            KernelActivityAfterStop::Off
        },
        peer_memcpy_captured: feature_flags & FEATURE_PEER_MEMCPY != 0,
        ring,
        record_offset,
        state,
        stop_reason,
        record_capacity,
        observed_records,
        agent_dropped_records,
        cupti_dropped_records,
        dropped_records,
        unknown_records: read_u64(bytes, 72),
        devices,
        events,
        aggregate_groups,
    })
}

/// A CUDA UUID as `nvidia-smi` prints it, after `prefix-`.
fn format_uuid(prefix: &str, bytes: &[u8]) -> String {
    let hex = |range: std::ops::Range<usize>| {
        use std::fmt::Write;
        bytes[range].iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").expect("writing to a String cannot fail");
            text
        })
    };
    format!(
        "{prefix}-{}-{}-{}-{}-{}",
        hex(0..4),
        hex(4..6),
        hex(6..8),
        hex(8..10),
        hex(10..16)
    )
}

/// The device table after the header, and where the records begin.
fn decode_device_table(
    bytes: &[u8],
) -> Result<(Vec<xprobe_protocol::CudaDevice>, usize), CuptiDecodeError> {
    let table = bytes
        .get(HEADER_SIZE..HEADER_SIZE + DEVICE_TABLE_HEADER)
        .ok_or(CuptiDecodeError::InvalidDeviceTable(
            "truncated table header",
        ))?;
    let count = usize::try_from(read_u32(table, 0))
        .map_err(|_| CuptiDecodeError::InvalidDeviceTable("device count overflows"))?;
    if read_u32(table, 4) as usize != DEVICE_ENTRY_SIZE {
        return Err(CuptiDecodeError::InvalidDeviceTable(
            "unexpected entry size",
        ));
    }
    if count == 0 || count > MAX_DEVICES {
        return Err(CuptiDecodeError::InvalidDeviceTable(
            "device count out of range",
        ));
    }
    let start = HEADER_SIZE + DEVICE_TABLE_HEADER;
    let end = start + count * DEVICE_ENTRY_SIZE;
    let entries = bytes
        .get(start..end)
        .ok_or(CuptiDecodeError::InvalidDeviceTable("truncated entries"))?;
    let mut devices = Vec::with_capacity(count);
    for entry in entries.chunks_exact(DEVICE_ENTRY_SIZE) {
        let mig = read_u32(entry, 4) & DEVICE_MIG != 0;
        devices.push(xprobe_protocol::CudaDevice {
            device_id: read_u32(entry, 0),
            uuid: format_uuid(if mig { "MIG" } else { "GPU" }, &entry[8..24]),
            gpu_uuid: mig.then(|| format_uuid("GPU", &entry[24..40])),
        });
    }
    if devices
        .iter()
        .zip(0..)
        .any(|(device, ordinal)| device.device_id != ordinal)
    {
        return Err(CuptiDecodeError::InvalidDeviceTable(
            "ordinals are not 0..count",
        ));
    }
    Ok((devices, end))
}

const fn nvtx_routing(feature_flags: u32) -> NvtxRouting {
    if feature_flags & FEATURE_NVTX_RECORDS == 0 {
        NvtxRouting::Inactive
    } else if feature_flags & FEATURE_NVTX_ATTACHED != 0 {
        NvtxRouting::AttachedAfterStart
    } else {
        NvtxRouting::Startup
    }
}

/// The clock table at `start`, and where the records begin.
fn decode_clock_table(
    bytes: &[u8],
    start: usize,
) -> Result<(CuptiClockReport, usize), CuptiDecodeError> {
    let table = bytes
        .get(start..start + CLOCK_TABLE_SIZE)
        .ok_or(CuptiDecodeError::InvalidClockTable)?;
    Ok((
        CuptiClockReport {
            records_before_arm: read_u64(table, 0),
            records_after_stop: read_u64(table, 8),
        },
        start + CLOCK_TABLE_SIZE,
    ))
}

/// The NVTX table after the device table.
struct NvtxTable {
    domains: BTreeMap<u32, String>,
    unnamed_ranges: u64,
    unknown_domain_ranges: u64,
    /// Where the records begin.
    end: usize,
}

fn decode_nvtx_table(bytes: &[u8], start: usize) -> Result<NvtxTable, CuptiDecodeError> {
    let table = bytes
        .get(start..start + NVTX_TABLE_HEADER)
        .ok_or(CuptiDecodeError::InvalidNvtxTable("truncated table header"))?;
    let count = read_u32(table, 0) as usize;
    if read_u32(table, 4) as usize != NVTX_DOMAIN_ENTRY_SIZE {
        return Err(CuptiDecodeError::InvalidNvtxTable("unexpected entry size"));
    }
    if count > MAX_NVTX_DOMAINS {
        return Err(CuptiDecodeError::InvalidNvtxTable(
            "domain count out of range",
        ));
    }
    let unnamed_ranges = read_u64(table, 8);
    let unknown_domain_ranges = read_u64(table, 16);
    let entries_start = start + NVTX_TABLE_HEADER;
    let end = entries_start + count * NVTX_DOMAIN_ENTRY_SIZE;
    let entries = bytes
        .get(entries_start..end)
        .ok_or(CuptiDecodeError::InvalidNvtxTable("truncated entries"))?;
    let mut domains = BTreeMap::new();
    for (entry, expected_id) in entries.chunks_exact(NVTX_DOMAIN_ENTRY_SIZE).zip(1..) {
        if read_u32(entry, 0) != expected_id {
            return Err(CuptiDecodeError::InvalidNvtxTable(
                "domain IDs are not 1..count",
            ));
        }
        // The Agent records only domains whose whole name fits.
        if read_u32(entry, 4) != 1 {
            return Err(CuptiDecodeError::InvalidNvtxTable(
                "domain name is incomplete",
            ));
        }
        let name_bytes = &entry[8..];
        let length = name_bytes.iter().position(|byte| *byte == 0).ok_or(
            CuptiDecodeError::InvalidNvtxTable("domain name is not terminated"),
        )?;
        let name = str::from_utf8(&name_bytes[..length])
            .map_err(|_| CuptiDecodeError::InvalidNvtxTable("domain name is not UTF-8"))?;
        domains.insert(expected_id, name.to_owned());
    }
    Ok(NvtxTable {
        domains,
        unnamed_ranges,
        unknown_domain_ranges,
        end,
    })
}

/// The magic, ABI, sizes, and feature flags of a capture header.
fn check_header(bytes: &[u8]) -> Result<u32, CuptiDecodeError> {
    if bytes.len() < HEADER_SIZE {
        return Err(CuptiDecodeError::HeaderTooShort {
            actual: bytes.len(),
        });
    }
    if &bytes[0..8] != OUTPUT_MAGIC {
        return Err(CuptiDecodeError::InvalidMagic);
    }

    let abi_version = read_u32(bytes, 8);
    if abi_version != ABI_VERSION {
        return Err(CuptiDecodeError::UnsupportedAbi(abi_version));
    }
    let header_size = read_u32(bytes, 12);
    if header_size != HEADER_SIZE_U32 {
        return Err(CuptiDecodeError::InvalidHeaderSize {
            version: abi_version,
            actual: header_size,
            expected: HEADER_SIZE_U32,
        });
    }
    let record_size = read_u32(bytes, 16);
    if record_size != RECORD_SIZE_U32 {
        return Err(CuptiDecodeError::InvalidRecordSize(record_size));
    }
    let feature_flags = read_u32(bytes, 20);
    let unsupported_features = feature_flags & !SUPPORTED_FEATURES;
    if unsupported_features != 0 {
        return Err(CuptiDecodeError::UnsupportedFeatureFlags(
            unsupported_features,
        ));
    }
    Ok(feature_flags)
}

/// Retained records fit the capacity and never exceed what was observed. A
/// ring returns at most its capacity, from any logical offset.
fn check_record_counters(
    offset: u64,
    records: u64,
    capacity: u64,
    observed: u64,
    ring: bool,
) -> Result<(), CuptiDecodeError> {
    let committed = offset
        .checked_add(records)
        .ok_or(CuptiDecodeError::CounterOverflow)?;
    let retained = if ring { records } else { committed };
    if retained > capacity || observed < committed {
        return Err(CuptiDecodeError::InvalidCounters {
            offset,
            records,
            capacity,
            observed,
        });
    }
    Ok(())
}

fn decode_payload(
    records: &[u8],
    record_count: usize,
    record_offset: u64,
    session_id: &str,
    feature_flags: u32,
    nvtx_domains: &BTreeMap<u32, String>,
) -> Result<(Vec<Event>, Vec<CuptiAggregateGroup>), CuptiDecodeError> {
    if feature_flags & FEATURE_AGGREGATE_RECORDS != 0 {
        let mut groups = Vec::with_capacity(record_count);
        for (index, record) in records.chunks_exact(RECORD_SIZE).enumerate() {
            groups.push(decode_aggregate_record(record, index, feature_flags)?);
        }
        return Ok((Vec::new(), groups));
    }

    let mut events = Vec::with_capacity(record_count);
    for (index, record) in records.chunks_exact(RECORD_SIZE).enumerate() {
        events.push(decode_record(
            record,
            index,
            session_id,
            feature_flags,
            nvtx_domains,
        )?);
    }
    events.sort_by_key(|event| event.timestamp_ns);
    let mut sequence = record_offset;
    for event in &mut events {
        event.sequence = sequence;
        event.event_id = format!("evt_{sequence}");
        sequence = sequence
            .checked_add(1)
            .ok_or(CuptiDecodeError::CaptureLengthOverflow)?;
    }
    Ok((events, Vec::new()))
}

fn decode_aggregate_record(
    record: &[u8],
    index: usize,
    feature_flags: u32,
) -> Result<CuptiAggregateGroup, CuptiDecodeError> {
    let count = read_u64(record, 0);
    let total_duration_ns = read_u64(record, 8);
    let min_duration_ns = read_u64(record, 16);
    let max_duration_ns = read_u64(record, 24);
    if count == 0 {
        return Err(CuptiDecodeError::InvalidAggregateRecord {
            index,
            message: "count is zero",
        });
    }
    if min_duration_ns > max_duration_ns
        || total_duration_ns / count < min_duration_ns
        || total_duration_ns / count > max_duration_ns
    {
        return Err(CuptiDecodeError::InvalidAggregateRecord {
            index,
            message: "duration counters are inconsistent",
        });
    }
    let kind = read_u32(record, 40);
    let (activity, has_name, has_bytes) = match kind {
        3 => (CuptiAggregateActivity::Kernel, true, false),
        5 => (CuptiAggregateActivity::Memcpy, false, true),
        7 => (CuptiAggregateActivity::Memset, false, true),
        _ => {
            return Err(CuptiDecodeError::InvalidAggregateRecord {
                index,
                message: "activity kind is unsupported",
            });
        }
    };
    let name_bytes = &record[72..200];
    let name_length = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    let name = str::from_utf8(&name_bytes[..name_length])
        .map_err(|_| CuptiDecodeError::InvalidName { index })?;
    if has_name && name.is_empty() {
        return Err(CuptiDecodeError::InvalidAggregateRecord {
            index,
            message: "kernel name is empty",
        });
    }
    let memcpy_kind = (activity == CuptiAggregateActivity::Memcpy)
        .then(|| decode_semantic_memcpy_kind(read_u32(record, 48)));
    let memory_kinds =
        activity == CuptiAggregateActivity::Memcpy && feature_flags & FEATURE_MEMORY_KINDS != 0;
    let memory_kind = |offset: usize| {
        memory_kinds
            .then(|| decode_memory_kind(read_u32(record, offset)))
            .transpose()
            .map_err(|()| CuptiDecodeError::InvalidAggregateRecord {
                index,
                message: "memory kind is unsupported",
            })
    };
    let src_memory = memory_kind(52)?;
    let dst_memory = memory_kind(56)?;
    Ok(CuptiAggregateGroup {
        activity,
        name: has_name.then(|| name.to_owned()),
        name_complete: has_name.then_some(name_length + 1 < CUPTI_NAME_CAPACITY),
        device_id: optional_unknown(read_u32(record, 44)),
        memcpy_kind,
        src_memory,
        dst_memory,
        count,
        total_duration_ns,
        min_duration_ns,
        max_duration_ns,
        total_bytes: has_bytes.then(|| read_u64(record, 32)),
    })
}

fn decode_memory_kind(value: u32) -> Result<MemoryKind, ()> {
    Ok(match value {
        0 => MemoryKind::Unknown,
        1 => MemoryKind::Pageable,
        2 => MemoryKind::Pinned,
        3 => MemoryKind::Device,
        4 => MemoryKind::Array,
        5 => MemoryKind::Managed,
        6 => MemoryKind::DeviceStatic,
        7 => MemoryKind::ManagedStatic,
        _ => return Err(()),
    })
}

fn decode_capture_state(value: u32) -> Result<CuptiCaptureState, CuptiDecodeError> {
    match value {
        0 => Ok(CuptiCaptureState::Idle),
        1 => Ok(CuptiCaptureState::Active),
        2 => Ok(CuptiCaptureState::LimitReached),
        3 => Ok(CuptiCaptureState::Stopped),
        4 => Ok(CuptiCaptureState::Failed),
        _ => Err(CuptiDecodeError::InvalidCaptureState(value)),
    }
}

fn decode_stop_reason(value: u32) -> Result<CuptiStopReason, CuptiDecodeError> {
    match value {
        0 => Ok(CuptiStopReason::None),
        1 => Ok(CuptiStopReason::Requested),
        2 => Ok(CuptiStopReason::RecordLimit),
        3 => Ok(CuptiStopReason::CuptiError),
        4 => Ok(CuptiStopReason::OutputError),
        5 => Ok(CuptiStopReason::CleanupError),
        6 => Ok(CuptiStopReason::SessionBusy),
        7 => Ok(CuptiStopReason::SubscriberConflict),
        8 => Ok(CuptiStopReason::GraphTraceUnavailable),
        9 => Ok(CuptiStopReason::GraphSnapshotUnsupported),
        10 => Ok(CuptiStopReason::NvtxUnavailable),
        11 => Ok(CuptiStopReason::NvtxAttachFailed),
        12 => Ok(CuptiStopReason::NvtxOtherTool),
        _ => Err(CuptiDecodeError::InvalidStopReason(value)),
    }
}

/// The attributes a CUPTI record carries beyond its `CudaEvent` fields.
fn record_attributes(
    record: &[u8],
    index: usize,
    kind: u32,
    name: &str,
    feature_flags: u32,
    unknown_start: bool,
) -> Result<BTreeMap<String, Value>, CuptiDecodeError> {
    let mut attributes = BTreeMap::new();
    let is_api = matches!(kind, 1 | 2);
    let is_kernel = matches!(kind, 3 | 4);
    let is_graph = matches!(kind, 11 | 12);
    if is_api {
        attributes.insert("cuda_api_name".to_owned(), Value::String(name.to_owned()));
        let domain = match read_u32(record, 36) {
            1 => "driver_api",
            2 => "runtime_api",
            _ => "unknown",
        };
        attributes.insert(
            "cuda_api_domain".to_owned(),
            Value::String(domain.to_owned()),
        );
    }
    if matches!(kind, 7 | 8) {
        attributes.insert("memset_value".to_owned(), Value::from(read_u32(record, 56)));
    }
    // A name that fills the record was cut, as long C++ template names are.
    if is_kernel && name.len() + 1 >= CUPTI_NAME_CAPACITY {
        attributes.insert(NAME_COMPLETE_ATTRIBUTE.to_owned(), Value::Bool(false));
    }
    if is_graph {
        attributes.insert(
            GRAPH_ID_ATTRIBUTE.to_owned(),
            Value::from(read_u32(record, 44)),
        );
    }
    if matches!(kind, 5 | 6) && feature_flags & FEATURE_MEMORY_KINDS != 0 {
        insert_memory_kinds(&mut attributes, record, index)?;
    }
    // An activity still running at STOP whose start CUPTI did not report;
    // `place_unknown_starts` gives it a conservative time.
    if unknown_start {
        attributes.insert(START_UNKNOWN_ATTRIBUTE.to_owned(), Value::Bool(true));
    }
    Ok(attributes)
}

fn decode_record(
    record: &[u8],
    index: usize,
    session_id: &str,
    feature_flags: u32,
    nvtx_domains: &BTreeMap<u32, String>,
) -> Result<Event, CuptiDecodeError> {
    let kind = read_u32(record, 8);
    let (source, event_type) = decode_record_kind(kind, index, feature_flags)?;
    let timestamp_raw = read_u64(record, 0);
    // Only a start flagged as running at STOP may lack its time.
    let unknown_start = matches!(kind, 3 | 5 | 7 | 11) && read_u32(record, 36) == START_UNKNOWN;
    if timestamp_raw == 0 && !unknown_start {
        return Err(CuptiDecodeError::InvalidTimestamp { index, kind });
    }
    let name_bytes = &record[72..200];
    let name_length = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    let name = str::from_utf8(&name_bytes[..name_length])
        .map_err(|_| CuptiDecodeError::InvalidName { index })?;
    let is_api = matches!(kind, 1 | 2);
    let is_kernel = matches!(kind, 3 | 4);
    let is_memcpy = matches!(kind, 5 | 6);
    let is_transfer = matches!(kind, 5..=8);
    let is_start = matches!(kind, 3 | 5 | 7 | 11);
    let is_end = matches!(kind, 4 | 6 | 8 | 12);
    let is_nvtx = matches!(kind, 9 | 10);
    let (timestamp_ns, clock_domain, timestamp_error_ns) = if is_api || is_nvtx {
        (timestamp_raw, ClockDomain::HostMonotonic, None)
    } else if feature_flags & FEATURE_HOST_MONOTONIC_TIMESTAMPS != 0 {
        (
            timestamp_raw,
            ClockDomain::CuptiNormalizedToHostMonotonic,
            None,
        )
    } else {
        (timestamp_raw, ClockDomain::Cupti, None)
    };
    let attributes = record_attributes(record, index, kind, name, feature_flags, unknown_start)?;
    let nvtx = decode_nvtx_event(record, index, is_nvtx, name, nvtx_domains)?;

    Ok(Event {
        schema_version: SchemaVersion::current(),
        session_id: session_id.to_owned(),
        event_id: String::new(),
        sequence: 0,
        source,
        event_type,
        pid: read_u32(record, 12),
        tid: read_u32(record, 16),
        cpu: None,
        timestamp_raw,
        timestamp_ns,
        clock_domain,
        timestamp_error_ns,
        process_start_time: None,
        host: None,
        cuda: (!is_nvtx).then(|| CudaEvent {
            device_id: optional_unknown(read_u32(record, 20)),
            context_id: optional_unknown(read_u32(record, 24)),
            stream_id: optional_unknown(read_u32(record, 28)).map(u64::from),
            correlation_id: optional_nonzero(read_u32(record, 32)),
            runtime_correlation_id: optional_nonzero(read_u32(record, 68)),
            // On GPU activity the field only marks activity running at STOP.
            callback_domain: optional_nonzero(read_u32(record, 36))
                .filter(|_| !matches!(kind, 3..=8 | 11 | 12)),
            callback_id: optional_nonzero(read_u32(record, 40)),
            kernel_name: is_kernel.then(|| name.to_owned()),
            kernel_name_mangled: None,
            start_ns: is_start.then_some(timestamp_ns),
            end_ns: is_end.then_some(timestamp_ns),
            grid: is_kernel.then(|| decode_dim(record, 44)).flatten(),
            block: is_kernel.then(|| decode_dim(record, 56)).flatten(),
            bytes: is_transfer.then(|| read_split_u64(record, 44)),
            memcpy_kind: is_memcpy.then(|| decode_memcpy_kind(read_u32(record, 52))),
        }),
        nvtx,
        attributes,
    })
}

/// A copy's source and destination memory, from its record's block fields.
fn insert_memory_kinds(
    attributes: &mut BTreeMap<String, Value>,
    record: &[u8],
    index: usize,
) -> Result<(), CuptiDecodeError> {
    for (attribute, offset) in [(SRC_MEMORY_ATTRIBUTE, 56), (DST_MEMORY_ATTRIBUTE, 60)] {
        let memory = decode_memory_kind(read_u32(record, offset)).map_err(|()| {
            CuptiDecodeError::InvalidMemcpyRecord {
                index,
                message: "memory kind is unsupported",
            }
        })?;
        let value = serde_json::to_value(memory).expect("a memory kind serializes");
        attributes.insert(attribute.to_owned(), value);
    }
    Ok(())
}

fn decode_record_kind(
    kind: u32,
    index: usize,
    feature_flags: u32,
) -> Result<(EventSource, EventType), CuptiDecodeError> {
    Ok(match kind {
        1 => (EventSource::CuptiCallback, EventType::CudaApiEntry),
        2 => (EventSource::CuptiCallback, EventType::CudaApiExit),
        3 => (EventSource::CuptiActivity, EventType::GpuKernelStart),
        4 => (EventSource::CuptiActivity, EventType::GpuKernelEnd),
        5 if feature_flags & FEATURE_TRANSFER_RECORDS != 0 => {
            (EventSource::CuptiActivity, EventType::GpuMemcpyStart)
        }
        6 if feature_flags & FEATURE_TRANSFER_RECORDS != 0 => {
            (EventSource::CuptiActivity, EventType::GpuMemcpyEnd)
        }
        7 if feature_flags & FEATURE_TRANSFER_RECORDS != 0 => {
            (EventSource::CuptiActivity, EventType::GpuMemsetStart)
        }
        8 if feature_flags & FEATURE_TRANSFER_RECORDS != 0 => {
            (EventSource::CuptiActivity, EventType::GpuMemsetEnd)
        }
        9 if feature_flags & FEATURE_NVTX_RECORDS != 0 => {
            (EventSource::CuptiCallback, EventType::NvtxRangeStart)
        }
        10 if feature_flags & FEATURE_NVTX_RECORDS != 0 => {
            (EventSource::CuptiCallback, EventType::NvtxRangeEnd)
        }
        11 if feature_flags & FEATURE_GRAPH_TRACE != 0 => {
            (EventSource::CuptiActivity, EventType::GpuGraphStart)
        }
        12 if feature_flags & FEATURE_GRAPH_TRACE != 0 => {
            (EventSource::CuptiActivity, EventType::GpuGraphEnd)
        }
        _ => return Err(CuptiDecodeError::UnknownRecordKind { index, kind }),
    })
}

fn decode_nvtx_event(
    record: &[u8],
    index: usize,
    is_nvtx: bool,
    name: &str,
    nvtx_domains: &BTreeMap<u32, String>,
) -> Result<Option<NvtxEvent>, CuptiDecodeError> {
    if !is_nvtx {
        return Ok(None);
    }
    let range_kind = match read_u32(record, 52) {
        1 => NvtxRangeKind::Thread,
        2 => NvtxRangeKind::Process,
        _ => {
            return Err(CuptiDecodeError::InvalidNvtxRecord {
                index,
                message: "range kind is neither thread nor process",
            });
        }
    };
    let range_id = read_split_u64(record, 44);
    if range_id == 0 {
        return Err(CuptiDecodeError::InvalidNvtxRecord {
            index,
            message: "range ID is zero",
        });
    }
    let start_tid = read_u32(record, 56);
    if start_tid == 0 {
        return Err(CuptiDecodeError::InvalidNvtxRecord {
            index,
            message: "start thread ID is zero",
        });
    }
    let name_complete = read_u32(record, 60);
    if name_complete > 1 {
        return Err(CuptiDecodeError::InvalidNvtxRecord {
            index,
            message: "name completeness flag is not boolean",
        });
    }
    let domain =
        match read_u32(record, 64) {
            0 => None,
            id => Some(nvtx_domains.get(&id).cloned().ok_or(
                CuptiDecodeError::InvalidNvtxRecord {
                    index,
                    message: "domain ID is missing from the NVTX table",
                },
            )?),
        };
    Ok(Some(NvtxEvent {
        name: name.to_owned(),
        name_complete: name_complete != 0,
        range_kind,
        range_id,
        start_tid,
        domain,
    }))
}

fn read_split_u64(record: &[u8], offset: usize) -> u64 {
    u64::from(read_u32(record, offset)) | (u64::from(read_u32(record, offset + 4)) << 32)
}

const fn decode_memcpy_kind(kind: u32) -> MemcpyKind {
    match kind {
        1 | 3 => MemcpyKind::HostToDevice,
        2 | 4 => MemcpyKind::DeviceToHost,
        5..=8 => MemcpyKind::DeviceToDevice,
        9 => MemcpyKind::HostToHost,
        10 => MemcpyKind::PeerToPeer,
        _ => MemcpyKind::Unknown,
    }
}

const fn decode_semantic_memcpy_kind(kind: u32) -> MemcpyKind {
    match kind {
        1 => MemcpyKind::HostToDevice,
        2 => MemcpyKind::DeviceToHost,
        3 => MemcpyKind::DeviceToDevice,
        4 => MemcpyKind::HostToHost,
        5 => MemcpyKind::PeerToPeer,
        _ => MemcpyKind::Unknown,
    }
}

fn decode_dim(record: &[u8], offset: usize) -> Option<Dim3> {
    let dimension = Dim3 {
        x: read_u32(record, offset),
        y: read_u32(record, offset + 4),
        z: read_u32(record, offset + 8),
    };
    (dimension.x != 0 || dimension.y != 0 || dimension.z != 0).then_some(dimension)
}

const fn optional_unknown(value: u32) -> Option<u32> {
    if value == UNKNOWN_U32 {
        None
    } else {
        Some(value)
    }
}

const fn optional_nonzero(value: u32) -> Option<u32> {
    if value == 0 { None } else { Some(value) }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated u32 field"),
    )
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated u64 field"),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{
        CUPTI_FILTER_COUNT, CUPTI_NAME_CAPACITY, CuptiApiDomain, CuptiArmConfig, CuptiCaptureMode,
        CuptiDecodeError, CuptiEventFilter, CuptiMemcpyKind, CuptiNameFilter, CuptiRecordKind,
        FILTER_SIZE, HEADER_SIZE, OUTPUT_MAGIC, RECORD_SIZE, decode_capture, encode_control,
        read_snapshot,
    };
    use xprobe_protocol::{
        ClockDomain, EventSource, EventType, MemcpyKind, MemoryKind, NvtxRangeKind,
    };

    fn capture(records: &[[u8; RECORD_SIZE]]) -> Vec<u8> {
        let mut bytes = vec![0_u8; HEADER_SIZE + records.len() * RECORD_SIZE];
        bytes[0..8].copy_from_slice(OUTPUT_MAGIC);
        bytes[8..12].copy_from_slice(&super::ABI_VERSION.to_le_bytes());
        bytes[12..16].copy_from_slice(&super::HEADER_SIZE_U32.to_le_bytes());
        bytes[16..20].copy_from_slice(&super::RECORD_SIZE_U32.to_le_bytes());
        bytes[24..28].copy_from_slice(&3_u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&1_u32.to_le_bytes());
        let record_count = u64::try_from(records.len()).expect("test record count must fit u64");
        bytes[32..40].copy_from_slice(&record_count.to_le_bytes());
        bytes[40..48].copy_from_slice(&record_count.max(1).to_le_bytes());
        bytes[48..56].copy_from_slice(&record_count.to_le_bytes());
        for (index, record) in records.iter().enumerate() {
            let offset = HEADER_SIZE + index * RECORD_SIZE;
            bytes[offset..offset + RECORD_SIZE].copy_from_slice(record);
        }
        bytes
    }

    fn normalized_capture(records: &[[u8; RECORD_SIZE]]) -> Vec<u8> {
        let mut bytes = capture(records);
        bytes[20..24].copy_from_slice(&super::FEATURE_HOST_MONOTONIC_TIMESTAMPS.to_le_bytes());
        bytes
    }

    fn transfer_capture(records: &[[u8; RECORD_SIZE]]) -> Vec<u8> {
        let mut bytes = normalized_capture(records);
        let features = super::FEATURE_HOST_MONOTONIC_TIMESTAMPS | super::FEATURE_TRANSFER_RECORDS;
        bytes[20..24].copy_from_slice(&features.to_le_bytes());
        bytes
    }

    fn aggregate_capture(records: &[[u8; RECORD_SIZE]], observed: u64) -> Vec<u8> {
        let mut bytes = capture(records);
        let features = super::FEATURE_TRANSFER_RECORDS | super::FEATURE_AGGREGATE_RECORDS;
        bytes[20..24].copy_from_slice(&features.to_le_bytes());
        bytes[48..56].copy_from_slice(&observed.to_le_bytes());
        bytes
    }

    fn nvtx_capture(records: &[[u8; RECORD_SIZE]]) -> Vec<u8> {
        let mut bytes = capture(records);
        bytes[20..24].copy_from_slice(&super::FEATURE_NVTX_RECORDS.to_le_bytes());
        bytes
    }

    fn aggregate_record(
        kind: u32,
        count: u64,
        total_duration_ns: u64,
        device_id: u32,
        memcpy_kind: u32,
        name: &str,
    ) -> [u8; RECORD_SIZE] {
        let mut record = [0_u8; RECORD_SIZE];
        record[0..8].copy_from_slice(&count.to_le_bytes());
        record[8..16].copy_from_slice(&total_duration_ns.to_le_bytes());
        record[16..24].copy_from_slice(&(total_duration_ns / count).to_le_bytes());
        record[24..32].copy_from_slice(&(total_duration_ns / count).to_le_bytes());
        record[32..40].copy_from_slice(&4096_u64.to_le_bytes());
        record[40..44].copy_from_slice(&kind.to_le_bytes());
        record[44..48].copy_from_slice(&device_id.to_le_bytes());
        record[48..52].copy_from_slice(&memcpy_kind.to_le_bytes());
        record[72..72 + name.len()].copy_from_slice(name.as_bytes());
        record
    }

    fn record(kind: u32, timestamp: u64, correlation: u32, name: &str) -> [u8; RECORD_SIZE] {
        let mut record = [0_u8; RECORD_SIZE];
        record[0..8].copy_from_slice(&timestamp.to_le_bytes());
        record[8..12].copy_from_slice(&kind.to_le_bytes());
        record[12..16].copy_from_slice(&1234_u32.to_le_bytes());
        record[16..20].copy_from_slice(&1235_u32.to_le_bytes());
        record[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        record[24..28].copy_from_slice(&7_u32.to_le_bytes());
        record[28..32].copy_from_slice(&9_u32.to_le_bytes());
        record[32..36].copy_from_slice(&correlation.to_le_bytes());
        if matches!(kind, 1 | 2) {
            record[36..40].copy_from_slice(&2_u32.to_le_bytes());
        }
        record[44..48].copy_from_slice(&2_u32.to_le_bytes());
        record[48..52].copy_from_slice(&3_u32.to_le_bytes());
        record[52..56].copy_from_slice(&4_u32.to_le_bytes());
        record[56..60].copy_from_slice(&32_u32.to_le_bytes());
        record[60..64].copy_from_slice(&1_u32.to_le_bytes());
        record[64..68].copy_from_slice(&1_u32.to_le_bytes());
        record[72..72 + name.len()].copy_from_slice(name.as_bytes());
        record
    }

    fn transfer_record(
        kind: u32,
        timestamp: u64,
        correlation: u32,
        bytes: u64,
        payload_kind: u32,
    ) -> [u8; RECORD_SIZE] {
        let mut record = record(kind, timestamp, correlation, "");
        record[44..52].copy_from_slice(&bytes.to_le_bytes());
        if matches!(kind, 5 | 6) {
            record[52..56].copy_from_slice(&payload_kind.to_le_bytes());
        } else {
            record[56..60].copy_from_slice(&payload_kind.to_le_bytes());
        }
        record
    }

    fn nvtx_record(
        kind: u32,
        timestamp: u64,
        range_id: u64,
        range_kind: u32,
        start_tid: u32,
        name_complete: u32,
        name: &str,
    ) -> [u8; RECORD_SIZE] {
        let mut record = record(kind, timestamp, 0, name);
        record[44..52].copy_from_slice(&range_id.to_le_bytes());
        record[52..56].copy_from_slice(&range_kind.to_le_bytes());
        record[56..60].copy_from_slice(&start_tid.to_le_bytes());
        record[60..64].copy_from_slice(&name_complete.to_le_bytes());
        // The default NVTX domain.
        record[64..68].copy_from_slice(&0_u32.to_le_bytes());
        record
    }

    /// An NVTX capture with an NVTX table of `domains` (IDs 1..) and
    /// `unnamed` ranges.
    fn nvtx_table_capture(
        records: &[[u8; RECORD_SIZE]],
        domains: &[&str],
        unnamed: u64,
        unknown_domain: u64,
    ) -> Vec<u8> {
        let plain = capture(records);
        let mut bytes = plain[..HEADER_SIZE].to_vec();
        let flags = super::FEATURE_NVTX_RECORDS | super::FEATURE_NVTX_TABLE;
        bytes[20..24].copy_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(domains.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&136_u32.to_le_bytes());
        bytes.extend_from_slice(&unnamed.to_le_bytes());
        bytes.extend_from_slice(&unknown_domain.to_le_bytes());
        for (domain, id) in domains.iter().zip(1_u32..) {
            let mut entry = [0_u8; 136];
            entry[0..4].copy_from_slice(&id.to_le_bytes());
            entry[4..8].copy_from_slice(&1_u32.to_le_bytes());
            entry[8..8 + domain.len()].copy_from_slice(domain.as_bytes());
            bytes.extend_from_slice(&entry);
        }
        bytes.extend_from_slice(&plain[HEADER_SIZE..]);
        bytes
    }

    #[test]
    fn decodes_the_clock_table() {
        let plain = capture(&[]);
        let mut bytes = plain[..HEADER_SIZE].to_vec();
        bytes[20..24].copy_from_slice(&super::FEATURE_CLOCK_TABLE.to_le_bytes());
        bytes.extend_from_slice(&7_u64.to_le_bytes());
        bytes.extend_from_slice(&2_u64.to_le_bytes());
        let decoded = decode_capture(&bytes, "xp_test").unwrap();
        assert_eq!(
            decoded.clock,
            super::CuptiClockReport {
                records_before_arm: 7,
                records_after_stop: 2,
            }
        );
        assert!(matches!(
            decode_capture(&bytes[..bytes.len() - 1], "xp_test"),
            Err(CuptiDecodeError::InvalidClockTable)
        ));
    }

    #[test]
    fn decodes_nvtx_domains_and_unnamed_ranges() {
        let thread_id = (1235_u64 << 32) | (1 << 16);
        let mut start = nvtx_record(9, 100, thread_id, 1, 1235, 1, "step");
        start[64..68].copy_from_slice(&1_u32.to_le_bytes());
        let mut end = nvtx_record(10, 180, thread_id, 1, 1235, 1, "step");
        end[64..68].copy_from_slice(&1_u32.to_le_bytes());
        let plain = nvtx_record(9, 200, 1235_u64 << 32, 1, 1235, 1, "other");
        let decoded = decode_capture(
            &nvtx_table_capture(&[start, end, plain], &["serving"], 3, 4),
            "xp_test",
        )
        .unwrap();
        assert_eq!(decoded.nvtx_unnamed_ranges, 3);
        assert_eq!(decoded.nvtx_unknown_domain_ranges, 4);
        let domains = decoded
            .events
            .iter()
            .map(|event| event.nvtx.as_ref().unwrap().domain.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(domains, [Some("serving"), Some("serving"), None]);

        // A domain ID the table does not list is malformed.
        let mut stray = nvtx_record(9, 100, thread_id, 1, 1235, 1, "step");
        stray[64..68].copy_from_slice(&2_u32.to_le_bytes());
        assert!(matches!(
            decode_capture(&nvtx_table_capture(&[stray], &["serving"], 0, 0), "xp_test"),
            Err(CuptiDecodeError::InvalidNvtxRecord { .. })
        ));
        let truncated = nvtx_table_capture(&[], &["serving"], 0, 0);
        assert!(matches!(
            decode_capture(&truncated[..truncated.len() - 1], "xp_test"),
            Err(CuptiDecodeError::InvalidNvtxTable(_))
        ));
    }

    #[test]
    fn decodes_and_orders_callback_and_kernel_events() {
        let api = record(1, 200, 42, "cudaLaunchKernel");
        let kernel = record(3, 100, 42, "_Z12test_kernelv");
        let decoded =
            decode_capture(&capture(&[api, kernel]), "xp_test").expect("capture must decode");

        assert_eq!(decoded.events.len(), 2);
        assert_eq!(decoded.events[0].source, EventSource::CuptiActivity);
        assert_eq!(decoded.events[0].event_type, EventType::GpuKernelStart);
        assert_eq!(decoded.events[0].clock_domain, ClockDomain::Cupti);
        assert_eq!(decoded.events[0].sequence, 0);
        assert_eq!(decoded.events[1].source, EventSource::CuptiCallback);
        assert_eq!(decoded.events[1].event_type, EventType::CudaApiEntry);
        assert_eq!(decoded.events[1].clock_domain, ClockDomain::HostMonotonic);
        assert_eq!(
            decoded.events[1].attributes["cuda_api_name"],
            "cudaLaunchKernel"
        );
        assert_eq!(
            decoded.events[1].attributes["cuda_api_domain"],
            "runtime_api"
        );
        assert_eq!(
            decoded.events[0]
                .cuda
                .as_ref()
                .expect("CUDA payload")
                .correlation_id,
            Some(42)
        );
    }

    #[test]
    fn marks_kernel_names_cut_to_the_record() {
        let cut = "k".repeat(CUPTI_NAME_CAPACITY - 1);
        let decoded = decode_capture(
            &capture(&[record(3, 100, 1, &cut), record(3, 200, 2, "_Z4fullv")]),
            "xp_test",
        )
        .expect("capture must decode");
        assert_eq!(decoded.events[0].attributes["name_complete"], false);
        assert!(!decoded.events[1].attributes.contains_key("name_complete"));
    }

    #[test]
    fn detects_graph_and_kernel_records_in_one_capture() {
        let filter = |record_kind| CuptiEventFilter {
            record_kind,
            api_domain: CuptiApiDomain::Any,
            memcpy_kind: CuptiMemcpyKind::Any,
            name: CuptiNameFilter::Any,
        };
        let config = |kinds: &[CuptiRecordKind]| CuptiArmConfig {
            record_capacity: 16,
            capture_mode: CuptiCaptureMode::Exact,
            filters: kinds.iter().copied().map(filter).collect(),
        };
        assert!(
            config(&[
                CuptiRecordKind::GpuGraphStart,
                CuptiRecordKind::GpuKernelEnd
            ])
            .mixes_graph_and_kernel()
        );
        assert!(
            !config(&[CuptiRecordKind::GpuGraphStart, CuptiRecordKind::GpuGraphEnd])
                .mixes_graph_and_kernel()
        );
        assert!(
            !config(&[CuptiRecordKind::CudaApiEntry, CuptiRecordKind::GpuGraphEnd])
                .mixes_graph_and_kernel()
        );
    }

    #[test]
    fn reports_kernel_activity_left_on() {
        let mut bytes = capture(&[]);
        assert_eq!(
            decode_capture(&bytes, "xp_test")
                .unwrap()
                .kernel_activity_after_stop,
            super::KernelActivityAfterStop::Off
        );
        bytes[20..24].copy_from_slice(&super::FEATURE_KERNEL_ACTIVITY_ON.to_le_bytes());
        assert_eq!(
            decode_capture(&bytes, "xp_test")
                .unwrap()
                .kernel_activity_after_stop,
            super::KernelActivityAfterStop::LeftOn
        );
    }

    #[test]
    fn rejects_unknown_record_kind() {
        let error = decode_capture(&capture(&[record(99, 100, 1, "bad")]), "xp_test")
            .expect_err("unknown kind must fail");
        assert_eq!(
            error,
            CuptiDecodeError::UnknownRecordKind { index: 0, kind: 99 }
        );
    }

    #[test]
    fn rejects_zero_timestamps() {
        let error = decode_capture(&capture(&[record(3, 0, 1, "bad")]), "xp_test")
            .expect_err("zero timestamps must fail");
        assert_eq!(
            error,
            CuptiDecodeError::InvalidTimestamp { index: 0, kind: 3 }
        );
    }

    #[test]
    fn rejects_transfer_records_without_feature_flag() {
        let memcpy = transfer_record(5, 100, 1, 4096, 1);
        let error = decode_capture(&normalized_capture(&[memcpy]), "xp_test")
            .expect_err("transfer records require their feature flag");
        assert_eq!(
            error,
            CuptiDecodeError::UnknownRecordKind { index: 0, kind: 5 }
        );
    }

    #[test]
    fn decodes_nvtx_thread_and_process_range_boundaries() {
        let thread_id = (1235_u64 << 32) | 2;
        let process_id = 0x1122_3344_5566_7788;
        let decoded = decode_capture(
            &nvtx_capture(&[
                nvtx_record(9, 100, thread_id, 1, 1235, 1, "forward"),
                nvtx_record(10, 180, thread_id, 1, 1235, 1, "forward"),
                nvtx_record(9, 200, process_id, 2, 1235, 0, "long_range"),
                nvtx_record(10, 290, process_id, 2, 1235, 0, "long_range"),
            ]),
            "xp_nvtx",
        )
        .expect("NVTX capture must decode");

        assert_eq!(decoded.nvtx_routing, super::NvtxRouting::Startup);
        assert_eq!(decoded.events[0].event_type, EventType::NvtxRangeStart);
        assert_eq!(decoded.events[0].clock_domain, ClockDomain::HostMonotonic);
        assert!(decoded.events[0].cuda.is_none());
        let thread = decoded.events[0].nvtx.as_ref().expect("NVTX payload");
        assert_eq!(thread.range_kind, NvtxRangeKind::Thread);
        assert_eq!(thread.range_id, thread_id);
        assert!(thread.name_complete);
        let process = decoded.events[2].nvtx.as_ref().expect("NVTX payload");
        assert_eq!(process.range_kind, NvtxRangeKind::Process);
        assert_eq!(process.range_id, process_id);
        assert!(!process.name_complete);
    }

    #[test]
    fn rejects_invalid_nvtx_range_metadata() {
        let error = decode_capture(
            &nvtx_capture(&[nvtx_record(9, 100, 7, 3, 1235, 1, "bad")]),
            "xp_nvtx",
        )
        .expect_err("invalid NVTX range kind must fail");

        assert_eq!(
            error,
            CuptiDecodeError::InvalidNvtxRecord {
                index: 0,
                message: "range kind is neither thread nor process",
            }
        );
    }

    #[test]
    fn normalizes_flagged_gpu_timestamps_to_host_monotonic() {
        let api = record(1, 10_400, 42, "cudaLaunchKernel");
        let kernel = record(3, 10_525, 42, "test_kernel");
        let decoded = decode_capture(&normalized_capture(&[kernel, api]), "xp_test")
            .expect("normalized capture must decode");

        assert_eq!(decoded.events[0].timestamp_ns, 10_400);
        assert_eq!(decoded.events[0].clock_domain, ClockDomain::HostMonotonic);
        assert_eq!(decoded.events[1].timestamp_raw, 10_525);
        assert_eq!(decoded.events[1].timestamp_ns, 10_525);
        assert_eq!(
            decoded.events[1].clock_domain,
            ClockDomain::CuptiNormalizedToHostMonotonic
        );
        assert_eq!(decoded.events[1].timestamp_error_ns, None);
        assert_eq!(
            decoded.events[1]
                .cuda
                .as_ref()
                .expect("CUDA payload")
                .start_ns,
            Some(10_525)
        );
    }

    #[test]
    fn decodes_flagged_memcpy_and_memset_activity() {
        let bytes = (1_u64 << 32) + 99;
        let memcpy = transfer_record(5, 10_500, 43, bytes, 1);
        let memset = transfer_record(8, 10_700, 44, 4096, 0xab);
        let decoded = decode_capture(&transfer_capture(&[memcpy, memset]), "xp_test")
            .expect("transfer capture must decode");

        let memcpy_event = &decoded.events[0];
        assert_eq!(memcpy_event.event_type, EventType::GpuMemcpyStart);
        let memcpy_payload = memcpy_event.cuda.as_ref().expect("CUDA payload");
        assert_eq!(memcpy_payload.bytes, Some(bytes));
        assert_eq!(memcpy_payload.memcpy_kind, Some(MemcpyKind::HostToDevice));
        assert_eq!(memcpy_payload.start_ns, Some(10_500));
        assert_eq!(memcpy_payload.grid, None);
        assert!(!memcpy_event.attributes.contains_key("src_memory"));

        // With memory kinds, a pageable-to-device copy names both sides.
        let mut kinds = transfer_capture(&[transfer_record(5, 10_500, 43, bytes, 1)]);
        let flags =
            u32::from_le_bytes(kinds[20..24].try_into().unwrap()) | super::FEATURE_MEMORY_KINDS;
        kinds[20..24].copy_from_slice(&flags.to_le_bytes());
        kinds[HEADER_SIZE + 56..HEADER_SIZE + 60].copy_from_slice(&1_u32.to_le_bytes());
        kinds[HEADER_SIZE + 60..HEADER_SIZE + 64].copy_from_slice(&3_u32.to_le_bytes());
        let attributes = &decode_capture(&kinds, "xp_test").unwrap().events[0].attributes;
        assert_eq!(attributes["src_memory"], "pageable");
        assert_eq!(attributes["dst_memory"], "device");
        kinds[HEADER_SIZE + 56..HEADER_SIZE + 60].copy_from_slice(&99_u32.to_le_bytes());
        assert!(matches!(
            decode_capture(&kinds, "xp_test"),
            Err(CuptiDecodeError::InvalidMemcpyRecord { .. })
        ));

        let memset_event = &decoded.events[1];
        assert_eq!(memset_event.event_type, EventType::GpuMemsetEnd);
        let memset_payload = memset_event.cuda.as_ref().expect("CUDA payload");
        assert_eq!(memset_payload.bytes, Some(4096));
        assert_eq!(memset_payload.end_ns, Some(10_700));
        assert_eq!(memset_event.attributes["memset_value"], 0xab);
    }

    #[test]
    fn decodes_peer_copies_reported_with_the_peer_feature() {
        // A MEMCPY2 record carries CUPTI copy kind PTOP and no runtime
        // correlation ID.
        let peer = transfer_record(5, 10_500, 45, 1 << 20, 10);
        let mut bytes = transfer_capture(&[peer]);
        let features = super::FEATURE_TRANSFER_RECORDS | super::FEATURE_PEER_MEMCPY;
        bytes[20..24].copy_from_slice(&features.to_le_bytes());
        let decoded = decode_capture(&bytes, "xp_test").expect("peer capture must decode");

        assert!(decoded.peer_memcpy_captured);
        let payload = decoded.events[0].cuda.as_ref().expect("CUDA payload");
        assert_eq!(payload.memcpy_kind, Some(MemcpyKind::PeerToPeer));
        assert_eq!(payload.runtime_correlation_id, None);
        assert!(
            !decode_capture(&transfer_capture(&[peer]), "xp_test")
                .expect("capture must decode")
                .peer_memcpy_captured
        );
    }

    #[test]
    fn places_activity_running_at_stop_after_its_streams_last_end() {
        let event = |stream: u64, kind: EventType, timestamp: u64, unknown: bool| {
            let mut event = decode_capture(&capture(&[record(3, 1, 1, "k")]), "xp_test")
                .unwrap()
                .events
                .remove(0);
            event.event_type = kind;
            event.timestamp_ns = timestamp;
            event.cuda.as_mut().unwrap().stream_id = Some(stream);
            if unknown {
                event.attributes.insert(
                    xprobe_protocol::START_UNKNOWN_ATTRIBUTE.to_owned(),
                    true.into(),
                );
            }
            event
        };
        let earlier = [
            event(7, EventType::GpuKernelStart, 100, false),
            event(7, EventType::GpuKernelEnd, 200, false),
        ];
        let mut events = vec![
            event(7, EventType::GpuKernelStart, 0, true),
            // A stream with no earlier activity starts at the capture's first.
            event(9, EventType::GpuKernelStart, 0, true),
        ];
        super::place_unknown_starts(&mut events, &earlier, None);
        let placed = events
            .iter()
            .map(|event| (event.cuda.as_ref().unwrap().stream_id, event.timestamp_ns))
            .collect::<Vec<_>>();
        assert_eq!(placed, [(Some(9), 100), (Some(7), 200)]);
        // A flagged start record with no time decodes; an unflagged one does not.
        let mut flagged = record(3, 0, 1, "k");
        flagged[36..40].copy_from_slice(&1_u32.to_le_bytes());
        let decoded = decode_capture(&capture(&[flagged]), "xp_test").unwrap();
        assert!(xprobe_protocol::start_unknown(&decoded.events[0]));
        assert_eq!(
            decoded.events[0].cuda.as_ref().unwrap().callback_domain,
            None
        );
        // Alone, it starts where the capture began.
        let mut lonely = vec![event(7, EventType::GpuKernelStart, 0, true)];
        lonely[0].clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
        super::place_unknown_starts(&mut lonely, &[], Some(50));
        assert_eq!(lonely[0].timestamp_ns, 50);
        // Raw CUPTI time has no capture start to place it by.
        let mut lonely = vec![event(7, EventType::GpuKernelStart, 0, true)];
        super::place_unknown_starts(&mut lonely, &[], Some(50));
        assert_eq!(lonely.len(), 0);
    }

    #[test]
    fn rejects_unknown_feature_flags() {
        let mut bytes = capture(&[]);
        bytes[20..24].copy_from_slice(&8192_u32.to_le_bytes());
        assert_eq!(
            decode_capture(&bytes, "xp_test"),
            Err(CuptiDecodeError::UnsupportedFeatureFlags(8192))
        );
    }

    #[test]
    fn decodes_the_device_table_before_the_records() {
        let plain = capture(&[record(1, 100, 1, "cudaLaunchKernel")]);
        let mut bytes = plain[..HEADER_SIZE].to_vec();
        let flags =
            u32::from_le_bytes(bytes[20..24].try_into().unwrap()) | super::FEATURE_DEVICE_TABLE;
        bytes[20..24].copy_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&48_u32.to_le_bytes());
        for ordinal in 0_u32..2 {
            // Device 1 is a MIG instance of the GPU whose UUID bytes are 0xff.
            bytes.extend_from_slice(&ordinal.to_le_bytes());
            bytes.extend_from_slice(&ordinal.to_le_bytes());
            bytes.extend((0..16).map(|byte| byte + u8::try_from(ordinal).unwrap() * 16));
            bytes.extend_from_slice(&[if ordinal == 1 { 0xff } else { 0 }; 16]);
            bytes.extend_from_slice(&[0; 8]);
        }
        bytes.extend_from_slice(&plain[HEADER_SIZE..]);
        let decoded = decode_capture(&bytes, "xp_test").unwrap();
        assert_eq!(decoded.events.len(), 1);
        assert_eq!(
            decoded.devices[0].uuid,
            "GPU-00010203-0405-0607-0809-0a0b0c0d0e0f"
        );
        assert_eq!(decoded.devices[0].gpu_uuid, None);
        assert_eq!(
            decoded.devices[1],
            xprobe_protocol::CudaDevice {
                device_id: 1,
                uuid: "MIG-10111213-1415-1617-1819-1a1b1c1d1e1f".to_owned(),
                gpu_uuid: Some("GPU-ffffffff-ffff-ffff-ffff-ffffffffffff".to_owned()),
            }
        );
        // A table whose ordinals skip one is malformed.
        let mut skipped = bytes.clone();
        skipped[HEADER_SIZE + 8 + 48..HEADER_SIZE + 8 + 52].copy_from_slice(&5_u32.to_le_bytes());
        assert!(matches!(
            decode_capture(&skipped, "xp_test"),
            Err(CuptiDecodeError::InvalidDeviceTable(_))
        ));
    }

    #[test]
    fn rejects_truncated_capture() {
        let mut bytes = capture(&[record(1, 100, 1, "cudaLaunchKernel")]);
        bytes.pop();
        assert!(matches!(
            decode_capture(&bytes, "xp_test"),
            Err(CuptiDecodeError::InvalidCaptureLength { .. })
        ));
    }

    #[test]
    fn rejects_inconsistent_capture_counters() {
        let mut bytes = capture(&[record(1, 100, 1, "cudaLaunchKernel")]);
        bytes[40..48].copy_from_slice(&0_u64.to_le_bytes());
        assert!(matches!(
            decode_capture(&bytes, "xp_test"),
            Err(CuptiDecodeError::InvalidCounters { .. })
        ));
    }

    #[test]
    fn decodes_record_limit_state_without_counting_it_as_a_drop() {
        let mut bytes = capture(&[record(3, 100, 1, "test_kernel")]);
        bytes[24..28].copy_from_slice(&2_u32.to_le_bytes());
        bytes[28..32].copy_from_slice(&2_u32.to_le_bytes());
        bytes[48..56].copy_from_slice(&2_u64.to_le_bytes());

        let decoded = decode_capture(&bytes, "xp_test").unwrap();
        assert_eq!(decoded.state, super::CuptiCaptureState::LimitReached);
        assert_eq!(decoded.stop_reason, super::CuptiStopReason::RecordLimit);
        assert_eq!(decoded.record_capacity, 1);
        assert_eq!(decoded.observed_records, 2);
        assert_eq!(decoded.dropped_records, 0);
    }

    #[test]
    fn reads_snapshot_until_eof() {
        let capture = normalized_capture(&[record(3, 100, 7, "test_kernel")]);
        let mut reader = Cursor::new(capture);
        let mut bytes = Vec::new();
        read_snapshot(&mut reader, &mut bytes).expect("snapshot must read");
        let decoded = decode_capture(&bytes, "xp_live").expect("snapshot must decode");

        assert_eq!(decoded.events.len(), 1);
        assert_eq!(decoded.events[0].session_id, "xp_live");
        assert_eq!(decoded.events[0].event_type, EventType::GpuKernelStart);
    }

    #[test]
    fn ring_captures_may_start_past_their_capacity() {
        // Record 100 of a 4-record ring: only a ring header may say so.
        let mut bytes = normalized_capture(&[record(3, 100, 7, "test_kernel")]);
        bytes[40..48].copy_from_slice(&4_u64.to_le_bytes());
        bytes[48..56].copy_from_slice(&101_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&100_u64.to_le_bytes());
        assert!(matches!(
            decode_capture(&bytes, "xp_ring"),
            Err(CuptiDecodeError::InvalidCounters { .. })
        ));

        let features = super::FEATURE_HOST_MONOTONIC_TIMESTAMPS | super::FEATURE_RING_RECORDS;
        bytes[20..24].copy_from_slice(&features.to_le_bytes());
        let decoded = decode_capture(&bytes, "xp_ring").expect("ring capture must decode");
        assert!(decoded.ring);
        assert_eq!(decoded.record_offset, 100);
        assert_eq!(decoded.events[0].sequence, 100);
    }

    #[test]
    fn decodes_incremental_capture_offsets() {
        let mut bytes = normalized_capture(&[record(3, 100, 7, "test_kernel")]);
        bytes[40..48].copy_from_slice(&4_u64.to_le_bytes());
        bytes[48..56].copy_from_slice(&3_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&2_u64.to_le_bytes());

        let decoded = decode_capture(&bytes, "xp_delta").expect("delta must decode");

        assert_eq!(decoded.record_offset, 2);
        assert_eq!(decoded.events.len(), 1);
        assert_eq!(decoded.events[0].sequence, 2);
        assert_eq!(decoded.events[0].event_id, "evt_2");
    }

    #[test]
    fn decodes_bounded_aggregate_groups() {
        let bytes = aggregate_capture(
            &[
                aggregate_record(3, 4, 400, 0, 0, "vector_add"),
                aggregate_record(5, 2, 80, 0, 1, ""),
            ],
            6,
        );

        let decoded = decode_capture(&bytes, "unused").expect("aggregate capture must decode");

        assert_eq!(decoded.events, Vec::<xprobe_protocol::Event>::new());
        assert_eq!(decoded.aggregate_groups.len(), 2);
        assert_eq!(
            decoded.aggregate_groups[0].activity,
            super::CuptiAggregateActivity::Kernel
        );
        assert_eq!(
            decoded.aggregate_groups[0].name.as_deref(),
            Some("vector_add")
        );
        assert_eq!(decoded.aggregate_groups[0].name_complete, Some(true));
        assert_eq!(decoded.aggregate_groups[0].count, 4);
        assert_eq!(
            decoded.aggregate_groups[1].memcpy_kind,
            Some(MemcpyKind::HostToDevice)
        );
        assert_eq!(decoded.aggregate_groups[1].total_bytes, Some(4096));
    }

    #[test]
    fn decodes_memcpy_memory_kinds_only_when_reported() {
        let mut pageable = aggregate_record(5, 2, 200, 0, 1, "");
        pageable[52..56].copy_from_slice(&1_u32.to_le_bytes());
        pageable[56..60].copy_from_slice(&3_u32.to_le_bytes());
        let mut bytes = aggregate_capture(&[pageable], 2);
        let features = super::FEATURE_TRANSFER_RECORDS
            | super::FEATURE_AGGREGATE_RECORDS
            | super::FEATURE_MEMORY_KINDS;
        bytes[20..24].copy_from_slice(&features.to_le_bytes());
        let group = &decode_capture(&bytes, "unused").unwrap().aggregate_groups[0];
        assert_eq!(group.src_memory, Some(MemoryKind::Pageable));
        assert_eq!(group.dst_memory, Some(MemoryKind::Device));

        let older = aggregate_capture(&[pageable], 2);
        let group = &decode_capture(&older, "unused").unwrap().aggregate_groups[0];
        assert_eq!((group.src_memory, group.dst_memory), (None, None));

        let mut invalid = pageable;
        invalid[52..56].copy_from_slice(&99_u32.to_le_bytes());
        let mut bytes = aggregate_capture(&[invalid], 2);
        bytes[20..24].copy_from_slice(&features.to_le_bytes());
        assert!(decode_capture(&bytes, "unused").is_err());
    }

    #[test]
    fn marks_a_full_name_buffer_as_possibly_truncated() {
        let name = "x".repeat(CUPTI_NAME_CAPACITY - 1);
        let decoded = decode_capture(
            &aggregate_capture(&[aggregate_record(3, 1, 100, 0, 0, &name)], 1),
            "xp_aggregate_name",
        )
        .expect("aggregate capture must decode");

        assert_eq!(
            decoded.aggregate_groups[0].name.as_deref(),
            Some(name.as_str())
        );
        assert_eq!(decoded.aggregate_groups[0].name_complete, Some(false));
    }

    #[test]
    fn a_busy_reply_fails_the_request_and_a_conflict_decodes() {
        use std::{
            io::{Read as _, Write as _},
            os::unix::net::UnixListener,
            time::Duration,
        };

        use super::{CuptiSnapshotError, CuptiStopReason};

        let directory = std::env::temp_dir().join(format!("xprobe-busy-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let socket = directory.join("agent.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        // The Agent's reply to a session that does not own the capture.
        let mut busy = capture(&[]);
        busy[24..28].copy_from_slice(&1_u32.to_le_bytes());
        busy[28..32].copy_from_slice(&6_u32.to_le_bytes());
        busy[40..48].copy_from_slice(&0_u64.to_le_bytes());
        let agent = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            client.read_to_end(&mut request).unwrap();
            client.write_all(&busy).unwrap();
        });
        let config = CuptiArmConfig {
            record_capacity: 16,
            capture_mode: CuptiCaptureMode::Exact,
            filters: vec![CuptiEventFilter {
                record_kind: CuptiRecordKind::GpuKernelStart,
                api_domain: CuptiApiDomain::Any,
                memcpy_kind: CuptiMemcpyKind::Any,
                name: CuptiNameFilter::Any,
            }],
        };
        let result = super::arm(&socket, Duration::from_secs(5), "xp_test", &config);
        agent.join().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(matches!(result, Err(CuptiSnapshotError::SessionBusy)));

        let mut conflict = capture(&[]);
        conflict[24..28].copy_from_slice(&4_u32.to_le_bytes());
        conflict[28..32].copy_from_slice(&7_u32.to_le_bytes());
        let decoded = decode_capture(&conflict, "xp_test").unwrap();
        assert_eq!(decoded.stop_reason, CuptiStopReason::SubscriberConflict);
    }

    #[test]
    fn encodes_bounded_arm_filters() {
        let control = encode_control(
            1,
            0,
            Some(&CuptiArmConfig {
                record_capacity: 250_000,
                capture_mode: CuptiCaptureMode::Exact,
                filters: vec![CuptiEventFilter {
                    record_kind: CuptiRecordKind::GpuKernelStart,
                    api_domain: CuptiApiDomain::Any,
                    memcpy_kind: CuptiMemcpyKind::Any,
                    name: CuptiNameFilter::Prefix("flash_".to_owned()),
                }],
            }),
        )
        .expect("ARM request must encode");

        assert_eq!(control.len(), 1192);
        assert_eq!(&control[0..8], super::CONTROL_MAGIC);
        assert_eq!(u32::from_ne_bytes(control[12..16].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_ne_bytes(control[16..24].try_into().unwrap()),
            250_000
        );
        assert_eq!(u64::from_ne_bytes(control[24..32].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(control[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(control[36..40].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(control[40..44].try_into().unwrap()), 3);
        assert_eq!(u32::from_ne_bytes(control[52..56].try_into().unwrap()), 2);
        assert_eq!(&control[56..62], b"flash_");
        assert!(control[184..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn encodes_up_to_the_filter_capacity() {
        let filter = CuptiEventFilter {
            record_kind: CuptiRecordKind::GpuKernelEnd,
            api_domain: CuptiApiDomain::Any,
            memcpy_kind: CuptiMemcpyKind::Any,
            name: CuptiNameFilter::Any,
        };
        let config = |count: usize| CuptiArmConfig {
            record_capacity: 16,
            capture_mode: CuptiCaptureMode::Exact,
            filters: vec![filter.clone(); count],
        };
        let control = encode_control(1, 0, Some(&config(CUPTI_FILTER_COUNT))).unwrap();
        assert_eq!(u32::from_ne_bytes(control[36..40].try_into().unwrap()), 8);
        let last = 40 + 7 * FILTER_SIZE;
        assert_eq!(
            u32::from_ne_bytes(control[last..last + 4].try_into().unwrap()),
            4
        );
        assert!(encode_control(1, 0, Some(&config(CUPTI_FILTER_COUNT + 1))).is_err());
        let snapshot = encode_control(2, 0, None).unwrap();
        assert_eq!(u32::from_ne_bytes(snapshot[36..40].try_into().unwrap()), 0);
    }

    #[test]
    fn encodes_aggregate_arm_mode() {
        let control = encode_control(
            1,
            0,
            Some(&CuptiArmConfig {
                record_capacity: 4096,
                capture_mode: CuptiCaptureMode::Aggregate,
                filters: vec![
                    CuptiEventFilter {
                        record_kind: CuptiRecordKind::GpuKernelStart,
                        api_domain: CuptiApiDomain::Any,
                        memcpy_kind: CuptiMemcpyKind::Any,
                        name: CuptiNameFilter::Any,
                    },
                    CuptiEventFilter {
                        record_kind: CuptiRecordKind::GpuKernelEnd,
                        api_domain: CuptiApiDomain::Any,
                        memcpy_kind: CuptiMemcpyKind::Any,
                        name: CuptiNameFilter::Any,
                    },
                ],
            }),
        )
        .expect("aggregate ARM request must encode");

        assert_eq!(u32::from_ne_bytes(control[32..36].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(control[40..44].try_into().unwrap()), 3);
        assert_eq!(u32::from_ne_bytes(control[184..188].try_into().unwrap()), 4);
    }

    #[test]
    fn rejects_unbounded_arm_requests() {
        let error = encode_control(
            1,
            0,
            Some(&CuptiArmConfig {
                record_capacity: 1,
                capture_mode: CuptiCaptureMode::Exact,
                filters: Vec::new(),
            }),
        )
        .expect_err("empty filter set must fail");

        assert!(
            error
                .to_string()
                .contains("between one and 8 endpoint filters")
        );
    }

    #[test]
    fn encodes_incremental_snapshot_offset() {
        let control = encode_control(2, 42, None).expect("snapshot request must encode");

        assert_eq!(u64::from_ne_bytes(control[24..32].try_into().unwrap()), 42);
        assert!(control[32..].iter().all(|byte| *byte == 0));
    }
}
