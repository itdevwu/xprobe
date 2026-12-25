//! Decoding of the Agent's binary capture into protocol events.

use std::{
    collections::{BTreeMap, BTreeSet},
    str,
};

use serde_json::Value;
use xprobe_protocol::{
    ClockDomain, CudaEvent, DST_MEMORY_ATTRIBUTE, Dim3, Event, EventSource, EventType,
    GRAPH_ID_ATTRIBUTE, KernelResources, MemcpyKind, MemoryKind, NAME_COMPLETE_ATTRIBUTE,
    NvtxEvent, NvtxRangeKind, SRC_MEMORY_ATTRIBUTE, START_UNKNOWN_ATTRIBUTE, SchemaVersion,
};

use super::{
    ABI_VERSION, CLOCK_TABLE_SIZE, CUPTI_NAME_CAPACITY, CuptiAggregateActivity,
    CuptiAggregateGroup, CuptiCapture, CuptiCaptureState, CuptiClockReport, CuptiDecodeError,
    CuptiStopReason, DEVICE_ENTRY_SIZE, DEVICE_ENTRY_SIZE_WITH_LIMITS, DEVICE_LIMITS, DEVICE_MIG,
    DEVICE_TABLE_HEADER, FEATURE_AGGREGATE_RECORDS, FEATURE_CLOCK_TABLE, FEATURE_DEVICE_TABLE,
    FEATURE_GRAPH_TRACE, FEATURE_HOST_MONOTONIC_TIMESTAMPS, FEATURE_KERNEL_ACTIVITY_ON,
    FEATURE_KERNEL_RESOURCES, FEATURE_MEMORY_KINDS, FEATURE_NVTX_ATTACHED, FEATURE_NVTX_RECORDS,
    FEATURE_NVTX_TABLE, FEATURE_PEER_MEMCPY, FEATURE_RING_RECORDS, FEATURE_ROCM,
    FEATURE_ROCM_QUEUES_MISSED, FEATURE_ROCM_UNFINISHED, FEATURE_ROCM_UNNAMED,
    FEATURE_TRANSFER_RECORDS, HEADER_SIZE, HEADER_SIZE_U32, KernelActivityAfterStop, MAX_DEVICES,
    MAX_NVTX_DOMAINS, NVTX_DOMAIN_ENTRY_SIZE, NVTX_TABLE_HEADER, NvtxRouting, OUTPUT_MAGIC,
    RECORD_KERNEL_RESOURCES, RECORD_SIZE, RECORD_SIZE_U32, START_UNKNOWN, SUPPORTED_FEATURES,
    UNKNOWN_U32,
};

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
    let unrecognized_memory_kinds =
        unrecognized_memory_kinds(&bytes[payload_start..], feature_flags);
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
        rocm: rocm_gaps(feature_flags),
        record_capacity,
        observed_records,
        agent_dropped_records,
        cupti_dropped_records,
        dropped_records,
        unknown_records: read_u64(bytes, 72),
        unrecognized_memory_kinds,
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
    let entry_size = read_u32(table, 4) as usize;
    if entry_size != DEVICE_ENTRY_SIZE && entry_size != DEVICE_ENTRY_SIZE_WITH_LIMITS {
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
    let end = start + count * entry_size;
    let entries = bytes
        .get(start..end)
        .ok_or(CuptiDecodeError::InvalidDeviceTable("truncated entries"))?;
    let mut devices = Vec::with_capacity(count);
    for entry in entries.chunks_exact(entry_size) {
        let flags = read_u32(entry, 4);
        let mig = flags & DEVICE_MIG != 0;
        devices.push(xprobe_protocol::CudaDevice {
            device_id: read_u32(entry, 0),
            uuid: format_uuid(if mig { "MIG" } else { "GPU" }, &entry[8..24]),
            gpu_uuid: mig.then(|| format_uuid("GPU", &entry[24..40])),
            limits: (entry_size == DEVICE_ENTRY_SIZE_WITH_LIMITS && flags & DEVICE_LIMITS != 0)
                .then(|| decode_device_limits(entry)),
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

/// The `cuDeviceGetAttribute` values after a device entry's first 48 bytes.
fn decode_device_limits(entry: &[u8]) -> xprobe_protocol::CudaDeviceLimits {
    let value = |index: usize| read_u32(entry, DEVICE_ENTRY_SIZE + 4 * index);
    xprobe_protocol::CudaDeviceLimits {
        compute_capability_major: value(0),
        compute_capability_minor: value(1),
        multiprocessor_count: value(2),
        warp_size: value(3),
        max_threads_per_multiprocessor: value(4),
        max_blocks_per_multiprocessor: value(5),
        max_registers_per_multiprocessor: value(6),
        max_registers_per_block: value(7),
        max_shared_memory_per_multiprocessor: value(8),
        max_shared_memory_per_block_optin: value(9),
        reserved_shared_memory_per_block: value(10),
    }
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
    let memory_kind =
        |offset: usize| memory_kinds.then(|| decode_memory_kind(read_u32(record, offset)));
    let src_memory = memory_kind(52);
    let dst_memory = memory_kind(56);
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

/// A CUPTI memory kind; one this xprobe does not know reads as unknown, and
/// [`unrecognized_memory_kinds`] reports its value.
const fn decode_memory_kind(value: u32) -> MemoryKind {
    match value {
        1 => MemoryKind::Pageable,
        2 => MemoryKind::Pinned,
        3 => MemoryKind::Device,
        4 => MemoryKind::Array,
        5 => MemoryKind::Managed,
        6 => MemoryKind::DeviceStatic,
        7 => MemoryKind::ManagedStatic,
        _ => MemoryKind::Unknown,
    }
}

/// CUPTI memory kinds in copy records that this xprobe does not know, such
/// as ones a newer CUPTI adds.
fn unrecognized_memory_kinds(records: &[u8], feature_flags: u32) -> Vec<u32> {
    if feature_flags & FEATURE_MEMORY_KINDS == 0 {
        return Vec::new();
    }
    let aggregate = feature_flags & FEATURE_AGGREGATE_RECORDS != 0;
    let mut values = BTreeSet::new();
    for record in records.chunks_exact(RECORD_SIZE) {
        let offsets = if aggregate {
            (read_u32(record, 40) == 5).then_some([52, 56])
        } else {
            matches!(read_u32(record, 8), 5 | 6).then_some([56, 60])
        };
        for offset in offsets.into_iter().flatten() {
            let value = read_u32(record, offset);
            if value > 7 {
                values.insert(value);
            }
        }
    }
    values.into_iter().collect()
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

fn rocm_gaps(feature_flags: u32) -> Option<super::RocmCaptureGaps> {
    (feature_flags & FEATURE_ROCM != 0).then_some(super::RocmCaptureGaps {
        queues_missed: feature_flags & FEATURE_ROCM_QUEUES_MISSED != 0,
        unfinished: feature_flags & FEATURE_ROCM_UNFINISHED != 0,
        unnamed: feature_flags & FEATURE_ROCM_UNNAMED != 0,
    })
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
        13 => Ok(CuptiStopReason::RocmSdkUnavailable),
        14 => Ok(CuptiStopReason::RocmSdkRefused),
        15 => Ok(CuptiStopReason::RocmSdkInUse),
        16 => Ok(CuptiStopReason::RocmUnknownApi),
        _ => Err(CuptiDecodeError::InvalidStopReason(value)),
    }
}

/// The attributes a CUPTI record carries beyond its `CudaEvent` fields.
fn record_attributes(
    record: &[u8],
    kind: u32,
    name: &str,
    feature_flags: u32,
    unknown_start: bool,
) -> BTreeMap<String, Value> {
    let mut attributes = BTreeMap::new();
    let is_api = matches!(kind, 1 | 2);
    let is_kernel = matches!(kind, 3 | 4);
    let is_graph = matches!(kind, 11 | 12);
    if is_api {
        attributes.insert("cuda_api_name".to_owned(), Value::String(name.to_owned()));
        let domain = match read_u32(record, 36) {
            1 => "driver_api",
            2 if feature_flags & FEATURE_ROCM != 0 => xprobe_protocol::HIP_RUNTIME_API,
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
        insert_memory_kinds(&mut attributes, record);
    }
    // An activity still running at STOP whose start CUPTI did not report;
    // `place_unknown_starts` gives it a conservative time.
    if unknown_start {
        attributes.insert(START_UNKNOWN_ATTRIBUTE.to_owned(), Value::Bool(true));
    }
    attributes
}

fn decode_record(
    record: &[u8],
    index: usize,
    session_id: &str,
    feature_flags: u32,
    nvtx_domains: &BTreeMap<u32, String>,
) -> Result<Event, CuptiDecodeError> {
    let kind = read_u32(record, 8);
    let (mut source, event_type) = decode_record_kind(kind, index, feature_flags)?;
    if feature_flags & FEATURE_ROCM != 0 {
        source = if source == EventSource::CuptiCallback {
            EventSource::RocprofilerCallback
        } else {
            EventSource::RocprofilerBuffer
        };
    }
    let timestamp_raw = read_u64(record, 0);
    // Only a start flagged as running at STOP may lack its time.
    let unknown_start = matches!(kind, 3 | 5 | 7 | 11) && read_u32(record, 36) & START_UNKNOWN != 0;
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
    let attributes = record_attributes(record, kind, name, feature_flags, unknown_start);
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
            // Kernel records reuse these two fields for their resources.
            runtime_correlation_id: optional_nonzero(read_u32(record, 68)).filter(|_| !is_kernel),
            // On GPU activity the field only marks activity running at STOP.
            callback_domain: optional_nonzero(read_u32(record, 36))
                .filter(|_| !matches!(kind, 3..=8 | 11 | 12)),
            callback_id: optional_nonzero(read_u32(record, 40)).filter(|_| !is_kernel),
            kernel_name: is_kernel.then(|| name.to_owned()),
            kernel_name_mangled: None,
            start_ns: is_start.then_some(timestamp_ns),
            end_ns: is_end.then_some(timestamp_ns),
            grid: is_kernel.then(|| decode_dim(record, 44)).flatten(),
            block: is_kernel.then(|| decode_dim(record, 56)).flatten(),
            bytes: is_transfer.then(|| read_split_u64(record, 44)),
            memcpy_kind: is_memcpy.then(|| decode_memcpy_kind(read_u32(record, 52))),
            kernel_resources: (is_kernel && feature_flags & FEATURE_KERNEL_RESOURCES != 0)
                .then(|| decode_kernel_resources(record))
                .flatten(),
        }),
        nvtx,
        attributes,
    })
}

/// A kernel's resources, packed into fields kernel records do not otherwise
/// use; see `XPROBE_CUPTI_RECORD_KERNEL_RESOURCES` in the Agent header.
fn decode_kernel_resources(record: &[u8]) -> Option<KernelResources> {
    let flags = read_u32(record, 36);
    if flags & RECORD_KERNEL_RESOURCES == 0 {
        return None;
    }
    let packed = read_u32(record, 40);
    let local = read_u32(record, 68);
    let executed_kib = ((local >> 24) << 8) | ((flags >> 8) & 0xFF);
    Some(KernelResources {
        registers_per_thread: packed >> 24,
        static_shared_memory_bytes: flags >> 16,
        dynamic_shared_memory_bytes: packed & 0x00FF_FFFF,
        local_memory_per_thread_bytes: local & 0x00FF_FFFF,
        shared_memory_executed_bytes: (executed_kib != 0).then_some(executed_kib * 1024),
    })
}

/// A copy's source and destination memory, from its record's block fields.
fn insert_memory_kinds(attributes: &mut BTreeMap<String, Value>, record: &[u8]) {
    for (attribute, offset) in [(SRC_MEMORY_ATTRIBUTE, 56), (DST_MEMORY_ATTRIBUTE, 60)] {
        let memory = decode_memory_kind(read_u32(record, offset));
        let value = serde_json::to_value(memory).expect("a memory kind serializes");
        attributes.insert(attribute.to_owned(), value);
    }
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
