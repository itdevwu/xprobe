use std::io::Cursor;

use xprobe_protocol::{ClockDomain, EventSource, EventType, MemcpyKind, MemoryKind, NvtxRangeKind};

use super::{
    CUPTI_FILTER_COUNT, CUPTI_NAME_CAPACITY, CuptiApiDomain, CuptiArmConfig, CuptiCaptureMode,
    CuptiDecodeError, CuptiEventFilter, CuptiMemcpyKind, CuptiNameFilter, CuptiRecordKind,
    FILTER_SIZE, HEADER_SIZE, OUTPUT_MAGIC, RECORD_SIZE,
    control::{encode_control, read_snapshot},
    decode_capture,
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
    let decoded = decode_capture(&capture(&[api, kernel]), "xp_test").expect("capture must decode");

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
    let flags = u32::from_le_bytes(kinds[20..24].try_into().unwrap()) | super::FEATURE_MEMORY_KINDS;
    kinds[20..24].copy_from_slice(&flags.to_le_bytes());
    kinds[HEADER_SIZE + 56..HEADER_SIZE + 60].copy_from_slice(&1_u32.to_le_bytes());
    kinds[HEADER_SIZE + 60..HEADER_SIZE + 64].copy_from_slice(&3_u32.to_le_bytes());
    let attributes = &decode_capture(&kinds, "xp_test").unwrap().events[0].attributes;
    assert_eq!(attributes["src_memory"], "pageable");
    assert_eq!(attributes["dst_memory"], "device");
    // A kind a newer CUPTI adds decodes as unknown and is reported.
    kinds[HEADER_SIZE + 56..HEADER_SIZE + 60].copy_from_slice(&99_u32.to_le_bytes());
    let unrecognized = decode_capture(&kinds, "xp_test").unwrap();
    assert_eq!(unrecognized.events[0].attributes["src_memory"], "unknown");
    assert_eq!(unrecognized.events[0].attributes["dst_memory"], "device");
    assert_eq!(unrecognized.unrecognized_memory_kinds, vec![99]);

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
    bytes[20..24].copy_from_slice(&(1_u32 << 31).to_le_bytes());
    assert_eq!(
        decode_capture(&bytes, "xp_test"),
        Err(CuptiDecodeError::UnsupportedFeatureFlags(1 << 31))
    );
}

/// A kernel record with resources packed as the Agent writes them.
fn kernel_with_resources(kind: u32, timestamp: u64, flags: u32) -> [u8; RECORD_SIZE] {
    let mut kernel = record(kind, timestamp, 5, "gemm");
    // 328 KiB carveout (low byte in callback_domain, high byte above the
    // local memory), 2048 B static, 70000 B dynamic, 168 registers, 96 B
    // local memory per thread.
    let (executed_kib, static_shared, dynamic_shared, registers, local) =
        (328_u32, 2048_u32, 70_000_u32, 168_u32, 96_u32);
    let domain = flags | ((executed_kib & 0xFF) << 8) | (static_shared << 16);
    kernel[36..40].copy_from_slice(&domain.to_le_bytes());
    kernel[40..44].copy_from_slice(&(dynamic_shared | (registers << 24)).to_le_bytes());
    kernel[68..72].copy_from_slice(&(local | ((executed_kib >> 8) << 24)).to_le_bytes());
    kernel
}

#[test]
fn decodes_kernel_resources_from_unused_record_fields() {
    let resources = xprobe_protocol::KernelResources {
        registers_per_thread: 168,
        static_shared_memory_bytes: 2048,
        dynamic_shared_memory_bytes: 70_000,
        local_memory_per_thread_bytes: 96,
        shared_memory_executed_bytes: Some(328 * 1024),
    };
    let mut bytes = normalized_capture(&[
        kernel_with_resources(3, 0, super::START_UNKNOWN | super::RECORD_KERNEL_RESOURCES),
        kernel_with_resources(4, 300, super::RECORD_KERNEL_RESOURCES),
        kernel_with_resources(4, 400, 0),
    ]);
    let flags = super::FEATURE_HOST_MONOTONIC_TIMESTAMPS | super::FEATURE_KERNEL_RESOURCES;
    bytes[20..24].copy_from_slice(&flags.to_le_bytes());
    let decoded = decode_capture(&bytes, "xp_test").unwrap();
    let cuda = |index: usize| decoded.events[index].cuda.as_ref().unwrap();
    // A running start keeps its unknown-start mark beside the resources.
    assert!(xprobe_protocol::start_unknown(&decoded.events[0]));
    assert_eq!(cuda(0).kernel_resources, Some(resources));
    assert_eq!(cuda(1).kernel_resources, Some(resources));
    assert_eq!(
        cuda(1).grid,
        Some(xprobe_protocol::Dim3 { x: 2, y: 3, z: 4 })
    );
    // The packed fields are not callback or runtime correlation IDs.
    assert_eq!(
        (cuda(1).callback_id, cuda(1).runtime_correlation_id),
        (None, None)
    );
    // A record without the bit has no resources.
    assert_eq!(cuda(2).kernel_resources, None);

    // Without the feature flag, an older Agent's fields are not resources.
    let mut older = bytes.clone();
    older[20..24].copy_from_slice(&super::FEATURE_HOST_MONOTONIC_TIMESTAMPS.to_le_bytes());
    let decoded = decode_capture(&older, "xp_test").unwrap();
    assert_eq!(
        decoded.events[1].cuda.as_ref().unwrap().kernel_resources,
        None
    );
}

#[test]
fn decodes_device_limits_from_long_entries() {
    let plain = capture(&[record(1, 100, 1, "cudaLaunchKernel")]);
    let mut bytes = plain[..HEADER_SIZE].to_vec();
    let flags = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) | super::FEATURE_DEVICE_TABLE;
    bytes[20..24].copy_from_slice(&flags.to_le_bytes());
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&96_u32.to_le_bytes());
    let limits = [
        8_u32, 6, 30, 32, 1536, 16, 65536, 65536, 102_400, 101_376, 1024,
    ];
    for ordinal in 0_u32..2 {
        bytes.extend_from_slice(&ordinal.to_le_bytes());
        // Only device 0 reports its limits.
        bytes.extend_from_slice(&(if ordinal == 0 { 2_u32 } else { 0 }).to_le_bytes());
        bytes.extend_from_slice(&[0x11; 16]);
        bytes.extend_from_slice(&[0; 24]);
        for value in limits {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&[0; 4]);
    }
    bytes.extend_from_slice(&plain[HEADER_SIZE..]);
    let decoded = decode_capture(&bytes, "xp_test").unwrap();
    assert_eq!(decoded.events.len(), 1);
    assert_eq!(
        decoded.devices[0].limits,
        Some(xprobe_protocol::CudaDeviceLimits {
            compute_capability_major: 8,
            compute_capability_minor: 6,
            multiprocessor_count: 30,
            warp_size: 32,
            max_threads_per_multiprocessor: 1536,
            max_blocks_per_multiprocessor: 16,
            max_registers_per_multiprocessor: 65536,
            max_registers_per_block: 65536,
            max_shared_memory_per_multiprocessor: 102_400,
            max_shared_memory_per_block_optin: 101_376,
            reserved_shared_memory_per_block: 1024,
        })
    );
    assert_eq!(decoded.devices[1].limits, None);
}

#[test]
fn decodes_the_device_table_before_the_records() {
    let plain = capture(&[record(1, 100, 1, "cudaLaunchKernel")]);
    let mut bytes = plain[..HEADER_SIZE].to_vec();
    let flags = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) | super::FEATURE_DEVICE_TABLE;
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
            limits: None,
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

    // A kind a newer CUPTI adds groups as unknown and is reported.
    let mut newer = pageable;
    newer[52..56].copy_from_slice(&99_u32.to_le_bytes());
    let mut bytes = aggregate_capture(&[newer], 2);
    bytes[20..24].copy_from_slice(&features.to_le_bytes());
    let decoded = decode_capture(&bytes, "unused").unwrap();
    assert_eq!(
        decoded.aggregate_groups[0].src_memory,
        Some(MemoryKind::Unknown)
    );
    assert_eq!(decoded.unrecognized_memory_kinds, vec![99]);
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

#[test]
fn rocm_captures_name_their_source_and_api_domain() {
    let mut api = record(1, 100, 9, "hipLaunchKernel");
    api[36..40].copy_from_slice(&2_u32.to_le_bytes());
    let mut bytes = transfer_capture(&[api, record(3, 120, 9, "_Z6kernelPf")]);
    let features = super::FEATURE_HOST_MONOTONIC_TIMESTAMPS
        | super::FEATURE_TRANSFER_RECORDS
        | super::FEATURE_ROCM
        | super::FEATURE_ROCM_QUEUES_MISSED
        | super::FEATURE_ROCM_UNNAMED;
    bytes[20..24].copy_from_slice(&features.to_le_bytes());
    let decoded = decode_capture(&bytes, "xp_test").unwrap();
    let gaps = decoded.rocm.unwrap();
    assert!(gaps.queues_missed && gaps.unnamed && !gaps.unfinished);
    assert_eq!(decoded.events[0].source, EventSource::RocprofilerCallback);
    assert_eq!(
        decoded.events[0].attributes["cuda_api_domain"],
        xprobe_protocol::HIP_RUNTIME_API
    );
    assert_eq!(decoded.events[1].source, EventSource::RocprofilerBuffer);

    bytes[20..24].copy_from_slice(
        &(super::FEATURE_HOST_MONOTONIC_TIMESTAMPS | super::FEATURE_TRANSFER_RECORDS).to_le_bytes(),
    );
    let decoded = decode_capture(&bytes, "xp_test").unwrap();
    assert_eq!(decoded.rocm, None);
    assert_eq!(decoded.events[0].source, EventSource::CuptiCallback);
    assert_eq!(
        decoded.events[0].attributes["cuda_api_domain"],
        "runtime_api"
    );
}
