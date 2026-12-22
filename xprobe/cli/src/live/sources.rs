//! Incremental reads of the CUPTI and host captures, and aggregate results.

use std::time::{Duration, Instant};

use xprobe_collector::cupti;
use xprobe_core::gpu_aggregate;
use xprobe_protocol::{AggregateActivity, AggregateInventoryResult, ClockDomain, ErrorCode};

use super::{LiveCollection, LiveMeasureRequest, SNAPSHOT_QUIET_PERIOD};
use crate::failure::CommandFailure;

/// Shortest I/O timeout given to a snapshot that starts before the deadline.
const SNAPSHOT_IO_FLOOR: Duration = Duration::from_secs(2);

pub(crate) fn refresh_live_sources(
    collection: &mut LiveCollection,
    request: &LiveMeasureRequest,
) -> Result<(), CommandFailure> {
    if collection.host_captures.is_none() && collection.collectors.finished() {
        collection.host_captures = Some(collection.collectors.join()?);
    }
    collection.collectors.read_published();
    let Some(path) = collection.socket.as_deref() else {
        return Ok(());
    };
    let remaining = collection
        .deadline
        .saturating_duration_since(Instant::now());
    if remaining <= SNAPSHOT_QUIET_PERIOD {
        collection.collectors.cancel();
        return Ok(());
    }
    // The deadline decides whether to start a snapshot; one that starts
    // near it still gets time to finish.
    let capture = cupti::snapshot(
        path,
        remaining.max(SNAPSHOT_IO_FLOOR),
        &request.options.session_id,
        collection.cuda_record_offset,
    )
    .map_err(|error| CommandFailure::new(ErrorCode::CuptiNotAvailable, error.to_string(), true))?;
    append_cuda_capture(collection, capture)?;
    Ok(())
}

/// Fold a later snapshot of the same capture into the accumulated one:
/// counters and state come from the later snapshot, events are appended.
pub(super) fn merge_incremental_capture(
    accumulated: &mut cupti::CuptiCapture,
    mut capture: cupti::CuptiCapture,
) -> Result<(), CommandFailure> {
    if accumulated.record_capacity != capture.record_capacity {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!(
                "CUPTI record capacity changed from {} to {} during capture",
                accumulated.record_capacity, capture.record_capacity
            ),
            false,
        ));
    }
    if capture.observed_records < accumulated.observed_records
        || capture.agent_dropped_records < accumulated.agent_dropped_records
        || capture.cupti_dropped_records < accumulated.cupti_dropped_records
        || capture.unknown_records < accumulated.unknown_records
        || capture.nvtx_unnamed_ranges < accumulated.nvtx_unnamed_ranges
        || capture.nvtx_unknown_domain_ranges < accumulated.nvtx_unknown_domain_ranges
        || capture.clock.records_before_arm < accumulated.clock.records_before_arm
        || capture.clock.records_after_stop < accumulated.clock.records_after_stop
    {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            "CUPTI incremental counters moved backwards",
            false,
        ));
    }
    // The Agent reads device UUIDs once the driver can report them, so
    // a later snapshot may bring the table an earlier one lacked.
    if accumulated.devices.is_empty() {
        accumulated.devices = std::mem::take(&mut capture.devices);
    } else if !capture.devices.is_empty() && capture.devices != accumulated.devices {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            "the CUPTI device table changed during capture",
            false,
        ));
    }
    accumulated.state = capture.state;
    accumulated.stop_reason = capture.stop_reason;
    accumulated.observed_records = capture.observed_records;
    accumulated.agent_dropped_records = capture.agent_dropped_records;
    accumulated.cupti_dropped_records = capture.cupti_dropped_records;
    accumulated.dropped_records = capture.dropped_records;
    accumulated.unknown_records = capture.unknown_records;
    accumulated.nvtx_unnamed_ranges = capture.nvtx_unnamed_ranges;
    accumulated.nvtx_unknown_domain_ranges = capture.nvtx_unknown_domain_ranges;
    accumulated.clock = capture.clock;
    accumulated.nvtx_routing = capture.nvtx_routing;
    accumulated.kernel_activity_after_stop = capture.kernel_activity_after_stop;
    accumulated.peer_memcpy_captured |= capture.peer_memcpy_captured;
    // Each snapshot reports the kinds in its own records.
    accumulated
        .unrecognized_memory_kinds
        .append(&mut capture.unrecognized_memory_kinds);
    accumulated.unrecognized_memory_kinds.sort_unstable();
    accumulated.unrecognized_memory_kinds.dedup();
    accumulated.events.append(&mut capture.events);
    Ok(())
}

/// Append an incremental CUPTI capture. A ring capture may start past the
/// requested offset; the records in between were overwritten unread and are
/// counted in `ring_overwritten`.
pub(crate) fn append_cuda_capture(
    collection: &mut LiveCollection,
    mut capture: cupti::CuptiCapture,
) -> Result<(), CommandFailure> {
    if capture.ring && capture.record_offset > collection.cuda_record_offset {
        collection.ring_overwritten += capture.record_offset - collection.cuda_record_offset;
        collection.cuda_record_offset = capture.record_offset;
    }
    if capture.record_offset != collection.cuda_record_offset {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!(
                "CUPTI incremental capture started at record {}, expected {}",
                capture.record_offset, collection.cuda_record_offset
            ),
            false,
        ));
    }
    relabel_unaligned_activity(collection, &capture);
    // Raw and host-clock activity in one capture cannot be compared.
    for event in &capture.events {
        if xprobe_protocol::activity_boundary(&event.event_type).is_none() {
            continue;
        }
        match &collection.cuda_activity_clock {
            Some(clock) if *clock != event.clock_domain => {
                return Err(CommandFailure::new(
                    ErrorCode::ClockAlignmentFailed,
                    format!(
                        "CUPTI activity changed clock domain from {clock:?} to {:?} during capture",
                        event.clock_domain
                    ),
                    true,
                ));
            }
            Some(_) => {}
            None => collection.cuda_activity_clock = Some(event.clock_domain.clone()),
        }
    }
    let returned = u64::try_from(capture.events.len()).map_err(|error| {
        CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!("CUPTI incremental event count exceeds u64: {error}"),
            false,
        )
    })?;
    let next_offset = capture.record_offset.checked_add(returned).ok_or_else(|| {
        CommandFailure::new(
            ErrorCode::TraceExportFailed,
            "CUPTI incremental record offset overflowed",
            false,
        )
    })?;
    if let Some(accumulated) = collection.latest_cuda.as_mut() {
        merge_incremental_capture(accumulated, capture)?;
    } else {
        capture.record_offset = 0;
        collection.latest_cuda = Some(capture);
    }
    collection.cuda_record_offset = next_offset;
    Ok(())
}

/// The Agent labels activity unaligned from the snapshot that shows its clock
/// moved. Earlier activity of the same capture came from that clock too, so
/// it gets the same label. A ring's events are already handed to the trigger
/// engine and cannot be relabeled.
fn relabel_unaligned_activity(collection: &mut LiveCollection, capture: &cupti::CuptiCapture) {
    if capture.ring
        || collection.cuda_activity_clock != Some(ClockDomain::CuptiNormalizedToHostMonotonic)
        || !capture.events.iter().any(|event| {
            event.clock_domain == ClockDomain::Cupti
                && xprobe_protocol::activity_boundary(&event.event_type).is_some()
        })
    {
        return;
    }
    if let Some(accumulated) = collection.latest_cuda.as_mut() {
        for event in &mut accumulated.events {
            if event.clock_domain == ClockDomain::CuptiNormalizedToHostMonotonic {
                event.clock_domain = ClockDomain::Cupti;
            }
        }
    }
    collection.cuda_activity_clock = Some(ClockDomain::Cupti);
}

pub(crate) fn aggregate_inventory_result(
    capture: &cupti::CuptiCapture,
    request: &LiveMeasureRequest,
) -> Result<AggregateInventoryResult, CommandFailure> {
    validate_aggregate_capture(capture)?;
    let cuda_devices = capture.devices.clone();
    let capture = gpu_aggregate::GpuAggregateCapture {
        groups: capture
            .aggregate_groups
            .iter()
            .map(|group| gpu_aggregate::RawGpuAggregateGroup {
                activity: match group.activity {
                    cupti::CuptiAggregateActivity::Kernel => AggregateActivity::Kernel,
                    cupti::CuptiAggregateActivity::Memcpy => AggregateActivity::Memcpy,
                    cupti::CuptiAggregateActivity::Memset => AggregateActivity::Memset,
                },
                name: group.name.clone(),
                name_complete: group.name_complete,
                device_id: group.device_id,
                memcpy_kind: group.memcpy_kind.clone(),
                src_memory: group.src_memory,
                dst_memory: group.dst_memory,
                count: group.count,
                total_duration_ns: group.total_duration_ns,
                min_duration_ns: group.min_duration_ns,
                max_duration_ns: group.max_duration_ns,
                total_bytes: group.total_bytes,
            })
            .collect(),
        observed_activities: capture.observed_records,
        group_capacity: capture.record_capacity,
    };
    let options = &request.options;
    gpu_aggregate::analyze(
        gpu_aggregate::GpuAggregateRequest {
            session_id: options.session_id.clone(),
            name: options.name.clone(),
            start_selector: options.start_selector.clone(),
            end_selector: options.end_selector.clone(),
        },
        capture,
    )
    .map(|mut result| {
        result.collection.cuda_devices = cuda_devices;
        result
    })
    .map_err(|error| CommandFailure::new(error.code(), error.to_string(), error.recoverable()))
}

pub(crate) fn validate_aggregate_capture(
    capture: &cupti::CuptiCapture,
) -> Result<(), CommandFailure> {
    if capture.state == cupti::CuptiCaptureState::LimitReached {
        return Err(CommandFailure::new(
            ErrorCode::EventRateTooHigh,
            "aggregate group table reached its configured capacity",
            true,
        )
        .with_detail("group_capacity", capture.record_capacity)
        .with_detail("observed_activities", capture.observed_records)
        .with_hint("narrow --from/--to or raise --max-groups"));
    }
    if capture.state != cupti::CuptiCaptureState::Stopped
        || capture.stop_reason != cupti::CuptiStopReason::Requested
    {
        return Err(CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            format!(
                "aggregate CUPTI capture ended in state {:?} with reason {:?}",
                capture.state, capture.stop_reason
            ),
            true,
        ));
    }
    if capture.dropped_records != 0 {
        return Err(CommandFailure::new(
            ErrorCode::EventsDropped,
            "aggregate CUPTI capture dropped activities",
            true,
        )
        .with_detail("dropped_activities", capture.dropped_records)
        .with_hint("shorten --duration-ms or narrow --from/--to"));
    }
    if capture.unknown_records != 0 {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            "aggregate CUPTI capture contains unknown activities",
            false,
        )
        .with_detail("unknown_records", capture.unknown_records)
        .with_hint("rebuild xprobe and the CUPTI Agent from the same release"));
    }
    if !capture.events.is_empty() {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            "aggregate CUPTI capture unexpectedly contains exact events",
            false,
        ));
    }
    Ok(())
}
