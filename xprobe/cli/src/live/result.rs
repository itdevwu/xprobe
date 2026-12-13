//! Turning a finished live capture into a measurement result.

use xprobe_collector::{completed, cupti};
use xprobe_correlator::{MeasureOptions, measure};
use xprobe_protocol::{
    CuptiCollectionSummary, ErrorCode, HostCaptureResult, MatchPolicy, MeasurementResult,
};

use super::LiveCollection;
use crate::{
    MeasurementExecution,
    coverage::CaptureRecord,
    failure::{CommandFailure, measurement_failure},
};

pub(crate) fn measure_live_capture(
    host_captures: &[HostCaptureResult],
    collection: &LiveCollection,
    options: &MeasureOptions,
    require_complete: bool,
) -> Result<MeasurementExecution, CommandFailure> {
    let LiveCapture { capture, record } = checked_live_capture(
        host_captures,
        collection,
        &options.session_id,
        require_complete,
    )?;
    let options = MeasureOptions {
        dropped_events: capture.dropped_records,
        ..options.clone()
    };
    let mut result = measure(&capture.events, &options).map_err(|error| {
        measurement_failure(&error, &options, &capture.events, require_complete)
            .with_artifact_capture(Some(record.clone()))
    })?;
    apply_collection_summary(&mut result, &capture);
    record.apply_to(&mut result);
    Ok(MeasurementExecution {
        result,
        events: capture.events,
        capture: Some(record),
    })
}

/// A merged live capture and the record of how it was collected.
pub(crate) struct LiveCapture {
    pub(crate) capture: completed::CompletedCapture,
    pub(crate) record: CaptureRecord,
}

/// Merge the live sources into one capture and reject incomplete or unknown
/// records, preserving the events and their coverage as an artifact on failure.
pub(crate) fn checked_live_capture(
    host_captures: &[HostCaptureResult],
    collection: &LiveCollection,
    session_id: &str,
    require_complete: bool,
) -> Result<LiveCapture, CommandFailure> {
    let capture = completed_live_capture(host_captures, collection, session_id)?;
    let record = CaptureRecord::live(collection, &capture)?;
    reject_incomplete_capture(&capture, true, require_complete).map_err(|error| {
        error
            .with_artifact_events(capture.events.clone())
            .with_artifact_capture(Some(record.clone()))
    })?;
    if capture.unknown_records != 0 {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!(
                "live capture contains {} unknown CUPTI activity records",
                capture.unknown_records
            ),
            false,
        )
        .with_detail("unknown_records", capture.unknown_records)
        .with_hint("rebuild xprobe and the CUPTI Agent from the same release")
        .with_artifact_events(capture.events)
        .with_artifact_capture(Some(record)));
    }
    Ok(LiveCapture { capture, record })
}

pub(crate) fn completed_live_capture(
    host_captures: &[HostCaptureResult],
    collection: &LiveCollection,
    session_id: &str,
) -> Result<completed::CompletedCapture, CommandFailure> {
    let mut captures = host_captures
        .iter()
        .map(|capture| completed::CompletedCapture {
            dropped_records: capture.dropped,
            unknown_records: 0,
            record_limit_reached: capture.record_limit_reached.then_some(capture.captured),
            capture_failed: false,
            cupti: None,
            cuda_devices: Vec::new(),
            events: capture.events.clone(),
        })
        .collect::<Vec<_>>();
    if let Some(cuda) = collection.latest_cuda.as_ref() {
        if cuda.stop_reason == cupti::CuptiStopReason::GraphSnapshotUnsupported {
            return Err(graph_snapshot_unsupported());
        }
        let dropped_records = cuda
            .dropped_records
            .checked_sub(collection.baseline_dropped)
            .ok_or_else(|| {
                CommandFailure::new(
                    ErrorCode::TraceExportFailed,
                    "CUPTI dropped-record counter moved backwards",
                    false,
                )
            })?;
        let unknown_records = cuda
            .unknown_records
            .checked_sub(collection.baseline_unknown)
            .ok_or_else(|| {
                CommandFailure::new(
                    ErrorCode::TraceExportFailed,
                    "CUPTI unknown-record counter moved backwards",
                    false,
                )
            })?;
        let observed_records = cuda
            .observed_records
            .checked_sub(collection.baseline_observed)
            .ok_or_else(|| {
                CommandFailure::new(
                    ErrorCode::TraceExportFailed,
                    "CUPTI observed-record counter moved backwards",
                    false,
                )
            })?;
        captures.push(completed::CompletedCapture {
            dropped_records,
            unknown_records,
            record_limit_reached: (cuda.state == cupti::CuptiCaptureState::LimitReached)
                .then_some(cuda.record_capacity),
            capture_failed: matches!(
                cuda.state,
                cupti::CuptiCaptureState::Idle | cupti::CuptiCaptureState::Failed
            ),
            cupti: Some(completed::CompletedCuptiStatistics {
                complete: cuda.state == cupti::CuptiCaptureState::Stopped,
                record_capacity: cuda.record_capacity,
                observed_records,
                dropped_records,
            }),
            cuda_devices: cuda.devices.clone(),
            events: {
                // Place activity running at STOP before filtering by time.
                let mut events = cuda.events.clone();
                let began = collection
                    .baseline_timestamp
                    .map_or(collection.capture_plan.start_ns, |baseline| {
                        collection.capture_plan.start_ns.max(baseline + 1)
                    });
                cupti::place_unknown_starts(&mut events, &[], Some(began));
                events.retain(|event| {
                    collection
                        .baseline_timestamp
                        .is_none_or(|start| event.timestamp_ns > start)
                });
                events
            },
        });
    }
    completed::merge(captures, session_id).map_err(|error| {
        CommandFailure::new(ErrorCode::TraceExportFailed, error.to_string(), false)
    })
}

/// CUDA 12 delivers graph records only at STOP; the Agent fails a graph
/// capture that is asked for a snapshot.
pub(crate) fn graph_snapshot_unsupported() -> CommandFailure {
    CommandFailure::new(
        ErrorCode::CuptiNotAvailable,
        "CUDA Graph captures on CUDA 12 deliver graph records only at STOP, so --samples and triggers cannot read them during the capture",
        true,
    )
    .with_hint("measure cuda:graph_* endpoints with --duration-ms alone, or run the target on CUDA 13")
}

pub(crate) fn reject_incomplete_capture(
    capture: &completed::CompletedCapture,
    live: bool,
    require_complete: bool,
) -> Result<(), CommandFailure> {
    if capture.capture_failed {
        return Err(CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            format!(
                "{}CUPTI capture entered a failed state",
                if live { "live " } else { "" }
            ),
            true,
        )
        .with_detail("capture_state", "failed")
        .with_hint("inspect target CUDA/CUPTI compatibility and retry a fresh bounded capture"));
    }
    if let Some(capacity) = capture.record_limit_reached {
        let mut failure = CommandFailure::new(
            ErrorCode::EventRateTooHigh,
            format!("capture reached its configured limit of {capacity} records"),
            true,
        )
        .with_detail("record_capacity", capacity)
        .with_hint(
            "narrow the selectors, or shorten the capture or explicitly increase max-events; stream-order records every GPU activity, so narrowing its selectors does not help",
        );
        if let Some(cupti) = capture.cupti.as_ref() {
            failure = failure
                .with_detail("observed_records", cupti.observed_records)
                .with_detail("retained_records", capture.events.len() as u64)
                .with_detail("dropped_records", cupti.dropped_records);
        }
        return Err(failure);
    }
    if require_complete && capture.cupti.as_ref().is_some_and(|cupti| !cupti.complete) {
        return Err(CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            format!(
                "{}CUPTI capture was not stopped before measurement",
                if live { "live " } else { "" }
            ),
            true,
        )
        .with_detail("capture_state", "active")
        .with_hint("stop the CUPTI capture before using it as completed input"));
    }
    Ok(())
}

pub(crate) fn apply_collection_summary(
    result: &mut MeasurementResult,
    capture: &completed::CompletedCapture,
) {
    result
        .collection
        .cuda_devices
        .clone_from(&capture.cuda_devices);
    let Some(cupti) = capture.cupti.as_ref() else {
        return;
    };
    let retained_records = result.collection.cuda_events;
    let buffer_utilization = utilization(retained_records, cupti.record_capacity);
    result.collection.cupti = Some(CuptiCollectionSummary {
        record_capacity: cupti.record_capacity,
        observed_records: cupti.observed_records,
        retained_records,
        dropped_records: cupti.dropped_records,
        buffer_utilization,
    });
}

#[allow(clippy::cast_precision_loss)]
pub(crate) fn utilization(retained: u64, capacity: u64) -> f64 {
    if capacity == 0 {
        0.0
    } else {
        retained as f64 / capacity as f64
    }
}

pub(crate) const fn match_policy_name(policy: MatchPolicy) -> &'static str {
    match policy {
        MatchPolicy::Exact => "exact",
        MatchPolicy::FirstAfter => "first-after",
        MatchPolicy::Nearest => "nearest",
        MatchPolicy::StackNested => "stack-nested",
        MatchPolicy::StreamOrder => "stream-order",
    }
}
