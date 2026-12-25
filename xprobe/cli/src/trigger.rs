//! Triggered capture: keep a ring of recent GPU activity and write a window
//! around each span that crosses a threshold.
//!
//! The CUPTI Agent only keeps the newest records in a ring. Deciding when to
//! fire stays here, on the same span rules `measure` uses, so the hot path is
//! unchanged and every trigger rule is deterministic Rust.

use super::evidence::export_measurement_capture;

use self::engine::{CutWindow, TriggerEngine};

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use xprobe_correlator::{MeasureError, MeasureOptions};
use xprobe_protocol::{
    CaptureWindow, ClockDomain, ErrorCode, EvidenceArtifact, ExportFormat, MatchPolicy,
    MeasurementMode, SchemaVersion3, SessionStatus, TriggerCollection, TriggerCondition,
    TriggerKind, TriggerResult, TriggerWindow, Warning,
};

use crate::coverage::CaptureRecord;
use crate::failure::{CommandFailure, emit_command_failure};
use crate::live::{
    LiveCollection, LiveMeasureRequest, SNAPSHOT_QUIET_PERIOD, capture_warnings, injection_warning,
    match_policy_name, refresh_live_sources, single_edge_plan, start_live_collection,
    stop_cupti_agent,
};
use crate::{ExportFormatArg, private_artifact_dir};

mod engine;

/// Milliseconds from the command line as nanoseconds.
pub(crate) fn milliseconds_ns(
    name: &str,
    value: f64,
    allow_zero: bool,
) -> Result<u64, CommandFailure> {
    let nanoseconds = (value * 1_000_000.0).round();
    if !nanoseconds.is_finite() || nanoseconds < 0.0 || (!allow_zero && nanoseconds == 0.0) {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!(
                "--{name} must be a finite {} number of milliseconds",
                if allow_zero {
                    "non-negative"
                } else {
                    "positive"
                }
            ),
            true,
        ));
    }
    // A finite value this large is not a usable duration anyway.
    if nanoseconds >= 1.8e19 {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!("--{name} exceeds the nanosecond range"),
            true,
        ));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked non-negative, finite, and below u64::MAX above"
    )]
    Ok(nanoseconds as u64)
}

/// A request for one triggered capture.
pub(crate) struct TriggerRequest<'a> {
    pub(crate) live: LiveMeasureRequest,
    pub(crate) condition: TriggerCondition,
    pub(crate) events_out: Option<&'a Path>,
}

pub(crate) fn run_trigger(request: &TriggerRequest<'_>, json: bool) -> ExitCode {
    match collect_trigger(request) {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).expect("trigger result must serialize")
                );
            } else {
                print_trigger_result(&result);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_command_failure(error, json),
    }
}

fn print_trigger_result(result: &TriggerResult) {
    println!(
        "Trigger {:?} >= {} ns: {} window(s), {} span(s) evaluated, {} over threshold",
        result.trigger.kind,
        result.trigger.threshold_ns,
        result.windows.len(),
        result.observed.spans,
        result.observed.over_threshold
    );
    for window in &result.windows {
        println!(
            "  window {}: fired at {} ns for {} ns; {} events in {}",
            window.index,
            window.fired.start.timestamp_ns,
            window.fired.latency_ns,
            window.artifact.events,
            window.artifact.path
        );
    }
}

fn collect_trigger(request: &TriggerRequest<'_>) -> Result<TriggerResult, CommandFailure> {
    let condition = &request.condition;
    let mut plan = single_edge_plan(&request.live)?;
    if plan.requirements.needs_ebpf || !plan.requirements.needs_cupti {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "triggered capture supports GPU endpoints only",
            true,
        )
        .with_hint("measure host endpoints with a bounded --samples or --duration-ms capture"));
    }
    // Gap and duration triggers read every activity; a latency trigger reads
    // every activity only when its policy needs it.
    plan.stream_order = condition.kind != TriggerKind::Latency
        || condition.match_policy == Some(MatchPolicy::StreamOrder);
    let directory = window_directory(request.events_out)?;
    let mut collection = start_live_collection(plan, &request.live)?;
    let mut engine = TriggerEngine::new(
        condition.clone(),
        request.live.options.max_events,
        collection.capture_plan.start_ns,
    );
    let outcome = watch(&mut collection, request, &mut engine);
    let timed_out = Instant::now() >= collection.deadline;
    // Activity after this instant may miss the capture.
    let stopped_ns = crate::live::monotonic_now();
    let stopped = stop_cupti_agent(&mut collection, &request.live);
    let mut windows = Vec::new();
    let mut wall_clock = None;
    outcome.and_then(|()| {
        stopped?;
        let stopped_ns = stopped_ns?;
        let clock = xprobe_protocol::WallClock {
            start: collection.wall_clock_start,
            end: crate::live::clock_anchor()?,
        };
        wall_clock = Some(clock);
        check_capture(&collection)?;
        // The final drain may complete windows; cut them only now.
        drain_into(&mut collection, &mut engine);
        engine
            .evaluate(Instant::now())
            .map_err(|error| trigger_failure(&error))?;
        for window in engine.finish(stopped_ns) {
            windows.push(write_window(
                &collection,
                &directory,
                window,
                windows.len(),
                clock,
            )?);
        }
        Ok(())
    })?;
    let observation = engine.observation();
    if windows.is_empty() {
        return Err(no_window_failure(&engine, condition, &collection));
    }
    let warnings = trigger_warnings(&engine, &collection);
    let cuda = collection.latest_cuda.as_ref();
    Ok(TriggerResult {
        schema_version: SchemaVersion3::current(),
        ok: true,
        session_id: request.live.options.session_id.clone(),
        // Fewer windows than asked for is a timeout only if the deadline
        // passed; otherwise windows were lost or revoked after closing.
        status: if timed_out
            && u32::try_from(windows.len()).is_ok_and(|written| written < condition.windows)
        {
            SessionStatus::TimedOut
        } else {
            SessionStatus::Completed
        },
        target: collection.report.target.clone(),
        trigger: condition.clone(),
        observed: observation,
        windows,
        collection: TriggerCollection {
            wall_clock,
            ring_capacity: request.live.options.max_events as u64,
            observed_records: cuda.map_or(0, |cuda| cuda.observed_records),
            overwritten_records: collection.ring_overwritten,
            dropped_records: cuda.map_or(0, |cuda| cuda.dropped_records),
            lost_windows: engine.lost_windows(),
            revoked_windows: engine.revoked_windows(),
        },
        warnings,
    })
}

fn trigger_warnings(engine: &TriggerEngine, collection: &LiveCollection) -> Vec<Warning> {
    let mut warnings = Vec::new();
    if collection.agent_injected {
        warnings.push(injection_warning(collection));
    }
    warnings.extend(capture_warnings(collection));
    if engine.lost_windows() != 0 {
        warnings.push(Warning {
            code: "TRIGGER_WINDOWS_LOST".to_owned(),
            message: format!(
                "{} triggered window(s) lost records to ring overwrites or drops and were not written; raise --max-events",
                engine.lost_windows()
            ),
            details: std::collections::BTreeMap::new(),
        });
    }
    if engine.revoked_windows() != 0 {
        warnings.push(Warning {
            code: "TRIGGER_WINDOWS_REVOKED".to_owned(),
            message: format!(
                "{} triggered window(s) were not written because later records showed activity in their firing span",
                engine.revoked_windows()
            ),
            details: std::collections::BTreeMap::new(),
        });
    }
    warnings
}

/// Why no window was written: nothing fired, or every fired window lost
/// records. A lost window is a loss, not an absence.
fn no_window_failure(
    engine: &TriggerEngine,
    condition: &TriggerCondition,
    collection: &LiveCollection,
) -> CommandFailure {
    let observation = engine.observation();
    let lost = engine.lost_windows() != 0;
    let mut failure = if lost {
        CommandFailure::new(
            ErrorCode::EventsDropped,
            format!(
                "{} span(s) reached {} ns, but their windows lost records to ring overwrites or drops",
                observation.over_threshold, condition.threshold_ns
            ),
            true,
        )
        .with_hint("raise --max-events so the ring holds the records between snapshots")
    } else if engine.revoked_windows() != 0 {
        CommandFailure::new(
            ErrorCode::TriggerNotObserved,
            format!(
                "{} window(s) fired at {} ns but later records showed activity in their spans",
                engine.revoked_windows(),
                condition.threshold_ns
            ),
            true,
        )
        .with_hint("the longest span is the observed bound; lower the threshold or wait longer with --timeout-ms")
    } else {
        CommandFailure::new(
            ErrorCode::TriggerNotObserved,
            format!(
                "no span reached {} ns before the timeout; {} span(s) evaluated",
                condition.threshold_ns, observation.spans
            ),
            true,
        )
        .with_hint(
            "the longest span is the observed bound; lower the threshold or wait longer with --timeout-ms",
        )
    }
    .with_detail("spans", observation.spans)
    .with_detail("over_threshold", observation.over_threshold)
    .with_detail("lost_windows", engine.lost_windows())
    .with_detail("revoked_windows", engine.revoked_windows())
    .with_detail("overwritten_records", collection.ring_overwritten);
    if let Some(longest) = observation.longest.as_ref() {
        failure = failure
            .with_detail("longest_ns", longest.latency_ns)
            .with_detail("longest_start_ns", longest.start.timestamp_ns);
    }
    failure
}

/// Read snapshots until every window is closed or the timeout passes.
fn watch(
    collection: &mut LiveCollection,
    request: &TriggerRequest<'_>,
    engine: &mut TriggerEngine,
) -> Result<(), CommandFailure> {
    // Two snapshot periods let the post-roll's records reach the ring.
    let settle = SNAPSHOT_QUIET_PERIOD * 2;
    // Once every window closed, read once more before stopping: records that
    // arrive late can still revoke a window while there is time to replace it.
    let mut confirming = false;
    loop {
        refresh_live_sources(collection, &request.live)?;
        check_capture(collection)?;
        drain_into(collection, engine);
        let now = Instant::now();
        engine
            .evaluate(now)
            .map_err(|error| trigger_failure(&error))?;
        engine.close_window(now, settle);
        if now >= collection.deadline || (engine.done() && confirming) {
            return Ok(());
        }
        confirming = engine.done();
        thread::sleep(SNAPSHOT_QUIET_PERIOD);
    }
}

/// A failed capture or unknown records invalidate every window.
fn check_capture(collection: &LiveCollection) -> Result<(), CommandFailure> {
    let Some(cuda) = collection.latest_cuda.as_ref() else {
        return Ok(());
    };
    if cuda.stop_reason == xprobe_collector::cupti::CuptiStopReason::GraphSnapshotUnsupported {
        return Err(crate::live::graph_snapshot_unsupported());
    }
    if matches!(
        cuda.state,
        xprobe_collector::cupti::CuptiCaptureState::Failed
            | xprobe_collector::cupti::CuptiCaptureState::Idle
    ) {
        return Err(CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            "CUPTI capture entered a failed state during triggered capture",
            true,
        ));
    }
    // ARM resets the Agent's counters, so every unknown record, including
    // any in the ARM reply, belongs to this capture.
    let unknown = cuda.unknown_records;
    if unknown != 0 {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!("triggered capture holds {unknown} unknown CUPTI activity records"),
            false,
        )
        .with_hint("rebuild xprobe and the CUPTI Agent from the same release"));
    }
    Ok(())
}

/// Move newly appended CUDA events from the collection into the engine.
fn drain_into(collection: &mut LiveCollection, engine: &mut TriggerEngine) {
    let overwritten = collection.ring_overwritten;
    let Some(cuda) = collection.latest_cuda.as_mut() else {
        return;
    };
    let events = std::mem::take(&mut cuda.events);
    // Counters restart at ARM; a drop reported with ARM is a loss too.
    let dropped = cuda.dropped_records;
    let new_overwrites = overwritten - collection.ring_overwritten_seen;
    collection.ring_overwritten_seen = overwritten;
    engine.ingest(events, new_overwrites, dropped);
}

fn trigger_failure(error: &MeasureError) -> CommandFailure {
    CommandFailure::new(error.code(), error.to_string(), error.recoverable())
}

fn window_directory(events_out: Option<&Path>) -> Result<PathBuf, CommandFailure> {
    let Some(directory) = events_out else {
        return private_artifact_dir();
    };
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|error| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!(
                    "failed to create window directory {}: {error}",
                    directory.display()
                ),
                true,
            )
        })?;
    Ok(directory.to_path_buf())
}

/// Write one window's events and manifest and describe it.
fn write_window(
    collection: &LiveCollection,
    directory: &Path,
    window: CutWindow,
    written: usize,
    wall_clock: xprobe_protocol::WallClock,
) -> Result<TriggerWindow, CommandFailure> {
    let index = u32::try_from(written + 1).unwrap_or(u32::MAX);
    let path = directory.join(format!("window-{index}.events.jsonl"));
    let clock_domain = window.fired.start.clock_domain.clone();
    let peer_copies = collection
        .latest_cuda
        .as_ref()
        .is_some_and(|cuda| cuda.peer_memcpy_captured);
    // The manifest window is CLOCK_MONOTONIC; GPU timestamps qualify only
    // when CUPTI normalized them to it.
    let window_bounds = match clock_domain {
        ClockDomain::Cupti => CaptureWindow {
            start_ns: collection.capture_plan.start_ns,
            end_ns: crate::live::monotonic_now()?,
        },
        ClockDomain::HostMonotonic | ClockDomain::CuptiNormalizedToHostMonotonic => CaptureWindow {
            start_ns: window.start_ns,
            end_ns: window.end_ns,
        },
    };
    let record = CaptureRecord {
        target: collection.report.target.clone(),
        window: window_bounds,
        selectors: collection.capture_plan.selectors.clone(),
        all_gpu_activity: collection.capture_plan.stream_order && peer_copies,
        peer_copies,
        // A window that lost records is never written.
        dropped_records: 0,
        unknown_records: 0,
        record_limit_reached: None,
        capture_failed: false,
        cuda_devices: collection
            .latest_cuda
            .as_ref()
            .map(|cuda| cuda.devices.clone())
            .unwrap_or_default(),
        wall_clock: Some(wall_clock),
    };
    export_measurement_capture(&window.events, &path, ExportFormatArg::Jsonl, Some(&record))?;
    Ok(TriggerWindow {
        index,
        fired: window.fired,
        start_ns: window.start_ns,
        end_ns: window.end_ns,
        clock_domain,
        truncated: window.truncated,
        longest: window.longest,
        artifact: EvidenceArtifact {
            path: path.display().to_string(),
            format: ExportFormat::Jsonl,
            events: window.events.len() as u64,
        },
    })
}

/// Build the request for `measure --pid ... --trigger-*`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn trigger_request(
    pid: u32,
    cupti_socket: Option<PathBuf>,
    agent_path: Option<PathBuf>,
    timeout_ms: u64,
    max_events: usize,
    session_id: String,
    condition: TriggerCondition,
    events_out: Option<&Path>,
) -> TriggerRequest<'_> {
    // Gap and duration triggers arm on activity endpoints of the runtime the
    // target uses; a latency trigger arms on its own edge.
    let runtime = if xprobe_core::inspect::run(pid)
        .is_ok_and(|report| xprobe_core::rocm::hip_only(&report))
    {
        "hip"
    } else {
        "cuda"
    };
    let (start_selector, end_selector, match_policy) = match condition.kind {
        TriggerKind::Gap | TriggerKind::Idle | TriggerKind::Duration => (
            format!("{runtime}:kernel_end"),
            format!("{runtime}:kernel_start"),
            MatchPolicy::StreamOrder,
        ),
        TriggerKind::Latency => (
            condition.start_selector.clone().unwrap_or_default(),
            condition.end_selector.clone().unwrap_or_default(),
            condition.match_policy.unwrap_or(MatchPolicy::Exact),
        ),
    };
    TriggerRequest {
        live: LiveMeasureRequest {
            pid,
            expected_target: None,
            cupti_socket,
            agent_path,
            timeout: Duration::from_millis(timeout_ms),
            match_policy_text: match_policy_name(match_policy),
            mode: MeasurementMode::Exact,
            ring: true,
            options: MeasureOptions {
                session_id,
                name: None,
                start_selector,
                end_selector,
                match_policy,
                samples: None,
                duration: None,
                max_events,
                dropped_events: 0,
            },
        },
        condition,
        events_out,
    }
}

#[cfg(test)]
mod tests;
