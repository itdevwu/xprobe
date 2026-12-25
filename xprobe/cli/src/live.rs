use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use xprobe_collector::cupti;
use xprobe_core::{inject::BorrowedThread, inspect, validate};
use xprobe_correlator::MeasureOptions;
use xprobe_protocol::{
    AggregateInventoryResult, ErrorCode, Event, EventType, HostCaptureResult, MatchPolicy,
    MeasurementMode, ProcessReport, SessionStatus, TargetIdentity, ValidatedEndpoint,
    ValidationRequirements, ValidationResult, Warning,
};

use self::{
    agent::{arm_cupti_capture, cupti_arm_config, prepare_cupti_activation},
    diagnostics::explain_unmatched,
    host::start_host_collectors,
    result::measure_live_capture,
    sources::aggregate_inventory_result,
};
use crate::{MeasurementExecution, failure::CommandFailure};

mod agent;
mod diagnostics;
mod host;
mod result;
mod sources;

pub(crate) use self::{
    agent::{configured_agent, stop_cupti_agent},
    diagnostics::{
        capture_warnings, injection_warning, kernel_selector_clues, kernel_selector_warning_set,
    },
    result::{
        LiveCapture, apply_collection_summary, checked_live_capture, graph_snapshot_unsupported,
        match_policy_name, reject_incomplete_capture,
    },
    sources::refresh_live_sources,
};

pub(crate) struct LiveMeasureRequest {
    pub(crate) pid: u32,
    pub(crate) expected_target: Option<TargetIdentity>,
    pub(crate) cupti_socket: Option<PathBuf>,
    pub(crate) agent_path: Option<PathBuf>,
    pub(crate) timeout: Duration,
    pub(crate) match_policy_text: &'static str,
    pub(crate) mode: MeasurementMode,
    /// Keep the newest `max_events` CUPTI records in a ring instead of
    /// stopping at the limit (triggered capture).
    pub(crate) ring: bool,
    pub(crate) options: MeasureOptions,
}

/// Resolved endpoints and merged requirements for one live capture.
pub(crate) struct LivePlan {
    pub(crate) report: ProcessReport,
    pub(crate) endpoints: Vec<ValidatedEndpoint>,
    pub(crate) requirements: ValidationRequirements,
    /// Some edge uses stream order, so every GPU activity is captured.
    pub(crate) stream_order: bool,
}

/// A correlated view of the capture that the live loop can finish with.
pub(crate) trait LiveOutcome {
    fn set_status(&mut self, status: SessionStatus);
    fn push_warning(&mut self, warning: Warning);
    fn into_events(self) -> Vec<Event>;
}

/// How a live capture is correlated and when it is complete.
pub(crate) trait LiveEvaluator {
    type Outcome: LiveOutcome;

    /// Correlate the capture so far. With `require_complete` false, a
    /// `NO_MATCHED_SAMPLES` failure means "keep collecting".
    fn evaluate(
        &self,
        host_captures: &[HostCaptureResult],
        collection: &LiveCollection,
        require_complete: bool,
    ) -> Result<Self::Outcome, CommandFailure>;

    /// Whether every requested sample bound has been reached.
    fn reached_samples(&self, outcome: &Self::Outcome) -> bool;
}

impl LiveOutcome for MeasurementExecution {
    fn set_status(&mut self, status: SessionStatus) {
        self.result.status = status;
    }

    fn push_warning(&mut self, warning: Warning) {
        self.result.warnings.push(warning);
    }

    fn into_events(self) -> Vec<Event> {
        self.events
    }
}

/// The single start/end edge of `measure --from/--to` and `MeasurementSpec`.
struct SingleEdge<'a>(&'a MeasureOptions);

impl LiveEvaluator for SingleEdge<'_> {
    type Outcome = MeasurementExecution;

    fn evaluate(
        &self,
        host_captures: &[HostCaptureResult],
        collection: &LiveCollection,
        require_complete: bool,
    ) -> Result<MeasurementExecution, CommandFailure> {
        measure_live_capture(host_captures, collection, self.0, require_complete)
    }

    fn reached_samples(&self, outcome: &MeasurementExecution) -> bool {
        self.0.samples.is_some_and(|samples| {
            outcome.result.measurement.samples.matched
                >= u64::try_from(samples).expect("sample limit fits u64")
        })
    }
}

type HostCaptureHandle = JoinHandle<Result<HostCaptureResult, CommandFailure>>;
pub(crate) const SNAPSHOT_QUIET_PERIOD: Duration = Duration::from_millis(100);
/// Pause between two looks at a running capture. A snapshot makes the target
/// flush CUPTI; without a pause, targets that launch short kernels ran at a
/// tenth of their speed.
const POLL_PAUSE: Duration = Duration::from_millis(10);

pub(crate) struct HostCollectors {
    pub(crate) cancelled: Arc<AtomicBool>,
    pub(crate) handles: Vec<HostCaptureHandle>,
    /// Events of each collector as they arrive, read into `so_far`.
    pub(crate) published: Vec<mpsc::Receiver<Vec<Event>>>,
    /// What each running collector captured so far.
    pub(crate) so_far: Vec<HostCaptureResult>,
}

impl HostCollectors {
    pub(crate) fn read_published(&mut self) {
        for (published, capture) in self.published.iter().zip(&mut self.so_far) {
            for events in published.try_iter() {
                capture.captured += events.len() as u64;
                capture.events.extend(events);
            }
        }
    }

    pub(crate) fn finished(&self) -> bool {
        self.handles.iter().all(JoinHandle::is_finished)
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(crate) fn join(&mut self) -> Result<Vec<HostCaptureResult>, CommandFailure> {
        let mut captures = Vec::with_capacity(self.handles.len());
        for handle in self.handles.drain(..) {
            let result = handle.join().map_err(|_| {
                CommandFailure::new(ErrorCode::Internal, "host collector thread panicked", false)
            })?;
            captures.push(result?);
        }
        Ok(captures)
    }
}

impl Drop for HostCollectors {
    fn drop(&mut self) {
        self.cancel();
        for handle in self.handles.drain(..) {
            if handle.join().is_err() {
                eprintln!("xprobe: host collector thread panicked during cleanup");
            }
        }
    }
}

pub(crate) struct LiveCollection {
    pub(crate) report: ProcessReport,
    pub(crate) socket: Option<PathBuf>,
    pub(crate) deadline: Instant,
    pub(crate) collection_end: Option<Instant>,
    pub(crate) baseline_timestamp: Option<u64>,
    pub(crate) baseline_observed: u64,
    pub(crate) collectors: HostCollectors,
    pub(crate) host_captures: Option<Vec<HostCaptureResult>>,
    pub(crate) latest_cuda: Option<cupti::CuptiCapture>,
    pub(crate) cuda_record_offset: u64,
    pub(crate) managed_agent: bool,
    pub(crate) cupti_armed: bool,
    pub(crate) agent_injected: bool,
    pub(crate) borrowed_thread: BorrowedThread,
    pub(crate) agent_major: Option<u32>,
    pub(crate) agent_path: Option<PathBuf>,
    pub(crate) cupti_path: Option<PathBuf>,
    /// Set when the target maps two CUDA majors and the Agent picked one.
    pub(crate) agent_major_warning: Option<Warning>,
    /// Set when the target's CUPTI can crash it on the first subscription.
    pub(crate) subscribe_race_warning: Option<Warning>,
    pub(crate) capture_plan: CapturePlan,
    /// Ring records overwritten before a snapshot read them.
    pub(crate) ring_overwritten: u64,
    /// Wall time against `CLOCK_MONOTONIC` when the capture was armed.
    pub(crate) wall_clock_start: xprobe_protocol::ClockAnchor,
    /// Clock domain of the GPU activity read so far; one capture keeps one.
    pub(crate) cuda_activity_clock: Option<xprobe_protocol::ClockDomain>,
    /// The part of `ring_overwritten` a triggered capture has accounted for.
    pub(crate) ring_overwritten_seen: u64,
}

/// What the collectors were armed to record, kept for the capture manifest.
pub(crate) struct CapturePlan {
    /// `CLOCK_MONOTONIC` time just before the first collector was armed.
    pub(crate) start_ns: u64,
    /// Endpoint selectors the collectors were armed for.
    pub(crate) selectors: Vec<String>,
    /// CUPTI recorded every GPU activity for stream order.
    pub(crate) stream_order: bool,
}

pub(crate) fn collect_live_measurement(
    request: &LiveMeasureRequest,
) -> Result<MeasurementExecution, CommandFailure> {
    assert_eq!(request.mode, MeasurementMode::Exact);
    validate_live_limits(request)?;
    let plan = single_edge_plan(request)?;
    collect_live(plan, request, &SingleEdge(&request.options))
}

/// Refresh and evaluate until the samples, duration, or timeout end the
/// capture. `Err(status)`: the timeout (`TimedOut`) or duration (`Completed`)
/// ended it, and the evaluation after CUPTI stops reports what matched.
type LiveLoopResult<O> = Result<Result<(O, SessionStatus), SessionStatus>, CommandFailure>;

fn run_live_loop<E: LiveEvaluator>(
    collection: &mut LiveCollection,
    request: &LiveMeasureRequest,
    evaluator: &E,
) -> LiveLoopResult<E::Outcome> {
    // Without a sample count only the duration ends the capture, so take no
    // snapshot before it: each one flushes CUPTI in the target, which under
    // sustained GPU work stalls for seconds while the capture keeps filling.
    let duration_only = request.options.samples.is_none() && collection.collection_end.is_some();
    loop {
        let now = Instant::now();
        if !duration_only {
            refresh_live_sources(collection, request)?;
            if let Some(result) = evaluate_live_result(collection, evaluator, now)? {
                if collection.host_captures.is_some() {
                    return Ok(Ok(result));
                }
                return finish_host_collectors(collection, evaluator, result).map(Ok);
            }
        } else if collection.host_captures.is_none() && collection.collectors.finished() {
            collection.host_captures = Some(collection.collectors.join()?);
        }
        let status = if now >= collection.deadline {
            SessionStatus::TimedOut
        } else if collection.collection_end.is_some_and(|end| now >= end) {
            SessionStatus::Completed
        } else {
            thread::sleep(POLL_PAUSE);
            continue;
        };
        collection.collectors.cancel();
        if collection.host_captures.is_none() {
            collection.host_captures = Some(collection.collectors.join()?);
        }
        return Ok(Err(status));
    }
}

/// Stop collectors that were still running when enough pairs matched, and
/// evaluate everything they captured.
fn finish_host_collectors<E: LiveEvaluator>(
    collection: &mut LiveCollection,
    evaluator: &E,
    (outcome, status): (E::Outcome, SessionStatus),
) -> Result<(E::Outcome, SessionStatus), CommandFailure> {
    collection.collectors.cancel();
    let captures = collection.collectors.join()?;
    let captures = collection.host_captures.insert(captures).clone();
    if collection.cupti_armed {
        // Evaluated again once CUPTI stops.
        return Ok((outcome, status));
    }
    let mut outcome = evaluator.evaluate(&captures, collection, true)?;
    outcome.set_status(status);
    Ok((outcome, status))
}

/// Run one bounded exact capture of `plan` and correlate it with `evaluator`.
///
/// Attachment, polling, timeout, CUPTI shutdown, cleanup failures, and
/// artifact preservation are shared by every exact live measurement.
pub(crate) fn collect_live<E: LiveEvaluator>(
    plan: LivePlan,
    request: &LiveMeasureRequest,
    evaluator: &E,
) -> Result<E::Outcome, CommandFailure> {
    // Every endpoint of every edge of a graph, not just the first edge's.
    let selector_warnings = kernel_selector_warning_set(
        plan.endpoints
            .iter()
            .map(|endpoint| endpoint.selector.as_str()),
    );
    let mut collection = start_live_collection(plan, request)?;

    let outcome = run_live_loop(&mut collection, request, evaluator);
    let cuda_capture = collection.cupti_armed;
    let stop_result = stop_cupti_agent(&mut collection, request);
    let mut execution = match (outcome, stop_result) {
        (Ok(Err(status)), Ok(())) => finish_live_unmatched(&collection, evaluator, status)?,
        (Ok(Err(_)), Err(cleanup)) => return Err(cleanup),
        (Ok(Ok(mut execution)), Ok(())) => {
            if cuda_capture && collection.host_captures.is_some() {
                let status = execution.1;
                execution.0 = evaluator.evaluate(
                    collection.host_captures.as_deref().unwrap_or(&[]),
                    &collection,
                    true,
                )?;
                execution.0.set_status(status);
            }
            execution.0
        }
        (Err(error), Ok(())) => {
            if cuda_capture && collection.host_captures.is_some() {
                return match evaluator.evaluate(
                    collection.host_captures.as_deref().unwrap_or(&[]),
                    &collection,
                    true,
                ) {
                    Ok(_) => Err(error),
                    Err(final_error) => Err(final_error),
                };
            }
            return Err(error);
        }
        (Ok(Ok(execution)), Err(cleanup)) => {
            return Err(cleanup.with_artifact_events(execution.0.into_events()));
        }
        (Err(mut error), Err(cleanup)) => {
            let artifact_events = error.artifact_events.take();
            let mut failure = CommandFailure::new(
                ErrorCode::CleanupFailed,
                format!(
                    "{}; original measurement error: {}",
                    cleanup.message, error.message
                ),
                cleanup.recoverable,
            )
            .with_detail("cleanup_phase", "stop_cupti")
            .with_detail("original_error_code", error.code.to_string())
            .with_detail("cleanup_error_code", cleanup.code.to_string())
            .with_hint("verify the target state before starting another measurement");
            if let Some(events) = artifact_events {
                failure = failure.with_artifact_events(events);
            }
            return Err(failure);
        }
    };
    if collection.agent_injected {
        execution.push_warning(injection_warning(&collection));
    }
    for warning in capture_warnings(&collection) {
        execution.push_warning(warning);
    }
    for warning in selector_warnings {
        execution.push_warning(warning);
    }
    Ok(execution)
}

pub(crate) fn collect_live_aggregate(
    request: &LiveMeasureRequest,
) -> Result<AggregateInventoryResult, CommandFailure> {
    assert_eq!(request.mode, MeasurementMode::Aggregate);
    validate_live_limits(request)?;
    let mut collection = prepare_live_collection(request)?;
    let collection_end = collection
        .collection_end
        .expect("aggregate validation requires duration");
    if collection_end > collection.deadline {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            "aggregate duration must not exceed timeout",
            true,
        ));
    }

    while Instant::now() < collection_end {
        let remaining = collection_end.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
    let target_result = inspect::verify_target(&collection.report.target)
        .map_err(|error| CommandFailure::new(error.code(), error.to_string(), error.recoverable()));
    let stop_result = stop_cupti_agent(&mut collection, request);
    match (target_result, stop_result) {
        (Err(error), Ok(())) | (Ok(()), Err(error)) => return Err(error),
        (Err(target), Err(cleanup)) => {
            return Err(CommandFailure::new(
                ErrorCode::CleanupFailed,
                format!(
                    "{}; target verification also failed: {}",
                    cleanup.message, target.message
                ),
                cleanup.recoverable,
            )
            .with_detail("cleanup_phase", "stop_cupti")
            .with_detail("target_error_code", target.code.to_string())
            .with_hint("verify the target state before starting another measurement"));
        }
        (Ok(()), Ok(())) => {}
    }

    let capture = collection.latest_cuda.as_ref().ok_or_else(|| {
        CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            "CUPTI Agent returned no aggregate capture",
            false,
        )
    })?;
    let mut result = aggregate_inventory_result(capture, request)?;
    if collection.agent_injected {
        result.warnings.push(injection_warning(&collection));
    }
    result.warnings.extend(capture_warnings(&collection));
    Ok(result)
}

pub(crate) fn validate_live_limits(request: &LiveMeasureRequest) -> Result<(), CommandFailure> {
    if request.timeout.is_zero() {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            "timeout must be greater than zero",
            true,
        ));
    }
    if request.options.samples == Some(0)
        || request
            .options
            .duration
            .is_some_and(|duration| duration.is_zero())
        || request.options.max_events == 0
        || (request.options.samples.is_none() && request.options.duration.is_none())
    {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            "live measurement requires positive samples or duration and max-events limits",
            true,
        ));
    }
    if request.mode == MeasurementMode::Aggregate {
        if request.options.samples.is_some()
            || request.options.duration.is_none()
            || request.options.match_policy != MatchPolicy::Exact
        {
            return Err(CommandFailure::new(
                ErrorCode::InvalidCorrelationPolicy,
                "aggregate measurement requires duration, exact activity endpoints, and no samples limit",
                true,
            ));
        }
        if request.options.duration > Some(request.timeout) {
            return Err(CommandFailure::new(
                ErrorCode::SessionLimitExceeded,
                "aggregate duration must not exceed timeout",
                true,
            ));
        }
    }
    Ok(())
}

pub(crate) fn prepare_live_collection(
    request: &LiveMeasureRequest,
) -> Result<LiveCollection, CommandFailure> {
    start_live_collection(single_edge_plan(request)?, request)
}

/// Validate the request's start/end pair into a capture plan.
pub(crate) fn single_edge_plan(request: &LiveMeasureRequest) -> Result<LivePlan, CommandFailure> {
    let report = inspect::run(request.pid).map_err(|error| {
        CommandFailure::new(error.code(), error.to_string(), error.recoverable())
    })?;
    if request
        .expected_target
        .as_ref()
        .is_some_and(|expected| expected != &report.target)
    {
        return Err(CommandFailure::new(
            ErrorCode::TargetReused,
            "trace specification target identity no longer matches the process",
            true,
        ));
    }
    let validation = validate::run(
        &report,
        &request.options.start_selector,
        &request.options.end_selector,
        request.match_policy_text,
        configured_agent(request.agent_path.as_deref()).as_deref(),
    )
    .map_err(|error| CommandFailure::new(error.code(), error.to_string(), error.recoverable()))?;
    if let Some(issue) = validation.issues.first() {
        let mut failure = CommandFailure::new(issue.code, issue.message.clone(), true);
        failure.details.extend(issue.details.clone());
        failure.hints.extend(issue.hints.iter().cloned());
        // Only a policy problem is fixed by another --match.
        if issue.code != ErrorCode::InvalidCorrelationPolicy {
            return Err(failure);
        }
        return Err(failure
            .with_detail(
                "recommended_policy",
                match_policy_name(validation.policy_recommendation.policy),
            )
            .with_detail(
                "compatible_policies",
                serde_json::to_value(&validation.policy_recommendation.compatible_policies)
                    .expect("match policies must serialize"),
            )
            .with_hint(format!(
                "rerun with --match {}",
                match_policy_name(validation.policy_recommendation.policy)
            )));
    }
    if request.mode == MeasurementMode::Aggregate {
        validate_aggregate_selection(&validation)?;
    }
    Ok(LivePlan {
        report,
        endpoints: vec![validation.start, validation.end],
        requirements: validation.requirements,
        stream_order: request.options.match_policy == MatchPolicy::StreamOrder,
    })
}

/// Whether the endpoints are AMD GPU ones. One Agent serves a capture, so they
/// cannot be mixed with CUDA's.
fn uses_hip(endpoints: &[ValidatedEndpoint]) -> Result<bool, CommandFailure> {
    let uses = |prefix: &str| {
        endpoints
            .iter()
            .any(|endpoint| endpoint.selector.starts_with(prefix))
    };
    let hip = uses(xprobe_core::rocm::SELECTOR_PREFIX);
    if hip && uses("cuda:") {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            xprobe_core::validate::MIXED_RUNTIMES,
            true,
        ));
    }
    Ok(hip)
}

/// Arm CUPTI and attach host collectors for a validated plan.
pub(crate) fn start_live_collection(
    plan: LivePlan,
    request: &LiveMeasureRequest,
) -> Result<LiveCollection, CommandFailure> {
    let LivePlan {
        report,
        endpoints,
        requirements,
        stream_order,
    } = plan;

    // Read before anything touches the target, so a failure leaves nothing
    // to clean up; the anchor maps clocks, not a moment of the capture.
    let wall_clock_start = clock_anchor()?;
    let hip = uses_hip(&endpoints)?;
    let activation = prepare_cupti_activation(&report, hip, &requirements, request)?;
    let arm_config = cupti_arm_config(
        &endpoints,
        &requirements,
        request.options.max_events,
        if request.ring {
            cupti::CuptiCaptureMode::Ring
        } else {
            match request.mode {
                MeasurementMode::Exact => cupti::CuptiCaptureMode::Exact,
                MeasurementMode::Aggregate => cupti::CuptiCaptureMode::Aggregate,
            }
        },
        stream_order,
    )?;
    let baseline = arm_cupti_capture(
        &activation,
        arm_config.as_ref(),
        requirements.needs_nvtx,
        request,
    )
    .map_err(|error| match &activation.subscribe_race_warning {
        Some(warning) => error.with_hint(format!(
            "if the target crashed in libcupti: {}",
            warning.message
        )),
        None => error,
    })?;
    // Host-clock activity before the ARM reply may predate the capture.
    let capture_start_ns = monotonic_now()?;
    let socket = activation.socket;
    let baseline_timestamp = baseline
        .as_ref()
        .and_then(|capture| capture.events.last())
        .map(|event| event.timestamp_ns);
    let baseline_observed = baseline
        .as_ref()
        .map_or(0, |capture| capture.observed_records);
    let started = Instant::now();
    let deadline = started.checked_add(request.timeout).ok_or_else(|| {
        CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            "timeout exceeds Instant range",
            true,
        )
    })?;
    let collection_end = request
        .options
        .duration
        .and_then(|duration| started.checked_add(duration));
    let collectors = start_host_collectors(&report, &endpoints, request)?;
    let host_captures = collectors.handles.is_empty().then(Vec::new);
    let selectors = endpoints
        .iter()
        .map(|endpoint| endpoint.selector.clone())
        .collect();

    Ok(LiveCollection {
        report,
        socket,
        deadline,
        collection_end,
        baseline_timestamp,
        baseline_observed,
        collectors,
        host_captures,
        latest_cuda: None,
        cuda_record_offset: 0,
        managed_agent: activation.managed,
        cupti_armed: baseline.is_some(),
        agent_injected: activation.injected,
        borrowed_thread: activation.borrowed_thread,
        agent_major: activation.major,
        agent_path: activation.agent_path,
        cupti_path: activation.cupti_path,
        agent_major_warning: activation.agent_major_warning,
        subscribe_race_warning: activation.subscribe_race_warning,
        capture_plan: CapturePlan {
            start_ns: capture_start_ns,
            selectors,
            stream_order,
        },
        ring_overwritten: 0,
        cuda_activity_clock: None,
        wall_clock_start,
        ring_overwritten_seen: 0,
    })
}

/// `CLOCK_REALTIME` against `CLOCK_MONOTONIC` now.
pub(crate) fn clock_anchor() -> Result<xprobe_protocol::ClockAnchor, CommandFailure> {
    xprobe_core::clock::clock_anchor().map_err(|error| {
        CommandFailure::new(
            ErrorCode::Internal,
            format!("failed to read the wall clock: {error}"),
            false,
        )
    })
}

/// `CLOCK_MONOTONIC` now, the clock capture windows are recorded in.
pub(crate) fn monotonic_now() -> Result<u64, CommandFailure> {
    xprobe_core::clock::monotonic_ns().map_err(|error| {
        CommandFailure::new(
            ErrorCode::Internal,
            format!("failed to read CLOCK_MONOTONIC: {error}"),
            false,
        )
    })
}

pub(crate) fn validate_aggregate_selection(
    validation: &ValidationResult,
) -> Result<(), CommandFailure> {
    let (Some(start), Some(end)) = (validation.start.cuda.as_ref(), validation.end.cuda.as_ref())
    else {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "aggregate measurement supports CUPTI activity endpoints only",
            true,
        ));
    };
    let paired = matches!(
        (&start.event_type, &end.event_type),
        (&EventType::GpuKernelStart, &EventType::GpuKernelEnd)
            | (&EventType::GpuMemcpyStart, &EventType::GpuMemcpyEnd)
            | (&EventType::GpuMemsetStart, &EventType::GpuMemsetEnd)
    );
    if !paired
        || start.api_domain != end.api_domain
        || start.api_name != end.api_name
        || start.kernel_name_regex != end.kernel_name_regex
        || start.memcpy_kind != end.memcpy_kind
    {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "aggregate measurement requires matching kernel, memcpy, or memset start/end selectors",
            true,
        ));
    }
    if let Some(pattern) = start.kernel_name_regex.as_deref()
        && pattern != ".*"
        && matches!(
            cupti::bounded_name_filter(pattern),
            cupti::CuptiNameFilter::Any
        )
    {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "aggregate kernel regex must be an exact, prefix, suffix, or contains pattern that the CUPTI Agent can apply",
            true,
        )
        .with_hint("use ^literal$, ^literal.*, .*literal$, or .*literal.*"));
    }
    Ok(())
}

impl Drop for LiveCollection {
    fn drop(&mut self) {
        if self.cupti_armed {
            if let Some(socket) = self.socket.as_deref() {
                let result = if self.managed_agent {
                    cupti::close(
                        socket,
                        Duration::from_secs(2),
                        "xp_cleanup",
                        self.cuda_record_offset,
                    )
                } else {
                    cupti::stop(
                        socket,
                        Duration::from_secs(2),
                        "xp_cleanup",
                        self.cuda_record_offset,
                    )
                };
                if let Err(error) = result {
                    eprintln!("xprobe: failed to stop CUPTI agent during cleanup: {error}");
                }
            }
        }
    }
}

pub(crate) fn evaluate_live_result<E: LiveEvaluator>(
    collection: &LiveCollection,
    evaluator: &E,
    now: Instant,
) -> Result<Option<(E::Outcome, SessionStatus)>, CommandFailure> {
    // Running collectors have a partial capture, enough to see that the
    // sample count is reached.
    let host = collection
        .host_captures
        .as_ref()
        .unwrap_or(&collection.collectors.so_far);
    if collection.socket.is_some() && collection.latest_cuda.is_none() {
        return Ok(None);
    }
    let mut outcome = match evaluator.evaluate(host, collection, false) {
        Ok(outcome) => outcome,
        // Pairs may still arrive; only the final evaluation reports their
        // absence, including every pair so far being clock-inverted.
        Err(error)
            if error.code == ErrorCode::NoMatchedSamples
                || error.details.contains_key("inverted_pairs") =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let reached_duration = collection.collection_end.is_some_and(|end| now >= end);
    if evaluator.reached_samples(&outcome) || reached_duration {
        inspect::verify_target(&collection.report.target).map_err(|error| {
            CommandFailure::new(error.code(), error.to_string(), error.recoverable())
        })?;
        return Ok(Some((outcome, SessionStatus::Completed)));
    }
    if now >= collection.deadline {
        outcome.set_status(SessionStatus::TimedOut);
        return Ok(Some((outcome, SessionStatus::TimedOut)));
    }
    Ok(None)
}

/// Evaluate, after CUPTI stopped, a capture that its timeout (`TimedOut`) or
/// duration (`Completed`) ended.
fn finish_live_unmatched<E: LiveEvaluator>(
    collection: &LiveCollection,
    evaluator: &E,
    status: SessionStatus,
) -> Result<E::Outcome, CommandFailure> {
    let timed_out = status == SessionStatus::TimedOut;
    let mut outcome = evaluator
        .evaluate(
            collection
                .host_captures
                .as_ref()
                .expect("host captures were assigned"),
            collection,
            true,
        )
        .map_err(|mut error| {
            if timed_out && error.code == ErrorCode::NoMatchedSamples {
                let host_events = collection.host_captures.as_ref().map_or(0, |captures| {
                    captures.iter().map(|capture| capture.events.len()).sum()
                });
                let cuda_events = collection.latest_cuda.as_ref().map_or(0, |capture| {
                    capture
                        .events
                        .iter()
                        .filter(|event| {
                            collection
                                .baseline_timestamp
                                .is_none_or(|start| event.timestamp_ns > start)
                        })
                        .count()
                });
                error.message = format!(
                    "no event pairs matched before the live measurement timeout \
                 (host events: {host_events}, CUDA events: {cuda_events})"
                );
                error
                    .with_detail("timed_out", true)
                    .with_detail("host_events", host_events as u64)
                    .with_detail("cuda_events", cuda_events as u64)
            } else {
                error
            }
        })
        .map_err(|error| explain_unmatched(error, collection))?;
    outcome.set_status(status);
    Ok(outcome)
}

#[cfg(test)]
mod tests;
