use crate::MeasurementExecution;
use crate::coverage::CaptureRecord;
use crate::failure::CommandFailure;
use crate::failure::measurement_failure;
use std::collections::BTreeMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::thread::JoinHandle;
use std::time::Duration;
use std::time::Instant;
use xprobe_collector::completed;
use xprobe_collector::cupti;
use xprobe_collector::linux::LinuxCaptureRequest;
use xprobe_collector::uprobe::UprobeRequest;
use xprobe_collector::{linux, uprobe};
use xprobe_core::cupti_compat;
use xprobe_core::gpu_aggregate;
use xprobe_core::inject;
use xprobe_core::inspect;
use xprobe_core::validate;
use xprobe_correlator::MeasureOptions;
use xprobe_correlator::measure;
use xprobe_protocol::AggregateActivity;
use xprobe_protocol::AggregateInventoryResult;
use xprobe_protocol::CuptiCollectionSummary;
use xprobe_protocol::ErrorCode;
use xprobe_protocol::Event;
use xprobe_protocol::EventType;
use xprobe_protocol::HostCaptureResult;
use xprobe_protocol::MatchPolicy;
use xprobe_protocol::MeasurementMode;
use xprobe_protocol::MeasurementResult;
use xprobe_protocol::ProcessReport;
use xprobe_protocol::ResolvedLinuxSelector;
use xprobe_protocol::ResolvedProbe;
use xprobe_protocol::SessionStatus;
use xprobe_protocol::TargetIdentity;
use xprobe_protocol::ValidatedEndpoint;
use xprobe_protocol::ValidationRequirements;
use xprobe_protocol::ValidationResult;
use xprobe_protocol::Warning;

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

pub(crate) struct HostCollectors {
    pub(crate) cancelled: Arc<AtomicBool>,
    pub(crate) handles: Vec<HostCaptureHandle>,
}

impl HostCollectors {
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
    pub(crate) baseline_dropped: u64,
    pub(crate) baseline_unknown: u64,
    pub(crate) baseline_observed: u64,
    pub(crate) collectors: HostCollectors,
    pub(crate) host_captures: Option<Vec<HostCaptureResult>>,
    pub(crate) latest_cuda: Option<cupti::CuptiCapture>,
    pub(crate) cuda_record_offset: u64,
    pub(crate) managed_agent: bool,
    pub(crate) cupti_armed: bool,
    pub(crate) agent_injected: bool,
    pub(crate) agent_major: Option<u32>,
    pub(crate) agent_path: Option<PathBuf>,
    pub(crate) cupti_path: Option<PathBuf>,
    /// Set when the target maps two CUDA majors and the Agent picked one.
    pub(crate) agent_major_warning: Option<Warning>,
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

/// Run one bounded exact capture of `plan` and correlate it with `evaluator`.
///
/// Attachment, polling, timeout, CUPTI shutdown, cleanup failures, and
/// artifact preservation are shared by every exact live measurement.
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
                return Ok(Ok(result));
            }
        } else if collection.host_captures.is_none() && collection.collectors.finished() {
            collection.host_captures = Some(collection.collectors.join()?);
        }
        let status = if now >= collection.deadline {
            SessionStatus::TimedOut
        } else if collection.collection_end.is_some_and(|end| now >= end) {
            SessionStatus::Completed
        } else {
            if duration_only || collection.socket.is_none() {
                thread::sleep(Duration::from_millis(10));
            }
            continue;
        };
        collection.collectors.cancel();
        if collection.host_captures.is_none() {
            collection.host_captures = Some(collection.collectors.join()?);
        }
        return Ok(Err(status));
    }
}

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
        let mut details = BTreeMap::new();
        if let Some(major) = collection.agent_major {
            details.insert("cuda_major".to_owned(), serde_json::Value::from(major));
        }
        if let Some(path) = collection.agent_path.as_deref() {
            details.insert(
                "agent_path".to_owned(),
                serde_json::Value::from(path.display().to_string()),
            );
        }
        if let Some(path) = collection.cupti_path.as_deref() {
            details.insert(
                "cupti_path".to_owned(),
                serde_json::Value::from(path.display().to_string()),
            );
        }
        execution.push_warning(Warning {
            code: "CUPTI_AGENT_INJECTED".to_owned(),
            message: "xprobe injected the CUPTI agent and left the shared object mapped".to_owned(),
            details,
        });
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
    let activation = prepare_cupti_activation(&report, &requirements, request)?;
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
    )?;
    // Host-clock activity before the ARM reply may predate the capture.
    let capture_start_ns = monotonic_now()?;
    let socket = activation.socket;
    let baseline_timestamp = baseline
        .as_ref()
        .and_then(|capture| capture.events.last())
        .map(|event| event.timestamp_ns);
    let baseline_dropped = baseline
        .as_ref()
        .map_or(0, |capture| capture.dropped_records);
    let baseline_unknown = baseline
        .as_ref()
        .map_or(0, |capture| capture.unknown_records);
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
        baseline_dropped,
        baseline_unknown,
        baseline_observed,
        collectors,
        host_captures,
        latest_cuda: None,
        cuda_record_offset: 0,
        managed_agent: activation.managed,
        cupti_armed: baseline.is_some(),
        agent_injected: activation.injected,
        agent_major: activation.major,
        agent_path: activation.agent_path,
        cupti_path: activation.cupti_path,
        agent_major_warning: activation.agent_major_warning,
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

/// `CLOCK_MONOTONIC` now, the clock capture windows are recorded in.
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

pub(crate) fn arm_cupti_capture(
    activation: &CuptiActivation,
    config: Option<&cupti::CuptiArmConfig>,
    needs_nvtx: bool,
    request: &LiveMeasureRequest,
) -> Result<Option<cupti::CuptiCapture>, CommandFailure> {
    let (Some(path), Some(config)) = (activation.socket.as_deref(), config) else {
        assert!(activation.socket.is_none() && config.is_none());
        return Ok(None);
    };
    if config.mixes_graph_and_kernel() {
        let failure = CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "cuda:graph_* and cuda:kernel_* endpoints cannot share a capture: with graph tracing on, CUPTI reports no kernels of graph launches",
            true,
        )
        .with_hint("measure graph and kernel edges in separate runs");
        return cleanup_failed_arm(activation, request, failure);
    }
    let capture = match cupti::arm(path, request.timeout, &request.options.session_id, config) {
        Ok(capture) => capture,
        Err(cupti::CuptiSnapshotError::SessionBusy) => {
            // The Agent belongs to the other session; leave it alone.
            return Err(agent_busy_failure());
        }
        Err(error) => {
            let failure =
                CommandFailure::new(ErrorCode::CuptiNotAvailable, error.to_string(), true);
            return cleanup_failed_arm(activation, request, failure);
        }
    };
    if capture.stop_reason == cupti::CuptiStopReason::SubscriberConflict {
        let failure = CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            "another CUPTI client holds the target's CUPTI subscriber",
            true,
        )
        .with_hint(
            "Nsight Systems, Nsight Compute, and cuda-gdb hold it while attached; torch.profiler keeps it after its first run unless the target set TEARDOWN_CUPTI=1",
        );
        return cleanup_failed_arm(activation, request, failure);
    }
    if capture.stop_reason == cupti::CuptiStopReason::GraphTraceUnavailable {
        let failure = CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            "CUDA Graph tracing is unavailable in the target",
            true,
        )
        .with_hint(
            "start the target with CUDA_INJECTION64_PATH set to the xprobe CUPTI agent and XPROBE_CUPTI_GRAPH_TRACE=1; if it was, the target's stderr says why the Agent could not trace a graph",
        );
        return cleanup_failed_arm(activation, request, failure);
    }
    let nvtx_failure = match capture.stop_reason {
        cupti::CuptiStopReason::NvtxUnavailable => Some((
            "the CUPTI agent found no NVTX library it could attach in the target",
            "the target has not loaded NVTX yet, or its NVTX v3 copies sit in libraries without a symbol table; restart it with NVTX_INJECTION64_PATH set to the xprobe CUPTI agent",
        )),
        cupti::CuptiStopReason::NvtxAttachFailed => Some((
            "CUPTI refused to attach an NVTX library in the target",
            "the target's stderr names the library and the CUPTI error; restart it with NVTX_INJECTION64_PATH set to the xprobe CUPTI agent",
        )),
        cupti::CuptiStopReason::NvtxOtherTool => Some((
            "the target's NVTX_INJECTION64_PATH loads another NVTX tool, which owns its NVTX",
            "restart the target without that tool, or with NVTX_INJECTION64_PATH set to the xprobe CUPTI agent",
        )),
        _ => None,
    };
    if let Some((message, hint)) = nvtx_failure {
        let failure =
            CommandFailure::new(ErrorCode::CuptiNotAvailable, message, true).with_hint(hint);
        return cleanup_failed_arm(activation, request, failure);
    }
    if needs_nvtx && capture.nvtx_routing == cupti::NvtxRouting::Inactive {
        let failure = CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            "the CUPTI agent did not route the target's NVTX",
            true,
        );
        return cleanup_failed_arm(activation, request, failure);
    }
    if capture.state != cupti::CuptiCaptureState::Active {
        let failure = CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            format!(
                "CUPTI Agent did not enter active state after ARM: {:?}",
                capture.state
            ),
            true,
        );
        return cleanup_failed_arm(activation, request, failure);
    }
    Ok(Some(capture))
}

pub(crate) fn agent_busy_failure() -> CommandFailure {
    CommandFailure::new(
        ErrorCode::CuptiAgentBusy,
        "the CUPTI Agent in the target is serving another xprobe session",
        true,
    )
    .with_hint(
        "wait for the other measure to finish, or combine the edges into one measurement graph",
    )
}

pub(crate) fn cleanup_failed_arm(
    activation: &CuptiActivation,
    request: &LiveMeasureRequest,
    failure: CommandFailure,
) -> Result<Option<cupti::CuptiCapture>, CommandFailure> {
    if !activation.managed {
        return Err(failure);
    }
    let path = activation
        .socket
        .as_deref()
        .expect("managed activation has a socket");
    match cupti::close(path, request.timeout, &request.options.session_id, 0) {
        Ok(_) => Err(failure),
        Err(cleanup) => Err(CommandFailure::new(
            ErrorCode::CleanupFailed,
            format!(
                "failed to close CUPTI agent after ARM error: {cleanup}; original error: {}",
                failure.message
            ),
            true,
        )
        .with_detail("cleanup_phase", "close_after_arm_failure")
        .with_detail("original_error_code", failure.code.to_string())
        .with_hint("verify the target state before starting another measurement")),
    }
}

pub(crate) fn cupti_arm_config(
    endpoints: &[ValidatedEndpoint],
    requirements: &ValidationRequirements,
    max_events: usize,
    capture_mode: cupti::CuptiCaptureMode,
    stream_order: bool,
) -> Result<Option<cupti::CuptiArmConfig>, CommandFailure> {
    if !requirements.needs_cupti {
        return Ok(None);
    }
    let mut filters = endpoints
        .iter()
        .filter_map(|endpoint| endpoint.cuda.as_ref())
        .map(|selector| {
            cupti::event_filters(selector).map_err(|error| {
                CommandFailure::new(ErrorCode::InvalidEventSelector, error.to_string(), false)
            })
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    if stream_order {
        // Stream order needs every activity on the stream to find successors.
        // Unfiltered start and end filters for every family record both
        // boundaries of every kernel, copy, and memset and cover the
        // endpoints' own filters.
        // Graph filters stay, so a graph endpoint beside a stream-order edge
        // is refused below instead of silently capturing kernels instead.
        filters.retain(|filter| {
            !filter.record_kind.is_activity()
                || matches!(
                    filter.record_kind,
                    cupti::CuptiRecordKind::GpuGraphStart | cupti::CuptiRecordKind::GpuGraphEnd
                )
        });
        filters.extend(cupti::all_activity_filters());
    }
    if capture_mode != cupti::CuptiCaptureMode::Aggregate {
        let mut unique = Vec::with_capacity(filters.len());
        for filter in filters {
            if !unique.contains(&filter) {
                unique.push(filter);
            }
        }
        filters = unique;
    }
    if filters.len() > cupti::CUPTI_FILTER_COUNT {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!(
                "CUDA endpoints need {} Agent filters; at most {} fit in one capture",
                filters.len(),
                cupti::CUPTI_FILTER_COUNT
            ),
            true,
        ));
    }
    let record_capacity = u64::try_from(max_events).map_err(|error| {
        CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!("max-events exceeds the CUPTI Agent range: {error}"),
            true,
        )
    })?;
    Ok(Some(cupti::CuptiArmConfig {
        record_capacity,
        capture_mode,
        filters,
    }))
}

pub(crate) struct CuptiActivation {
    pub(crate) socket: Option<PathBuf>,
    pub(crate) managed: bool,
    pub(crate) injected: bool,
    pub(crate) major: Option<u32>,
    pub(crate) agent_path: Option<PathBuf>,
    pub(crate) cupti_path: Option<PathBuf>,
    pub(crate) agent_major_warning: Option<Warning>,
}

pub(crate) struct AgentSelection {
    pub(crate) path: PathBuf,
    pub(crate) major: Option<u32>,
    pub(crate) cupti_path: Option<PathBuf>,
    pub(crate) major_warning: Option<Warning>,
}

/// The Agent named by `--agent`, else by `XPROBE_CUPTI_AGENT_PATH`.
pub(crate) fn configured_agent(explicit: Option<&Path>) -> Option<PathBuf> {
    explicit
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("XPROBE_CUPTI_AGENT_PATH").map(PathBuf::from))
}

fn compat_failure(error: &cupti_compat::CuptiCompatibilityError) -> CommandFailure {
    let mut failure = CommandFailure::new(error.code(), error.to_string(), true);
    failure.details = error.details();
    failure.hints = error.hints();
    failure
}

/// The CUDA major to trace, with the warning to report when the Agent picked
/// it among two mapped majors.
fn selected_major(
    report: &ProcessReport,
    agent: Option<&Path>,
) -> Result<(Option<u32>, Option<Warning>), CommandFailure> {
    let target = cupti_compat::target_major_with_agent(report, agent)
        .map_err(|error| compat_failure(&error))?;
    let warning = target
        .settled_by
        .as_ref()
        .zip(target.major)
        .map(|(settled, major)| validate::settled_major_warning(major, settled));
    Ok((target.major, warning))
}

pub(crate) fn prepare_cupti_activation(
    report: &ProcessReport,
    requirements: &ValidationRequirements,
    request: &LiveMeasureRequest,
) -> Result<CuptiActivation, CommandFailure> {
    if !requirements.needs_cupti {
        if request.cupti_socket.is_some() {
            return Err(CommandFailure::new(
                ErrorCode::InvalidEventSelector,
                "--cupti-socket is only valid when a CUDA endpoint is selected",
                true,
            ));
        }
        return Ok(CuptiActivation {
            socket: None,
            managed: false,
            injected: false,
            major: None,
            agent_path: None,
            cupti_path: None,
            agent_major_warning: None,
        });
    }
    if let Some(socket) = request.cupti_socket.clone() {
        return Ok(CuptiActivation {
            socket: Some(socket),
            managed: false,
            injected: false,
            major: None,
            agent_path: None,
            cupti_path: None,
            agent_major_warning: None,
        });
    }

    let socket = std::env::temp_dir().join(format!(
        "xprobe-{}-{}.sock",
        request.pid,
        std::process::id()
    ));
    let selection = if report.cuda.xprobe_cupti_loaded {
        let (major, major_warning) = selected_major(report, None)?;
        AgentSelection {
            path: PathBuf::new(),
            major,
            cupti_path: None,
            major_warning,
        }
    } else {
        resolve_agent_path(report, request.agent_path.as_deref())?
    };
    eprintln!(
        "xprobe: warning: activating the CUPTI agent modifies target PID {}{}{}",
        request.pid,
        selection
            .major
            .map_or_else(String::new, |major| format!(" with CUDA {major} Agent")),
        selection
            .cupti_path
            .as_deref()
            .map_or_else(String::new, |path| format!(" using {}", path.display()))
    );
    let record_capacity = u64::try_from(request.options.max_events).map_err(|error| {
        CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!("max-events exceeds the CUPTI Agent range: {error}"),
            true,
        )
    })?;
    let activation = inject::activate(
        report,
        &selection.path,
        &socket,
        record_capacity,
        request.timeout,
    )
    .map_err(|error| CommandFailure::new(error.code(), error.to_string(), error.recoverable()))?;
    Ok(CuptiActivation {
        socket: Some(activation.socket_path),
        managed: true,
        injected: activation.injected,
        major: selection.major,
        agent_path: activation.injected.then_some(selection.path),
        cupti_path: selection.cupti_path,
        agent_major_warning: selection.major_warning,
    })
}

pub(crate) fn resolve_agent_path(
    report: &ProcessReport,
    configured: Option<&Path>,
) -> Result<AgentSelection, CommandFailure> {
    if let Some(path) = configured_agent(configured) {
        let (major, major_warning) = selected_major(report, Some(&path))?;
        return Ok(AgentSelection {
            path,
            major,
            cupti_path: None,
            major_warning,
        });
    }
    let cupti = cupti_compat::resolve_library(report).map_err(|error| compat_failure(&error))?;
    let executable = std::env::current_exe().map_err(|error| {
        CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            format!("failed to locate xprobe executable: {error}"),
            true,
        )
    })?;
    let parent = executable
        .parent()
        .expect("executable has a parent directory");
    let candidates = [
        parent.join(format!(
            "../lib/xprobe/cuda{}/libxprobe-cupti.so",
            cupti.major
        )),
        // Where the PyPI wheel installs it.
        parent.join(format!(
            "../libexec/xprobe/cuda{}/libxprobe-cupti.so",
            cupti.major
        )),
        parent.join(format!("cuda{}/libxprobe-cupti.so", cupti.major)),
        PathBuf::from(format!(
            "build/cupti/cuda{}/libxprobe-cupti.so",
            cupti.major
        )),
    ];
    let path = candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| {
            CommandFailure::new(
                ErrorCode::CuptiNotAvailable,
                format!(
                    "CUDA {} CUPTI agent was not found; pass --agent or set XPROBE_CUPTI_AGENT_PATH",
                    cupti.major
                ),
                true,
            )
        })?;
    Ok(AgentSelection {
        path,
        major: Some(cupti.major),
        cupti_path: Some(cupti.path),
        major_warning: None,
    })
}

/// Reads without progress before a stopped ring's unread tail is lost.
const RING_DRAIN_RETRIES: u32 = 8;
const RING_DRAIN_PAUSE: Duration = Duration::from_millis(2);

pub(crate) fn stop_cupti_agent(
    collection: &mut LiveCollection,
    request: &LiveMeasureRequest,
) -> Result<(), CommandFailure> {
    if !collection.cupti_armed {
        return Ok(());
    }
    let socket = collection
        .socket
        .clone()
        .expect("armed CUPTI agent has a socket");
    let session = request.options.session_id.as_str();
    let failure = |error: cupti::CuptiSnapshotError| {
        CommandFailure::new(ErrorCode::CleanupFailed, error.to_string(), true)
            .with_detail("cleanup_phase", "stop_cupti")
            .with_hint("verify the target state before starting another measurement")
    };
    // A ring reply ends at its first gap, so stop without closing, read the
    // rest, and close only after every record was read.
    let capture = if collection.managed_agent && !request.ring {
        cupti::close(
            &socket,
            request.timeout,
            session,
            collection.cuda_record_offset,
        )
    } else {
        cupti::stop(
            &socket,
            request.timeout,
            session,
            collection.cuda_record_offset,
        )
    }
    .map_err(failure)?;
    append_cuda_capture(collection, capture)?;
    if request.ring {
        // A writer still finishing its record holds the reader back briefly;
        // a record still unread after the retries is counted as lost.
        let mut stalled = 0;
        loop {
            let taken = collection
                .latest_cuda
                .as_ref()
                .map_or(0, |cuda| cuda.observed_records);
            let before = collection.cuda_record_offset;
            if before >= taken {
                break;
            }
            if stalled == RING_DRAIN_RETRIES {
                collection.ring_overwritten += taken - before;
                collection.cuda_record_offset = taken;
                break;
            }
            let rest =
                cupti::snapshot(&socket, request.timeout, session, before).map_err(failure)?;
            append_cuda_capture(collection, rest)?;
            if collection.cuda_record_offset == before {
                stalled += 1;
                thread::sleep(RING_DRAIN_PAUSE);
            } else {
                stalled = 0;
            }
        }
        if collection.managed_agent {
            let closed = cupti::close(
                &socket,
                request.timeout,
                session,
                collection.cuda_record_offset,
            )
            .map_err(failure)?;
            append_cuda_capture(collection, closed)?;
        }
    }
    // An Agent that could not disable its callbacks keeps serving; leave the
    // flag set so cleanup retries CLOSE.
    if collection
        .latest_cuda
        .as_ref()
        .is_some_and(|cuda| cuda.stop_reason == cupti::CuptiStopReason::CleanupError)
    {
        return Err(CommandFailure::new(
            ErrorCode::CleanupFailed,
            "the CUPTI Agent could not disable its callbacks or activity kinds",
            true,
        )
        .with_detail("cleanup_phase", "stop_cupti")
        .with_hint("verify the target state before starting another measurement"));
    }
    // Only a completed stop clears the flag; otherwise cleanup retries it.
    collection.cupti_armed = false;
    collection.managed_agent = false;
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

pub(crate) fn start_host_collectors(
    report: &ProcessReport,
    endpoints: &[ValidatedEndpoint],
    request: &LiveMeasureRequest,
) -> Result<HostCollectors, CommandFailure> {
    inspect::verify_target(&report.target).map_err(|error| {
        CommandFailure::new(error.code(), error.to_string(), error.recoverable())
    })?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut probes = Vec::new();
    let mut linux_probes = Vec::new();
    for endpoint in endpoints {
        if let Some(probe) = endpoint.host.as_ref()
            && !probes
                .iter()
                .any(|existing: &ResolvedProbe| existing.selector == probe.selector)
        {
            probes.push(probe.clone());
        }
        if let Some(probe) = endpoint.linux.as_ref()
            && !linux_probes
                .iter()
                .any(|existing: &ResolvedLinuxSelector| existing == probe)
        {
            linux_probes.push(probe.clone());
        }
    }
    let host_timeout = request
        .options
        .duration
        .map_or(request.timeout, |duration| duration.min(request.timeout));
    let host_samples = request
        .options
        .samples
        .unwrap_or(request.options.max_events);
    let mut receivers = Vec::with_capacity(probes.len() + usize::from(!linux_probes.is_empty()));
    let mut handles = probes
        .into_iter()
        .enumerate()
        .map(|(index, probe)| {
            let (ready, receiver) = mpsc::sync_channel(1);
            receivers.push(receiver);
            let offset = if probe.symbol.is_some() {
                0
            } else {
                probe.file_offset
            };
            let capture_request = UprobeRequest {
                target: report.target.clone(),
                binary: PathBuf::from(&probe.binary_path),
                symbol: probe.symbol,
                symbol_demangled: probe.symbol_demangled,
                offset,
                probe_kind: probe.probe_kind,
                probe_id: u32::try_from(index + 1).expect("bounded endpoints fit u32"),
                samples: host_samples,
                timeout: host_timeout,
                cancelled: Arc::clone(&cancelled),
                ready: Some(ready),
            };
            thread::spawn(move || {
                uprobe::capture(&capture_request).map_err(|error| {
                    CommandFailure::new(error.code(), error.to_string(), error.recoverable())
                })
            })
        })
        .collect::<Vec<_>>();
    if !linux_probes.is_empty() {
        let (ready, receiver) = mpsc::sync_channel(1);
        receivers.push(receiver);
        let endpoint_count = linux_probes.len();
        let event_limit = linux_capture_event_limit(&request.options, endpoint_count);
        let capture_request = LinuxCaptureRequest {
            target: report.target.clone(),
            probes: linux_probes,
            event_limit,
            capacity_limit: request.options.samples.is_none(),
            timeout: host_timeout,
            cancelled: Arc::clone(&cancelled),
            ready: Some(ready),
        };
        handles.push(thread::spawn(move || {
            linux::capture(&capture_request).map_err(|error| {
                CommandFailure::new(error.code(), error.to_string(), error.recoverable())
            })
        }));
    }
    let mut collectors = HostCollectors { cancelled, handles };
    wait_for_host_collectors(&mut collectors, receivers, request.timeout)?;
    if let Err(error) = inspect::verify_target(&report.target) {
        collectors.cancel();
        collectors.join()?;
        return Err(CommandFailure::new(
            error.code(),
            error.to_string(),
            error.recoverable(),
        ));
    }
    Ok(collectors)
}

pub(crate) fn linux_capture_event_limit(options: &MeasureOptions, endpoint_count: usize) -> usize {
    options
        .samples
        .and_then(|samples| {
            samples
                .checked_mul(endpoint_count)
                .and_then(|events| events.checked_add(endpoint_count))
        })
        .unwrap_or(options.max_events)
        .min(options.max_events)
}

pub(crate) fn wait_for_host_collectors(
    collectors: &mut HostCollectors,
    receivers: Vec<mpsc::Receiver<()>>,
    timeout: Duration,
) -> Result<(), CommandFailure> {
    for receiver in receivers {
        match receiver.recv_timeout(timeout) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                collectors.cancel();
                return match collectors.join() {
                    Err(error) => Err(error),
                    Ok(_) => Err(CommandFailure::new(
                        ErrorCode::Internal,
                        "host collector exited before reporting readiness",
                        false,
                    )),
                };
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                collectors.cancel();
                collectors.join()?;
                return Err(CommandFailure::new(
                    ErrorCode::SessionLimitExceeded,
                    "timed out waiting for host collector readiness",
                    true,
                ));
            }
        }
    }
    Ok(())
}

/// Shortest I/O timeout given to a snapshot that starts before the deadline.
const SNAPSHOT_IO_FLOOR: Duration = Duration::from_secs(2);

pub(crate) fn refresh_live_sources(
    collection: &mut LiveCollection,
    request: &LiveMeasureRequest,
) -> Result<(), CommandFailure> {
    if collection.host_captures.is_none() && collection.collectors.finished() {
        collection.host_captures = Some(collection.collectors.join()?);
    }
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
fn merge_incremental_capture(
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

/// CUPTI before 13.0.1 turns kernel tracing off at STOP only while no CUDA
/// Graph launch is inside the driver; this capture could not, so the target
/// keeps tracing kernels until the next capture turns it off.
/// What the last CUPTI capture reports about itself: kernel tracing left on,
/// and NVTX ranges it could not name.
pub(crate) fn capture_warnings(collection: &LiveCollection) -> Vec<Warning> {
    let capture = collection.latest_cuda.as_ref();
    collection
        .agent_major_warning
        .clone()
        .into_iter()
        .chain(kernel_activity_warning(collection))
        .chain(
            capture
                .filter(|capture| capture.nvtx_routing == cupti::NvtxRouting::AttachedAfterStart)
                .map(|_| Warning {
                    code: "NVTX_ATTACHED_AFTER_START".to_owned(),
                    message: "the Agent attached to the target's NVTX libraries at ARM because the target did not start with NVTX_INJECTION64_PATH: ranges opened before then are not paired, registered strings and domains created before then have no name (their ranges report the default domain), and NVTX v3 copies in libraries without a symbol table are not attached".to_owned(),
                    details: BTreeMap::new(),
                }),
        )
        .chain(capture.and_then(|capture| {
            count_warning(
                "CUPTI_RECORDS_BEFORE_ARM",
                "records_before_arm",
                capture.clock.records_before_arm,
                "CUPTI activity records ended before ARM by CUPTI's clock and were left out",
            )
        }))
        .chain(capture.and_then(|capture| {
            count_warning(
                "NVTX_RANGES_UNNAMED",
                "unnamed_ranges",
                capture.nvtx_unnamed_ranges,
                "NVTX ranges had no name the Agent could read: a registered string registered before the Agent saw it (online attach, or before NVTX_INJECTION64_PATH took effect), a string registered after the Agent's string table filled, or a wide-character name; name selectors cannot match them",
            )
        }))
        .chain(capture.and_then(|capture| {
            count_warning(
                "NVTX_DOMAIN_UNKNOWN",
                "unknown_domain_ranges",
                capture.nvtx_unknown_domain_ranges,
                "NVTX ranges were not recorded because the Agent did not record their domain: more than 255 domain names, a name longer than 127 bytes, more than 4096 domain handles (a target that calls nvtxDomainCreateA for every range), or a registration dropped while another thread held the Agent's lock",
            )
        }))
        .collect()
}

fn count_warning(code: &str, key: &str, count: u64, message: &str) -> Option<Warning> {
    (count != 0).then(|| {
        let mut details = BTreeMap::new();
        details.insert(key.to_owned(), serde_json::Value::from(count));
        Warning {
            code: code.to_owned(),
            message: format!("{count} {message}"),
            details,
        }
    })
}

fn kernel_activity_warning(collection: &LiveCollection) -> Option<Warning> {
    collection
        .latest_cuda
        .as_ref()
        .is_some_and(|capture| {
            capture.kernel_activity_after_stop == cupti::KernelActivityAfterStop::LeftOn
        })
        .then(|| Warning {
            code: "CUPTI_KERNEL_ACTIVITY_LEFT_ON".to_owned(),
            message: "CUPTI before 13.0.1 could not turn kernel tracing off safely after this capture; the target keeps tracing kernels, at about 0.3-0.9 us per kernel launch or CUDA Graph node, until the next capture turns it off. The target's stderr names the reason".to_owned(),
            details: BTreeMap::new(),
        })
}

pub(crate) fn injection_warning(collection: &LiveCollection) -> Warning {
    let mut details = BTreeMap::new();
    if let Some(major) = collection.agent_major {
        details.insert("cuda_major".to_owned(), serde_json::Value::from(major));
    }
    if let Some(path) = collection.agent_path.as_deref() {
        details.insert(
            "agent_path".to_owned(),
            serde_json::Value::from(path.display().to_string()),
        );
    }
    if let Some(path) = collection.cupti_path.as_deref() {
        details.insert(
            "cupti_path".to_owned(),
            serde_json::Value::from(path.display().to_string()),
        );
    }
    Warning {
        code: "CUPTI_AGENT_INJECTED".to_owned(),
        message: "xprobe injected the CUPTI agent and left the shared object mapped".to_owned(),
        details,
    }
}

pub(crate) fn evaluate_live_result<E: LiveEvaluator>(
    collection: &LiveCollection,
    evaluator: &E,
    now: Instant,
) -> Result<Option<(E::Outcome, SessionStatus)>, CommandFailure> {
    let Some(host) = collection.host_captures.as_ref() else {
        return Ok(None);
    };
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

/// `KERNEL_SELECTOR_MAY_NOT_MATCH` warnings for a set of selectors, once each.
pub(crate) fn kernel_selector_warning_set<'a>(
    selectors: impl IntoIterator<Item = &'a str>,
) -> Vec<Warning> {
    let mut warnings: Vec<Warning> = Vec::new();
    for selector in selectors {
        for found in xprobe_core::validate::kernel_selector_warnings(selector) {
            if !warnings
                .iter()
                .any(|existing| existing.message == found.message)
            {
                warnings.push(found);
            }
        }
    }
    warnings
}

/// When a kernel `name~` selector matched nothing, point at names that exist:
/// hints for the kernels the events hold, or, live, the inventory that lists
/// them. Hints use the failing selector's own boundary.
pub(crate) fn kernel_selector_clues(
    mut error: CommandFailure,
    events: &[Event],
    pid: Option<u32>,
) -> CommandFailure {
    let selector = |key: &str| {
        error
            .details
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let selectors = [selector("start_selector"), selector("end_selector")];
    let Some(boundary) = selectors.iter().flatten().find_map(|selector| {
        ["cuda:kernel_start:name~", "cuda:kernel_end:name~"]
            .into_iter()
            .find(|prefix| selector.starts_with(prefix))
    }) else {
        return error;
    };
    // Errors carry no warnings: say here why the selector may have missed.
    for warning in kernel_selector_warning_set(selectors.iter().flatten().map(String::as_str)) {
        error = error.with_hint(warning.message);
    }
    let mut counts = BTreeMap::<(&str, bool), u64>::new();
    for event in events {
        if !matches!(
            event.event_type,
            xprobe_protocol::EventType::GpuKernelStart | xprobe_protocol::EventType::GpuKernelEnd
        ) {
            continue;
        }
        if let Some(name) = event
            .cuda
            .as_ref()
            .and_then(|cuda| cuda.kernel_name.as_deref())
        {
            let complete = event
                .attributes
                .get(xprobe_protocol::NAME_COMPLETE_ATTRIBUTE)
                .and_then(serde_json::Value::as_bool)
                != Some(false);
            *counts.entry((name, complete)).or_default() += 1;
        }
    }
    if counts.is_empty() {
        return match pid {
            Some(pid) => error.with_hint(format!(
                "no kernel with a matching name ran; `xprobe measure --pid {pid} --from cuda:kernel_start --to cuda:kernel_end --match exact --aggregate --duration-ms 1000` lists the kernels with start_selector_hint"
            )),
            None => error.with_hint("the input holds no kernel with a matching name"),
        };
    }
    let mut seen = counts.into_iter().collect::<Vec<_>>();
    seen.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    let hints = seen
        .iter()
        .take(5)
        .map(|((name, complete), _)| {
            serde_json::Value::from(format!(
                "{boundary}^{}{}",
                xprobe_core::gpu_aggregate::escape_selector_regex(name),
                if *complete { "$" } else { "" }
            ))
        })
        .collect::<Vec<_>>();
    error = error.with_detail("kernel_selector_hints", serde_json::Value::Array(hints));
    error.with_hint("kernel_selector_hints lists selectors for the kernels the events hold")
}

/// Name what the Agent left out when nothing matched. CUPTI's clock placing
/// every record of the capture before ARM is a clock failure, not an empty
/// capture.
fn explain_unmatched(mut error: CommandFailure, collection: &LiveCollection) -> CommandFailure {
    let Some(capture) = collection.latest_cuda.as_ref() else {
        return error;
    };
    let clock = capture.clock;
    if error.code == ErrorCode::ClockAlignmentFailed {
        if clock.records_before_arm != 0 {
            error = error.with_detail("records_before_arm", clock.records_before_arm);
        }
        return error;
    }
    if error.code != ErrorCode::NoMatchedSamples {
        return error;
    }
    error = kernel_selector_clues(error, &capture.events, Some(collection.report.target.pid));
    for (key, value) in [
        ("records_before_arm", clock.records_before_arm),
        ("records_after_stop", clock.records_after_stop),
        ("nvtx_unnamed_ranges", capture.nvtx_unnamed_ranges),
        (
            "nvtx_unknown_domain_ranges",
            capture.nvtx_unknown_domain_ranges,
        ),
    ] {
        if value != 0 {
            error = error.with_detail(key, value);
        }
    }
    let cuda_events = error
        .details
        .get("cuda_events")
        .and_then(serde_json::Value::as_u64);
    if clock.records_before_arm != 0 && cuda_events == Some(0) {
        error.code = ErrorCode::ClockAlignmentFailed;
        error.message = format!(
            "all {} CUPTI activity records fell before ARM by CUPTI's clock, and none inside the capture",
            clock.records_before_arm
        );
        error = error.with_hint("retry, or capture a longer --duration-ms");
    } else if clock.records_before_arm != 0 || clock.records_after_stop != 0 {
        error = error.with_hint(
            "the Agent left out activity outside the capture window by CUPTI's clock (records_before_arm, records_after_stop)",
        );
    }
    error
}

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

#[cfg(test)]
mod tests {
    use xprobe_core::{graph, inspect, validate};

    use super::{cupti, cupti_arm_config};

    #[test]
    fn kernel_selector_clues_follow_the_failing_boundary() {
        let event: xprobe_protocol::Event = serde_json::from_str(
            r#"{"schema_version":"2.0","session_id":"s1","event_id":"e1","sequence":1,"source":"cupti_activity","event_type":"gpu_kernel_end","pid":4242,"tid":0,"timestamp_raw":1000,"timestamp_ns":1000,"clock_domain":"cupti_normalized_to_host_monotonic","cuda":{"device_id":0,"context_id":1,"stream_id":7,"correlation_id":99,"kernel_name":"_ZN6xprobe4gemmEPf","grid":{"x":64,"y":1,"z":1},"block":{"x":128,"y":1,"z":1}},"host":null,"nvtx":null,"attributes":{}}"#,
        )
        .unwrap();
        let failure = || {
            super::CommandFailure::new(
                xprobe_protocol::ErrorCode::NoMatchedSamples,
                "no event pairs matched the selectors",
                true,
            )
            .with_detail("start_selector", "cuda:launch_api:exit")
            .with_detail("end_selector", "cuda:kernel_end:name~xprobe::gemm")
        };
        // Only a kernel end was seen, and only the end selector names a kernel.
        let clued = super::kernel_selector_clues(failure(), std::slice::from_ref(&event), None);
        assert_eq!(
            clued.details["kernel_selector_hints"],
            serde_json::json!(["cuda:kernel_end:name~^_ZN6xprobe4gemmEPf$"])
        );
        assert!(
            clued
                .hints
                .iter()
                .any(|hint| hint.contains("mangled symbols"))
        );
        // Nothing seen offline: no inventory command without a PID.
        let empty = super::kernel_selector_clues(failure(), &[], None);
        assert!(!empty.details.contains_key("kernel_selector_hints"));
        assert!(
            empty
                .hints
                .iter()
                .all(|hint| !hint.contains("--aggregate --duration-ms"))
        );
        let live = super::kernel_selector_clues(failure(), &[], Some(42));
        assert!(live.hints.iter().any(|hint| hint.contains("--pid 42")));
    }

    fn capture_snapshot(unnamed: u64, attached: bool, peer: bool) -> cupti::CuptiCapture {
        cupti::CuptiCapture {
            nvtx_routing: if attached {
                cupti::NvtxRouting::AttachedAfterStart
            } else {
                cupti::NvtxRouting::Startup
            },
            kernel_activity_after_stop: cupti::KernelActivityAfterStop::Off,
            nvtx_unnamed_ranges: unnamed,
            nvtx_unknown_domain_ranges: unnamed / 2,
            clock: cupti::CuptiClockReport::default(),
            peer_memcpy_captured: peer,
            ring: false,
            record_offset: 0,
            state: cupti::CuptiCaptureState::Active,
            stop_reason: cupti::CuptiStopReason::None,
            record_capacity: 16,
            observed_records: 0,
            agent_dropped_records: 0,
            cupti_dropped_records: 0,
            dropped_records: 0,
            unknown_records: 0,
            devices: Vec::new(),
            events: Vec::new(),
            aggregate_groups: Vec::new(),
        }
    }

    #[test]
    fn incremental_snapshots_carry_the_latest_nvtx_counters() {
        let mut accumulated = capture_snapshot(1, false, true);
        let mut later = capture_snapshot(9, true, false);
        later.kernel_activity_after_stop = cupti::KernelActivityAfterStop::LeftOn;
        super::merge_incremental_capture(&mut accumulated, later).unwrap();

        assert_eq!(accumulated.nvtx_unnamed_ranges, 9);
        assert_eq!(accumulated.nvtx_unknown_domain_ranges, 4);
        assert_eq!(
            accumulated.nvtx_routing,
            cupti::NvtxRouting::AttachedAfterStart
        );
        assert_eq!(
            accumulated.kernel_activity_after_stop,
            cupti::KernelActivityAfterStop::LeftOn
        );
        assert!(accumulated.peer_memcpy_captured);

        let error =
            super::merge_incremental_capture(&mut accumulated, capture_snapshot(2, true, false))
                .unwrap_err();
        assert!(
            error.message.contains("moved backwards"),
            "{}",
            error.message
        );
    }

    /// Graph validation predicts the filter count ARM lowers to.
    #[test]
    fn validation_filter_slots_match_the_armed_filters() {
        let report = inspect::run(std::process::id()).expect("inspect self");
        for (from, to, policy, expected) in [
            (
                "cuda:kernel_start:name~^a",
                "cuda:kernel_end:name~^a",
                "exact",
                2,
            ),
            ("cuda:launch_api:exit", "cuda:kernel_start", "exact", 3),
            (
                "cuda:kernel_end:name~^a",
                "cuda:kernel_start:name~^b",
                "stream-order",
                xprobe_core::graph::STREAM_ORDER_FILTERS,
            ),
            (
                "cuda:memcpy_end:kind=HtoD",
                "cuda:kernel_start",
                "stream-order",
                xprobe_core::graph::STREAM_ORDER_FILTERS,
            ),
        ] {
            let validation = validate::run(&report, from, to, policy, None).expect("validate");
            assert!(validation.valid, "{from} -> {to}: {:?}", validation.issues);
            let endpoints = [validation.start, validation.end];
            let stream_order = policy == "stream-order";
            let armed = cupti_arm_config(
                &endpoints,
                &validation.requirements,
                100,
                cupti::CuptiCaptureMode::Exact,
                stream_order,
            )
            .expect("arm config")
            .expect("CUDA endpoints need CUPTI");
            let predicted =
                graph::cuda_filter_slots(&endpoints.iter().collect::<Vec<_>>(), stream_order);
            assert_eq!(armed.filters.len(), expected, "{from} -> {to}");
            assert_eq!(predicted, expected, "{from} -> {to}");
            if stream_order {
                assert!(
                    cupti::all_activity_filters()
                        .iter()
                        .all(|filter| armed.filters.contains(filter))
                );
            }
        }
    }
}
