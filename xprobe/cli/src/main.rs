use std::{
    fs::{self, DirBuilder},
    io::{self, IsTerminal},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::atomic::AtomicU64,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

static EXPORT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

use clap::{CommandFactory, FromArgMatches};
use xprobe_collector::completed;
use xprobe_core::{cpu_sampling, discover, doctor, inspect, syscall_aggregate, validate};
use xprobe_correlator::{MeasureOptions, finalize, measure};
use xprobe_exporter::{events_to_chrome_trace, events_to_jsonl};
use xprobe_protocol::{
    AggregateInventoryResult, ClockDomain, CpuSamplingValidationResult, ErrorCode, Event,
    EvidenceArtifact, EvidenceMode, ExportFormat, MatchPolicy, MeasurementMode, MeasurementResult,
    MeasurementSpec, SyscallAggregateValidationResult, TriggerCondition, TriggerKind,
};

use crate::coverage::CaptureRecord;

mod args;
mod coverage;
mod defaults;
mod dev;
mod failure;
mod graph;
mod inventory;
mod live;
mod python;
mod render;
mod triage;
mod trigger;

use args::{
    Cli, Command, CommonOutputArgs, DiscoverArgs, DoctorArgs, ExportFormatArg, MeasureArgs,
    ValidateArgs,
};
use dev::{run_capture, run_export, run_inspect, run_resolve, run_trace, write_export_file};
use failure::{CommandFailure, emit_command_failure, emit_error, measurement_failure};
use inventory::{
    run_cpu_sampling_file_spec, run_direct_cpu_sampling, run_direct_syscall_aggregate,
    run_syscall_aggregate_file_spec,
};
use live::{
    LiveMeasureRequest, apply_collection_summary, collect_live_aggregate, collect_live_measurement,
    kernel_selector_clues, kernel_selector_warning_set, match_policy_name,
    reject_incomplete_capture,
};
use render::{
    print_check, print_discovery_result, print_human_report, print_measurement_result,
    print_validation_result,
};

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    if let Err(message) = cli.resolve_output(io::stdout().is_terminal()) {
        Cli::command()
            .error(clap::error::ErrorKind::ArgumentConflict, message)
            .exit();
    }
    match cli.command {
        Command::Doctor(args) => run_doctor(args),
        Command::Discover(args) => run_discover(args),
        Command::Inspect(args) => run_inspect(args),
        Command::Resolve(args) => run_resolve(args),
        Command::Validate(args) => run_validate(args),
        Command::Measure(args) => {
            if let Some(line) = matches
                .subcommand_matches("measure")
                .and_then(defaults::line)
            {
                eprintln!("{line}");
            }
            run_measure(*args)
        }
        Command::Trace(args) => run_trace(args),
        Command::Export(args) => run_export(args),
        Command::Capture(args) | Command::Dev(args) => run_capture(args),
    }
}

#[allow(clippy::too_many_lines)]
fn run_measure(args: MeasureArgs) -> ExitCode {
    let MeasureArgs {
        spec,
        input,
        pid,
        cupti_socket,
        agent,
        events_out,
        triage,
        evidence,
        format,
        timeout_ms,
        from,
        to,
        match_policy,
        cpu_sample,
        syscall_aggregate,
        python_sample,
        python_hz,
        python_threads_hz,
        frequency_hz,
        stack_depth,
        max_threads,
        max_inflight,
        samples,
        duration_ms,
        max_events,
        aggregate,
        max_groups,
        name,
        trigger,
        trigger_window,
        output:
            CommonOutputArgs {
                json,
                no_color: _,
                non_interactive: _,
            },
    } = args;
    let output = EvidenceOutput {
        events_out: events_out.as_deref(),
        format,
        mode: evidence.mode(),
    };
    if triage {
        let (Some(pid), Some(duration_ms)) = (pid, duration_ms) else {
            unreachable!("clap requires --pid and --duration-ms with --triage");
        };
        return triage::run_triage(
            &triage::TriageRequest {
                pid,
                duration_ms,
                timeout_ms,
                cupti_socket,
                agent_path: agent,
            },
            json,
        );
    }
    if let Some(spec) = spec {
        return run_measure_spec(&spec, cupti_socket, agent, output, json);
    }
    if cpu_sample {
        let Some(pid) = pid else {
            return emit_error(
                ErrorCode::InvalidEventSelector,
                "--cpu-sample requires --pid".to_owned(),
                true,
                json,
            );
        };
        let Some(duration_ms) = duration_ms else {
            return emit_error(
                ErrorCode::SessionLimitExceeded,
                "--cpu-sample requires --duration-ms".to_owned(),
                true,
                json,
            );
        };
        return run_direct_cpu_sampling(
            pid,
            name,
            frequency_hz.expect("clap supplies CPU sampling frequency"),
            duration_ms,
            timeout_ms,
            u64::try_from(max_groups.expect("clap supplies CPU group capacity"))
                .unwrap_or(u64::MAX),
            stack_depth.expect("clap supplies CPU stack depth"),
            max_threads.expect("clap supplies CPU thread capacity"),
            events_out.as_deref(),
            json,
        );
    }
    if python_sample {
        let (Some(pid), Some(duration_ms)) = (pid, duration_ms) else {
            unreachable!("clap requires --pid and --duration-ms with --python-sample");
        };
        return python::run_python_sample(
            &python::PythonSampleRequest {
                pid,
                runtime: None,
                name,
                duration_ms,
                gil_hz: python_hz,
                threads_hz: python_threads_hz,
                events_out: events_out.as_deref(),
            },
            json,
        );
    }
    if syscall_aggregate {
        let Some(pid) = pid else {
            return emit_error(
                ErrorCode::InvalidEventSelector,
                "--syscall-aggregate requires --pid".to_owned(),
                true,
                json,
            );
        };
        let Some(duration_ms) = duration_ms else {
            return emit_error(
                ErrorCode::SessionLimitExceeded,
                "--syscall-aggregate requires --duration-ms".to_owned(),
                true,
                json,
            );
        };
        return run_direct_syscall_aggregate(
            pid,
            name,
            duration_ms,
            timeout_ms,
            u64::try_from(max_groups.expect("clap supplies syscall group capacity"))
                .unwrap_or(u64::MAX),
            max_inflight.expect("clap supplies syscall inflight capacity"),
            json,
        );
    }
    if let Some(condition) = match trigger_condition(
        &trigger,
        &trigger_window,
        from.as_deref(),
        to.as_deref(),
        match_policy.as_deref(),
    ) {
        Ok(condition) => condition,
        Err(error) => return emit_command_failure(error, json),
    } {
        let pid = pid.expect("clap requires --pid with a trigger");
        let request = trigger::trigger_request(
            pid,
            cupti_socket,
            agent,
            timeout_ms,
            max_events,
            format!("xp_trigger_{}", std::process::id()),
            condition,
            events_out.as_deref(),
        );
        return trigger::run_trigger(&request, json);
    }
    if max_groups.is_some() && !aggregate {
        return emit_error(
            ErrorCode::InvalidEventSelector,
            "--max-groups requires --aggregate, --cpu-sample, or --syscall-aggregate".to_owned(),
            true,
            json,
        );
    }
    let (from, to, match_policy) = match parse_measure_selection(from, to, match_policy) {
        Ok(selection) => selection,
        Err(error) => {
            return emit_command_failure(error, json);
        }
    };
    let session_id = format!("xp_measure_{}", std::process::id());
    let options = MeasureOptions {
        session_id: session_id.clone(),
        name,
        start_selector: from.clone(),
        end_selector: to.clone(),
        match_policy,
        samples,
        duration: duration_ms.map(Duration::from_millis),
        max_events,
        dropped_events: 0,
    };

    if let Err(error) = validate_measure_source(pid, &input) {
        return emit_command_failure(error, json);
    }
    if aggregate {
        let request = match direct_aggregate_request(
            pid,
            cupti_socket,
            agent,
            timeout_ms,
            duration_ms,
            max_groups,
            options,
        ) {
            Ok(request) => request,
            Err(error) => return emit_command_failure(error, json),
        };
        return match collect_live_aggregate(&request) {
            Ok(result) => emit_aggregate_inventory(&result, json),
            Err(error) => emit_command_failure(error, json),
        };
    }
    if let Some(pid) = pid {
        let request = LiveMeasureRequest {
            pid,
            expected_target: None,
            cupti_socket,
            agent_path: agent,
            timeout: Duration::from_millis(timeout_ms),
            match_policy_text: match_policy_name(match_policy),
            mode: MeasurementMode::Exact,
            ring: false,
            options,
        };
        return match collect_live_measurement(&request) {
            Ok(execution) => finish_measurement(&execution, output, true, json),
            Err(error) => finish_measurement_failure(error, output, true, json),
        };
    }
    run_completed_measurement(
        &input,
        &options,
        cupti_socket.is_some(),
        agent.is_some(),
        output,
        json,
    )
}

/// The trigger requested by `--trigger-*`, if any.
fn trigger_condition(
    args: &args::TriggerArgs,
    window: &args::TriggerWindowArgs,
    from: Option<&str>,
    to: Option<&str>,
    policy: Option<&str>,
) -> Result<Option<TriggerCondition>, CommandFailure> {
    let (kind, threshold, flag) = match (
        args.trigger_gap_ms,
        args.trigger_idle_ms,
        args.trigger_duration_ms,
        args.trigger_latency_ms,
    ) {
        (Some(ms), None, None, None) => (TriggerKind::Gap, ms, "trigger-gap-ms"),
        (None, Some(ms), None, None) => (TriggerKind::Idle, ms, "trigger-idle-ms"),
        (None, None, Some(ms), None) => (TriggerKind::Duration, ms, "trigger-duration-ms"),
        (None, None, None, Some(ms)) => (TriggerKind::Latency, ms, "trigger-latency-ms"),
        _ => return Ok(None),
    };
    let latency = kind == TriggerKind::Latency;
    if !latency && (from.is_some() || to.is_some() || policy.is_some()) {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            format!("--{flag} watches all GPU activity and takes no --from, --to, or --match"),
            true,
        ));
    }
    let match_policy = policy.map(parse_match_policy_text).transpose()?;
    Ok(Some(TriggerCondition {
        kind,
        threshold_ns: trigger::milliseconds_ns(flag, threshold, false)?,
        start_selector: from.filter(|_| latency).map(str::to_owned),
        end_selector: to.filter(|_| latency).map(str::to_owned),
        match_policy: match_policy.filter(|_| latency),
        pre_ns: trigger::milliseconds_ns("pre-ms", window.pre_ms, true)?,
        post_ns: trigger::milliseconds_ns("post-ms", window.post_ms, true)?,
        windows: if window.windows == 0 {
            return Err(CommandFailure::new(
                ErrorCode::SessionLimitExceeded,
                "--windows must be positive",
                true,
            ));
        } else {
            window.windows
        },
    }))
}

fn validate_measure_source(pid: Option<u32>, input: &[PathBuf]) -> Result<(), CommandFailure> {
    if pid.is_some() && !input.is_empty() {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "--pid and --input select different collection modes",
            true,
        ));
    }
    Ok(())
}

fn direct_aggregate_request(
    pid: Option<u32>,
    cupti_socket: Option<PathBuf>,
    agent_path: Option<PathBuf>,
    timeout_ms: u64,
    duration_ms: Option<u64>,
    max_groups: Option<usize>,
    options: MeasureOptions,
) -> Result<LiveMeasureRequest, CommandFailure> {
    let pid = pid.ok_or_else(|| {
        CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "--aggregate requires --pid",
            true,
        )
    })?;
    let duration_ms = duration_ms.ok_or_else(|| {
        CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            "--aggregate requires --duration-ms",
            true,
        )
    })?;
    Ok(LiveMeasureRequest {
        pid,
        expected_target: None,
        cupti_socket,
        agent_path,
        timeout: Duration::from_millis(timeout_ms),
        match_policy_text: match_policy_name(options.match_policy),
        mode: MeasurementMode::Aggregate,
        ring: false,
        options: MeasureOptions {
            duration: Some(Duration::from_millis(duration_ms)),
            max_events: max_groups.expect("clap supplies aggregate group capacity"),
            ..options
        },
    })
}

fn parse_measure_selection(
    from: Option<String>,
    to: Option<String>,
    policy: Option<String>,
) -> Result<(String, String, MatchPolicy), CommandFailure> {
    let Some(from) = from else {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "measure requires --from unless --spec is used",
            true,
        ));
    };
    let Some(to) = to else {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "measure requires --to unless --spec is used",
            true,
        ));
    };
    let Some(policy) = policy else {
        return Err(CommandFailure::new(
            ErrorCode::InvalidCorrelationPolicy,
            "measure requires --match unless --spec is used",
            true,
        ));
    };
    Ok((from, to, parse_match_policy_text(&policy)?))
}

fn parse_match_policy_text(policy: &str) -> Result<MatchPolicy, CommandFailure> {
    match policy {
        "exact" => Ok(MatchPolicy::Exact),
        "first-after" | "first_after" => Ok(MatchPolicy::FirstAfter),
        "nearest" => Ok(MatchPolicy::Nearest),
        "stack-nested" | "stack_nested" => Ok(MatchPolicy::StackNested),
        "stream-order" | "stream_order" => Ok(MatchPolicy::StreamOrder),
        _ => Err(CommandFailure::new(
            ErrorCode::InvalidCorrelationPolicy,
            "unsupported measurement correlation policy",
            true,
        )),
    }
}

fn run_completed_measurement(
    input: &[PathBuf],
    options: &MeasureOptions,
    has_cupti_socket: bool,
    has_agent: bool,
    output: EvidenceOutput<'_>,
    json: bool,
) -> ExitCode {
    let invalid = if input.is_empty() {
        Some((
            ErrorCode::TraceExportFailed,
            "measure requires --input or --pid",
        ))
    } else if has_cupti_socket {
        Some((
            ErrorCode::InvalidEventSelector,
            "--cupti-socket requires --pid",
        ))
    } else if has_agent {
        Some((ErrorCode::InvalidEventSelector, "--agent requires --pid"))
    } else {
        None
    };
    if let Some((code, message)) = invalid {
        return emit_error(code, message.to_owned(), true, json);
    }
    match measure_completed_inputs(input, options) {
        Ok(execution) => finish_measurement(&execution, output, false, json),
        Err(error) => finish_measurement_failure(error, output, false, json),
    }
}

#[allow(clippy::too_many_lines)]
fn run_measure_spec(
    path: &Path,
    cupti_socket: Option<PathBuf>,
    agent_path: Option<PathBuf>,
    output: EvidenceOutput<'_>,
    json: bool,
) -> ExitCode {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            return emit_error(
                ErrorCode::TraceExportFailed,
                format!("failed to read {}: {error}", path.display()),
                false,
                json,
            );
        }
    };
    let value: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => {
            return emit_error(
                ErrorCode::InvalidEventSelector,
                format!("invalid measurement spec {}: {error}", path.display()),
                true,
                json,
            );
        }
    };
    if value.get("edges").is_some() {
        return match graph::parse_spec(value, path) {
            Ok(spec) => graph::run_measure_graph(spec, cupti_socket, agent_path, output, json),
            Err(error) => emit_command_failure(error, json),
        };
    }
    if value.get("sample_event").is_some() {
        return run_cpu_sampling_file_spec(
            value,
            path,
            cupti_socket.is_some() || agent_path.is_some(),
            output.requests_artifact(),
            json,
        );
    }
    if value.get("max_inflight").is_some() {
        return run_syscall_aggregate_file_spec(
            value,
            path,
            cupti_socket.is_some() || agent_path.is_some(),
            output.requests_artifact(),
            json,
        );
    }
    let spec: MeasurementSpec = match serde_json::from_slice(&bytes) {
        Ok(spec) => spec,
        Err(error) => {
            return emit_error(
                ErrorCode::InvalidEventSelector,
                format!("invalid MeasurementSpec {}: {error}", path.display()),
                true,
                json,
            );
        }
    };
    let samples = match spec.samples.map(usize::try_from).transpose() {
        Ok(samples) => samples,
        Err(error) => {
            return emit_error(
                ErrorCode::SessionLimitExceeded,
                format!("MeasurementSpec samples exceed this platform: {error}"),
                true,
                json,
            );
        }
    };
    let max_events = match measurement_spec_capacity(&spec) {
        Ok(capacity) => capacity,
        Err(error) => return emit_command_failure(error, json),
    };
    let request = LiveMeasureRequest {
        pid: spec.target.pid,
        expected_target: Some(spec.target),
        cupti_socket,
        agent_path,
        timeout: Duration::from_millis(spec.timeout_ms),
        match_policy_text: match_policy_name(spec.match_policy),
        mode: spec.measurement_mode,
        ring: false,
        options: MeasureOptions {
            session_id: format!("xp_measure_{}", std::process::id()),
            name: spec.name,
            start_selector: spec.start_selector,
            end_selector: spec.end_selector,
            match_policy: spec.match_policy,
            samples,
            duration: spec.duration_ms.map(Duration::from_millis),
            max_events,
            dropped_events: 0,
        },
    };
    match request.mode {
        MeasurementMode::Exact => match collect_live_measurement(&request) {
            Ok(execution) => finish_measurement(&execution, output, true, json),
            Err(error) => finish_measurement_failure(error, output, true, json),
        },
        MeasurementMode::Aggregate => {
            if output.requests_artifact() {
                return emit_error(
                    ErrorCode::TraceExportFailed,
                    "aggregate measurement does not produce event evidence artifacts".to_owned(),
                    true,
                    json,
                );
            }
            match collect_live_aggregate(&request) {
                Ok(result) => emit_aggregate_inventory(&result, json),
                Err(error) => emit_command_failure(error, json),
            }
        }
    }
}

fn measurement_spec_capacity(spec: &MeasurementSpec) -> Result<usize, CommandFailure> {
    let capacity = match spec.measurement_mode {
        MeasurementMode::Exact if spec.max_groups.is_some() => {
            return Err(CommandFailure::new(
                ErrorCode::SessionLimitExceeded,
                "MeasurementSpec max_groups is only valid in aggregate mode",
                true,
            ));
        }
        MeasurementMode::Exact => spec.max_events.ok_or_else(|| {
            CommandFailure::new(
                ErrorCode::SessionLimitExceeded,
                "exact MeasurementSpec requires max_events",
                true,
            )
        })?,
        MeasurementMode::Aggregate => spec.max_groups.ok_or_else(|| {
            CommandFailure::new(
                ErrorCode::SessionLimitExceeded,
                "aggregate MeasurementSpec requires max_groups",
                true,
            )
        })?,
    };
    usize::try_from(capacity).map_err(|error| {
        CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!("MeasurementSpec capacity exceeds this platform: {error}"),
            true,
        )
    })
}

#[derive(Debug, Clone, Copy)]
struct EvidenceOutput<'a> {
    events_out: Option<&'a Path>,
    format: Option<ExportFormatArg>,
    mode: EvidenceMode,
}

impl EvidenceOutput<'_> {
    const fn requests_artifact(&self) -> bool {
        self.events_out.is_some() || self.format.is_some()
    }

    /// Resolve where the bounded capture goes. Live captures default to a
    /// private temporary file so summary output never loses evidence.
    fn artifact_path(&self, live: bool) -> Result<Option<PathBuf>, CommandFailure> {
        if self.format.is_some() && self.events_out.is_none() {
            return Err(CommandFailure::new(
                ErrorCode::TraceExportFailed,
                "--format requires --events-out",
                true,
            ));
        }
        match self.events_out {
            Some(path) => Ok(Some(path.to_path_buf())),
            None if live => default_artifact_path().map(Some),
            None => Ok(None),
        }
    }
}

fn default_artifact_path() -> Result<PathBuf, CommandFailure> {
    Ok(private_artifact_dir()?.join("events.jsonl"))
}

/// Create a new mode `0700` directory for one command's artifacts.
fn private_artifact_dir() -> Result<PathBuf, CommandFailure> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let directory = std::env::temp_dir().join(format!("xprobe-{}-{nanos}", std::process::id()));
    DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|error| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!(
                    "failed to create evidence directory {}: {error}",
                    directory.display()
                ),
                true,
            )
            .with_hint("pass --events-out PATH to choose a writable artifact location")
        })?;
    Ok(directory)
}

fn finish_measurement(
    execution: &MeasurementExecution,
    output: EvidenceOutput<'_>,
    live: bool,
    json: bool,
) -> ExitCode {
    let mut result = execution.result.clone();
    let path = match output.artifact_path(live) {
        Ok(path) => path,
        Err(error) => return emit_command_failure(error, json),
    };
    if let Some(path) = path {
        let format = output.format.unwrap_or(ExportFormatArg::Jsonl);
        if let Err(error) =
            export_measurement_capture(&execution.events, &path, format, execution.capture.as_ref())
        {
            return emit_command_failure(error, json);
        }
        result.evidence.artifact = Some(EvidenceArtifact {
            path: path.display().to_string(),
            format: protocol_export_format(format),
            events: execution.events.len() as u64,
        });
    }
    emit_measurement(result, output.mode, json)
}

fn finish_measurement_failure(
    mut error: CommandFailure,
    output: EvidenceOutput<'_>,
    live: bool,
    json: bool,
) -> ExitCode {
    let Some(events) = error.artifact_events.take() else {
        if let Err(invalid) = output.artifact_path(false) {
            return emit_command_failure(invalid, json);
        }
        return emit_command_failure(error, json);
    };
    let path = match output.artifact_path(live) {
        Ok(Some(path)) => path,
        Ok(None) => return emit_command_failure(error, json),
        Err(invalid) => return emit_command_failure(invalid, json),
    };
    let format = output.format.unwrap_or(ExportFormatArg::Jsonl);
    if let Err(export) =
        export_measurement_capture(&events, &path, format, error.artifact_capture.as_deref())
    {
        return emit_command_failure(
            export
                .with_detail("original_error_code", error.code.to_string())
                .with_hint("the measurement also failed; rerun after fixing artifact output"),
            json,
        );
    }
    error = error
        .with_detail("artifact_path", path.display().to_string())
        .with_detail("artifact_format", export_format_name(format))
        .with_detail("artifact_event_count", events.len() as u64);
    emit_command_failure(error, json)
}

const fn protocol_export_format(format: ExportFormatArg) -> ExportFormat {
    match format {
        ExportFormatArg::Jsonl => ExportFormat::Jsonl,
        ExportFormatArg::Chrome => ExportFormat::Chrome,
    }
}

/// Write the capture's events and, for Event JSONL, the coverage manifest
/// that lets `measure --input` reuse what the collectors reported.
fn export_measurement_capture(
    events: &[Event],
    path: &Path,
    format: ExportFormatArg,
    capture: Option<&CaptureRecord>,
) -> Result<(), CommandFailure> {
    let artifact = match format {
        ExportFormatArg::Jsonl => events_to_jsonl(events),
        ExportFormatArg::Chrome => events_to_chrome_trace(events),
    }
    .map_err(|error| CommandFailure::new(ErrorCode::TraceExportFailed, error.to_string(), false))?;
    write_export_file(path, artifact.as_bytes()).map_err(|error| {
        CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!("failed to write {}: {error}", path.display()),
            false,
        )
    })?;
    let format = protocol_export_format(format);
    // Only an Event JSONL artifact with known coverage gets a manifest; the
    // digest is computed for it alone.
    let record = capture.filter(|_| format == ExportFormat::Jsonl);
    coverage::write_manifest(
        path,
        record.map(|record| {
            (
                record,
                xprobe_exporter::manifest_artifact(
                    format,
                    events.len() as u64,
                    artifact.as_bytes(),
                ),
            )
        }),
    )
}

const fn export_format_name(format: ExportFormatArg) -> &'static str {
    match format {
        ExportFormatArg::Jsonl => "jsonl",
        ExportFormatArg::Chrome => "chrome",
    }
}

/// What an event records, apart from the session, ID, and sequence that a
/// re-export or re-decode assigns anew.
fn event_content(event: &xprobe_protocol::Event) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut canonical = event.clone();
    canonical.session_id.clear();
    canonical.event_id.clear();
    canonical.sequence = 0;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(&canonical)
        .expect("a decoded event serializes")
        .hash(&mut hasher);
    hasher.finish()
}

/// Two manifests naming one PID as different processes are two targets,
/// even when their events carry no start time.
fn reject_mixed_manifest_targets(
    manifests: &[Option<xprobe_protocol::CaptureManifest>],
) -> Result<(), CommandFailure> {
    for (index, first) in manifests.iter().flatten().enumerate() {
        if let Some(other) = manifests.iter().flatten().skip(index + 1).find(|other| {
            other.target.pid == first.target.pid
                && other.target.process_start_time != first.target.process_start_time
        }) {
            return Err(CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!(
                    "inputs capture two processes with PID {}, started at {} and {}",
                    first.target.pid,
                    first.target.process_start_time,
                    other.target.process_start_time
                ),
                false,
            ));
        }
    }
    Ok(())
}

fn measure_completed_inputs(
    input: &[PathBuf],
    options: &MeasureOptions,
) -> Result<MeasurementExecution, CommandFailure> {
    let mut captures = Vec::with_capacity(input.len());
    let mut manifests = Vec::with_capacity(input.len());
    let mut identities = std::collections::BTreeSet::new();
    for path in input {
        let bytes = fs::read(path).map_err(|error| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!("failed to read {}: {error}", path.display()),
                false,
            )
        })?;
        let mut capture = completed::decode(&bytes, &options.session_id).map_err(|error| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!("failed to decode {}: {error}", path.display()),
                false,
            )
        })?;
        let manifest = coverage::read_manifest(path, &bytes)?;
        if let Some(manifest) = manifest.as_ref() {
            coverage::check_manifest(path, manifest, &capture.events)?;
            coverage::apply_manifest(&mut capture, manifest);
        }
        // Merging events twice would double them. Session, ID, and sequence
        // change when events are re-exported or re-decoded, so an event is
        // identified by everything else it records.
        let repeated = input.len() > 1 && {
            let own = capture
                .events
                .iter()
                .map(event_content)
                .collect::<std::collections::BTreeSet<_>>();
            let repeated = !own.is_disjoint(&identities);
            identities.extend(own);
            repeated
        };
        if repeated {
            return Err(CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!("{} repeats events given in another input", path.display()),
                true,
            ));
        }
        captures.push(capture);
        manifests.push(manifest);
    }
    reject_mixed_manifest_targets(&manifests)?;
    let coverage = coverage::offline_coverage(&manifests);
    // A re-exported artifact keeps its input's coverage only when one input
    // carried a manifest.
    let record = match manifests.as_slice() {
        [Some(manifest)] => Some(CaptureRecord::from_manifest(manifest)),
        _ => None,
    };
    let capture = completed::merge(captures, &options.session_id).map_err(|error| {
        CommandFailure::new(ErrorCode::TraceExportFailed, error.to_string(), false)
    })?;
    reject_incomplete_capture(&capture, false, true).map_err(|error| {
        error
            .with_artifact_events(capture.events.clone())
            .with_artifact_capture(record.clone())
    })?;
    if capture.unknown_records != 0 {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!(
                "capture contains {} unknown CUPTI activity records",
                capture.unknown_records
            ),
            false,
        )
        .with_detail("unknown_records", capture.unknown_records)
        .with_hint("rebuild xprobe and the CUPTI Agent from the same release")
        .with_artifact_events(capture.events)
        .with_artifact_capture(record));
    }
    let options = MeasureOptions {
        dropped_events: capture.dropped_records,
        ..options.clone()
    };
    let mut result = measure(&capture.events, &options).map_err(|error| {
        let failure = measurement_failure(&error, &options, &capture.events, true)
            .with_artifact_capture(record.clone());
        if failure.code == ErrorCode::NoMatchedSamples {
            kernel_selector_clues(failure, &capture.events, None)
        } else {
            failure
        }
    })?;
    result.warnings.extend(kernel_selector_warning_set([
        options.start_selector.as_str(),
        options.end_selector.as_str(),
    ]));
    apply_collection_summary(&mut result, &capture);
    xprobe_correlator::apply_coverage(&mut result, coverage);
    result.collection.wall_clock = record.as_ref().and_then(|record| record.wall_clock);
    Ok(MeasurementExecution {
        result,
        events: capture.events,
        capture: record,
    })
}

#[derive(Debug)]
struct MeasurementExecution {
    result: MeasurementResult,
    events: Vec<Event>,
    /// How the events were collected, when that is known.
    capture: Option<CaptureRecord>,
}

const fn clock_domain_name(domain: &ClockDomain) -> &'static str {
    match domain {
        ClockDomain::HostMonotonic => "host_monotonic",
        ClockDomain::Cupti => "cupti",
        ClockDomain::CuptiNormalizedToHostMonotonic => "cupti_normalized_to_host_monotonic",
    }
}

fn emit_measurement(mut result: MeasurementResult, mode: EvidenceMode, json: bool) -> ExitCode {
    finalize(&mut result, mode);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).expect("measurement result must serialize")
        );
    } else {
        print_measurement_result(&result);
    }
    ExitCode::SUCCESS
}

fn emit_aggregate_inventory(result: &AggregateInventoryResult, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(result)
                .expect("aggregate inventory result must serialize")
        );
    } else {
        println!(
            "aggregate inventory: {} activities in {} groups",
            result.collection.grouped_activities, result.collection.groups
        );
        for group in &result.inventory.groups {
            let label = group
                .name
                .as_deref()
                .map_or_else(|| format!("{:?}", group.activity), str::to_owned);
            println!(
                "  {label}: count={} mean={:.0}ns min={}ns max={}ns",
                group.count, group.duration_ns.mean, group.duration_ns.min, group.duration_ns.max
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_validate(args: ValidateArgs) -> ExitCode {
    let ValidateArgs {
        pid,
        spec,
        from,
        to,
        match_policy,
        cpu_sample,
        syscall_aggregate,
        output:
            CommonOutputArgs {
                json,
                no_color: _,
                non_interactive: _,
            },
    } = args;
    if let Some(path) = spec {
        let value = match fs::read(&path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))
            .and_then(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|error| format!("invalid graph spec {}: {error}", path.display()))
            }) {
            Ok(value) => value,
            Err(message) => {
                return emit_error(ErrorCode::InvalidEventSelector, message, true, json);
            }
        };
        return match graph::parse_spec(value, &path) {
            Ok(spec) => graph::run_validate_graph(&spec, json),
            Err(error) => emit_command_failure(error, json),
        };
    }
    let pid = pid.expect("clap requires --pid without --spec");
    let report = match inspect::run(pid) {
        Ok(report) => report,
        Err(error) => {
            return emit_error(error.code(), error.to_string(), error.recoverable(), json);
        }
    };

    if cpu_sample {
        return match cpu_sampling::validate(&report) {
            Ok(result) => emit_cpu_sampling_validation(&result, json),
            Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
        };
    }
    if syscall_aggregate {
        return match syscall_aggregate::validate(&report) {
            Ok(result) => emit_syscall_aggregate_validation(&result, json),
            Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
        };
    }
    let (Some(from), Some(to), Some(match_policy)) = (from, to, match_policy) else {
        return emit_error(
            ErrorCode::InvalidEventSelector,
            "validate requires an event pair, --cpu-sample, or --syscall-aggregate".to_owned(),
            true,
            json,
        );
    };

    match validate::run(
        &report,
        &from,
        &to,
        &match_policy,
        live::configured_agent(None).as_deref(),
    ) {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result)
                        .expect("validation result must serialize")
                );
            } else {
                print_validation_result(&result);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
    }
}

fn emit_cpu_sampling_validation(result: &CpuSamplingValidationResult, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(result)
                .expect("CPU sampling validation result must serialize")
        );
    } else {
        println!(
            "CPU sampling validation: {}",
            if result.valid { "valid" } else { "invalid" }
        );
        println!("Target: PID {}", result.target.pid);
        println!("Threads: {}", result.target_threads);
        println!("Python symbols: {:?}", result.python_status);
        print_check("perf event", &result.perf_event);
        for issue in &result.issues {
            println!("Issue: {}: {}", issue.code, issue.message);
        }
        for warning in &result.warnings {
            println!("Warning: {}: {}", warning.code, warning.message);
        }
    }
    ExitCode::SUCCESS
}

fn emit_syscall_aggregate_validation(
    result: &SyscallAggregateValidationResult,
    json: bool,
) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(result)
                .expect("syscall aggregate validation result must serialize")
        );
    } else {
        println!(
            "Syscall aggregate validation: {}",
            if result.valid { "valid" } else { "invalid" }
        );
        println!("Target: PID {}", result.target.pid);
        print_check("eBPF", &result.ebpf);
        for issue in &result.issues {
            println!("Issue: {}: {}", issue.code, issue.message);
        }
    }
    ExitCode::SUCCESS
}

fn run_doctor(args: DoctorArgs) -> ExitCode {
    let DoctorArgs {
        json,
        no_color: _,
        non_interactive: _,
    } = args;

    match doctor::run() {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .expect("capability report must serialize")
                );
            } else {
                print_human_report(&report);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_error(ErrorCode::Internal, error.to_string(), false, json),
    }
}

fn run_discover(args: DiscoverArgs) -> ExitCode {
    let DiscoverArgs {
        pid,
        limit,
        json,
        no_color: _,
        non_interactive: _,
    } = args;
    let report = match inspect::run(pid) {
        Ok(report) => report,
        Err(error) => {
            return emit_error(error.code(), error.to_string(), error.recoverable(), json);
        }
    };
    match discover::run(&report, limit) {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).expect("discovery result must serialize")
                );
            } else {
                print_discovery_result(&result);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
    }
}
