//! CUPTI Agent activation, ARM, and STOP for a live capture.

use std::{
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use xprobe_collector::cupti;
use xprobe_core::{
    cupti_compat,
    inject::{self, BorrowedThread},
    rocm, validate,
};
use xprobe_protocol::{
    ErrorCode, ProcessReport, ValidatedEndpoint, ValidationRequirements, Warning,
};

use super::{LiveCollection, LiveMeasureRequest, sources::append_cuda_capture};
use crate::failure::CommandFailure;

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
    if let Some(failure) = stop_reason_failure(capture.stop_reason) {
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
                "the Agent did not enter active state after ARM: {:?}",
                capture.state
            ),
            true,
        );
        return cleanup_failed_arm(activation, request, failure);
    }
    Ok(Some(capture))
}

/// Why the Agent refused ARM, for the reasons with something to do about them.
fn stop_reason_failure(reason: cupti::CuptiStopReason) -> Option<CommandFailure> {
    let (message, hint) = match reason {
        cupti::CuptiStopReason::SubscriberConflict => (
            "another CUPTI client holds the target's CUPTI subscriber",
            "Nsight Systems, Nsight Compute, and cuda-gdb hold it while attached; torch.profiler keeps it after its first run unless the target set TEARDOWN_CUPTI=1",
        ),
        cupti::CuptiStopReason::GraphTraceUnavailable => (
            "CUDA Graph tracing is unavailable in the target",
            "start the target with CUDA_INJECTION64_PATH set to the xprobe CUPTI agent and XPROBE_CUPTI_GRAPH_TRACE=1; if it was, the target's stderr says why the Agent could not trace a graph",
        ),
        cupti::CuptiStopReason::NvtxUnavailable => (
            "the CUPTI agent found no NVTX library it could attach in the target",
            "the target has not loaded NVTX yet, or its NVTX v3 copies sit in libraries without a symbol table; restart it with NVTX_INJECTION64_PATH set to the xprobe CUPTI agent",
        ),
        cupti::CuptiStopReason::NvtxAttachFailed => (
            "CUPTI refused to attach an NVTX library in the target",
            "the target's stderr names the library and the CUPTI error; restart it with NVTX_INJECTION64_PATH set to the xprobe CUPTI agent",
        ),
        cupti::CuptiStopReason::NvtxOtherTool => (
            "the target's NVTX_INJECTION64_PATH loads another NVTX tool, which owns its NVTX",
            "restart the target without that tool, or with NVTX_INJECTION64_PATH set to the xprobe CUPTI agent",
        ),
        cupti::CuptiStopReason::RocmSdkUnavailable => (
            "the ROCm Agent could not load the target's rocprofiler-sdk",
            "the target's stderr names the file and the error; usually the rocprofiler-sdk package of its ROCm release, or a library it needs such as libdw.so.1, is not installed in the target's environment",
        ),
        cupti::CuptiStopReason::RocmSdkRefused => (
            "rocprofiler-sdk refused the ROCm Agent",
            "the target's stderr says why; a process that is exiting accepts no tool",
        ),
        cupti::CuptiStopReason::RocmSdkInUse => (
            "another tool in the target already initialized rocprofiler-sdk, which accepts no further tool before 1.4.1 (ROCm 10.1)",
            "PyTorch and JAX builds for ROCm register one themselves; restart the target with ROCP_TOOL_LIBRARIES set to the ROCm Agent, which then joins together with theirs, or use ROCm 10.1 or later",
        ),
        cupti::CuptiStopReason::RocmUnknownApi => (
            "the target's HIP has no runtime function of the selected name",
            "check the spelling in hip:runtime_api:<name>; per-thread-stream variants such as hipLaunchKernel_spt go by the plain name",
        ),
        _ => return None,
    };
    let code = match reason {
        cupti::CuptiStopReason::RocmUnknownApi => ErrorCode::InvalidEventSelector,
        cupti::CuptiStopReason::RocmSdkUnavailable
        | cupti::CuptiStopReason::RocmSdkRefused
        | cupti::CuptiStopReason::RocmSdkInUse => ErrorCode::RocmNotAvailable,
        _ => ErrorCode::CuptiNotAvailable,
    };
    Some(CommandFailure::new(code, message, true).with_hint(hint))
}

pub(crate) fn agent_busy_failure() -> CommandFailure {
    CommandFailure::new(
        ErrorCode::CuptiAgentBusy,
        "the Agent in the target is serving another xprobe session",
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
    match cupti::close(
        path,
        stop_io_timeout(request),
        &request.options.session_id,
        0,
    ) {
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
    pub(crate) borrowed_thread: BorrowedThread,
    pub(crate) major: Option<u32>,
    pub(crate) agent_path: Option<PathBuf>,
    pub(crate) cupti_path: Option<PathBuf>,
    pub(crate) agent_major_warning: Option<Warning>,
    pub(crate) subscribe_race_warning: Option<Warning>,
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

impl CuptiActivation {
    /// No Agent, or one another process started and owns.
    const fn unmanaged(socket: Option<PathBuf>, subscribe_race_warning: Option<Warning>) -> Self {
        Self {
            socket,
            managed: false,
            injected: false,
            borrowed_thread: BorrowedThread::Safe,
            major: None,
            agent_path: None,
            cupti_path: None,
            agent_major_warning: None,
            subscribe_race_warning,
        }
    }
}

/// Load or start the Agent for a target: the ROCm one when `hip`, else the
/// CUPTI one.
pub(crate) fn prepare_cupti_activation(
    report: &ProcessReport,
    hip: bool,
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
        return Ok(CuptiActivation::unmanaged(None, None));
    }
    // Printed before the Agent subscribes: a crash leaves no result to
    // carry the warning.
    let subscribe_race_warning = if hip {
        None
    } else {
        validate::subscribe_race_warning(report)
    };
    if let Some(warning) = &subscribe_race_warning {
        eprintln!("xprobe: warning: {}", warning.message);
    }
    if let Some(socket) = request.cupti_socket.clone() {
        return Ok(CuptiActivation::unmanaged(
            Some(socket),
            subscribe_race_warning,
        ));
    }

    let socket = std::env::temp_dir().join(format!(
        "xprobe-{}-{}.sock",
        request.pid,
        std::process::id()
    ));
    let selection = if hip {
        rocm_agent(report, request.agent_path.as_deref())?
    } else if report.cuda.xprobe_cupti_loaded {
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
        "xprobe: warning: activating the {} agent modifies target PID {}{}{}",
        if hip { "ROCm" } else { "CUPTI" },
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
        if hip {
            inject::AgentKind::Rocm
        } else {
            inject::AgentKind::Cupti
        },
        &selection.path,
        &socket,
        record_capacity,
        request.timeout,
    )
    .map_err(|error| {
        let code = match error.code() {
            ErrorCode::CuptiNotAvailable if hip => ErrorCode::RocmNotAvailable,
            code => code,
        };
        CommandFailure::new(code, error.to_string(), error.recoverable())
    })?;
    Ok(CuptiActivation {
        socket: Some(activation.socket_path),
        managed: true,
        injected: activation.injected,
        borrowed_thread: activation.borrowed_thread,
        major: selection.major,
        agent_path: activation.injected.then_some(selection.path),
        cupti_path: selection.cupti_path,
        agent_major_warning: selection.major_warning,
        subscribe_race_warning,
    })
}

/// The ROCm Agent to inject; none is needed when the target already has it.
fn rocm_agent(
    report: &ProcessReport,
    configured: Option<&Path>,
) -> Result<AgentSelection, CommandFailure> {
    let selection = |path| AgentSelection {
        path,
        major: None,
        cupti_path: None,
        major_warning: None,
    };
    if rocm::agent_loaded(report) {
        return Ok(selection(PathBuf::new()));
    }
    if let Some(path) = configured
        .map(Path::to_owned)
        .or_else(|| std::env::var_os("XPROBE_ROCM_AGENT_PATH").map(PathBuf::from))
    {
        return Ok(selection(path));
    }
    let executable = std::env::current_exe().map_err(|error| {
        CommandFailure::new(
            ErrorCode::RocmNotAvailable,
            format!("failed to locate xprobe executable: {error}"),
            true,
        )
    })?;
    let parent = executable
        .parent()
        .expect("executable has a parent directory");
    ["../lib/xprobe/rocm", "../libexec/xprobe/rocm", "rocm"]
        .iter()
        .map(|directory| parent.join(directory).join(rocm::AGENT_LIBRARY))
        .chain([PathBuf::from("build/rocm").join(rocm::AGENT_LIBRARY)])
        .find(|path| path.is_file())
        .map(selection)
        .ok_or_else(|| {
            CommandFailure::new(
                ErrorCode::RocmNotAvailable,
                "the ROCm agent was not found; build it from rocm/ and pass --agent or set XPROBE_ROCM_AGENT_PATH",
                true,
            )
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

/// How long to wait for the Agent's reply to STOP or CLOSE. `--timeout-ms`
/// bounds the measurement; stopping takes the Agent about 0.2 s after that,
/// and up to 5 s for each of two flushes while CUPTI delivers slowly. Hanging
/// up earlier loses the capture.
fn stop_io_timeout(request: &LiveMeasureRequest) -> Duration {
    request.timeout.max(Duration::from_secs(15))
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
    let timeout = stop_io_timeout(request);
    let session = request.options.session_id.as_str();
    let failure = |error: cupti::CuptiSnapshotError| {
        CommandFailure::new(ErrorCode::CleanupFailed, error.to_string(), true)
            .with_detail("cleanup_phase", "stop_cupti")
            .with_hint("verify the target state before starting another measurement")
    };
    // A ring reply ends at its first gap, so stop without closing, read the
    // rest, and close only after every record was read.
    let capture = if collection.managed_agent && !request.ring {
        cupti::close(&socket, timeout, session, collection.cuda_record_offset)
    } else {
        cupti::stop(&socket, timeout, session, collection.cuda_record_offset)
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
            let rest = cupti::snapshot(&socket, timeout, session, before).map_err(failure)?;
            append_cuda_capture(collection, rest)?;
            if collection.cuda_record_offset == before {
                stalled += 1;
                thread::sleep(RING_DRAIN_PAUSE);
            } else {
                stalled = 0;
            }
        }
        if collection.managed_agent {
            let closed = cupti::close(&socket, timeout, session, collection.cuda_record_offset)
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
