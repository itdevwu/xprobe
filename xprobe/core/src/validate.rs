use std::{collections::BTreeMap, error::Error, fmt, path::Path};

use xprobe_protocol::{
    ActivityBoundary, AgentActivation, ErrorCode, MatchPolicy, PolicyRecommendation,
    PolicyRecommendationReason, ProcessReport, SchemaVersion, ValidatedEndpoint, ValidationIssue,
    ValidationRequirements, ValidationResult, Warning,
};

use self::selectors::{parse_match_policy, resolve_endpoint};
use crate::{
    cupti_compat,
    inspect::{self, InspectError},
    resolve::ResolveError,
    rocm,
    usdt::UsdtError,
};

mod selectors;

#[derive(Debug)]
pub enum ValidateError {
    Inspect(InspectError),
    Resolve {
        endpoint: &'static str,
        source: ResolveError,
    },
    Usdt(UsdtError),
    InvalidSelector(String),
    InvalidCorrelationPolicy(String),
}

impl ValidateError {
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Inspect(error) => error.code(),
            Self::Resolve { source, .. } => source.code(),
            Self::Usdt(error) => error.code(),
            Self::InvalidSelector(_) => ErrorCode::InvalidEventSelector,
            Self::InvalidCorrelationPolicy(_) => ErrorCode::InvalidCorrelationPolicy,
        }
    }

    #[must_use]
    pub fn recoverable(&self) -> bool {
        match self {
            Self::Inspect(error) => error.recoverable(),
            Self::Resolve { source, .. } => source.recoverable(),
            Self::Usdt(error) => error.recoverable(),
            Self::InvalidSelector(_) | Self::InvalidCorrelationPolicy(_) => true,
        }
    }
}

impl fmt::Display for ValidateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inspect(error) => error.fmt(formatter),
            Self::Resolve { endpoint, source } => {
                write!(formatter, "failed to resolve {endpoint} selector: {source}")
            }
            Self::Usdt(error) => error.fmt(formatter),
            Self::InvalidSelector(reason) => write!(formatter, "invalid event selector: {reason}"),
            Self::InvalidCorrelationPolicy(policy) => {
                write!(formatter, "invalid correlation policy {policy:?}")
            }
        }
    }
}

impl Error for ValidateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inspect(error) => Some(error),
            Self::Resolve { source, .. } => Some(source),
            Self::Usdt(error) => Some(error),
            Self::InvalidSelector(_) | Self::InvalidCorrelationPolicy(_) => None,
        }
    }
}

impl From<InspectError> for ValidateError {
    fn from(error: InspectError) -> Self {
        Self::Inspect(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EndpointKind {
    HostEntry,
    HostReturn,
    SyscallEntry {
        name: String,
    },
    SyscallExit {
        name: String,
    },
    Tracepoint,
    PythonGcStart,
    PythonGcEnd,
    CudaApi {
        domain: String,
        name: String,
    },
    Kernel,
    Memcpy,
    Memset,
    /// A whole CUDA Graph launch; needs graph tracing from target startup.
    Graph,
    NvtxRange {
        name_regex: String,
        domain: Option<String>,
    },
}

impl EndpointKind {
    const fn needs_callback(&self) -> bool {
        matches!(self, Self::CudaApi { .. } | Self::NvtxRange { .. })
    }

    const fn needs_activity(&self) -> bool {
        matches!(
            self,
            Self::Kernel | Self::Memcpy | Self::Memset | Self::Graph
        )
    }

    const fn needs_graph_trace(&self) -> bool {
        matches!(self, Self::Graph)
    }

    const fn is_host(&self) -> bool {
        matches!(
            self,
            Self::HostEntry
                | Self::HostReturn
                | Self::SyscallEntry { .. }
                | Self::SyscallExit { .. }
                | Self::Tracepoint
                | Self::PythonGcStart
                | Self::PythonGcEnd
        )
    }

    const fn uses_host_clock(&self) -> bool {
        matches!(
            self,
            Self::HostEntry
                | Self::HostReturn
                | Self::SyscallEntry { .. }
                | Self::SyscallExit { .. }
                | Self::Tracepoint
                | Self::PythonGcStart
                | Self::PythonGcEnd
                | Self::CudaApi { .. }
                | Self::NvtxRange { .. }
        )
    }

    const fn needs_nvtx(&self) -> bool {
        matches!(self, Self::NvtxRange { .. })
    }
}

struct Endpoint {
    public: ValidatedEndpoint,
    kind: EndpointKind,
}

/// Validate whether two selectors can be collected and correlated now.
///
/// This function only reads process and binary metadata. It does not attach a
/// probe, initialize CUPTI, or mutate the target. `agent` is the Agent that
/// measure would inject; when the target maps two CUDA majors, the libcupti
/// it links picks one.
///
/// # Errors
///
/// Returns [`ValidateError`] for malformed inputs, unresolved host selectors,
/// invalid regular expressions, or target identity failures.
pub fn run(
    report: &ProcessReport,
    start_selector: &str,
    end_selector: &str,
    match_policy: &str,
    agent: Option<&Path>,
) -> Result<ValidationResult, ValidateError> {
    inspect::verify_target(&report.target)?;
    let start = resolve_endpoint(report, start_selector, "start")?;
    let end = resolve_endpoint(report, end_selector, "end")?;
    let match_policy = parse_match_policy(match_policy)?;

    let needs_ebpf = start.kind.is_host() || end.kind.is_host();
    let needs_cupti_callback = start.kind.needs_callback() || end.kind.needs_callback();
    let needs_cupti_activity = start.kind.needs_activity() || end.kind.needs_activity();
    let needs_nvtx = start.kind.needs_nvtx() || end.kind.needs_nvtx();
    let needs_graph_trace = start.kind.needs_graph_trace() || end.kind.needs_graph_trace();
    let needs_cupti = needs_cupti_callback || needs_cupti_activity;
    let needs_clock_alignment = start.kind.uses_host_clock() != end.kind.uses_host_clock();
    let hip = rocm::is_hip_selector(start_selector) || rocm::is_hip_selector(end_selector);
    let agent_activation = if !needs_cupti {
        AgentActivation::NotRequired
    } else if hip && rocm::agent_loaded(report) || !hip && report.cuda.xprobe_cupti_loaded {
        AgentActivation::AlreadyLoaded
    } else if needs_graph_trace {
        AgentActivation::StartupRequired
    } else {
        AgentActivation::InjectionRequired
    };
    let requirements = ValidationRequirements {
        needs_ebpf,
        needs_cupti,
        needs_cupti_callback,
        needs_cupti_activity,
        needs_nvtx,
        needs_clock_alignment,
        agent_activation,
        target_mutation: agent_activation == AgentActivation::InjectionRequired,
    };

    let mut issues = Vec::new();
    let mut warnings = Vec::new();
    check_collectability(&start, "start", &mut issues);
    check_collectability(&end, "end", &mut issues);
    check_capabilities(
        report,
        &start,
        &end,
        &requirements,
        &mut issues,
        &mut warnings,
    );
    if hip {
        check_rocm(report, &start, &end, &mut issues, &mut warnings);
    } else {
        check_cupti_compatibility(
            report,
            agent,
            &requirements,
            needs_graph_trace,
            &mut issues,
            &mut warnings,
        );
    }
    check_graph_mix(&start, &end, &mut issues);
    if requirements.agent_activation == AgentActivation::AlreadyLoaded {
        warnings.extend(loaded_agent(report, hip));
    }
    check_policy(&start, &end, match_policy, &mut issues, &mut warnings);
    let policy_recommendation = recommend_policy(&start, &end);
    check_selector_breadth(&start, "start", &mut warnings);
    check_selector_breadth(&end, "end", &mut warnings);

    inspect::verify_target(&report.target)?;
    Ok(ValidationResult {
        schema_version: SchemaVersion::current(),
        ok: true,
        valid: issues.is_empty(),
        target: report.target.clone(),
        start: start.public,
        end: end.public,
        match_policy,
        policy_recommendation,
        requirements,
        issues,
        warnings,
    })
}

fn recommend_policy(start: &Endpoint, end: &Endpoint) -> PolicyRecommendation {
    let mut compatible_policies = Vec::with_capacity(5);
    if supports_stack_nested(start, end) {
        compatible_policies.push(MatchPolicy::StackNested);
    }
    if supports_exact(&start.kind, &end.kind) {
        compatible_policies.push(MatchPolicy::Exact);
    }
    if supports_stream_order(start, end) {
        compatible_policies.push(MatchPolicy::StreamOrder);
    }
    compatible_policies.push(MatchPolicy::FirstAfter);
    compatible_policies.push(MatchPolicy::Nearest);

    let (policy, reason) = if compatible_policies.contains(&MatchPolicy::StackNested) {
        (
            MatchPolicy::StackNested,
            PolicyRecommendationReason::HostCallFrame,
        )
    } else if compatible_policies.contains(&MatchPolicy::Exact) {
        (
            MatchPolicy::Exact,
            PolicyRecommendationReason::DeterministicCorrelationKey,
        )
    } else if compatible_policies.contains(&MatchPolicy::StreamOrder) {
        (
            MatchPolicy::StreamOrder,
            PolicyRecommendationReason::CudaStreamOrder,
        )
    } else {
        (
            MatchPolicy::FirstAfter,
            PolicyRecommendationReason::TemporalOrderOnly,
        )
    };

    PolicyRecommendation {
        policy,
        reason,
        compatible_policies,
    }
}

/// Whether the target is a HIP process whose ROCm has a rocprofiler-sdk, and
/// what that SDK will miss when the Agent joins late.
/// Why `cuda:` and `hip:` endpoints are refused together: each needs its own
/// Agent, and a capture has one.
pub const MIXED_RUNTIMES: &str = "cuda: and hip: endpoints cannot share a measurement";

fn check_rocm(
    report: &ProcessReport,
    start: &Endpoint,
    end: &Endpoint,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<Warning>,
) {
    let cuda = |endpoint: &Endpoint| endpoint.public.selector.starts_with("cuda:");
    if cuda(start) || cuda(end) {
        issues.push(issue(
            ErrorCode::InvalidEventSelector,
            MIXED_RUNTIMES.to_owned(),
        ));
    }
    if !rocm::hip_loaded(report) {
        issues.push(issue(
            ErrorCode::RocmNotAvailable,
            "the target has not loaded libamdhip64, the HIP runtime".to_owned(),
        ));
        return;
    }
    if rocm::sdk_library(report).is_none() && !rocm::agent_loaded(report) {
        warnings.push(warning(
            "ROCM_SDK_NOT_FOUND",
            "no librocprofiler-sdk.so.1 beside the target's ROCm libraries; unless its loader finds one elsewhere, measure fails with ROCM_NOT_AVAILABLE. Install the rocprofiler-sdk package of the target's ROCm release (7.0 or later) in the target's environment",
        ));
    }
    warnings.push(rocm_experimental_warning());
    if rocm::sdk_may_be_in_use(report) {
        warnings.push(warning(
            "ROCM_SDK_IN_USE",
            "the target already loaded rocprofiler-sdk, probably for another tool such as PyTorch's or JAX's profiler; before 1.4.1 (ROCm 10.1) the SDK then refuses the ROCm Agent. Starting the target with ROCP_TOOL_LIBRARIES set to the ROCm Agent lets both in",
        ));
    }
    if (start.kind.needs_activity() || end.kind.needs_activity())
        && rocm::may_miss_existing_queues(report) != Some(false)
    {
        warnings.push(rocm_queues_warning());
    }
}

#[must_use]
pub fn rocm_experimental_warning() -> Warning {
    warning(
        "ROCM_SUPPORT_EXPERIMENTAL",
        "the ROCm Agent has not been tested on an AMD GPU; check the results against rocprofv3",
    )
}

/// Kernels on HSA queues the target made before the Agent joined may be
/// missing.
#[must_use]
pub fn rocm_queues_warning() -> Warning {
    warning(
        "ROCM_EXISTING_QUEUES_MISSED",
        "rocprofiler-sdk before 1.5.2 (ROCm 10.3) traces kernels only on HSA queues created after it loads, and HIP creates its queues early and reuses them, so kernels and copies of a target that was already running may be missing. HIP calls are unaffected. Start the target with ROCP_TOOL_ATTACH=1 (ROCm 7.1 or later), or with ROCP_TOOL_LIBRARIES set to the ROCm Agent, to see every queue",
    )
}

fn check_cupti_compatibility(
    report: &ProcessReport,
    agent: Option<&Path>,
    requirements: &ValidationRequirements,
    needs_graph_trace: bool,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<Warning>,
) {
    if !requirements.needs_cupti {
        return;
    }
    match cupti_compat::target_major_with_agent(report, agent) {
        Err(error) => issues.push(ValidationIssue {
            code: error.code(),
            message: error.to_string(),
            details: error.details(),
            hints: error.hints(),
        }),
        Ok(cupti_compat::TargetMajor { major: None, .. }) => {}
        Ok(cupti_compat::TargetMajor {
            major: Some(major),
            settled_by,
        }) => {
            if let Some(settled) = settled_by {
                warnings.push(settled_major_warning(major, &settled));
            }
            warnings.extend(subscribe_race_warning(report));
            if needs_graph_trace && major < 13 {
                warnings.push(warning(
                    "GRAPH_RECORDS_AT_STOP_ONLY",
                    "CUDA 12 delivers CUDA Graph records only at STOP: measure cuda:graph_* endpoints with --duration-ms; --samples and triggers fail with CUPTI_NOT_AVAILABLE",
                ));
            }
            let others = match cupti_compat::other_runtime_majors(report) {
                Ok(others) => others,
                Err(error) => return issues.push(issue(error.code(), error.to_string())),
            };
            if !others.is_empty() {
                let mut extra = warning(
                    "EXTRA_CUDA_RUNTIME",
                    &format!(
                        "the target also maps libcudart majors {others:?}; xprobe uses CUDA {major}, the major of its loaded libcupti"
                    ),
                );
                extra
                    .details
                    .insert("cuda_major".to_owned(), serde_json::Value::from(major));
                extra.details.insert(
                    "other_runtime_majors".to_owned(),
                    serde_json::Value::from(others),
                );
                warnings.push(extra);
            }
        }
    }
}

/// Warn when the target's own CUPTI can crash it on the first subscription.
#[must_use]
pub fn subscribe_race_warning(report: &ProcessReport) -> Option<Warning> {
    cupti_compat::cupti_with_subscribe_race(report).map(|path| {
        let mut warning = warning(
            "CUPTI_SUBSCRIBE_MAY_CRASH",
            "the target uses NVIDIA CUPTI 12.1, 12.2, or 12.3, which has a bug in cuptiSubscribe: on the first subscription in a process it marks itself subscribed before its callback tables exist, so a CUDA call on another thread at that moment can crash the process. The crash is inside libcupti and reproduces with CUPTI alone, without xprobe; any tool that subscribes to CUPTI in a running process can trigger it. It is rare, and did not reproduce with CUPTI 12.4 or later. If the target must not restart, measure a replica first",
        );
        warning.details.insert(
            "cupti_path".to_owned(),
            serde_json::Value::from(path.display().to_string()),
        );
        warning
    })
}

/// The target maps two CUDA majors and the Agent's libcupti picked one.
#[must_use]
pub fn settled_major_warning(major: u32, settled: &cupti_compat::SettledMajor) -> Warning {
    let mut warning = warning(
        "CUDA_MAJOR_FROM_AGENT",
        &format!(
            "the target maps {} majors {:?}; xprobe traces CUDA {major}, the libcupti major that {} links",
            settled.library,
            settled.majors,
            settled.agent.display()
        ),
    );
    warning
        .details
        .insert("cuda_major".to_owned(), serde_json::Value::from(major));
    warning.details.insert(
        "agent_path".to_owned(),
        serde_json::Value::from(settled.agent.display().to_string()),
    );
    warning.details.insert(
        "paths".to_owned(),
        serde_json::Value::from(
            settled
                .paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>(),
        ),
    );
    warning
}

fn check_collectability(endpoint: &Endpoint, name: &str, issues: &mut Vec<ValidationIssue>) {
    if !endpoint.public.collectable {
        let message = if matches!(
            endpoint.kind,
            EndpointKind::PythonGcStart | EndpointKind::PythonGcEnd
        ) {
            format!(
                "{name} selector {} requires mapped CPython ELF metadata exposing python:gc__start and python:gc__done USDT probes",
                endpoint.public.selector
            )
        } else {
            format!(
                "{name} selector {} is recognized but not collected by this build",
                endpoint.public.selector
            )
        };
        issues.push(issue(ErrorCode::InvalidEventSelector, message));
    }
}

fn hip_endpoints(start: &Endpoint, end: &Endpoint) -> bool {
    rocm::is_hip_selector(&start.public.selector) || rocm::is_hip_selector(&end.public.selector)
}

fn check_capabilities(
    report: &ProcessReport,
    start: &Endpoint,
    end: &Endpoint,
    requirements: &ValidationRequirements,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<Warning>,
) {
    if requirements.needs_ebpf {
        let needs_uprobe = matches!(start.kind, EndpointKind::HostEntry)
            || matches!(end.kind, EndpointKind::HostEntry);
        let needs_uretprobe = matches!(start.kind, EndpointKind::HostReturn)
            || matches!(end.kind, EndpointKind::HostReturn);
        let needs_usdt = matches!(
            start.kind,
            EndpointKind::PythonGcStart | EndpointKind::PythonGcEnd
        ) || matches!(
            end.kind,
            EndpointKind::PythonGcStart | EndpointKind::PythonGcEnd
        );
        let needs_tracepoint = matches!(
            start.kind,
            EndpointKind::SyscallEntry { .. }
                | EndpointKind::SyscallExit { .. }
                | EndpointKind::Tracepoint
        ) || matches!(
            end.kind,
            EndpointKind::SyscallEntry { .. }
                | EndpointKind::SyscallExit { .. }
                | EndpointKind::Tracepoint
        );
        if ((needs_uprobe || needs_usdt) && !report.capabilities.uprobe)
            || (needs_uretprobe && !report.capabilities.uretprobe)
            || (needs_tracepoint && !report.capabilities.tracepoint)
        {
            issues.push(issue(
                ErrorCode::PermissionDenied,
                "required eBPF probe capability is unavailable".to_owned(),
            ));
        }
    }
    match requirements.agent_activation {
        AgentActivation::InjectionRequired => warnings.push(warning(
            "TARGET_PROCESS_WILL_BE_MODIFIED",
            if hip_endpoints(start, end) {
                "measure must inject the xprobe ROCm agent into the target process"
            } else {
                "measure must inject the xprobe CUPTI agent into the target process"
            },
        )),
        AgentActivation::StartupRequired => issues.push(issue(
            ErrorCode::CuptiAgentNotLoaded,
            "CUDA Graph tracing covers only graphs instantiated after it starts; restart the target with CUDA_INJECTION64_PATH set to the xprobe CUPTI agent and XPROBE_CUPTI_GRAPH_TRACE=1".to_owned(),
        )),
        AgentActivation::NotRequired | AgentActivation::AlreadyLoaded => {}
    }
    for selector in [&start.public.selector, &end.public.selector] {
        for found in kernel_selector_warnings(selector) {
            if !warnings
                .iter()
                .any(|existing: &Warning| existing.message == found.message)
            {
                warnings.push(found);
            }
        }
    }
    if requirements.needs_nvtx
        && matches!(
            requirements.agent_activation,
            AgentActivation::InjectionRequired | AgentActivation::AlreadyLoaded
        )
    {
        warnings.push(warning(
            "NVTX_ATTACHED_AFTER_START",
            "unless the target started with NVTX_INJECTION64_PATH, the Agent attaches to the NVTX libraries it finds in the target at ARM: ranges opened before then are not paired, registered strings (the Python nvtx package, NVTX3 registered_string) and domains created before then have no name, and NVTX v3 copies in libraries without a symbol table are not attached",
        ));
    }
    if requirements.agent_activation == AgentActivation::AlreadyLoaded
        && (start.kind.needs_graph_trace() || end.kind.needs_graph_trace())
    {
        warnings.push(warning(
            "GRAPH_TRACE_REQUIRED_AT_STARTUP",
            "graph endpoints need the target started with XPROBE_CUPTI_GRAPH_TRACE=1; measure fails if it was not",
        ));
    }
    if matches!(
        requirements.agent_activation,
        AgentActivation::NotRequired | AgentActivation::AlreadyLoaded
    ) {
        let hip = hip_endpoints(start, end);
        if requirements.needs_cupti_callback && !hip && !report.capabilities.cuda_callback {
            issues.push(issue(
                ErrorCode::CuptiNotAvailable,
                "CUPTI callback collection is unavailable for the target".to_owned(),
            ));
        }
        if requirements.needs_cupti_activity && !hip && !report.capabilities.cuda_activity {
            issues.push(issue(
                ErrorCode::CuptiNotAvailable,
                "CUPTI activity collection is unavailable for the target".to_owned(),
            ));
        }
    }
}

/// With graph tracing on, CUPTI reports no kernels of graph launches, so the
/// Agent refuses a capture that asks for both.
fn check_graph_mix(start: &Endpoint, end: &Endpoint, issues: &mut Vec<ValidationIssue>) {
    let graph = start.kind.needs_graph_trace() || end.kind.needs_graph_trace();
    let kernel =
        matches!(start.kind, EndpointKind::Kernel) || matches!(end.kind, EndpointKind::Kernel);
    if graph && kernel {
        issues.push(issue(
            ErrorCode::InvalidEventSelector,
            GRAPH_KERNEL_MIX.to_owned(),
        ));
    }
}

/// Why `cuda:graph_*` endpoints cannot share a capture with kernel records.
pub const GRAPH_KERNEL_MIX: &str = "cuda:graph_* endpoints cannot share a capture with cuda:kernel_* endpoints or stream-order edges: with graph tracing on, CUPTI reports no kernels of graph launches; measure them in separate runs";

fn check_policy(
    start: &Endpoint,
    end: &Endpoint,
    policy: MatchPolicy,
    issues: &mut Vec<ValidationIssue>,
    warnings: &mut Vec<Warning>,
) {
    match policy {
        MatchPolicy::Exact if !supports_exact(&start.kind, &end.kind) => issues.push(issue(
            ErrorCode::InvalidCorrelationPolicy,
            "exact matching requires endpoints that share a deterministic correlation key"
                .to_owned(),
        )),
        MatchPolicy::Exact if driver_api_with_activity(&start.kind, &end.kind) => {
            warnings.push(warning(
                "DRIVER_API_CORRELATION",
                "GPU activity carries the correlation ID of the outermost API call; a Driver API endpoint matches only work the target issued through the Driver API directly, not through the Runtime API",
            ));
        }
        MatchPolicy::FirstAfter => warnings.push(warning(
            "HEURISTIC_CORRELATION",
            "first-after matching does not prove request-level causality",
        )),
        MatchPolicy::Nearest => warnings.push(warning(
            "HEURISTIC_CORRELATION",
            "nearest-event matching does not prove request-level causality",
        )),
        MatchPolicy::StackNested if !supports_stack_nested(start, end) => issues.push(issue(
            ErrorCode::InvalidCorrelationPolicy,
            "stack-nested matching requires entry and return probes for the same host function"
                .to_owned(),
        )),
        MatchPolicy::StreamOrder
            if start.kind.needs_graph_trace() || end.kind.needs_graph_trace() =>
        {
            issues.push(issue(ErrorCode::InvalidCorrelationPolicy, GRAPH_KERNEL_MIX.to_owned()));
        }
        MatchPolicy::StreamOrder if !supports_stream_order(start, end) => {
            issues.push(issue(
                ErrorCode::InvalidCorrelationPolicy,
                "stream-order matching pairs a GPU activity end with the next activity start on its stream; use exact for an activity's own duration".to_owned(),
            ));
        }
        MatchPolicy::StreamOrder => warnings.push(warning(
            "STREAM_ORDER_CAPTURES_ALL_ACTIVITY",
            "stream-order records every kernel, copy, and memset to find each end's successor; size max-events for the whole GPU activity rate",
        )),
        MatchPolicy::Exact | MatchPolicy::StackNested => {}
    }
}

fn supports_exact(start: &EndpointKind, end: &EndpointKind) -> bool {
    match (start, end) {
        (
            EndpointKind::CudaApi {
                domain: start_domain,
                name: start_name,
            },
            EndpointKind::CudaApi {
                domain: end_domain,
                name: end_name,
            },
        ) => start_domain == end_domain && start_name == end_name,
        // A kernel, copy, or memset carries the correlation ID of the API
        // call that issued it.
        (EndpointKind::Kernel, EndpointKind::Kernel)
        | (EndpointKind::Memcpy, EndpointKind::Memcpy)
        | (EndpointKind::Memset, EndpointKind::Memset)
        | (EndpointKind::Graph, EndpointKind::Graph)
        | (EndpointKind::PythonGcStart, EndpointKind::PythonGcEnd)
        | (
            EndpointKind::CudaApi { .. },
            EndpointKind::Kernel
            | EndpointKind::Memcpy
            | EndpointKind::Memset
            | EndpointKind::Graph,
        )
        | (
            EndpointKind::Kernel
            | EndpointKind::Memcpy
            | EndpointKind::Memset
            | EndpointKind::Graph,
            EndpointKind::CudaApi { .. },
        ) => true,
        (
            EndpointKind::NvtxRange {
                name_regex: start_name,
                domain: start_domain,
            },
            EndpointKind::NvtxRange {
                name_regex: end_name,
                domain: end_domain,
            },
        ) => start_name == end_name && start_domain == end_domain,
        (
            EndpointKind::SyscallEntry { name: start_name },
            EndpointKind::SyscallExit { name: end_name },
        ) => start_name == end_name,
        _ => false,
    }
}

/// A Driver API endpoint paired with GPU activity: the activity carries the
/// ID of the outermost API call, the Runtime one when the Runtime API made
/// the Driver call.
fn driver_api_with_activity(start: &EndpointKind, end: &EndpointKind) -> bool {
    let activity = |kind: &EndpointKind| {
        matches!(
            kind,
            EndpointKind::Kernel
                | EndpointKind::Memcpy
                | EndpointKind::Memset
                | EndpointKind::Graph
        )
    };
    let driver = |kind: &EndpointKind| matches!(kind, EndpointKind::CudaApi { domain, .. } if domain == "driver_api");
    (driver(start) && activity(end)) || (activity(start) && driver(end))
}

fn supports_stack_nested(start: &Endpoint, end: &Endpoint) -> bool {
    if !matches!(start.kind, EndpointKind::HostEntry)
        || !matches!(end.kind, EndpointKind::HostReturn)
    {
        return false;
    }
    let start = start
        .public
        .host
        .as_ref()
        .expect("host endpoint must resolve");
    let end = end
        .public
        .host
        .as_ref()
        .expect("host endpoint must resolve");
    start.binary_path == end.binary_path && start.file_offset == end.file_offset
}

/// Stream order measures the gap from one activity's end to the start of the
/// next activity on its stream, across kernels, copies, and memsets.
fn supports_stream_order(start: &Endpoint, end: &Endpoint) -> bool {
    let boundary = |endpoint: &Endpoint| {
        endpoint
            .public
            .cuda
            .as_ref()
            .and_then(|cuda| xprobe_protocol::activity_boundary(&cuda.event_type))
    };
    start.kind.needs_activity()
        && end.kind.needs_activity()
        && !start.kind.needs_graph_trace()
        && !end.kind.needs_graph_trace()
        && boundary(start) == Some(ActivityBoundary::End)
        && boundary(end) == Some(ActivityBoundary::Start)
}

fn check_selector_breadth(endpoint: &Endpoint, name: &str, warnings: &mut Vec<Warning>) {
    let broad_kernel = matches!(endpoint.kind, EndpointKind::Kernel)
        && endpoint.public.cuda.as_ref().is_some_and(|cuda| {
            cuda.kernel_name_regex
                .as_deref()
                .is_none_or(|pattern| matches!(pattern, ".*" | "^.*$"))
        });
    if broad_kernel {
        warnings.push(warning(
            "BROAD_EVENT_SELECTOR",
            &format!("{name} selector matches every GPU kernel activity"),
        ));
    }
}

fn issue(code: ErrorCode, message: String) -> ValidationIssue {
    ValidationIssue {
        code,
        message,
        details: BTreeMap::new(),
        hints: Vec::new(),
    }
}

/// What a loaded Agent leaves in the target.
fn loaded_agent(report: &ProcessReport, hip: bool) -> Option<Warning> {
    let (library, code, message) = if hip {
        (
            rocm::AGENT_LIBRARY,
            "ROCM_AGENT_ALREADY_LOADED",
            "the target holds the ROCm Agent, from an earlier measure or ROCP_TOOL_LIBRARIES; it stays mapped until the target exits, with its tracing off between captures, and keeps its last capture's record buffers (200 bytes per --max-events record, twice for triggers) until the next capture",
        )
    } else {
        (
            "libxprobe-cupti.so",
            "CUPTI_AGENT_ALREADY_LOADED",
            "an earlier measure loaded the CUPTI Agent; it stays mapped until the target exits, with CUPTI callbacks and activity off between captures, and keeps its last capture's record buffers (200 bytes per --max-events record, twice for triggers) until the next capture",
        )
    };
    let mapped = report.loaded_libraries.iter().find(|path| {
        Path::new(path.strip_suffix(" (deleted)").unwrap_or(path))
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(library))
    })?;
    let path = mapped.strip_suffix(" (deleted)").unwrap_or(mapped);
    let mut warning = warning(code, message);
    warning
        .details
        .insert("agent_path".to_owned(), serde_json::Value::from(path));
    warning.details.insert(
        "file_deleted".to_owned(),
        serde_json::Value::from(mapped.ends_with(" (deleted)")),
    );
    Some(warning)
}

/// Warnings for a kernel `name~` selector that may match nothing: CUPTI
/// reports the mangled symbol cut at 127 bytes, so a demangled name or an
/// end anchor usually misses. Hints from a kernel `--aggregate` avoid both.
#[must_use]
pub fn kernel_selector_warnings(selector: &str) -> Vec<Warning> {
    let Some(pattern) = selector
        .strip_prefix("cuda:")
        .or_else(|| selector.strip_prefix(rocm::SELECTOR_PREFIX))
        .and_then(|event| {
            event
                .strip_prefix("kernel_start:name~")
                .or_else(|| event.strip_prefix("kernel_end:name~"))
        })
    else {
        return Vec::new();
    };
    let mut warnings = Vec::new();
    if pattern.contains("::") || pattern.contains(' ') {
        warnings.push(warning(
            "KERNEL_SELECTOR_MAY_NOT_MATCH",
            "kernel names are mangled symbols (_ZN...), which contain no '::' or spaces, so a regex written from a demangled name may match nothing; start_selector_hint from a kernel --aggregate matches the recorded name",
        ));
    }
    if end_anchor_may_miss(pattern) {
        warnings.push(warning(
            "KERNEL_SELECTOR_MAY_NOT_MATCH",
            "kernel names longer than 127 bytes are cut, so a regex anchored at the end of the name matches only names that fit; start_selector_hint from a kernel --aggregate anchors at the start",
        ));
    }
    warnings
}

/// An end anchor misses cut names unless the regex is one escaped literal,
/// as `--aggregate` hints for complete names are, short enough to be a
/// whole recorded name.
fn end_anchor_may_miss(pattern: &str) -> bool {
    const SPECIAL: &str = "\\.^$|?*+()[]{}";
    let Some(body) = pattern.strip_suffix('$') else {
        return false;
    };
    // An escaped dollar is a literal, not an anchor.
    if body.ends_with('\\') && !body.ends_with("\\\\") {
        return false;
    }
    let Some(literal) = body.strip_prefix('^') else {
        return true;
    };
    let mut bytes = 0_usize;
    let mut characters = literal.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            match characters.next() {
                Some(escaped) if SPECIAL.contains(escaped) => bytes += 1,
                _ => return true,
            }
        } else if SPECIAL.contains(character) {
            return true;
        } else {
            bytes += character.len_utf8();
        }
    }
    bytes > xprobe_protocol::CUDA_RECORD_NAME_MAX_BYTES
}

fn warning(code: &str, message: &str) -> Warning {
    Warning {
        code: code.to_owned(),
        message: message.to_owned(),
        details: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests;
