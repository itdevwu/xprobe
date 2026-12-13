use std::{collections::BTreeMap, error::Error, fmt, path::Path};

use regex::Regex;
use xprobe_protocol::{
    ActivityBoundary, AgentActivation, EndpointSource, ErrorCode, EventType, HostProbeKind,
    MatchPolicy, MemcpyKind, PolicyRecommendation, PolicyRecommendationReason, ProcessReport,
    ResolvedCudaSelector, ResolvedLinuxSelector, SchemaVersion, ValidatedEndpoint, ValidationIssue,
    ValidationRequirements, ValidationResult, Warning,
};

use crate::{
    cupti_compat,
    inspect::{self, InspectError},
    resolve::{self, ResolveError},
    usdt::{self, UsdtError},
};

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
    let agent_activation = if !needs_cupti {
        AgentActivation::NotRequired
    } else if report.cuda.xprobe_cupti_loaded {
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
    check_cupti_compatibility(
        report,
        agent,
        &requirements,
        needs_graph_trace,
        &mut issues,
        &mut warnings,
    );
    check_graph_mix(&start, &end, &mut issues);
    if requirements.agent_activation == AgentActivation::AlreadyLoaded {
        warnings.extend(loaded_agent(report));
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

fn resolve_endpoint(
    report: &ProcessReport,
    selector: &str,
    endpoint: &'static str,
) -> Result<Endpoint, ValidateError> {
    if selector.starts_with("uprobe:") {
        let host = resolve::run(report, selector)
            .map_err(|source| ValidateError::Resolve { endpoint, source })?;
        let (event_type, kind, collectable) = match host.probe_kind {
            HostProbeKind::Uprobe => (EventType::HostFunctionEntry, EndpointKind::HostEntry, true),
            HostProbeKind::Uretprobe => {
                (EventType::HostFunctionExit, EndpointKind::HostReturn, true)
            }
            _ => unreachable!("resolve only returns userspace probe kinds"),
        };
        return Ok(Endpoint {
            public: ValidatedEndpoint {
                selector: selector.to_owned(),
                source: EndpointSource::Host,
                event_type,
                collectable,
                host: Some(host),
                linux: None,
                cuda: None,
            },
            kind,
        });
    }
    if selector.starts_with("syscall:") || selector.starts_with("tracepoint:") {
        let (linux, kind) = parse_linux_selector(selector)?;
        return Ok(Endpoint {
            public: ValidatedEndpoint {
                selector: selector.to_owned(),
                source: EndpointSource::Host,
                event_type: linux.event_type.clone(),
                collectable: true,
                host: None,
                linux: Some(linux),
                cuda: None,
            },
            kind,
        });
    }
    if selector.starts_with("python:") {
        let (linux, kind, collectable) = parse_python_selector(report, selector)?;
        return Ok(Endpoint {
            public: ValidatedEndpoint {
                selector: selector.to_owned(),
                source: EndpointSource::Host,
                event_type: linux.event_type.clone(),
                collectable,
                host: None,
                linux: Some(linux),
                cuda: None,
            },
            kind,
        });
    }

    let (cuda, kind, collectable) = parse_cuda_selector(selector)?;
    Ok(Endpoint {
        public: ValidatedEndpoint {
            selector: selector.to_owned(),
            source: EndpointSource::Cuda,
            event_type: cuda.event_type.clone(),
            collectable,
            host: None,
            linux: None,
            cuda: Some(cuda),
        },
        kind,
    })
}

fn parse_linux_selector(
    selector: &str,
) -> Result<(ResolvedLinuxSelector, EndpointKind), ValidateError> {
    let fields = selector.split(':').collect::<Vec<_>>();
    match fields.as_slice() {
        ["syscall", name, boundary] if valid_tracepoint_component(name) => {
            if !cfg!(target_arch = "x86_64") {
                return Err(ValidateError::InvalidSelector(
                    "syscall selectors currently require x86_64".to_owned(),
                ));
            }
            let syscall_number = syscall_number(name).ok_or_else(|| {
                ValidateError::InvalidSelector(format!(
                    "syscall {name:?} is not supported on x86_64"
                ))
            })?;
            let (event_type, kind) = match *boundary {
                "entry" => (
                    EventType::SyscallEntry,
                    EndpointKind::SyscallEntry {
                        name: (*name).to_owned(),
                    },
                ),
                "exit" => (
                    EventType::SyscallExit,
                    EndpointKind::SyscallExit {
                        name: (*name).to_owned(),
                    },
                ),
                _ => {
                    return Err(ValidateError::InvalidSelector(
                        "syscall boundary must be entry or exit".to_owned(),
                    ));
                }
            };
            Ok((
                ResolvedLinuxSelector {
                    event_type,
                    probe_kind: HostProbeKind::Syscall,
                    category: "syscalls".to_owned(),
                    name: (*name).to_owned(),
                    syscall_number: Some(syscall_number),
                    binary_path: None,
                    provider: None,
                },
                kind,
            ))
        }
        ["syscall", ..] => Err(ValidateError::InvalidSelector(
            "syscall selector must be syscall:<name>:<entry|exit>".to_owned(),
        )),
        ["tracepoint", category, name]
            if valid_tracepoint_component(category) && valid_tracepoint_component(name) =>
        {
            Ok((
                ResolvedLinuxSelector {
                    event_type: EventType::Tracepoint,
                    probe_kind: HostProbeKind::Tracepoint,
                    category: (*category).to_owned(),
                    name: (*name).to_owned(),
                    syscall_number: None,
                    binary_path: None,
                    provider: None,
                },
                EndpointKind::Tracepoint,
            ))
        }
        ["tracepoint", ..] => Err(ValidateError::InvalidSelector(
            "tracepoint selector must be tracepoint:<category>:<name>".to_owned(),
        )),
        _ => Err(ValidateError::InvalidSelector(
            "expected uprobe:, syscall:, tracepoint:, python:, or cuda: prefix".to_owned(),
        )),
    }
}

fn parse_python_selector(
    report: &ProcessReport,
    selector: &str,
) -> Result<(ResolvedLinuxSelector, EndpointKind, bool), ValidateError> {
    let (event_type, kind, name) = match selector {
        "python:gc_start" => (
            EventType::PythonGcStart,
            EndpointKind::PythonGcStart,
            "gc__start",
        ),
        "python:gc_end" => (
            EventType::PythonGcEnd,
            EndpointKind::PythonGcEnd,
            "gc__done",
        ),
        _ => {
            return Err(ValidateError::InvalidSelector(
                "Python selector must be python:<gc_start|gc_end>".to_owned(),
            ));
        }
    };
    let probes = usdt::find_python_gc_probes(report).map_err(ValidateError::Usdt)?;
    let binary_path = probes.map(|probes| probes.binary_path);
    let collectable = binary_path.is_some();
    Ok((
        ResolvedLinuxSelector {
            event_type,
            probe_kind: HostProbeKind::Usdt,
            category: "python".to_owned(),
            name: name.to_owned(),
            syscall_number: None,
            binary_path,
            provider: Some("python".to_owned()),
        },
        kind,
        collectable,
    ))
}

fn syscall_number(name: &str) -> Option<u32> {
    Some(match name {
        "read" => 0,
        "write" => 1,
        "close" => 3,
        "fstat" => 5,
        "poll" => 7,
        "lseek" => 8,
        "mmap" => 9,
        "mprotect" => 10,
        "munmap" => 11,
        "brk" => 12,
        "ioctl" => 16,
        "pread64" => 17,
        "pwrite64" => 18,
        "readv" => 19,
        "writev" => 20,
        "sched_yield" => 24,
        "mremap" => 25,
        "msync" => 26,
        "mincore" => 27,
        "madvise" => 28,
        "nanosleep" => 35,
        "getpid" => 39,
        "socket" => 41,
        "connect" => 42,
        "accept" => 43,
        "sendto" => 44,
        "recvfrom" => 45,
        "sendmsg" => 46,
        "recvmsg" => 47,
        "clone" => 56,
        "fork" => 57,
        "vfork" => 58,
        "execve" => 59,
        "exit" => 60,
        "wait4" => 61,
        "fcntl" => 72,
        "flock" => 73,
        "fsync" => 74,
        "fdatasync" => 75,
        "getdents" => 78,
        "futex" => 202,
        "sched_setaffinity" => 203,
        "sched_getaffinity" => 204,
        "gettid" => 186,
        "epoll_wait" => 232,
        "epoll_ctl" => 233,
        "tgkill" => 234,
        "openat" => 257,
        "newfstatat" => 262,
        "pselect6" => 270,
        "ppoll" => 271,
        "unshare" => 272,
        "splice" => 275,
        "epoll_pwait" => 281,
        "accept4" => 288,
        "eventfd2" => 290,
        "epoll_create1" => 291,
        "dup3" => 292,
        "pipe2" => 293,
        "preadv" => 295,
        "pwritev" => 296,
        "perf_event_open" => 298,
        "recvmmsg" => 299,
        "prlimit64" => 302,
        "sendmmsg" => 307,
        "getcpu" => 309,
        "process_vm_readv" => 310,
        "process_vm_writev" => 311,
        "sched_setattr" => 314,
        "sched_getattr" => 315,
        "seccomp" => 317,
        "getrandom" => 318,
        "memfd_create" => 319,
        "bpf" => 321,
        "execveat" => 322,
        "userfaultfd" => 323,
        "membarrier" => 324,
        "mlock2" => 325,
        "copy_file_range" => 326,
        "preadv2" => 327,
        "pwritev2" => 328,
        "statx" => 332,
        "rseq" => 334,
        "pidfd_send_signal" => 424,
        "io_uring_setup" => 425,
        "io_uring_enter" => 426,
        "io_uring_register" => 427,
        "pidfd_open" => 434,
        "clone3" => 435,
        "close_range" => 436,
        "openat2" => 437,
        "pidfd_getfd" => 438,
        "faccessat2" => 439,
        "process_madvise" => 440,
        "epoll_pwait2" => 441,
        "futex_waitv" => 449,
        _ => return None,
    })
}

fn valid_tracepoint_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn parse_cuda_selector(
    selector: &str,
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let fields: Vec<&str> = selector.splitn(3, ':').collect();
    if fields.first() != Some(&"cuda") || fields.len() < 2 {
        return Err(ValidateError::InvalidSelector(
            "expected uprobe:, syscall:, tracepoint:, or cuda: prefix".to_owned(),
        ));
    }

    match fields[1] {
        "kernel_start" | "kernel_end" => parse_kernel_selector(&fields),
        "memcpy_start" | "memcpy_end" => parse_memcpy_selector(&fields),
        "memset_start" | "memset_end" => parse_memset_selector(selector, &fields),
        "graph_start" | "graph_end" => parse_graph_selector(selector, &fields),
        "nvtx_range_start" | "nvtx_range_end" => parse_nvtx_selector(&fields),
        "runtime_api" | "driver_api" => parse_api_selector(selector),
        "launch_api" => parse_launch_selector(selector),
        event => Err(ValidateError::InvalidSelector(format!(
            "unsupported CUDA event {event:?}"
        ))),
    }
}

fn parse_kernel_selector(
    fields: &[&str],
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let event_type = match fields[1] {
        "kernel_start" => EventType::GpuKernelStart,
        "kernel_end" => EventType::GpuKernelEnd,
        _ => unreachable!("kernel parser only receives kernel events"),
    };
    let kernel_name_regex = match fields.get(2) {
        None => None,
        Some(filter) => {
            let pattern = filter.strip_prefix("name~").ok_or_else(|| {
                ValidateError::InvalidSelector(
                    "kernel filter must use name~<regular-expression>".to_owned(),
                )
            })?;
            if pattern.is_empty() {
                return Err(ValidateError::InvalidSelector(
                    "kernel name regular expression must not be empty".to_owned(),
                ));
            }
            Regex::new(pattern).map_err(|error| {
                ValidateError::InvalidSelector(format!(
                    "invalid kernel name regular expression: {error}"
                ))
            })?;
            Some(pattern.to_owned())
        }
    };
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: None,
            api_name: None,
            kernel_name_regex,
            nvtx_name_regex: None,
            memcpy_kind: None,
        },
        EndpointKind::Kernel,
        true,
    ))
}

fn parse_memcpy_selector(
    fields: &[&str],
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let event_type = match fields[1] {
        "memcpy_start" => EventType::GpuMemcpyStart,
        "memcpy_end" => EventType::GpuMemcpyEnd,
        _ => unreachable!("memcpy parser only receives memcpy events"),
    };
    let memcpy_kind = match fields.get(2) {
        None => None,
        Some(filter) => {
            let kind = filter.strip_prefix("kind=").ok_or_else(|| {
                ValidateError::InvalidSelector(
                    "memcpy filter must use kind=<HtoD|DtoH|DtoD|HtoH|PtoP>".to_owned(),
                )
            })?;
            Some(match kind {
                "HtoD" => MemcpyKind::HostToDevice,
                "DtoH" => MemcpyKind::DeviceToHost,
                "DtoD" => MemcpyKind::DeviceToDevice,
                "HtoH" => MemcpyKind::HostToHost,
                "PtoP" => MemcpyKind::PeerToPeer,
                _ => {
                    return Err(ValidateError::InvalidSelector(format!(
                        "unsupported memcpy kind {kind:?}"
                    )));
                }
            })
        }
    };
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: None,
            api_name: None,
            kernel_name_regex: None,
            nvtx_name_regex: None,
            memcpy_kind,
        },
        EndpointKind::Memcpy,
        true,
    ))
}

fn parse_memset_selector(
    selector: &str,
    fields: &[&str],
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    if fields.len() != 2 {
        return Err(ValidateError::InvalidSelector(format!(
            "memset selector {selector:?} does not accept a filter"
        )));
    }
    let event_type = match fields[1] {
        "memset_start" => EventType::GpuMemsetStart,
        "memset_end" => EventType::GpuMemsetEnd,
        _ => unreachable!("memset parser only receives memset events"),
    };
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: None,
            api_name: None,
            kernel_name_regex: None,
            nvtx_name_regex: None,
            memcpy_kind: None,
        },
        EndpointKind::Memset,
        true,
    ))
}

fn parse_graph_selector(
    selector: &str,
    fields: &[&str],
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    if fields.len() != 2 {
        return Err(ValidateError::InvalidSelector(format!(
            "graph selector {selector:?} does not accept a filter"
        )));
    }
    let event_type = match fields[1] {
        "graph_start" => EventType::GpuGraphStart,
        "graph_end" => EventType::GpuGraphEnd,
        _ => unreachable!("graph parser only receives graph events"),
    };
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: None,
            api_name: None,
            kernel_name_regex: None,
            nvtx_name_regex: None,
            memcpy_kind: None,
        },
        EndpointKind::Graph,
        true,
    ))
}

fn parse_nvtx_selector(
    fields: &[&str],
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let event_type = match fields[1] {
        "nvtx_range_start" => EventType::NvtxRangeStart,
        "nvtx_range_end" => EventType::NvtxRangeEnd,
        _ => unreachable!("NVTX parser only receives NVTX range events"),
    };
    let Some(filter) = fields.get(2) else {
        return Err(ValidateError::InvalidSelector(
            "NVTX range selector requires name~<bounded-regular-expression>".to_owned(),
        ));
    };
    let (filter, domain) = xprobe_protocol::split_nvtx_domain(filter);
    if domain == Some("") {
        return Err(ValidateError::InvalidSelector(
            "NVTX range domain=<name> needs a name".to_owned(),
        ));
    }
    if domain.is_some_and(|domain| domain.len() >= 128) {
        return Err(ValidateError::InvalidSelector(
            "NVTX range domain=<name> must be shorter than 128 bytes".to_owned(),
        ));
    }
    let pattern = filter.strip_prefix("name~").ok_or_else(|| {
        ValidateError::InvalidSelector(
            "NVTX range filter must use name~<bounded-regular-expression>".to_owned(),
        )
    })?;
    Regex::new(pattern).map_err(|error| {
        ValidateError::InvalidSelector(format!(
            "invalid NVTX range name regular expression: {error}"
        ))
    })?;
    if !is_bounded_name_regex(pattern) {
        return Err(ValidateError::InvalidSelector(
            "NVTX range name must reduce to one nonempty exact, prefix, suffix, or contains filter shorter than 128 bytes".to_owned(),
        ));
    }
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: None,
            api_name: None,
            kernel_name_regex: None,
            nvtx_name_regex: Some(pattern.to_owned()),
            memcpy_kind: None,
        },
        EndpointKind::NvtxRange {
            name_regex: pattern.to_owned(),
            domain: domain.map(str::to_owned),
        },
        true,
    ))
}

fn is_bounded_name_regex(pattern: &str) -> bool {
    const CANDIDATES: [(&str, &str); 8] = [
        ("^", "$"),
        ("^", ".*"),
        (".*", "$"),
        (".*", ".*"),
        ("^", ""),
        ("", "$"),
        (".*", ""),
        ("", ""),
    ];
    CANDIDATES.iter().any(|(prefix, suffix)| {
        pattern
            .strip_prefix(prefix)
            .and_then(|value| value.strip_suffix(suffix))
            .and_then(regex_literal)
            .is_some_and(|literal| !literal.is_empty() && literal.len() < 128)
    })
}

fn regex_literal(pattern: &str) -> Option<String> {
    let mut literal = String::with_capacity(pattern.len());
    let mut characters = pattern.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            let escaped = characters.next()?;
            if escaped.is_ascii_alphanumeric() {
                return None;
            }
            literal.push(escaped);
        } else if ".+*?()|[]{}^$".contains(character) {
            return None;
        } else {
            literal.push(character);
        }
    }
    Some(literal)
}

fn parse_api_selector(
    selector: &str,
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let fields: Vec<&str> = selector.split(':').collect();
    if fields.len() != 4 || fields[2].is_empty() {
        return Err(ValidateError::InvalidSelector(
            "CUDA API selector must be cuda:<runtime_api|driver_api>:<name>:<entry|exit>"
                .to_owned(),
        ));
    }
    let event_type = match fields[3] {
        "entry" => EventType::CudaApiEntry,
        "exit" => EventType::CudaApiExit,
        _ => {
            return Err(ValidateError::InvalidSelector(
                "CUDA API boundary must be entry or exit".to_owned(),
            ));
        }
    };
    let domain = fields[1].to_owned();
    let name = fields[2].to_owned();
    let collectable = matches!(domain.as_str(), "runtime_api" | "driver_api");
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: Some(domain.clone()),
            api_name: Some(name.clone()),
            kernel_name_regex: None,
            nvtx_name_regex: None,
            memcpy_kind: None,
        },
        EndpointKind::CudaApi { domain, name },
        collectable,
    ))
}

/// `cuda:launch_api:<entry|exit>`: every Runtime and Driver kernel launch.
fn parse_launch_selector(
    selector: &str,
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let event_type = match selector.split(':').collect::<Vec<_>>().as_slice() {
        ["cuda", "launch_api", "entry"] => EventType::CudaApiEntry,
        ["cuda", "launch_api", "exit"] => EventType::CudaApiExit,
        _ => {
            return Err(ValidateError::InvalidSelector(
                "CUDA launch selector must be cuda:launch_api:<entry|exit>".to_owned(),
            ));
        }
    };
    Ok((
        ResolvedCudaSelector {
            event_type,
            api_domain: Some("launch_api".to_owned()),
            api_name: None,
            kernel_name_regex: None,
            nvtx_name_regex: None,
            memcpy_kind: None,
        },
        EndpointKind::CudaApi {
            domain: "launch_api".to_owned(),
            name: "*".to_owned(),
        },
        true,
    ))
}

fn parse_match_policy(policy: &str) -> Result<MatchPolicy, ValidateError> {
    match policy {
        "exact" => Ok(MatchPolicy::Exact),
        "first-after" | "first_after" => Ok(MatchPolicy::FirstAfter),
        "nearest" => Ok(MatchPolicy::Nearest),
        "stack-nested" | "stack_nested" => Ok(MatchPolicy::StackNested),
        "stream-order" | "stream_order" => Ok(MatchPolicy::StreamOrder),
        _ => Err(ValidateError::InvalidCorrelationPolicy(policy.to_owned())),
    }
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
            "measure must inject the xprobe CUPTI agent into the target process",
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
        if requirements.needs_cupti_callback && !report.capabilities.cuda_callback {
            issues.push(issue(
                ErrorCode::CuptiNotAvailable,
                "CUPTI callback collection is unavailable for the target".to_owned(),
            ));
        }
        if requirements.needs_cupti_activity && !report.capabilities.cuda_activity {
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
            &format!("{name} selector matches every CUDA kernel activity"),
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

/// What an Agent loaded by an earlier measure leaves in the target.
fn loaded_agent(report: &ProcessReport) -> Option<Warning> {
    let mapped = report.loaded_libraries.iter().find(|path| {
        Path::new(path.strip_suffix(" (deleted)").unwrap_or(path))
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("libxprobe-cupti.so"))
    })?;
    let path = mapped.strip_suffix(" (deleted)").unwrap_or(mapped);
    let mut warning = warning(
        "CUPTI_AGENT_ALREADY_LOADED",
        "an earlier measure loaded the CUPTI Agent; it stays mapped until the target exits, with CUPTI callbacks and activity off between captures, and keeps its last capture's record buffers (200 bytes per --max-events record, twice for triggers) until the next capture",
    );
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
        .strip_prefix("cuda:kernel_start:name~")
        .or_else(|| selector.strip_prefix("cuda:kernel_end:name~"))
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
mod tests {
    use xprobe_protocol::{
        AgentActivation, ElfObjectKind, EndpointSource, EventType, HostProbeKind, MatchPolicy,
        MemcpyKind, PolicyRecommendationReason, ProcessMapping, ResolvedLinuxSelector,
        ResolvedProbe, SchemaVersion, TargetIdentity, ValidatedEndpoint,
    };

    use super::{
        Endpoint, EndpointKind, parse_cuda_selector, parse_linux_selector, parse_match_policy,
        recommend_policy, run,
    };
    use crate::inspect;

    #[test]
    fn parses_supported_cuda_selectors_and_policies() {
        let (api, _, collectable) =
            parse_cuda_selector("cuda:runtime_api:cudaLaunchKernel:exit").unwrap();
        assert_eq!(api.api_name.as_deref(), Some("cudaLaunchKernel"));
        assert!(collectable);

        let (kernel, _, collectable) =
            parse_cuda_selector("cuda:kernel_start:name~flash_(fwd|bwd):sm90").unwrap();
        assert_eq!(
            kernel.kernel_name_regex.as_deref(),
            Some("flash_(fwd|bwd):sm90")
        );
        assert!(collectable);

        let (memcpy, _, collectable) = parse_cuda_selector("cuda:memcpy_end:kind=HtoD").unwrap();
        assert_eq!(memcpy.memcpy_kind, Some(MemcpyKind::HostToDevice));
        assert!(collectable);

        let (memset, _, collectable) = parse_cuda_selector("cuda:memset_start").unwrap();
        assert_eq!(memset.event_type, EventType::GpuMemsetStart);
        assert!(collectable);

        let (nvtx, _, collectable) =
            parse_cuda_selector("cuda:nvtx_range_start:name~^forward$").unwrap();
        assert_eq!(nvtx.event_type, EventType::NvtxRangeStart);
        assert_eq!(nvtx.nvtx_name_regex.as_deref(), Some("^forward$"));
        assert!(collectable);
        let (in_domain, _, _) =
            parse_cuda_selector("cuda:nvtx_range_start:domain=serving:name~^forward$").unwrap();
        assert_eq!(in_domain.nvtx_name_regex.as_deref(), Some("^forward$"));
        assert!(parse_cuda_selector("cuda:nvtx_range_start:domain=:name~^forward$").is_err());
        let long_domain = format!(
            "cuda:nvtx_range_start:domain={}:name~^forward$",
            "d".repeat(128)
        );
        assert!(parse_cuda_selector(&long_domain).is_err());
        assert_eq!(
            parse_match_policy("first-after").unwrap(),
            MatchPolicy::FirstAfter
        );
    }

    #[test]
    fn rejects_invalid_filters_and_policies() {
        assert!(parse_cuda_selector("cuda:kernel_start:name~[").is_err());
        assert!(parse_cuda_selector("cuda:memcpy_start:kind=sideways").is_err());
        assert!(parse_cuda_selector("cuda:nvtx_range_start").is_err());
        assert!(parse_cuda_selector("cuda:nvtx_range_start:name~(forward|backward)").is_err());
        assert!(parse_match_policy("probably-near").is_err());
    }

    #[test]
    fn parses_named_syscalls_and_tracepoints() {
        let (syscall, kind) = parse_linux_selector("syscall:mmap:entry").unwrap();
        assert_eq!(syscall.event_type, EventType::SyscallEntry);
        assert_eq!(syscall.probe_kind, HostProbeKind::Syscall);
        assert_eq!(syscall.category, "syscalls");
        assert_eq!(syscall.name, "mmap");
        assert_eq!(
            kind,
            EndpointKind::SyscallEntry {
                name: "mmap".to_owned()
            }
        );

        let (tracepoint, kind) = parse_linux_selector("tracepoint:sched:sched_switch").unwrap();
        assert_eq!(tracepoint.event_type, EventType::Tracepoint);
        assert_eq!(tracepoint.probe_kind, HostProbeKind::Tracepoint);
        assert_eq!(tracepoint.category, "sched");
        assert_eq!(tracepoint.name, "sched_switch");
        assert_eq!(kind, EndpointKind::Tracepoint);

        assert!(parse_linux_selector("syscall:mmap:return").is_err());
        assert!(parse_linux_selector("tracepoint:sched:sched-switch").is_err());
    }

    #[test]
    fn recommends_exact_matching_for_one_syscall_lifecycle() {
        let endpoint = |selector: &str, event_type, kind, linux| Endpoint {
            public: ValidatedEndpoint {
                selector: selector.to_owned(),
                source: EndpointSource::Host,
                event_type,
                collectable: true,
                host: None,
                linux: Some(linux),
                cuda: None,
            },
            kind,
        };
        let start = endpoint(
            "syscall:mmap:entry",
            EventType::SyscallEntry,
            EndpointKind::SyscallEntry {
                name: "mmap".to_owned(),
            },
            ResolvedLinuxSelector {
                event_type: EventType::SyscallEntry,
                probe_kind: HostProbeKind::Syscall,
                category: "syscalls".to_owned(),
                name: "mmap".to_owned(),
                syscall_number: Some(9),
                binary_path: None,
                provider: None,
            },
        );
        let end = endpoint(
            "syscall:mmap:exit",
            EventType::SyscallExit,
            EndpointKind::SyscallExit {
                name: "mmap".to_owned(),
            },
            ResolvedLinuxSelector {
                event_type: EventType::SyscallExit,
                probe_kind: HostProbeKind::Syscall,
                category: "syscalls".to_owned(),
                name: "mmap".to_owned(),
                syscall_number: Some(9),
                binary_path: None,
                provider: None,
            },
        );

        let recommendation = recommend_policy(&start, &end);
        assert_eq!(recommendation.policy, MatchPolicy::Exact);
        assert_eq!(
            recommendation.reason,
            PolicyRecommendationReason::DeterministicCorrelationKey
        );
    }

    #[test]
    fn reports_missing_cupti_without_failing_validation() {
        let report = inspect::run(std::process::id()).unwrap();
        let result = run(
            &report,
            "cuda:runtime_api:cudaLaunchKernel:exit",
            "cuda:kernel_start:name~test.*",
            "exact",
            None,
        )
        .unwrap();
        assert!(result.valid);
        assert_eq!(result.policy_recommendation.policy, MatchPolicy::Exact);
        assert_eq!(
            result.policy_recommendation.reason,
            PolicyRecommendationReason::DeterministicCorrelationKey
        );
        assert_eq!(
            result.requirements.agent_activation,
            AgentActivation::InjectionRequired
        );
        assert!(result.requirements.target_mutation);
        assert_eq!(
            result.issues,
            Vec::<xprobe_protocol::ValidationIssue>::new()
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.code == "TARGET_PROCESS_WILL_BE_MODIFIED")
        );
    }

    #[test]
    fn launch_api_selects_every_launch_api_and_pairs_exactly_with_kernels() {
        let (launch, kind, collectable) = parse_cuda_selector("cuda:launch_api:exit").unwrap();
        assert_eq!(launch.event_type, EventType::CudaApiExit);
        assert_eq!(launch.api_domain.as_deref(), Some("launch_api"));
        assert_eq!(launch.api_name, None);
        assert!(collectable);
        assert!(matches!(kind, EndpointKind::CudaApi { .. }));
        for invalid in [
            "cuda:launch_api:cuLaunchKernel:exit",
            "cuda:launch_api:return",
            "cuda:launch_api",
        ] {
            assert!(parse_cuda_selector(invalid).is_err(), "{invalid}");
        }

        let report = inspect::run(std::process::id()).unwrap();
        let result = run(
            &report,
            "cuda:launch_api:exit",
            "cuda:kernel_start:name~test.*",
            "exact",
            None,
        )
        .unwrap();
        assert!(result.valid, "{:?}", result.issues);
        assert_eq!(
            result.policy_recommendation.reason,
            PolicyRecommendationReason::DeterministicCorrelationKey
        );
    }

    #[test]
    fn any_cuda_api_pairs_exactly_with_the_activity_it_issued() {
        let report = inspect::run(std::process::id()).unwrap();
        for (from, to) in [
            (
                "cuda:runtime_api:cudaMemcpyAsync:entry",
                "cuda:memcpy_start:kind=HtoD",
            ),
            ("cuda:memset_end", "cuda:runtime_api:cudaMemsetAsync:exit"),
            (
                "cuda:runtime_api:cudaGraphLaunch:entry",
                "cuda:kernel_start",
            ),
        ] {
            let result = run(&report, from, to, "exact", None).unwrap();
            assert!(result.valid, "{from} -> {to}: {:?}", result.issues);
            assert_eq!(
                result.policy_recommendation.reason,
                PolicyRecommendationReason::DeterministicCorrelationKey,
                "{from} -> {to}"
            );
            assert!(
                result
                    .warnings
                    .iter()
                    .all(|warning| warning.code != "DRIVER_API_CORRELATION")
            );
        }
        let driver = run(
            &report,
            "cuda:driver_api:cuMemcpyHtoDAsync_v2:exit",
            "cuda:memcpy_start",
            "exact",
            None,
        )
        .unwrap();
        assert!(driver.valid, "{:?}", driver.issues);
        assert!(
            driver
                .warnings
                .iter()
                .any(|warning| warning.code == "DRIVER_API_CORRELATION")
        );
        // Two different activities never share an ID.
        let copy_after_kernel = run(
            &report,
            "cuda:kernel_end",
            "cuda:memcpy_start",
            "exact",
            None,
        )
        .unwrap();
        assert!(!copy_after_kernel.valid);
    }

    #[test]
    fn accepts_exact_kernel_duration_when_agent_is_available() {
        let mut report = inspect::run(std::process::id()).unwrap();
        report.cuda.xprobe_cupti_loaded = true;
        report.capabilities.cuda_callback = true;
        report.capabilities.cuda_activity = true;
        report
            .loaded_libraries
            .push("/opt/venv/lib/xprobe/cuda12/libxprobe-cupti.so (deleted)".to_owned());
        let result = run(
            &report,
            "cuda:kernel_start:name~test.*",
            "cuda:kernel_end:name~test.*",
            "exact",
            None,
        )
        .unwrap();
        assert!(result.valid);
        let loaded = result
            .warnings
            .iter()
            .find(|warning| warning.code == "CUPTI_AGENT_ALREADY_LOADED")
            .unwrap();
        assert_eq!(
            loaded.details["agent_path"],
            "/opt/venv/lib/xprobe/cuda12/libxprobe-cupti.so"
        );
        assert_eq!(loaded.details["file_deleted"], true);
        assert_eq!(
            result.requirements.agent_activation,
            AgentActivation::AlreadyLoaded
        );
        assert!(!result.requirements.target_mutation);
        assert!(!result.requirements.needs_clock_alignment);
        assert_eq!(
            result.issues,
            Vec::<xprobe_protocol::ValidationIssue>::new()
        );
    }

    #[test]
    fn follows_loaded_cupti_and_warns_about_another_cudart() {
        let mut report = inspect::run(std::process::id()).unwrap();
        report.cuda.xprobe_cupti_loaded = true;
        report.capabilities.cuda_callback = true;
        report.capabilities.cuda_activity = true;
        report.loaded_libraries.extend(
            [
                "/venv/nvidia/cu13/lib/libcudart.so.13",
                "/venv/nvidia/cu13/lib/libcupti.so.13",
                "/venv/nvidia/cuda_runtime/lib/libcudart.so.12",
            ]
            .map(str::to_owned),
        );
        let result = run(
            &report,
            "cuda:kernel_start",
            "cuda:kernel_end",
            "exact",
            None,
        )
        .unwrap();
        assert!(result.valid, "{:?}", result.issues);
        let extra = result
            .warnings
            .iter()
            .find(|warning| warning.code == "EXTRA_CUDA_RUNTIME")
            .unwrap();
        assert_eq!(extra.details["cuda_major"], 13);
        assert_eq!(
            extra.details["other_runtime_majors"],
            serde_json::json!([12])
        );
    }

    /// A target with the Agent loaded and the given CUDA major's libcupti.
    fn loaded_cuda_report(major: u32) -> xprobe_protocol::ProcessReport {
        let mut report = inspect::run(std::process::id()).unwrap();
        report.cuda.xprobe_cupti_loaded = true;
        report.capabilities.cuda_callback = true;
        report.capabilities.cuda_activity = true;
        report
            .loaded_libraries
            .push(format!("/usr/local/cuda/lib64/libcupti.so.{major}"));
        report
    }

    fn codes(result: &xprobe_protocol::ValidationResult) -> Vec<xprobe_protocol::ErrorCode> {
        result.issues.iter().map(|issue| issue.code).collect()
    }

    #[test]
    fn two_cupti_majors_name_their_files_and_how_to_pick_one() {
        let mut report = loaded_cuda_report(13);
        report
            .loaded_libraries
            .push("/venv/nvidia/cuda_cupti/lib/libcupti.so.12".to_owned());
        let result = run(
            &report,
            "cuda:kernel_start",
            "cuda:kernel_end",
            "exact",
            None,
        )
        .unwrap();
        let issue = &result.issues[0];
        assert_eq!(
            issue.code,
            xprobe_protocol::ErrorCode::UnsupportedCudaVersion
        );
        assert_eq!(
            issue.details["paths"],
            serde_json::json!([
                "/usr/local/cuda/lib64/libcupti.so.13",
                "/venv/nvidia/cuda_cupti/lib/libcupti.so.12"
            ])
        );
        assert!(issue.hints.iter().any(|hint| hint.contains("--agent")));
    }

    #[test]
    fn graph_endpoints_need_their_own_capture() {
        let report = loaded_cuda_report(13);
        let graph = run(&report, "cuda:graph_start", "cuda:graph_end", "exact", None).unwrap();
        assert!(graph.valid, "{:?}", graph.issues);
        let launch = run(
            &report,
            "cuda:runtime_api:cudaGraphLaunch:entry",
            "cuda:graph_end",
            "exact",
            None,
        )
        .unwrap();
        assert!(launch.valid, "{:?}", launch.issues);

        let mixed = run(
            &report,
            "cuda:graph_start",
            "cuda:kernel_end",
            "first-after",
            None,
        )
        .unwrap();
        assert!(!mixed.valid);
        assert!(codes(&mixed).contains(&xprobe_protocol::ErrorCode::InvalidEventSelector));

        // Stream order records every kernel instead of graph replays.
        let stream_order = run(
            &report,
            "cuda:graph_end",
            "cuda:graph_start",
            "stream-order",
            None,
        )
        .unwrap();
        assert!(!stream_order.valid);
        assert_eq!(
            codes(&stream_order),
            vec![xprobe_protocol::ErrorCode::InvalidCorrelationPolicy]
        );
    }

    #[test]
    fn warns_that_cuda_12_delivers_graph_records_at_stop() {
        let warned = |major| {
            run(
                &loaded_cuda_report(major),
                "cuda:graph_start",
                "cuda:graph_end",
                "exact",
                None,
            )
            .unwrap()
            .warnings
            .iter()
            .any(|warning| warning.code == "GRAPH_RECORDS_AT_STOP_ONLY")
        };
        assert!(warned(12));
        assert!(!warned(13));
        let kernels = run(
            &loaded_cuda_report(12),
            "cuda:kernel_start",
            "cuda:kernel_end",
            "exact",
            None,
        )
        .unwrap();
        assert!(
            kernels
                .warnings
                .iter()
                .all(|warning| warning.code != "GRAPH_RECORDS_AT_STOP_ONLY")
        );
    }

    #[test]
    fn warns_about_kernel_selectors_that_may_match_nothing() {
        let codes = |selector: &str| {
            super::kernel_selector_warnings(selector)
                .into_iter()
                .map(|warning| warning.code)
                .collect::<Vec<_>>()
        };
        // Demangled names and end anchors usually miss the recorded name.
        assert_eq!(
            codes("cuda:kernel_start:name~at::native::vectorized_elementwise_kernel"),
            ["KERNEL_SELECTOR_MAY_NOT_MATCH"]
        );
        assert_eq!(
            codes("cuda:kernel_end:name~gemm_kernel$"),
            ["KERNEL_SELECTOR_MAY_NOT_MATCH"]
        );
        assert_eq!(
            codes("cuda:kernel_end:name~^_ZN.*gemm_kernel$"),
            ["KERNEL_SELECTOR_MAY_NOT_MATCH"]
        );
        assert_eq!(
            codes("cuda:kernel_end:name~^.*gemm$"),
            ["KERNEL_SELECTOR_MAY_NOT_MATCH"]
        );
        let long_literal = format!("cuda:kernel_start:name~^{}$", "a".repeat(128));
        assert_eq!(codes(&long_literal), ["KERNEL_SELECTOR_MAY_NOT_MATCH"]);
        assert_eq!(
            codes(r"cuda:kernel_start:name~^_ZN6xprobe4slowEv\.cold$"),
            Vec::<String>::new()
        );
        // Hints from --aggregate, prefixes, and other endpoints pass.
        assert_eq!(
            codes("cuda:kernel_start:name~^_ZN2at6native29vectorized$"),
            Vec::<String>::new()
        );
        assert_eq!(
            codes("cuda:kernel_start:name~^_ZN2at6native"),
            Vec::<String>::new()
        );
        assert_eq!(
            codes("cuda:kernel_start:name~price\\$"),
            Vec::<String>::new()
        );
        assert_eq!(codes("cuda:kernel_start"), Vec::<String>::new());
        assert_eq!(
            codes("cuda:nvtx_range_start:name~aten::mm"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn exact_nvtx_pairs_need_the_same_domain() {
        let report = inspect::run(std::process::id()).unwrap();
        let mismatched = run(
            &report,
            "cuda:nvtx_range_start:domain=serving:name~^step$",
            "cuda:nvtx_range_end:domain=batch:name~^step$",
            "exact",
            None,
        )
        .unwrap();
        assert!(
            mismatched
                .issues
                .iter()
                .any(|issue| issue.code == xprobe_protocol::ErrorCode::InvalidCorrelationPolicy)
        );
        let matched = run(
            &report,
            "cuda:nvtx_range_start:domain=serving:name~^step$",
            "cuda:nvtx_range_end:domain=serving:name~^step$",
            "exact",
            None,
        )
        .unwrap();
        assert!(matched.issues.is_empty(), "{:?}", matched.issues);
    }

    #[test]
    fn nvtx_ranges_attach_to_a_running_target() {
        let report = inspect::run(std::process::id()).unwrap();
        let result = run(
            &report,
            "cuda:nvtx_range_start:name~^forward$",
            "cuda:nvtx_range_end:name~^forward$",
            "exact",
            None,
        )
        .unwrap();

        assert!(result.requirements.needs_nvtx);
        assert_eq!(
            result.requirements.agent_activation,
            AgentActivation::InjectionRequired
        );
        assert!(result.requirements.target_mutation);
        assert!(
            result
                .issues
                .iter()
                .all(|issue| issue.code != xprobe_protocol::ErrorCode::CuptiAgentNotLoaded)
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.code == "NVTX_ATTACHED_AFTER_START")
        );
        assert_eq!(result.policy_recommendation.policy, MatchPolicy::Exact);
    }

    #[test]
    fn recommends_stack_matching_for_host_function_spans() {
        let endpoint = |selector: &str, event_type, kind, probe_kind| Endpoint {
            public: ValidatedEndpoint {
                selector: selector.to_owned(),
                source: EndpointSource::Host,
                event_type,
                collectable: true,
                host: Some(ResolvedProbe {
                    schema_version: SchemaVersion::current(),
                    ok: true,
                    target: TargetIdentity {
                        pid: 1,
                        process_start_time: 1,
                    },
                    selector: selector.to_owned(),
                    binary_path: "/srv/app".to_owned(),
                    build_id: None,
                    object_kind: ElfObjectKind::Executable,
                    probe_kind,
                    symbol: Some("work".to_owned()),
                    symbol_demangled: None,
                    symbol_virtual_address: Some(0x1000),
                    symbol_size: Some(16),
                    file_offset: 0x1000,
                    runtime_address: 0x0040_1000,
                    mapping: ProcessMapping {
                        start_address: 0x0040_0000,
                        end_address: 0x0050_0000,
                        file_offset: 0,
                    },
                }),
                linux: None,
                cuda: None,
            },
            kind,
        };
        let start = endpoint(
            "uprobe:/srv/app:work:entry",
            EventType::HostFunctionEntry,
            EndpointKind::HostEntry,
            HostProbeKind::Uprobe,
        );
        let end = endpoint(
            "uprobe:/srv/app:work:return",
            EventType::HostFunctionExit,
            EndpointKind::HostReturn,
            HostProbeKind::Uretprobe,
        );
        let recommendation = recommend_policy(&start, &end);
        assert_eq!(recommendation.policy, MatchPolicy::StackNested);
        assert_eq!(
            recommendation.reason,
            PolicyRecommendationReason::HostCallFrame
        );
        assert!(
            recommendation
                .compatible_policies
                .contains(&MatchPolicy::Nearest)
        );
    }

    #[test]
    fn accepts_api_to_kernel_when_normalized_agent_is_available() {
        let mut report = inspect::run(std::process::id()).unwrap();
        report.cuda.xprobe_cupti_loaded = true;
        report.capabilities.cuda_callback = true;
        report.capabilities.cuda_activity = true;
        let result = run(
            &report,
            "cuda:runtime_api:cudaLaunchKernel:entry",
            "cuda:kernel_start:name~test.*",
            "exact",
            None,
        )
        .unwrap();
        assert!(result.valid);
        assert!(result.requirements.needs_clock_alignment);
        assert_eq!(
            result.issues,
            Vec::<xprobe_protocol::ValidationIssue>::new()
        );
    }
}
