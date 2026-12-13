//! Parsing and resolving the endpoint selectors that validate checks.

use regex::Regex;
use xprobe_protocol::{
    EndpointSource, EventType, HostProbeKind, MatchPolicy, MemcpyKind, ProcessReport,
    ResolvedCudaSelector, ResolvedLinuxSelector, ValidatedEndpoint,
};

use super::{Endpoint, EndpointKind, ValidateError};
use crate::{resolve, usdt};

pub(super) fn resolve_endpoint(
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

pub(super) fn parse_linux_selector(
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

pub(super) fn parse_cuda_selector(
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

pub(super) fn parse_match_policy(policy: &str) -> Result<MatchPolicy, ValidateError> {
    match policy {
        "exact" => Ok(MatchPolicy::Exact),
        "first-after" | "first_after" => Ok(MatchPolicy::FirstAfter),
        "nearest" => Ok(MatchPolicy::Nearest),
        "stack-nested" | "stack_nested" => Ok(MatchPolicy::StackNested),
        "stream-order" | "stream_order" => Ok(MatchPolicy::StreamOrder),
        _ => Err(ValidateError::InvalidCorrelationPolicy(policy.to_owned())),
    }
}
