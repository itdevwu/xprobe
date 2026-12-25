//! Parsing and resolving the endpoint selectors that validate checks.

use regex::Regex;
use xprobe_protocol::{
    EndpointSource, EventType, HostProbeKind, MatchPolicy, MemcpyKind, ProcessReport,
    ResolvedCudaSelector, ResolvedLinuxSelector, ValidatedEndpoint,
};

use super::{Endpoint, EndpointKind, ValidateError};
use crate::{resolve, syscalls, usdt};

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
            let syscall_number = syscalls::number(name).ok_or_else(|| {
                ValidateError::InvalidSelector(format!(
                    "syscall {name:?} is not supported on {}{}",
                    syscalls::ARCH,
                    if syscalls::ARCH == "aarch64" {
                        "; its generic table has ppoll, pselect6, epoll_pwait, and clone instead of poll, select, epoll_wait, and fork"
                    } else {
                        ""
                    }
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
            "expected uprobe:, syscall:, tracepoint:, python:, cuda:, or hip: prefix".to_owned(),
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

fn valid_tracepoint_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// `hip:` selectors share CUDA's grammar. HIP has no Driver API domain, and
/// rocprofiler-sdk reports neither memsets (HIP runs them as kernels) nor
/// NVTX, so those are refused with what to use instead.
fn parse_hip_selector(
    selector: &str,
    rest: &str,
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    let event = rest.split(':').next().unwrap_or("");
    let unsupported = match event {
        "runtime_api" | "launch_api" | "kernel_start" | "kernel_end" | "memcpy_start"
        | "memcpy_end" => None,
        "driver_api" => Some("HIP has no driver_api; use hip:runtime_api"),
        "memset_start" | "memset_end" => {
            Some("HIP runs memsets as kernels; use hip:kernel_* or hip:runtime_api:hipMemset*")
        }
        "graph_start" | "graph_end" => Some(
            "whole-graph timing is not implemented for HIP graphs; use hip:runtime_api:hipGraphLaunch and hip:kernel_*",
        ),
        "nvtx_range_start" | "nvtx_range_end" => {
            Some("ROCTx ranges are not implemented for HIP targets")
        }
        _ => Some("expected runtime_api, launch_api, kernel_*, or memcpy_*"),
    };
    if let Some(reason) = unsupported {
        return Err(ValidateError::InvalidSelector(format!(
            "unsupported HIP selector {selector:?}: {reason}"
        )));
    }
    let (mut resolved, mut kind, collectable) = parse_cuda_selector(&format!("cuda:{rest}"))?;
    if let EndpointKind::CudaApi { domain, .. } = &mut kind {
        let hip_domain = if event == "launch_api" {
            xprobe_protocol::HIP_LAUNCH_API
        } else {
            xprobe_protocol::HIP_RUNTIME_API
        };
        hip_domain.clone_into(domain);
        resolved.api_domain = Some(hip_domain.to_owned());
    }
    Ok((resolved, kind, collectable))
}

pub(super) fn parse_cuda_selector(
    selector: &str,
) -> Result<(ResolvedCudaSelector, EndpointKind, bool), ValidateError> {
    if let Some(rest) = selector.strip_prefix(crate::rocm::SELECTOR_PREFIX) {
        return parse_hip_selector(selector, rest);
    }
    let fields: Vec<&str> = selector.splitn(3, ':').collect();
    if fields.first() != Some(&"cuda") || fields.len() < 2 {
        return Err(ValidateError::InvalidSelector(
            "expected uprobe:, syscall:, tracepoint:, python:, cuda:, or hip: prefix".to_owned(),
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
