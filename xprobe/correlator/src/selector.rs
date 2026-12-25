//! Event selectors parsed from the CLI syntax and matched against events.

use std::collections::BTreeSet;

use regex::Regex;
use xprobe_protocol::{
    ActivityBoundary, Event, EventType, HostProbeKind, MemcpyKind, activity_boundary, is_rocm_event,
};

use super::{MeasureError, policies::correlation_key};

#[derive(Debug)]
pub(super) enum Selector {
    Host {
        event_type: EventType,
        probe_kind: HostProbeKind,
        binary_path: String,
        target: HostTarget,
    },
    Syscall {
        event_type: EventType,
        name: String,
    },
    Tracepoint {
        category: String,
        name: String,
    },
    PythonGc {
        event_type: EventType,
        marker: &'static str,
    },
    Api {
        event_type: EventType,
        domain: String,
        name: String,
    },
    LaunchApi {
        event_type: EventType,
        rocm: bool,
    },
    Kernel {
        event_type: EventType,
        name: Option<Regex>,
        /// `hip:` rather than `cuda:`.
        rocm: bool,
    },
    Memcpy {
        event_type: EventType,
        kind: Option<MemcpyKind>,
        rocm: bool,
    },
    Memset {
        event_type: EventType,
    },
    Graph {
        event_type: EventType,
    },
    Nvtx {
        event_type: EventType,
        name: Regex,
        pattern: String,
        /// `domain=NAME`; any domain when absent.
        domain: Option<String>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostTarget {
    Symbol(String),
    Offset(u64),
}

/// Whether an NVTX event has a matching name, and the domain when one is set.
fn nvtx_matches(event: &Event, name: &Regex, domain: Option<&str>) -> bool {
    event.nvtx.as_ref().is_some_and(|nvtx| {
        name.is_match(&nvtx.name)
            && domain.is_none_or(|domain| nvtx.domain.as_deref() == Some(domain))
    })
}

impl Selector {
    pub(super) fn parse(text: &str) -> Result<Self, MeasureError> {
        if text.starts_with("uprobe:") {
            return Self::parse_host(text);
        }
        if text.starts_with("syscall:") {
            return Self::parse_syscall(text);
        }
        if text.starts_with("tracepoint:") {
            return Self::parse_tracepoint(text);
        }
        if text.starts_with("python:") {
            return Self::parse_python(text);
        }
        let fields: Vec<&str> = text.splitn(3, ':').collect();
        if !matches!(fields.first(), Some(&"cuda" | &"hip")) || fields.len() < 2 {
            return Err(MeasureError::InvalidSelector(
                "completed captures require a uprobe:, syscall:, tracepoint:, python:, cuda:, or hip: selector"
                    .to_owned(),
            ));
        }
        match fields[1] {
            "runtime_api" | "driver_api" => Self::parse_api(text),
            "launch_api" => Self::parse_launch(&fields),
            "kernel_start" | "kernel_end" => Self::parse_kernel(&fields),
            "memcpy_start" | "memcpy_end" => Self::parse_memcpy(&fields),
            "memset_start" | "memset_end" if fields[0] == "cuda" => {
                Self::parse_memset(text, &fields)
            }
            "graph_start" | "graph_end" if fields[0] == "cuda" => Self::parse_graph(text, &fields),
            "nvtx_range_start" | "nvtx_range_end" if fields[0] == "cuda" => {
                Self::parse_nvtx(&fields)
            }
            event => Err(MeasureError::InvalidSelector(format!(
                "event {event:?} is not present in completed CUPTI captures"
            ))),
        }
    }

    fn parse_host(text: &str) -> Result<Self, MeasureError> {
        let rest = text
            .strip_prefix("uprobe:")
            .expect("host selector prefix was checked");
        let (binary_and_target, boundary) = rest.rsplit_once(':').ok_or_else(|| {
            MeasureError::InvalidSelector(
                "uprobe selector requires an entry or return boundary".to_owned(),
            )
        })?;
        let (event_type, probe_kind) = match boundary {
            "entry" => (EventType::HostFunctionEntry, HostProbeKind::Uprobe),
            "return" => (EventType::HostFunctionExit, HostProbeKind::Uretprobe),
            _ => {
                return Err(MeasureError::InvalidSelector(
                    "uprobe boundary must be entry or return".to_owned(),
                ));
            }
        };
        let (binary_path, target) = if let Some(parts) = binary_and_target.split_once(":symbol=") {
            parts
        } else {
            binary_and_target.rsplit_once(':').ok_or_else(|| {
                MeasureError::InvalidSelector(
                    "uprobe selector requires a binary path and symbol or offset".to_owned(),
                )
            })?
        };
        if binary_path.is_empty() || target.is_empty() {
            return Err(MeasureError::InvalidSelector(
                "uprobe binary path and target must not be empty".to_owned(),
            ));
        }
        let target = if let Some(hex) = target.strip_prefix("+0x") {
            HostTarget::Offset(u64::from_str_radix(hex, 16).map_err(|_| {
                MeasureError::InvalidSelector(
                    "uprobe offset must be hexadecimal after +0x".to_owned(),
                )
            })?)
        } else if target.starts_with('+') {
            return Err(MeasureError::InvalidSelector(
                "uprobe offset must use +0x hexadecimal syntax".to_owned(),
            ));
        } else {
            HostTarget::Symbol(target.to_owned())
        };
        Ok(Self::Host {
            event_type,
            probe_kind,
            binary_path: binary_path.to_owned(),
            target,
        })
    }

    fn parse_api(text: &str) -> Result<Self, MeasureError> {
        let fields: Vec<&str> = text.split(':').collect();
        if fields.len() != 4 || fields[2].is_empty() {
            return Err(MeasureError::InvalidSelector(
                "API selector must be cuda:<runtime_api|driver_api>:<name>:<entry|exit>".to_owned(),
            ));
        }
        let event_type = match fields[3] {
            "entry" => EventType::CudaApiEntry,
            "exit" => EventType::CudaApiExit,
            _ => {
                return Err(MeasureError::InvalidSelector(
                    "CUDA API boundary must be entry or exit".to_owned(),
                ));
            }
        };
        let domain = match (fields[0], fields[1]) {
            ("hip", "runtime_api") => xprobe_protocol::HIP_RUNTIME_API,
            ("hip", _) => {
                return Err(MeasureError::InvalidSelector(
                    "HIP has no driver_api; use hip:runtime_api".to_owned(),
                ));
            }
            (_, domain) => domain,
        };
        Ok(Self::Api {
            event_type,
            domain: domain.to_owned(),
            name: fields[2].to_owned(),
        })
    }

    fn parse_launch(fields: &[&str]) -> Result<Self, MeasureError> {
        let event_type = match fields {
            ["cuda" | "hip", "launch_api", "entry"] => EventType::CudaApiEntry,
            ["cuda" | "hip", "launch_api", "exit"] => EventType::CudaApiExit,
            _ => {
                return Err(MeasureError::InvalidSelector(
                    "CUDA launch selector must be cuda:launch_api:<entry|exit>".to_owned(),
                ));
            }
        };
        Ok(Self::LaunchApi {
            event_type,
            rocm: fields[0] == "hip",
        })
    }

    fn parse_syscall(text: &str) -> Result<Self, MeasureError> {
        let fields = text.split(':').collect::<Vec<_>>();
        let ["syscall", name, boundary] = fields.as_slice() else {
            return Err(MeasureError::InvalidSelector(
                "syscall selector must be syscall:<name>:<entry|exit>".to_owned(),
            ));
        };
        if !valid_linux_component(name) {
            return Err(MeasureError::InvalidSelector(
                "syscall name must contain only letters, digits, and underscores".to_owned(),
            ));
        }
        let event_type = match *boundary {
            "entry" => EventType::SyscallEntry,
            "exit" => EventType::SyscallExit,
            _ => {
                return Err(MeasureError::InvalidSelector(
                    "syscall boundary must be entry or exit".to_owned(),
                ));
            }
        };
        Ok(Self::Syscall {
            event_type,
            name: (*name).to_owned(),
        })
    }

    fn parse_tracepoint(text: &str) -> Result<Self, MeasureError> {
        let fields = text.split(':').collect::<Vec<_>>();
        let ["tracepoint", category, name] = fields.as_slice() else {
            return Err(MeasureError::InvalidSelector(
                "tracepoint selector must be tracepoint:<category>:<name>".to_owned(),
            ));
        };
        if !valid_linux_component(category) || !valid_linux_component(name) {
            return Err(MeasureError::InvalidSelector(
                "tracepoint category and name must contain only letters, digits, and underscores"
                    .to_owned(),
            ));
        }
        Ok(Self::Tracepoint {
            category: (*category).to_owned(),
            name: (*name).to_owned(),
        })
    }

    fn parse_python(text: &str) -> Result<Self, MeasureError> {
        match text {
            "python:gc_start" => Ok(Self::PythonGc {
                event_type: EventType::PythonGcStart,
                marker: "gc__start",
            }),
            "python:gc_end" => Ok(Self::PythonGc {
                event_type: EventType::PythonGcEnd,
                marker: "gc__done",
            }),
            _ => Err(MeasureError::InvalidSelector(
                "Python selector must be python:<gc_start|gc_end>".to_owned(),
            )),
        }
    }

    fn parse_kernel(fields: &[&str]) -> Result<Self, MeasureError> {
        let event_type = match fields[1] {
            "kernel_start" => EventType::GpuKernelStart,
            "kernel_end" => EventType::GpuKernelEnd,
            _ => unreachable!("kernel parser only receives kernel selectors"),
        };
        let name = match fields.get(2) {
            None => None,
            Some(filter) => {
                let pattern = filter.strip_prefix("name~").ok_or_else(|| {
                    MeasureError::InvalidSelector(
                        "kernel filter must use name~<regular-expression>".to_owned(),
                    )
                })?;
                if pattern.is_empty() {
                    return Err(MeasureError::InvalidSelector(
                        "kernel name regular expression must not be empty".to_owned(),
                    ));
                }
                Some(Regex::new(pattern).map_err(|error| {
                    MeasureError::InvalidSelector(format!(
                        "invalid kernel name regular expression: {error}"
                    ))
                })?)
            }
        };
        Ok(Self::Kernel {
            event_type,
            name,
            rocm: fields[0] == "hip",
        })
    }

    fn parse_memcpy(fields: &[&str]) -> Result<Self, MeasureError> {
        let event_type = match fields[1] {
            "memcpy_start" => EventType::GpuMemcpyStart,
            "memcpy_end" => EventType::GpuMemcpyEnd,
            _ => unreachable!("memcpy parser only receives memcpy selectors"),
        };
        let kind = match fields.get(2) {
            None => None,
            Some(filter) => {
                let kind = filter.strip_prefix("kind=").ok_or_else(|| {
                    MeasureError::InvalidSelector(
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
                        return Err(MeasureError::InvalidSelector(format!(
                            "unsupported memcpy kind {kind:?}"
                        )));
                    }
                })
            }
        };
        Ok(Self::Memcpy {
            event_type,
            kind,
            rocm: fields[0] == "hip",
        })
    }

    fn parse_memset(text: &str, fields: &[&str]) -> Result<Self, MeasureError> {
        if fields.len() != 2 {
            return Err(MeasureError::InvalidSelector(format!(
                "memset selector {text:?} does not accept a filter"
            )));
        }
        let event_type = match fields[1] {
            "memset_start" => EventType::GpuMemsetStart,
            "memset_end" => EventType::GpuMemsetEnd,
            _ => unreachable!("memset parser only receives memset selectors"),
        };
        Ok(Self::Memset { event_type })
    }

    fn parse_graph(text: &str, fields: &[&str]) -> Result<Self, MeasureError> {
        if fields.len() != 2 {
            return Err(MeasureError::InvalidSelector(format!(
                "graph selector {text:?} does not accept a filter"
            )));
        }
        let event_type = match fields[1] {
            "graph_start" => EventType::GpuGraphStart,
            "graph_end" => EventType::GpuGraphEnd,
            _ => unreachable!("graph parser only receives graph selectors"),
        };
        Ok(Self::Graph { event_type })
    }

    fn parse_nvtx(fields: &[&str]) -> Result<Self, MeasureError> {
        let event_type = match fields[1] {
            "nvtx_range_start" => EventType::NvtxRangeStart,
            "nvtx_range_end" => EventType::NvtxRangeEnd,
            _ => unreachable!("NVTX parser only receives NVTX range selectors"),
        };
        let Some(filter) = fields.get(2) else {
            return Err(MeasureError::InvalidSelector(
                "NVTX range selector requires name~<bounded-regular-expression>".to_owned(),
            ));
        };
        let (filter, domain) = xprobe_protocol::split_nvtx_domain(filter);
        if domain == Some("") {
            return Err(MeasureError::InvalidSelector(
                "NVTX range domain=<name> needs a name".to_owned(),
            ));
        }
        let domain = domain.map(str::to_owned);
        let pattern = filter.strip_prefix("name~").ok_or_else(|| {
            MeasureError::InvalidSelector(
                "NVTX range filter must use name~<bounded-regular-expression>".to_owned(),
            )
        })?;
        if !is_bounded_name_regex(pattern) {
            return Err(MeasureError::InvalidSelector(
                "NVTX range name must reduce to one nonempty exact, prefix, suffix, or contains filter shorter than 128 bytes".to_owned(),
            ));
        }
        let name = Regex::new(pattern).map_err(|error| {
            MeasureError::InvalidSelector(format!(
                "invalid NVTX range name regular expression: {error}"
            ))
        })?;
        Ok(Self::Nvtx {
            event_type,
            name,
            pattern: pattern.to_owned(),
            domain,
        })
    }

    pub(super) fn matches(&self, event: &Event) -> bool {
        self.runtime_matches(event) && self.event_matches(event)
    }

    /// `cuda:` selects only CUDA events and `hip:` only ROCm ones. An API
    /// selector tells them apart by its domain.
    fn runtime_matches(&self, event: &Event) -> bool {
        match self {
            Self::LaunchApi { rocm, .. }
            | Self::Kernel { rocm, .. }
            | Self::Memcpy { rocm, .. } => is_rocm_event(event) == *rocm,
            _ => true,
        }
    }

    fn event_matches(&self, event: &Event) -> bool {
        match self {
            Self::Host {
                event_type,
                probe_kind,
                binary_path,
                target,
            } => {
                event.event_type == *event_type
                    && event.host.as_ref().is_some_and(|host| {
                        host.probe_kind == *probe_kind
                            && host.binary_path.as_deref() == Some(binary_path.as_str())
                            && match target {
                                HostTarget::Symbol(symbol) => {
                                    host.symbol.as_deref() == Some(symbol.as_str())
                                        || host.symbol_demangled.as_deref() == Some(symbol.as_str())
                                }
                                HostTarget::Offset(offset) => host.offset == Some(*offset),
                            }
                    })
            }
            Self::Api {
                event_type,
                domain,
                name,
            } => {
                event.event_type == *event_type
                    && cuda_api(event) == Some((domain.as_str(), name.as_str()))
            }
            Self::LaunchApi { event_type, .. } => {
                event.event_type == *event_type
                    && cuda_api(event).is_some_and(|(domain, name)| {
                        xprobe_protocol::is_cuda_launch_api(domain, name)
                    })
            }
            Self::Kernel {
                event_type, name, ..
            } => {
                event.event_type == *event_type
                    && name.as_ref().is_none_or(|pattern| {
                        event
                            .cuda
                            .as_ref()
                            .and_then(|cuda| cuda.kernel_name.as_deref())
                            .is_some_and(|kernel| pattern.is_match(kernel))
                    })
            }
            Self::Syscall { event_type, name } => {
                event.event_type == *event_type
                    && event.host.as_ref().is_some_and(|host| {
                        host.probe_kind == HostProbeKind::Syscall
                            && host.symbol.as_deref() == Some(name.as_str())
                    })
            }
            Self::Tracepoint { category, name } => {
                event.event_type == EventType::Tracepoint
                    && event.host.as_ref().is_some_and(|host| {
                        host.probe_kind == HostProbeKind::Tracepoint
                            && host.symbol.as_deref() == Some(name.as_str())
                    })
                    && event
                        .attributes
                        .get("tracepoint_category")
                        .and_then(serde_json::Value::as_str)
                        == Some(category.as_str())
            }
            Self::PythonGc { event_type, marker } => {
                event.event_type == *event_type
                    && event.host.as_ref().is_some_and(|host| {
                        host.probe_kind == HostProbeKind::Usdt
                            && host.symbol.as_deref() == Some(*marker)
                    })
                    && event
                        .attributes
                        .get("usdt_provider")
                        .and_then(serde_json::Value::as_str)
                        == Some("python")
            }
            Self::Memcpy {
                event_type, kind, ..
            } => {
                event.event_type == *event_type
                    && kind.as_ref().is_none_or(|kind| {
                        event
                            .cuda
                            .as_ref()
                            .and_then(|cuda| cuda.memcpy_kind.as_ref())
                            == Some(kind)
                    })
            }
            Self::Memset { event_type } | Self::Graph { event_type } => {
                event.event_type == *event_type
            }
            Self::Nvtx {
                event_type,
                name,
                domain,
                ..
            } => event.event_type == *event_type && nvtx_matches(event, name, domain.as_deref()),
        }
    }

    pub(super) fn supports_exact(&self, end: &Self) -> bool {
        match (self, end) {
            (
                Self::Syscall {
                    event_type: EventType::SyscallEntry,
                    name: start_name,
                },
                Self::Syscall {
                    event_type: EventType::SyscallExit,
                    name: end_name,
                },
            ) => start_name == end_name,
            (
                Self::Nvtx {
                    event_type: EventType::NvtxRangeStart,
                    pattern: start_pattern,
                    domain: start_domain,
                    ..
                },
                Self::Nvtx {
                    event_type: EventType::NvtxRangeEnd,
                    pattern: end_pattern,
                    domain: end_domain,
                    ..
                },
            ) => start_pattern == end_pattern && start_domain == end_domain,
            (
                Self::PythonGc {
                    event_type: EventType::PythonGcStart,
                    ..
                },
                Self::PythonGc {
                    event_type: EventType::PythonGcEnd,
                    ..
                },
            ) => true,
            (
                Self::Host { .. }
                | Self::Tracepoint { .. }
                | Self::Nvtx { .. }
                | Self::PythonGc { .. },
                _,
            )
            | (
                _,
                Self::Host { .. }
                | Self::Tracepoint { .. }
                | Self::Nvtx { .. }
                | Self::PythonGc { .. },
            ) => false,
            _ => true,
        }
    }

    pub(super) fn is_syscall_lifecycle(&self, end: &Self) -> bool {
        matches!(
            (self, end),
            (
                Self::Syscall {
                    event_type: EventType::SyscallEntry,
                    name: start_name,
                },
                Self::Syscall {
                    event_type: EventType::SyscallExit,
                    name: end_name,
                },
            ) if start_name == end_name
        )
    }

    pub(super) fn is_nvtx_lifecycle(&self, end: &Self) -> bool {
        matches!(
            (self, end),
            (
                Self::Nvtx {
                    event_type: EventType::NvtxRangeStart,
                    pattern: start_pattern,
                    domain: start_domain,
                    ..
                },
                Self::Nvtx {
                    event_type: EventType::NvtxRangeEnd,
                    pattern: end_pattern,
                    domain: end_domain,
                    ..
                },
            ) if start_pattern == end_pattern && start_domain == end_domain
        )
    }

    pub(super) fn is_python_gc_lifecycle(&self, end: &Self) -> bool {
        matches!(
            (self, end),
            (
                Self::PythonGc {
                    event_type: EventType::PythonGcStart,
                    ..
                },
                Self::PythonGc {
                    event_type: EventType::PythonGcEnd,
                    ..
                },
            )
        )
    }

    pub(super) fn supports_stack_nested(&self, end: &Self) -> bool {
        match (self, end) {
            (
                Self::Host {
                    event_type: EventType::HostFunctionEntry,
                    binary_path: start_binary,
                    target: start_target,
                    ..
                },
                Self::Host {
                    event_type: EventType::HostFunctionExit,
                    binary_path: end_binary,
                    target: end_target,
                    ..
                },
            ) => start_binary == end_binary && start_target == end_target,
            _ => false,
        }
    }

    pub(super) const fn activity_boundary(&self) -> Option<ActivityBoundary> {
        match self {
            Self::Kernel { event_type, .. }
            | Self::Memcpy { event_type, .. }
            | Self::Memset { event_type }
            | Self::Graph { event_type } => activity_boundary(event_type),
            _ => None,
        }
    }
}

/// Count a Runtime launch and the Driver launch it makes once, as the Runtime
/// call. The Agent gives the nested Driver callback the Runtime correlation ID,
/// so both share a thread and correlation key; a Driver launch without an
/// enclosing Runtime launch (Triton, for example) is kept.
pub(super) fn drop_nested_driver_launches(events: &mut Vec<&Event>) {
    let launch_key = |event: &Event, wanted: &str| {
        cuda_api(event)
            .is_some_and(|(domain, _)| domain == wanted)
            .then(|| correlation_key(event).map(|key| (event.tid, key)))
            .flatten()
    };
    let runtime = events
        .iter()
        .filter_map(|event| launch_key(event, "runtime_api"))
        .collect::<BTreeSet<_>>();
    if runtime.is_empty() {
        return;
    }
    events
        .retain(|event| launch_key(event, "driver_api").is_none_or(|key| !runtime.contains(&key)));
}

/// The `(domain, name)` of a CUDA API callback event.
fn cuda_api(event: &Event) -> Option<(&str, &str)> {
    let attribute = |key: &str| {
        event
            .attributes
            .get(key)
            .and_then(serde_json::Value::as_str)
    };
    attribute("cuda_api_domain").zip(attribute("cuda_api_name"))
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

fn valid_linux_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
