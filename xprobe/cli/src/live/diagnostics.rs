//! Capture warnings and the clues attached to an unmatched capture.

use std::collections::{BTreeMap, BTreeSet};

use xprobe_collector::cupti;
use xprobe_core::inject::BorrowedThread;
use xprobe_protocol::{ClockDomain, ErrorCode, Event, EventType, Warning};

use super::LiveCollection;
use crate::failure::CommandFailure;

/// What the last CUPTI capture reports about itself, such as kernel tracing
/// left on and NVTX ranges it could not name.
pub(crate) fn capture_warnings(collection: &LiveCollection) -> Vec<Warning> {
    let capture = collection.latest_cuda.as_ref();
    collection
        .agent_major_warning
        .clone()
        .into_iter()
        .chain(collection.subscribe_race_warning.clone())
        .chain(kernel_activity_warning(collection))
        .chain(vectors_at_risk_warning(collection))
        .chain(activity_clock_warning(collection))
        .chain(
            capture
                .and_then(|capture| capture.rocm)
                .into_iter()
                .flat_map(rocm_warnings),
        )
        .chain(
            capture
                .filter(|capture| capture.rocm.is_none())
                .and_then(|capture| graph_nodes_warning(&capture.events)),
        )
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
        .chain(capture.and_then(unrecognized_memory_kind_warning))
        .collect()
}

fn rocm_warnings(gaps: cupti::RocmCaptureGaps) -> Vec<Warning> {
    let warning = |code: &str, message: &str| Warning {
        code: code.to_owned(),
        message: message.to_owned(),
        details: BTreeMap::new(),
    };
    let mut warnings = vec![xprobe_core::validate::rocm_experimental_warning()];
    if gaps.queues_missed {
        warnings.push(xprobe_core::validate::rocm_queues_warning());
    }
    if gaps.unfinished {
        warnings.push(warning(
            "ROCM_ACTIVITY_UNFINISHED",
            "kernels or copies submitted during the capture had not finished 1 s after it stopped and are not in the result; the target's stderr has their number. Copies that HSA refuses, which HIP then does another way, count too",
        ));
    }
    if gaps.unnamed {
        warnings.push(warning(
            "ROCM_KERNELS_UNNAMED",
            "some kernels are recorded as unknown_kernel: their code object was loaded before rocprofiler-sdk, and they were not launched by a HIP call that names its kernel (HIP's own copy and fill kernels, HIP graphs, or work submitted to HSA directly); name selectors cannot match them",
        ));
    }
    warnings
}

fn vectors_at_risk_warning(collection: &LiveCollection) -> Option<Warning> {
    (collection.borrowed_thread == BorrowedThread::VectorsAtRisk).then(|| Warning {
        code: "CUPTI_AGENT_STARTED_OUTSIDE_LIBC".to_owned(),
        message: "no thread of the target was blocked in a C library call, so xprobe started the Agent from one that makes system calls itself; AVX registers that code keeps across the call may have changed. Start the target with CUDA_INJECTION64_PATH set to the Agent to avoid borrowing a thread".to_owned(),
        details: BTreeMap::new(),
    })
}

/// Kernels of one launch call from which it counts as a CUDA Graph replay
/// large enough to mention what timing each node costs.
const GRAPH_NODES_WORTH_NOTING: u64 = 16;

/// Only a CUDA Graph launch issues many kernels under one correlation ID.
pub(super) fn graph_nodes_warning(events: &[Event]) -> Option<Warning> {
    let mut kernels: BTreeMap<(u32, bool), u64> = BTreeMap::new();
    for event in events {
        let start = match event.event_type {
            EventType::GpuKernelStart => true,
            EventType::GpuKernelEnd => false,
            _ => continue,
        };
        if let Some(id) = event.cuda.as_ref().and_then(|cuda| cuda.correlation_id) {
            *kernels.entry((id, start)).or_default() += 1;
        }
    }
    let launches = kernels
        .iter()
        .filter(|(_, count)| **count >= GRAPH_NODES_WORTH_NOTING)
        .map(|((id, _), _)| id)
        .collect::<BTreeSet<_>>()
        .len();
    let largest = kernels.values().copied().max().unwrap_or(0);
    (launches != 0).then(|| {
        let mut details = BTreeMap::new();
        details.insert("graph_launches".to_owned(), launches.into());
        details.insert("max_kernels_per_launch".to_owned(), largest.into());
        Warning {
            code: "CUDA_GRAPH_NODES_TIMED".to_owned(),
            message: format!(
                "{launches} CUDA Graph launches ran up to {largest} recorded kernels each. CUPTI does extra host and GPU work for every node it times, in any tool that uses it, so these replays ran slower than unprofiled ones and launch times and gaps between nodes include that cost. cuda:graph_start -> cuda:graph_end times whole replays at close to their normal speed"
            ),
            details,
        }
    })
}

fn activity_clock_warning(collection: &LiveCollection) -> Option<Warning> {
    if collection.cuda_activity_clock != Some(ClockDomain::Cupti) {
        return None;
    }
    if collection
        .latest_cuda
        .as_ref()
        .is_some_and(|capture| capture.rocm.is_some())
    {
        return Some(Warning {
            code: "ROCM_CLOCK_UNALIGNED".to_owned(),
            message: "the offset between rocprofiler-sdk's clock and CLOCK_MONOTONIC changed during the capture, as when the machine suspends, so GPU timestamps cannot be compared with host or HIP API events".to_owned(),
            details: BTreeMap::new(),
        });
    }
    Some(Warning {
        code: "CUPTI_CLOCK_UNALIGNED".to_owned(),
        message: "GPU timestamps are on CUPTI's own clock, not CLOCK_MONOTONIC, and cannot be compared with host, CUDA API, or NVTX events. CUPTI on CUDA 12 uses the wall clock: if that was set during the capture, GPU intervals that span the change are off by the same amount".to_owned(),
        details: BTreeMap::new(),
    })
}

/// Copies whose CUPTI memory kind this xprobe does not know still decode,
/// with `unknown` source or destination memory.
fn unrecognized_memory_kind_warning(capture: &cupti::CuptiCapture) -> Option<Warning> {
    let kinds = &capture.unrecognized_memory_kinds;
    (!kinds.is_empty()).then(|| {
        let mut details = BTreeMap::new();
        details.insert(
            "memory_kinds".to_owned(),
            serde_json::Value::from(kinds.clone()),
        );
        Warning {
            code: "CUPTI_MEMORY_KIND_UNRECOGNIZED".to_owned(),
            message: format!(
                "CUPTI reported memory kinds {kinds:?} that this xprobe does not know; those copies report src_memory or dst_memory as unknown"
            ),
            details,
        }
    })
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

/// CUPTI before 13.0.1 turns kernel tracing off at STOP only while no CUDA
/// Graph launch is inside the driver; this capture could not, so the target
/// keeps tracing kernels until the next capture turns it off.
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
    let hip = collection
        .capture_plan
        .selectors
        .iter()
        .any(|selector| xprobe_core::rocm::is_hip_selector(selector));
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
        code: if hip {
            "ROCM_AGENT_INJECTED"
        } else {
            "CUPTI_AGENT_INJECTED"
        }
        .to_owned(),
        message: format!(
            "xprobe injected the {} agent and left the shared object mapped",
            if hip { "ROCm" } else { "CUPTI" }
        ),
        details,
    }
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
        [
            "cuda:kernel_start:name~",
            "cuda:kernel_end:name~",
            "hip:kernel_start:name~",
            "hip:kernel_end:name~",
        ]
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
        let runtime = boundary.split(':').next().unwrap_or("cuda");
        return match pid {
            Some(pid) => error.with_hint(format!(
                "no kernel with a matching name ran; `xprobe measure --pid {pid} --from {runtime}:kernel_start --to {runtime}:kernel_end --match exact --aggregate --duration-ms 1000` lists the kernels with start_selector_hint"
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
pub(super) fn explain_unmatched(
    mut error: CommandFailure,
    collection: &LiveCollection,
) -> CommandFailure {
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
