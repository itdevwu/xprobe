//! Deterministic triage findings from one bounded window of evidence.
//!
//! Every rule reads already-collected summaries, estimates the share of the
//! window it accounts for, and proposes the next exact measurement or an
//! environment action. Shares are estimates; findings never claim causality.

use xprobe_protocol::{
    AggregateActivity, AggregateGroup, CgroupCpuThrottling, CpuHotspot, CudaDevice,
    GpuDeviceHealth, MatchPolicy, MeasurementMode, MeasurementSpec, PythonHotspot,
    PythonSymbolizationStatus, SchemaVersion, SyscallAggregateGroup, TargetIdentity,
    ThreadTimeBreakdown, TriageFinding, TriageNextKind, TriageNextStep,
};

/// Throttled time at or above this share of the window is reported.
pub const THROTTLED_SHARE: f64 = 0.02;
/// Runnable-but-waiting share of the busiest thread that is reported.
pub const RUNQUEUE_SHARE: f64 = 0.10;
/// On-CPU share of the busiest thread before hotspots are attributed.
pub const ON_CPU_SHARE: f64 = 0.30;
/// Minimum exclusive sample share for a hotspot finding.
pub const HOTSPOT_SHARE: f64 = 0.05;
/// Blocked share of the busiest thread that is reported.
pub const BLOCKED_SHARE: f64 = 0.50;
/// Summed syscall duration share of the window that is reported.
pub const SYSCALL_SHARE: f64 = 0.10;
/// Mean NVML utilization below which a GPU-using target is underutilized.
pub const GPU_BUSY_PCT: f64 = 50.0;
/// Samples requested by proposed exact measurements.
pub const NEXT_SAMPLES: u64 = 100;
/// Upper bound for proposed record capacity; the CLI default `--max-events`.
pub const MAX_NEXT_EVENTS: u64 = 100_000;

const SLOWDOWN_REASONS: [&str; 5] = [
    "sw_power_cap",
    "hw_slowdown",
    "sw_thermal_slowdown",
    "hw_thermal_slowdown",
    "hw_power_brake_slowdown",
];

/// Collected triage evidence. Absent sources are `None` or empty.
#[derive(Debug, Clone, Copy)]
pub struct TriageEvidence<'a> {
    pub target: &'a TargetIdentity,
    pub threads: &'a ThreadTimeBreakdown,
    /// Configured duration of the syscall and GPU activity captures. Their
    /// counts and summed durations are relative to this window, not to the
    /// longer triage wall time that includes attach and teardown.
    pub collection_window_ns: u64,
    pub cgroup: Option<&'a CgroupCpuThrottling>,
    pub cpu_hotspots: &'a [CpuHotspot],
    /// Python perf-map status of the CPU sample, when one was collected.
    pub python_status: Option<PythonSymbolizationStatus>,
    /// GIL-holder hotspots, when external CPython sampling ran.
    pub python_hotspots: Option<&'a [PythonHotspot]>,
    pub syscalls: &'a [SyscallAggregateGroup],
    pub gpu_devices: &'a [GpuDeviceHealth],
    /// Present when CUDA activity was collected for the target.
    pub gpu_activity: Option<&'a [AggregateGroup]>,
    /// The UUID behind each CUDA ordinal in `gpu_activity`.
    pub cuda_devices: &'a [CudaDevice],
}

/// The target's activity on one NVML device, or `None` when the device
/// cannot be tied to the target: its activity names devices by CUDA ordinal,
/// and only the ordinal's UUID says which physical GPU that is.
fn device_activity<'a>(
    evidence: &TriageEvidence<'a>,
    device: &GpuDeviceHealth,
) -> Option<Vec<&'a AggregateGroup>> {
    let groups = evidence.gpu_activity?;
    if evidence.cuda_devices.is_empty() {
        // Without UUIDs only a single visible GPU is unambiguous.
        return (evidence.gpu_devices.len() == 1 && !groups.is_empty())
            .then(|| groups.iter().collect());
    }
    // NVML lists physical GPUs; a MIG instance belongs to its GPU.
    let ordinals = evidence
        .cuda_devices
        .iter()
        .filter(|cuda| cuda.gpu_uuid.as_ref().unwrap_or(&cuda.uuid) == &device.uuid)
        .map(|cuda| cuda.device_id)
        .collect::<Vec<_>>();
    let on_device = groups
        .iter()
        .filter(|group| group.device_id.is_some_and(|id| ordinals.contains(&id)))
        .collect::<Vec<_>>();
    (!on_device.is_empty()).then_some(on_device)
}

/// Evaluate every rule and rank findings by estimated impact.
#[must_use]
pub fn findings(evidence: &TriageEvidence<'_>) -> Vec<TriageFinding> {
    let mut found = Vec::new();
    cgroup_throttled(evidence, &mut found);
    thread_rules(evidence, &mut found);
    python_hotspot(evidence, &mut found);
    syscall_time(evidence, &mut found);
    gpu_rules(evidence, &mut found);
    found.sort_by(|left, right| {
        match (left.impact_share, right.impact_share) {
            (Some(left), Some(right)) => right.total_cmp(&left),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
        .then_with(|| left.code.cmp(&right.code))
    });
    for (rank, finding) in found.iter_mut().enumerate() {
        finding.rank = u32::try_from(rank + 1).unwrap_or(u32::MAX);
    }
    found
}

#[allow(clippy::cast_precision_loss)]
fn window_share(value_ns: u64, window_ns: u64) -> f64 {
    if window_ns == 0 {
        0.0
    } else {
        (value_ns as f64 / window_ns as f64).min(1.0)
    }
}

fn percent(share: f64) -> String {
    format!("{:.0}%", share * 100.0)
}

fn finding(
    code: &str,
    impact_share: f64,
    summary: String,
    next: Option<TriageNextStep>,
) -> TriageFinding {
    TriageFinding {
        rank: 0,
        code: code.to_owned(),
        impact_share: Some(impact_share.clamp(0.0, 1.0)),
        summary,
        next,
    }
}

/// A finding whose share of the window the evidence cannot bound.
fn unestimated(code: &str, summary: String, next: Option<TriageNextStep>) -> TriageFinding {
    TriageFinding {
        rank: 0,
        code: code.to_owned(),
        impact_share: None,
        summary,
        next,
    }
}

fn environment(description: String) -> TriageNextStep {
    TriageNextStep {
        kind: TriageNextKind::Environment,
        description,
        spec: None,
    }
}

fn measure(
    target: &TargetIdentity,
    name: &str,
    from: &str,
    to: &str,
    policy: MatchPolicy,
    max_events: u64,
    description: String,
) -> TriageNextStep {
    TriageNextStep {
        kind: TriageNextKind::Measure,
        description,
        spec: Some(MeasurementSpec {
            schema_version: SchemaVersion::current(),
            name: Some(name.to_owned()),
            target: target.clone(),
            start_selector: from.to_owned(),
            end_selector: to.to_owned(),
            match_policy: policy,
            samples: Some(NEXT_SAMPLES),
            duration_ms: None,
            timeout_ms: 30_000,
            max_events: Some(max_events),
            measurement_mode: MeasurementMode::Exact,
            max_groups: None,
        }),
    }
}

/// Record capacity for an exact capture of an operation observed `count`
/// times in the triage window: two records per occurrence, with one second of
/// headroom because live completion is checked from periodic snapshots.
fn sized_capacity(count: u64, window_ns: u64) -> u64 {
    let floor = NEXT_SAMPLES * 4;
    if window_ns == 0 {
        return floor;
    }
    let per_second = u128::from(count) * 2 * 1_000_000_000 / u128::from(window_ns);
    u64::try_from(per_second)
        .unwrap_or(u64::MAX)
        .clamp(floor, MAX_NEXT_EVENTS)
}

/// A readable frame name: symbol, else module and file offset.
fn frame_label(frame: &xprobe_protocol::CpuStackFrame) -> String {
    if let Some(symbol) = &frame.symbol {
        return symbol.clone();
    }
    let module = frame
        .module_path
        .as_deref()
        .map(|path| path.rsplit('/').next().unwrap_or(path));
    match (module, frame.file_offset) {
        (Some(module), Some(offset)) => format!("unresolved {module}+{offset:#x}"),
        (Some(module), None) => format!("unresolved frame in {module}"),
        _ => format!("unresolved address {:#x}", frame.address),
    }
}

fn cgroup_throttled(evidence: &TriageEvidence<'_>, found: &mut Vec<TriageFinding>) {
    let Some(cgroup) = evidence.cgroup else {
        return;
    };
    let share = window_share(cgroup.throttled_ns, evidence.threads.window_ns);
    if cgroup.throttled_periods == 0 || share < THROTTLED_SHARE {
        return;
    }
    let quota = cgroup.quota_cpus.map_or_else(
        || "its CPU quota".to_owned(),
        |cpus| format!("a {cpus:.2}-CPU quota"),
    );
    found.push(finding(
        "CGROUP_THROTTLED",
        share,
        format!(
            "cgroup {} was throttled by {quota} for {} of the window ({} periods)",
            cgroup.cgroup_path,
            percent(share),
            cgroup.throttled_periods
        ),
        Some(environment(
            "raise the CPU limit or reduce parallelism before profiling code".to_owned(),
        )),
    ));
}

fn thread_rules(evidence: &TriageEvidence<'_>, found: &mut Vec<TriageFinding>) {
    let Some(busiest) = evidence.threads.top_threads.first() else {
        return;
    };
    if busiest.runqueue_share >= RUNQUEUE_SHARE {
        found.push(finding(
            "RUNQUEUE_WAIT",
            busiest.runqueue_share,
            format!(
                "busiest thread {} ({}) was runnable but waiting for a CPU {} of the window",
                busiest.tid,
                busiest.name,
                percent(busiest.runqueue_share)
            ),
            Some(environment(
                "check CPU oversubscription, affinity, and competing workloads on the host"
                    .to_owned(),
            )),
        ));
    }
    if busiest.on_cpu_share >= ON_CPU_SHARE {
        let hotspot = evidence
            .cpu_hotspots
            .iter()
            .filter(|hotspot| hotspot.exclusive_proportion >= HOTSPOT_SHARE)
            .max_by(|left, right| {
                left.exclusive_proportion
                    .total_cmp(&right.exclusive_proportion)
            });
        if let Some(hotspot) = hotspot {
            let symbol = frame_label(&hotspot.frame);
            let impact = busiest.on_cpu_share * hotspot.exclusive_proportion;
            let next = match (&hotspot.entry_selector_hint, &hotspot.return_selector_hint) {
                (Some(entry), Some(exit)) => Some(measure(
                    evidence.target,
                    "hotspot_duration",
                    entry,
                    exit,
                    MatchPolicy::StackNested,
                    NEXT_SAMPLES * 4,
                    format!("measure each call of {symbol}"),
                )),
                _ => None,
            };
            found.push(finding(
                "CPU_HOTSPOT",
                impact,
                format!(
                    "busiest thread {} was on CPU {} of the window; {symbol} holds {} of sampled stacks exclusively (sampled estimate)",
                    busiest.tid,
                    percent(busiest.on_cpu_share),
                    percent(hotspot.exclusive_proportion)
                ),
                next,
            ));
        } else {
            found.push(cpu_bound(evidence, busiest.tid, busiest.on_cpu_share));
        }
    }
    if busiest.blocked_share >= BLOCKED_SHARE {
        let next = top_syscall(evidence).and_then(|(group, share)| {
            (share >= SYSCALL_SHARE)
                .then(|| syscall_next(evidence, group))
                .flatten()
        });
        found.push(finding(
            "THREAD_BLOCKED",
            busiest.blocked_share,
            format!(
                "busiest thread {} ({}) was blocked {} of the window; where it waits needs off-CPU stacks, which this triage does not collect",
                busiest.tid,
                busiest.name,
                percent(busiest.blocked_share)
            ),
            next,
        ));
    }
}

/// The Python function that held the GIL longest. GIL ticks are uniform in
/// wall time, so its exclusive share estimates its share of the window.
fn python_hotspot(evidence: &TriageEvidence<'_>, found: &mut Vec<TriageFinding>) {
    let Some(hotspots) = evidence.python_hotspots else {
        return;
    };
    let Some(top) = hotspots
        .iter()
        .filter(|hotspot| hotspot.exclusive_proportion >= HOTSPOT_SHARE)
        .max_by(|left, right| {
            left.exclusive_proportion
                .total_cmp(&right.exclusive_proportion)
        })
    else {
        return;
    };
    let callers = hotspots
        .iter()
        .filter(|hotspot| {
            hotspot.frame != top.frame && hotspot.inclusive_proportion > top.exclusive_proportion
        })
        .take(2)
        .map(|hotspot| {
            format!(
                "{} {}",
                hotspot.frame.function,
                percent(hotspot.inclusive_proportion)
            )
        })
        .collect::<Vec<_>>();
    found.push(finding(
        "PYTHON_HOTSPOT",
        top.exclusive_proportion,
        format!(
            "Python function {} ({}:{}) held the GIL {} of the window{}; Python functions have no attachable boundary, so read gil_stack_groups in the python-sample artifact for its callers",
            top.frame.function,
            top.frame.file,
            top.frame.first_line,
            percent(top.exclusive_proportion),
            if callers.is_empty() {
                String::new()
            } else {
                format!(" under {}", callers.join(", "))
            }
        ),
        None,
    ));
}

/// The busiest thread is on CPU but no single frame crosses the hotspot share.
fn cpu_bound(evidence: &TriageEvidence<'_>, tid: u32, on_cpu_share: f64) -> TriageFinding {
    let frames = evidence
        .cpu_hotspots
        .iter()
        .take(3)
        .map(|hotspot| {
            format!(
                "{} {}",
                frame_label(&hotspot.frame),
                percent(hotspot.exclusive_proportion)
            )
        })
        .collect::<Vec<_>>();
    // Python samples name the functions themselves; without them, point at
    // the sampler, which needs no interpreter restart.
    let python_inactive = matches!(
        evidence.python_status,
        Some(PythonSymbolizationStatus::Inactive)
    ) && evidence.python_hotspots.is_none();
    let next = python_inactive.then(|| {
        environment(
            "run measure --python-sample to name the Python functions without restarting the interpreter"
                .to_owned(),
        )
    });
    finding(
        "CPU_BOUND",
        on_cpu_share,
        format!(
            "busiest thread {tid} was on CPU {} of the window, spread across frames ({}); no single frame holds {} of samples",
            percent(on_cpu_share),
            if frames.is_empty() {
                "none sampled".to_owned()
            } else {
                frames.join(", ")
            },
            percent(HOTSPOT_SHARE)
        ),
        next,
    )
}

fn top_syscall<'a>(evidence: &TriageEvidence<'a>) -> Option<(&'a SyscallAggregateGroup, f64)> {
    evidence
        .syscalls
        .iter()
        .max_by_key(|group| group.duration_ns.total)
        .map(|group| {
            (
                group,
                window_share(group.duration_ns.total, evidence.collection_window_ns),
            )
        })
}

fn syscall_next(
    evidence: &TriageEvidence<'_>,
    group: &SyscallAggregateGroup,
) -> Option<TriageNextStep> {
    let (Some(entry), Some(exit)) = (&group.entry_selector_hint, &group.exit_selector_hint) else {
        return None;
    };
    let name = group
        .syscall_name
        .clone()
        .unwrap_or_else(|| format!("syscall {}", group.syscall_number));
    Some(measure(
        evidence.target,
        "syscall_duration",
        entry,
        exit,
        MatchPolicy::Exact,
        sized_capacity(group.count, evidence.collection_window_ns),
        format!("measure each {name} call"),
    ))
}

fn syscall_time(evidence: &TriageEvidence<'_>, found: &mut Vec<TriageFinding>) {
    let Some((group, share)) = top_syscall(evidence) else {
        return;
    };
    if share < SYSCALL_SHARE {
        return;
    }
    let name = group
        .syscall_name
        .clone()
        .unwrap_or_else(|| format!("syscall {}", group.syscall_number));
    found.push(finding(
        "SYSCALL_TIME",
        share,
        format!(
            "{name} accumulated {} of the window across {} calls ({} errors), summed over threads",
            percent(share),
            group.count,
            group.errors
        ),
        syscall_next(evidence, group),
    ));
}

#[allow(clippy::cast_precision_loss)]
fn gpu_rules(evidence: &TriageEvidence<'_>, found: &mut Vec<TriageFinding>) {
    for device in evidence.gpu_devices {
        // Only GPUs the target ran work on say anything about the target.
        let Some(activity) = device_activity(evidence, device) else {
            continue;
        };
        let Some(mean) = device.utilization_mean_pct else {
            continue;
        };
        let loaded = device.utilization_max_pct.is_some_and(|max| max > 0);
        let launches = activity
            .iter()
            .filter(|group| group.activity == AggregateActivity::Kernel)
            .map(|group| group.count)
            .sum::<u64>();
        if mean < GPU_BUSY_PCT {
            found.push(finding(
                "GPU_UNDERUTILIZED",
                1.0 - mean / 100.0,
                format!(
                    "GPU {} ({}) was busy {mean:.0}% of sampled time (device-wide NVML estimate) while the target submitted work there; CPU-side or launch-bound time likely limits it",
                    device.index, device.uuid
                ),
                Some(measure(
                    evidence.target,
                    "launch_to_kernel",
                    "cuda:launch_api:exit",
                    "cuda:kernel_start",
                    MatchPolicy::Exact,
                    sized_capacity(launches, evidence.collection_window_ns),
                    "measure launch-to-kernel latency for each launch".to_owned(),
                )),
            ));
        } else {
            kernel_dominant(evidence, device, mean, &activity, found);
        }
        let slowdowns = device
            .clock_event_reasons
            .iter()
            .filter(|reason| SLOWDOWN_REASONS.contains(&reason.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        if loaded && !slowdowns.is_empty() {
            found.push(unestimated(
                "GPU_CLOCK_LIMITED",
                format!(
                    "GPU {} reported clock slowdowns under load: {}",
                    device.index,
                    slowdowns.join(", ")
                ),
                Some(environment(
                    "check cooling, power limits, and clock policy".to_owned(),
                )),
            ));
        }
        if let Some(link) = device.pcie.as_ref().filter(|link| {
            loaded && (link.width_min < link.width_max || link.generation_min < link.generation_max)
        }) {
            found.push(unestimated(
                "PCIE_LINK_REDUCED",
                format!(
                    "GPU {} PCIe link ran as low as gen {} x{} of gen {} x{}; idle power saving also lowers it, so compare against transfer measurements",
                    device.index,
                    link.generation_min,
                    link.width_min,
                    link.generation_max,
                    link.width_max
                ),
                None,
            ));
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn kernel_dominant(
    evidence: &TriageEvidence<'_>,
    device: &GpuDeviceHealth,
    mean: f64,
    groups: &[&AggregateGroup],
    found: &mut Vec<TriageFinding>,
) {
    let kernels = groups
        .iter()
        .filter(|group| group.activity == AggregateActivity::Kernel)
        .collect::<Vec<_>>();
    let total = kernels
        .iter()
        .map(|group| group.duration_ns.total)
        .sum::<u64>();
    let Some(top) = kernels.iter().max_by_key(|group| group.duration_ns.total) else {
        return;
    };
    if total == 0 {
        return;
    }
    let kernel_share = top.duration_ns.total as f64 / total as f64;
    let name = top.name.as_deref().unwrap_or("an unnamed kernel");
    found.push(finding(
        "GPU_KERNEL_DOMINANT",
        mean / 100.0 * kernel_share,
        format!(
            "GPU {} ({}) was busy {mean:.0}% of sampled time; {name} is {} of the target's summed kernel time there over {} launches",
            device.index,
            device.uuid,
            percent(kernel_share),
            top.count
        ),
        Some(measure(
            evidence.target,
            "kernel_duration",
            &top.start_selector_hint,
            &top.end_selector_hint,
            MatchPolicy::Exact,
            sized_capacity(top.count, evidence.collection_window_ns),
            format!("measure each {name} execution"),
        )),
    ));
}

#[cfg(test)]
mod tests;
