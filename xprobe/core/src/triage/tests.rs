use xprobe_protocol::{
    AggregateActivity, AggregateDuration, AggregateGroup, CgroupCpuThrottling, CgroupVersion,
    CpuFrameLanguage, CpuHotspot, CpuStackFrame, CudaDevice, GpuDeviceHealth, MatchPolicy,
    PcieLink, PythonSymbolizationStatus, SyscallAggregateGroup, TargetIdentity, ThreadTime,
    ThreadTimeBreakdown, TriageNextKind,
};

use super::{TriageEvidence, findings};

const WINDOW: u64 = 1_000_000_000;

fn thread(on_cpu: f64, runqueue: f64) -> ThreadTime {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let ns = |share: f64| (share * 1e9) as u64;
    ThreadTime {
        tid: 7,
        name: "worker".to_owned(),
        on_cpu_ns: ns(on_cpu),
        runqueue_ns: ns(runqueue),
        blocked_ns: ns(1.0 - on_cpu - runqueue),
        on_cpu_share: on_cpu,
        runqueue_share: runqueue,
        blocked_share: 1.0 - on_cpu - runqueue,
    }
}

fn threads(busiest: ThreadTime) -> ThreadTimeBreakdown {
    ThreadTimeBreakdown {
        window_ns: WINDOW,
        threads_observed: 1,
        threads_started: 0,
        threads_exited: 0,
        on_cpu_ns: busiest.on_cpu_ns,
        runqueue_ns: busiest.runqueue_ns,
        blocked_ns: busiest.blocked_ns,
        top_threads: vec![busiest],
    }
}

fn hotspot(symbol: &str, exclusive: f64) -> CpuHotspot {
    CpuHotspot {
        frame: CpuStackFrame {
            address: 0x1000,
            module_path: Some("/srv/app".to_owned()),
            build_id: None,
            file_offset: Some(0x1000),
            symbol: Some(symbol.to_owned()),
            symbol_offset: Some(0),
            language: CpuFrameLanguage::Native,
            source_path: None,
            line: None,
        },
        inclusive_samples: 10,
        exclusive_samples: 10,
        inclusive_proportion: exclusive,
        exclusive_proportion: exclusive,
        inclusive_estimated_ns: 0,
        exclusive_estimated_ns: 0,
        entry_selector_hint: Some(format!("uprobe:/srv/app:{symbol}:entry")),
        return_selector_hint: Some(format!("uprobe:/srv/app:{symbol}:return")),
    }
}

fn gpu(mean: f64, reasons: &[&str]) -> GpuDeviceHealth {
    GpuDeviceHealth {
        index: 0,
        uuid: "GPU-a".to_owned(),
        samples: 4,
        utilization_mean_pct: Some(mean),
        utilization_max_pct: Some(90),
        memory_utilization_mean_pct: Some(10.0),
        clock_event_reasons: reasons.iter().map(|reason| (*reason).to_owned()).collect(),
        temperature_max_c: Some(70),
        power_max_w: Some(80.0),
        pcie: Some(PcieLink {
            generation_min: 4,
            generation_max: 4,
            width_min: 16,
            width_max: 16,
        }),
    }
}

#[test]
fn gpu_findings_cover_only_gpus_the_target_used() {
    let target = TargetIdentity {
        pid: 42,
        process_start_time: 7,
    };
    let threads = threads(thread(0.1, 0.0));
    // Two idle GPUs; the target's CUDA device 0 is the second one.
    let mut other = gpu(10.0, &[]);
    other.uuid = "GPU-other".to_owned();
    let mut mine = gpu(20.0, &[]);
    mine.index = 1;
    mine.uuid = "GPU-mine".to_owned();
    let devices = [other, mine];
    let kernels = [kernel("gemm", 900)];
    let mapping = [CudaDevice {
        device_id: 0,
        uuid: "GPU-mine".to_owned(),
        gpu_uuid: None,
        limits: None,
    }];
    let evidence = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: None,
        cpu_hotspots: &[],
        python_status: None,
        python_hotspots: None,
        syscalls: &[],
        gpu_devices: &devices,
        gpu_activity: Some(&kernels),
        cuda_devices: &mapping,
    };
    let gpu_findings = findings(&evidence)
        .into_iter()
        .filter(|finding| finding.code.starts_with("GPU"))
        .collect::<Vec<_>>();
    assert_eq!(gpu_findings.len(), 1, "{gpu_findings:?}");
    assert!(
        gpu_findings[0].summary.contains("GPU-mine"),
        "{gpu_findings:?}"
    );

    // Without UUIDs, several GPUs cannot be told apart.
    let unmapped = TriageEvidence {
        cuda_devices: &[],
        ..evidence
    };
    assert!(
        findings(&unmapped)
            .iter()
            .all(|finding| !finding.code.starts_with("GPU"))
    );
}

fn kernel(name: &str, total: u64) -> AggregateGroup {
    AggregateGroup {
        activity: AggregateActivity::Kernel,
        name: Some(name.to_owned()),
        name_complete: Some(true),
        device_id: Some(0),
        memcpy_kind: None,
        src_memory: None,
        dst_memory: None,
        start_selector_hint: format!("cuda:kernel_start:name~^{name}$"),
        end_selector_hint: format!("cuda:kernel_end:name~^{name}$"),
        count: 10,
        duration_ns: AggregateDuration {
            min: 1,
            mean: 1.0,
            max: 1,
            total,
        },
        total_bytes: None,
    }
}

fn target() -> TargetIdentity {
    TargetIdentity {
        pid: 42,
        process_start_time: 9,
    }
}

#[test]
fn cpu_bound_target_points_at_its_hotspot() {
    let target = target();
    let threads = threads(thread(0.9, 0.02));
    let hotspots = [hotspot("parse", 0.4), hotspot("hash", 0.03)];
    let evidence = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: None,
        cpu_hotspots: &hotspots,
        python_status: None,
        python_hotspots: None,
        syscalls: &[],
        gpu_devices: &[],
        gpu_activity: None,
        cuda_devices: &[],
    };
    let found = findings(&evidence);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].code, "CPU_HOTSPOT");
    assert_eq!(found[0].rank, 1);
    assert!((found[0].impact_share.unwrap() - 0.36).abs() < 1e-9);
    let spec = found[0].next.as_ref().unwrap().spec.as_ref().unwrap();
    assert_eq!(spec.start_selector, "uprobe:/srv/app:parse:entry");
    assert_eq!(spec.match_policy, MatchPolicy::StackNested);
    assert_eq!(spec.target, target);
}

#[test]
fn sizes_capacity_from_observed_rate() {
    assert_eq!(super::sized_capacity(10, WINDOW), 400);
    assert_eq!(super::sized_capacity(3_548, 2 * WINDOW), 3_548);
    assert_eq!(
        super::sized_capacity(u64::MAX, WINDOW),
        super::MAX_NEXT_EVENTS
    );
    assert_eq!(super::sized_capacity(10, 0), 400);
}

#[test]
fn labels_unresolved_frames_by_module_offset() {
    let mut frame = hotspot("x", 0.5).frame;
    frame.symbol = None;
    frame.module_path = Some("/usr/lib/x86_64-linux-gnu/libcuda.so.1".to_owned());
    frame.file_offset = Some(0x1a2b);
    assert_eq!(super::frame_label(&frame), "unresolved libcuda.so.1+0x1a2b");
    frame.module_path = None;
    assert_eq!(super::frame_label(&frame), "unresolved address 0x1000");
}

#[test]
fn unestimated_findings_rank_after_estimated_ones() {
    let target = target();
    let threads = threads(thread(0.1, 0.0));
    let kernels = [kernel("gemm", 900)];
    let busy_gpu = [gpu(60.0, &["sw_power_cap"])];
    let evidence = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: None,
        cpu_hotspots: &[],
        python_status: None,
        python_hotspots: None,
        syscalls: &[],
        gpu_devices: &busy_gpu,
        gpu_activity: Some(&kernels),
        cuda_devices: &[],
    };
    let found = findings(&evidence)
        .into_iter()
        .map(|finding| (finding.code, finding.impact_share.is_some()))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [
            ("THREAD_BLOCKED".to_owned(), true),
            ("GPU_KERNEL_DOMINANT".to_owned(), true),
            ("GPU_CLOCK_LIMITED".to_owned(), false),
        ]
    );
}

#[test]
fn spread_cpu_time_is_cpu_bound_with_python_hint() {
    let target = target();
    let threads = threads(thread(0.95, 0.0));
    let hotspots = [hotspot("eval", 0.04), hotspot("add", 0.03)];
    let evidence = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: None,
        cpu_hotspots: &hotspots,
        python_status: Some(PythonSymbolizationStatus::Inactive),
        python_hotspots: None,
        syscalls: &[],
        gpu_devices: &[],
        gpu_activity: None,
        cuda_devices: &[],
    };
    let found = findings(&evidence);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].code, "CPU_BOUND");
    assert!(found[0].summary.contains("eval 4%"));
    assert_eq!(
        found[0].next.as_ref().map(|next| next.kind),
        Some(TriageNextKind::Environment)
    );
}

#[test]
fn the_python_function_holding_the_gil_longest_is_a_finding() {
    let target = target();
    let threads = threads(thread(0.95, 0.0));
    let python = |function: &str, exclusive: f64, inclusive: f64| xprobe_protocol::PythonHotspot {
        frame: xprobe_protocol::PythonFrame {
            function: function.to_owned(),
            file: "train.py".to_owned(),
            first_line: 10,
        },
        inclusive_samples: 0,
        exclusive_samples: 0,
        inclusive_proportion: inclusive,
        exclusive_proportion: exclusive,
        inclusive_estimated_ns: 0,
        exclusive_estimated_ns: 0,
    };
    let hotspots = [
        python("collate", 0.62, 0.62),
        python("Loader.next", 0.0, 0.8),
    ];
    let evidence = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: None,
        cpu_hotspots: &[],
        python_status: Some(PythonSymbolizationStatus::Inactive),
        python_hotspots: Some(&hotspots),
        syscalls: &[],
        gpu_devices: &[],
        gpu_activity: None,
        cuda_devices: &[],
    };
    let found = findings(&evidence);
    let python = found
        .iter()
        .find(|finding| finding.code == "PYTHON_HOTSPOT")
        .expect("the GIL hotspot is a finding");
    assert_eq!(python.impact_share, Some(0.62));
    assert!(python.summary.contains("collate (train.py:10)"));
    assert!(python.summary.contains("under Loader.next 80%"));
    // Python samples already name the functions, so CPU_BOUND does not
    // point at the sampler again.
    let cpu = found
        .iter()
        .find(|finding| finding.code == "CPU_BOUND")
        .unwrap();
    assert!(cpu.next.is_none());
}

#[test]
fn ranks_throttling_runqueue_and_blocked_syscalls() {
    let target = target();
    let threads = threads(thread(0.05, 0.15));
    let cgroup = CgroupCpuThrottling {
        version: CgroupVersion::V2,
        cgroup_path: "/kubepods/x".to_owned(),
        quota_cpus: Some(0.5),
        periods: 10,
        throttled_periods: 6,
        throttled_ns: 300_000_000,
    };
    let syscalls = [SyscallAggregateGroup {
        syscall_number: 202,
        syscall_name: Some("futex".to_owned()),
        count: 900,
        errors: 3,
        duration_ns: AggregateDuration {
            min: 1,
            mean: 1.0,
            max: 1,
            total: 600_000_000,
        },
        entry_selector_hint: Some("syscall:futex:entry".to_owned()),
        exit_selector_hint: Some("syscall:futex:exit".to_owned()),
    }];
    let evidence = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: Some(&cgroup),
        cpu_hotspots: &[],
        python_status: None,
        python_hotspots: None,
        syscalls: &syscalls,
        gpu_devices: &[],
        gpu_activity: None,
        cuda_devices: &[],
    };
    let codes = findings(&evidence)
        .into_iter()
        .map(|finding| (finding.code, finding.next.map(|next| next.kind)))
        .collect::<Vec<_>>();
    assert_eq!(
        codes,
        [
            ("THREAD_BLOCKED".to_owned(), Some(TriageNextKind::Measure)),
            ("SYSCALL_TIME".to_owned(), Some(TriageNextKind::Measure)),
            (
                "CGROUP_THROTTLED".to_owned(),
                Some(TriageNextKind::Environment)
            ),
            (
                "RUNQUEUE_WAIT".to_owned(),
                Some(TriageNextKind::Environment)
            ),
        ]
    );
}

#[test]
fn gpu_rules_need_target_activity_and_load() {
    let target = target();
    let threads = threads(thread(0.1, 0.0));
    let idle_gpu = [gpu(20.0, &["gpu_idle"])];
    let kernels = [kernel("gemm", 900), kernel("relu", 100)];
    let base = TriageEvidence {
        target: &target,
        threads: &threads,
        collection_window_ns: WINDOW,
        cgroup: None,
        cpu_hotspots: &[],
        python_status: None,
        python_hotspots: None,
        syscalls: &[],
        gpu_devices: &idle_gpu,
        gpu_activity: None,
        cuda_devices: &[],
    };
    assert!(
        findings(&base)
            .iter()
            .all(|finding| !finding.code.starts_with("GPU"))
    );

    let underfed = TriageEvidence {
        gpu_activity: Some(&kernels),
        cuda_devices: &[],
        ..base
    };
    let found = findings(&underfed);
    assert!(
        found
            .iter()
            .any(|finding| finding.code == "GPU_UNDERUTILIZED")
    );

    let busy_gpu = [gpu(90.0, &["sw_thermal_slowdown"])];
    let busy = TriageEvidence {
        gpu_devices: &busy_gpu,
        gpu_activity: Some(&kernels),
        cuda_devices: &[],
        ..base
    };
    let found = findings(&busy);
    let dominant = found
        .iter()
        .find(|finding| finding.code == "GPU_KERNEL_DOMINANT")
        .unwrap();
    assert!((dominant.impact_share.unwrap() - 0.81).abs() < 1e-9);
    assert_eq!(
        dominant
            .next
            .as_ref()
            .unwrap()
            .spec
            .as_ref()
            .unwrap()
            .max_events,
        Some(400)
    );
    assert_eq!(
        dominant
            .next
            .as_ref()
            .unwrap()
            .spec
            .as_ref()
            .unwrap()
            .start_selector,
        "cuda:kernel_start:name~^gemm$"
    );
    assert!(
        found
            .iter()
            .any(|finding| finding.code == "GPU_CLOCK_LIMITED")
    );
}
