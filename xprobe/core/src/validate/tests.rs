use xprobe_protocol::{
    AgentActivation, ElfObjectKind, EndpointSource, ErrorCode, EventType, HostProbeKind,
    MatchPolicy, MemcpyKind, PolicyRecommendationReason, ProcessMapping, ProcessReport,
    ResolvedLinuxSelector, ResolvedProbe, SchemaVersion, TargetIdentity, ValidatedEndpoint,
};

use super::{
    Endpoint, EndpointKind, parse_match_policy, recommend_policy, run,
    selectors::{parse_cuda_selector, parse_linux_selector},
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

#[test]
fn hip_selectors_need_a_hip_target_with_rocprofiler_sdk() {
    let directory = std::env::temp_dir().join(format!("xprobe-validate-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let mut report = inspect::run(std::process::id()).unwrap();
    let check = |report: &ProcessReport, from: &str, to: &str| {
        let result = run(report, from, to, "exact", None).unwrap();
        let warnings = result
            .warnings
            .iter()
            .map(|warning| warning.code.clone())
            .collect::<Vec<_>>();
        (
            result
                .issues
                .iter()
                .map(|issue| issue.code)
                .collect::<Vec<_>>(),
            warnings,
            result.requirements.agent_activation,
        )
    };
    let kernels = ("hip:kernel_start", "hip:kernel_end");
    let api = (
        "hip:runtime_api:hipMalloc:entry",
        "hip:runtime_api:hipMalloc:exit",
    );
    assert_eq!(
        check(&report, kernels.0, kernels.1).0,
        [ErrorCode::RocmNotAvailable]
    );
    for library in ["libamdhip64.so.7.2.70204", "libhsa-runtime64.so.1.18.70204"] {
        report
            .loaded_libraries
            .push(directory.join(library).display().to_string());
    }
    // The target's loader may still find an SDK that is not beside HIP.
    let (issues, warnings, _) = check(&report, api.0, api.1);
    assert!(issues.is_empty(), "{issues:?}");
    assert!(warnings.contains(&"ROCM_SDK_NOT_FOUND".to_owned()));
    std::fs::write(directory.join("librocprofiler-sdk.so.1"), "").unwrap();

    // An SDK of unknown version may miss kernels; HIP calls are not affected.
    let (issues, warnings, activation) = check(&report, kernels.0, kernels.1);
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(activation, AgentActivation::InjectionRequired);
    let missed = "ROCM_EXISTING_QUEUES_MISSED".to_owned();
    assert!(warnings.contains(&missed));
    let (issues, warnings, _) = check(&report, api.0, api.1);
    assert!(issues.is_empty() && !warnings.contains(&missed));

    // The Agent joined at startup.
    report
        .loaded_libraries
        .push("/opt/xprobe/libxprobe-rocm.so".to_owned());
    let (issues, warnings, activation) = check(&report, kernels.0, kernels.1);
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(activation, AgentActivation::AlreadyLoaded);
    assert!(!warnings.contains(&missed));
    assert!(warnings.contains(&"ROCM_AGENT_ALREADY_LOADED".to_owned()));

    assert_eq!(
        run(&report, api.0, "cuda:kernel_start", "first-after", None)
            .unwrap()
            .issues[0]
            .code,
        ErrorCode::InvalidEventSelector
    );
    assert!(run(&report, "hip:memset_start", "hip:memset_end", "exact", None).is_err());
    std::fs::remove_dir_all(&directory).unwrap();
}
