use std::{collections::BTreeMap, time::Duration};

use xprobe_protocol::{
    ClockDomain, CorrelationConfidence, CudaEvent, Event, EventSource, EventType, HostEvent,
    HostProbeKind, MatchPolicy, MemcpyKind, NvtxEvent, NvtxRangeKind, SchemaVersion,
};

use super::{MeasureError, MeasureOptions, measure};

fn event(kind: EventType, timestamp: u64, correlation_id: u32) -> Event {
    Event {
        schema_version: SchemaVersion::current(),
        session_id: "capture".to_owned(),
        event_id: format!("evt_{timestamp}"),
        sequence: timestamp,
        source: EventSource::CuptiActivity,
        event_type: kind,
        pid: 1234,
        tid: 1234,
        cpu: None,
        timestamp_raw: timestamp,
        timestamp_ns: timestamp,
        clock_domain: ClockDomain::Cupti,
        timestamp_error_ns: None,
        process_start_time: None,
        host: None,
        cuda: Some(CudaEvent {
            device_id: Some(0),
            context_id: Some(1),
            stream_id: Some(2),
            correlation_id: Some(correlation_id),
            runtime_correlation_id: None,
            callback_domain: None,
            callback_id: None,
            kernel_name: Some("test_kernel".to_owned()),
            kernel_name_mangled: None,
            start_ns: None,
            end_ns: None,
            grid: None,
            block: None,
            bytes: None,
            memcpy_kind: None,
            kernel_resources: None,
        }),
        nvtx: None,
        attributes: BTreeMap::new(),
    }
}

fn nvtx_event(
    event_type: EventType,
    timestamp: u64,
    tid: u32,
    range_kind: NvtxRangeKind,
    range_id: u64,
    start_tid: u32,
) -> Event {
    let mut event = event(event_type, timestamp, 0);
    event.source = EventSource::CuptiCallback;
    event.clock_domain = ClockDomain::HostMonotonic;
    event.tid = tid;
    event.cuda = None;
    event.nvtx = Some(NvtxEvent {
        name: "forward".to_owned(),
        name_complete: true,
        range_kind,
        range_id,
        start_tid,
        domain: None,
    });
    event
}

fn options(policy: MatchPolicy) -> MeasureOptions {
    MeasureOptions {
        session_id: "xp_test".to_owned(),
        name: Some("kernel_duration".to_owned()),
        start_selector: "cuda:kernel_start:name~test.*".to_owned(),
        end_selector: "cuda:kernel_end:name~test.*".to_owned(),
        match_policy: policy,
        samples: Some(2),
        duration: None,
        max_events: 100,
        dropped_events: 0,
    }
}

fn memcpy_event(
    event_type: EventType,
    timestamp: u64,
    correlation_id: u32,
    kind: MemcpyKind,
) -> Event {
    let mut event = event(event_type, timestamp, correlation_id);
    let cuda = event.cuda.as_mut().expect("CUDA payload");
    cuda.kernel_name = None;
    cuda.bytes = Some(4096);
    cuda.memcpy_kind = Some(kind);
    event
}

fn host_event(timestamp: u64) -> Event {
    let mut event = event(EventType::HostFunctionEntry, timestamp, 0);
    event.source = EventSource::Ebpf;
    event.clock_domain = ClockDomain::HostMonotonic;
    event.cuda = None;
    event.host = Some(HostEvent {
        probe_kind: HostProbeKind::Uprobe,
        binary_path: Some("/srv/libserver.so".to_owned()),
        build_id: None,
        symbol: Some("handle_request".to_owned()),
        symbol_demangled: None,
        offset: None,
        return_value: None,
        arguments: Vec::new(),
    });
    event
}

fn syscall_event(event_type: EventType, timestamp: u64, tid: u32, name: &str) -> Event {
    let mut event = event(event_type, timestamp, 0);
    event.source = EventSource::Ebpf;
    event.clock_domain = ClockDomain::HostMonotonic;
    event.tid = tid;
    event.process_start_time = Some(42);
    event.cuda = None;
    event.host = Some(HostEvent {
        probe_kind: HostProbeKind::Syscall,
        binary_path: None,
        build_id: None,
        symbol: Some(name.to_owned()),
        symbol_demangled: None,
        offset: None,
        return_value: (event.event_type == EventType::SyscallExit).then_some(0),
        arguments: Vec::new(),
    });
    event
}

fn python_gc_event(event_type: EventType, timestamp: u64, tid: u32) -> Event {
    let marker = match event_type {
        EventType::PythonGcStart => "gc__start",
        EventType::PythonGcEnd => "gc__done",
        _ => panic!("Python GC fixture requires a GC boundary"),
    };
    let mut event = syscall_event(event_type, timestamp, tid, marker);
    event.host.as_mut().unwrap().probe_kind = HostProbeKind::Usdt;
    event.host.as_mut().unwrap().binary_path = Some("/usr/bin/python3".to_owned());
    event.attributes.insert(
        "usdt_provider".to_owned(),
        serde_json::Value::String("python".to_owned()),
    );
    event
}

#[test]
fn exact_matching_uses_cupti_correlation_ids() {
    let events = vec![
        event(EventType::GpuKernelEnd, 280, 2),
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelEnd, 150, 1),
        event(EventType::GpuKernelStart, 200, 2),
    ];
    let result = measure(&events, &options(MatchPolicy::Exact)).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(result.measurement.latency_ns.max, 80);
    assert_eq!(result.correlation.method, "exact_cupti_correlation_id");
}

#[test]
fn exact_matching_ignores_a_context_the_api_call_did_not_report() {
    // The first API call on a thread creates its context, so CUPTI
    // reports none for it; the kernel it launched has one.
    let mut start = event(EventType::GpuKernelStart, 100, 3);
    start.cuda.as_mut().unwrap().context_id = None;
    let end = event(EventType::GpuKernelEnd, 150, 3);
    let result = measure(&[start, end], &options(MatchPolicy::Exact)).unwrap();
    assert_eq!(result.measurement.samples.matched, 1);
}

#[test]
fn exact_matching_pairs_a_graph_launch_with_each_kernel_it_issued() {
    let mut launch = event(EventType::CudaApiEntry, 100, 9);
    launch.source = EventSource::CuptiCallback;
    launch.clock_domain = ClockDomain::HostMonotonic;
    launch.attributes.insert(
        "cuda_api_domain".to_owned(),
        serde_json::Value::String("runtime_api".to_owned()),
    );
    launch.attributes.insert(
        "cuda_api_name".to_owned(),
        serde_json::Value::String("cudaGraphLaunch".to_owned()),
    );
    let kernel = |timestamp| {
        let mut event = event(EventType::GpuKernelStart, timestamp, 9);
        event.clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
        event
    };
    let events = vec![launch, kernel(150), kernel(170), kernel(220)];
    let mut options = options(MatchPolicy::Exact);
    options.start_selector = "cuda:runtime_api:cudaGraphLaunch:entry".to_owned();
    options.end_selector = "cuda:kernel_start:name~test.*".to_owned();
    options.samples = None;
    options.duration = Some(Duration::from_secs(1));

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 3);
    assert_eq!(result.measurement.samples.ambiguous, 0);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(result.measurement.latency_ns.max, 120);
}

#[test]
fn exact_matching_reports_pairs_whose_gpu_clock_ran_behind() {
    let launch = |timestamp, correlation_id| {
        let mut launch = event(EventType::CudaApiEntry, timestamp, correlation_id);
        launch.source = EventSource::CuptiCallback;
        launch.clock_domain = ClockDomain::HostMonotonic;
        launch.attributes.insert(
            "cuda_api_domain".to_owned(),
            serde_json::Value::String("runtime_api".to_owned()),
        );
        launch.attributes.insert(
            "cuda_api_name".to_owned(),
            serde_json::Value::String("cudaLaunchKernel".to_owned()),
        );
        launch
    };
    let kernel = |timestamp, correlation_id| {
        let mut event = event(EventType::GpuKernelStart, timestamp, correlation_id);
        event.clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
        event
    };
    let mut options = options(MatchPolicy::Exact);
    options.start_selector = "cuda:runtime_api:cudaLaunchKernel:entry".to_owned();
    options.end_selector = "cuda:kernel_start:name~test.*".to_owned();
    options.samples = None;
    options.duration = Some(Duration::from_secs(1));

    // The second kernel's normalized start lands 30 ns before its launch.
    let events = vec![
        launch(100, 1),
        kernel(150, 1),
        launch(200, 2),
        kernel(170, 2),
    ];
    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 1);
    assert_eq!(result.measurement.samples.unmatched_start, 1);
    let inverted = result
        .warnings
        .iter()
        .find(|warning| warning.code == "CLOCK_INVERTED_PAIRS")
        .unwrap();
    assert_eq!(inverted.details["inverted_pairs"], 1);
    assert_eq!(inverted.details["max_inversion_ns"], 30);
    assert!(
        result
            .quality
            .issues
            .iter()
            .any(|issue| issue.code == "CLOCK_INVERTED_PAIRS")
    );
    assert_eq!(
        result.quality.verdict,
        xprobe_protocol::QualityVerdict::Caution
    );

    // An API exit may follow the kernel it issued; that is no drift.
    let mut exit = launch(200, 2);
    exit.event_type = EventType::CudaApiExit;
    let mut exit_options = options.clone();
    exit_options.start_selector = "cuda:runtime_api:cudaLaunchKernel:exit".to_owned();
    let early = measure(
        &[launch(100, 1), exit.clone(), kernel(150, 1), kernel(170, 2)],
        &exit_options,
    );
    assert!(
        matches!(early, Err(MeasureError::NoMatchedSamples)),
        "{early:?}"
    );
    // Reversed endpoints on one clock are no drift either.
    let mut reversed = options.clone();
    reversed.start_selector = "cuda:kernel_end:name~test.*".to_owned();
    reversed.end_selector = "cuda:kernel_start:name~test.*".to_owned();
    let mut kernel_end = kernel(190, 2);
    kernel_end.event_type = EventType::GpuKernelEnd;
    let same_clock = measure(&[kernel(170, 2), kernel_end], &reversed);
    assert!(
        matches!(same_clock, Err(MeasureError::NoMatchedSamples)),
        "{same_clock:?}"
    );

    // On one clock, an entry after its kernel is a reversed pair.
    let mut host_kernel = kernel(170, 2);
    host_kernel.clock_domain = ClockDomain::HostMonotonic;
    let one_clock = measure(&[launch(200, 2), host_kernel], &options);
    assert!(
        matches!(one_clock, Err(MeasureError::NoMatchedSamples)),
        "{one_clock:?}"
    );

    let all_inverted = vec![launch(200, 2), kernel(170, 2)];
    assert!(matches!(
        measure(&all_inverted, &options),
        Err(MeasureError::ClockInverted {
            pairs: 1,
            max_ns: 30
        })
    ));
}

#[test]
fn stream_order_refuses_graph_endpoints() {
    let mut options = options(MatchPolicy::StreamOrder);
    options.start_selector = "cuda:graph_end".to_owned();
    options.end_selector = "cuda:graph_start".to_owned();
    assert!(matches!(
        measure(
            &[
                event(EventType::GpuGraphEnd, 100, 1),
                event(EventType::GpuGraphStart, 150, 2)
            ],
            &options
        ),
        Err(MeasureError::InvalidPolicy(_))
    ));
}

#[test]
fn exact_matching_pairs_reused_ids_in_timestamp_order() {
    let events = vec![
        event(EventType::GpuKernelStart, 100, 7),
        event(EventType::GpuKernelEnd, 150, 7),
        event(EventType::GpuKernelStart, 200, 7),
        event(EventType::GpuKernelEnd, 280, 7),
    ];

    let result = measure(&events, &options(MatchPolicy::Exact)).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(result.measurement.latency_ns.max, 80);
}

#[test]
fn exact_syscall_matching_follows_thread_lifecycle() {
    let events = vec![
        syscall_event(EventType::SyscallEntry, 100, 10, "mmap"),
        syscall_event(EventType::SyscallEntry, 110, 20, "mmap"),
        syscall_event(EventType::SyscallExit, 150, 20, "mmap"),
        syscall_event(EventType::SyscallExit, 180, 10, "mmap"),
    ];
    let options = MeasureOptions {
        session_id: "xp_syscall".to_owned(),
        name: Some("mmap".to_owned()),
        start_selector: "syscall:mmap:entry".to_owned(),
        end_selector: "syscall:mmap:exit".to_owned(),
        match_policy: MatchPolicy::Exact,
        samples: Some(2),
        duration: None,
        max_events: 100,
        dropped_events: 0,
    };

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 40);
    assert_eq!(result.measurement.latency_ns.max, 80);
    assert_eq!(result.correlation.method, "exact_syscall_tid_lifecycle");
    assert_eq!(result.correlation.confidence, CorrelationConfidence::Exact);
    assert_eq!(result.evidence.pairs.as_ref().unwrap()[0].start.tid, 10);
    assert_eq!(result.evidence.pairs.as_ref().unwrap()[0].end.tid, 10);
}

#[test]
fn exact_python_gc_matching_follows_thread_lifecycle() {
    let events = vec![
        python_gc_event(EventType::PythonGcStart, 100, 10),
        python_gc_event(EventType::PythonGcStart, 110, 20),
        python_gc_event(EventType::PythonGcEnd, 160, 20),
        python_gc_event(EventType::PythonGcEnd, 190, 10),
    ];
    let options = MeasureOptions {
        session_id: "xp_python_gc".to_owned(),
        name: Some("python_gc".to_owned()),
        start_selector: "python:gc_start".to_owned(),
        end_selector: "python:gc_end".to_owned(),
        match_policy: MatchPolicy::Exact,
        samples: Some(2),
        duration: None,
        max_events: 100,
        dropped_events: 0,
    };

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(result.measurement.latency_ns.max, 90);
    assert_eq!(result.correlation.method, "exact_python_gc_tid_lifecycle");
    assert_eq!(result.correlation.confidence, CorrelationConfidence::Exact);
}

#[test]
fn exact_nvtx_matching_uses_kind_and_range_id() {
    let events = vec![
        nvtx_event(
            EventType::NvtxRangeStart,
            100,
            10,
            NvtxRangeKind::Thread,
            7,
            10,
        ),
        nvtx_event(
            EventType::NvtxRangeStart,
            110,
            20,
            NvtxRangeKind::Process,
            7,
            20,
        ),
        nvtx_event(
            EventType::NvtxRangeEnd,
            160,
            30,
            NvtxRangeKind::Process,
            7,
            20,
        ),
        nvtx_event(
            EventType::NvtxRangeEnd,
            180,
            10,
            NvtxRangeKind::Thread,
            7,
            10,
        ),
        nvtx_event(
            EventType::NvtxRangeStart,
            200,
            10,
            NvtxRangeKind::Thread,
            7,
            10,
        ),
    ];
    let options = MeasureOptions {
        session_id: "xp_nvtx".to_owned(),
        name: Some("forward".to_owned()),
        start_selector: "cuda:nvtx_range_start:name~^forward$".to_owned(),
        end_selector: "cuda:nvtx_range_end:name~^forward$".to_owned(),
        match_policy: MatchPolicy::Exact,
        samples: Some(2),
        duration: None,
        max_events: 100,
        dropped_events: 0,
    };

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.samples.unmatched_start, 1);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(result.measurement.latency_ns.max, 80);
    assert_eq!(result.correlation.method, "exact_nvtx_range_id");
    assert_eq!(result.evidence.pairs.as_ref().unwrap()[0].end.tid, 10);
    assert_eq!(result.evidence.pairs.as_ref().unwrap()[1].end.tid, 30);
}

#[test]
fn nvtx_domain_selector_keeps_one_domain() {
    let in_domain = |event_type, timestamp, range_id, domain: Option<&str>| {
        let mut event = nvtx_event(
            event_type,
            timestamp,
            10,
            NvtxRangeKind::Thread,
            range_id,
            10,
        );
        event.nvtx.as_mut().unwrap().domain = domain.map(str::to_owned);
        event
    };
    let events = vec![
        in_domain(EventType::NvtxRangeStart, 100, 7, Some("serving")),
        in_domain(EventType::NvtxRangeEnd, 150, 7, Some("serving")),
        in_domain(EventType::NvtxRangeStart, 200, 8, None),
        in_domain(EventType::NvtxRangeEnd, 290, 8, None),
    ];
    let mut options = MeasureOptions {
        session_id: "xp_nvtx".to_owned(),
        name: Some("forward".to_owned()),
        start_selector: "cuda:nvtx_range_start:domain=serving:name~^forward$".to_owned(),
        end_selector: "cuda:nvtx_range_end:domain=serving:name~^forward$".to_owned(),
        match_policy: MatchPolicy::Exact,
        samples: None,
        duration: Some(Duration::from_secs(1)),
        max_events: 100,
        dropped_events: 0,
    };
    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 1);
    assert_eq!(result.measurement.latency_ns.max, 50);

    options.start_selector = "cuda:nvtx_range_start:name~^forward$".to_owned();
    options.end_selector = "cuda:nvtx_range_end:name~^forward$".to_owned();
    assert_eq!(
        measure(&events, &options)
            .unwrap()
            .measurement
            .samples
            .matched,
        2
    );

    // Start and end must name the same domain, and a domain needs a name.
    options.start_selector = "cuda:nvtx_range_start:domain=serving:name~^forward$".to_owned();
    assert!(matches!(
        measure(&events, &options),
        Err(MeasureError::InvalidPolicy(_))
    ));
    options.end_selector = "cuda:nvtx_range_end:domain=:name~^forward$".to_owned();
    assert!(matches!(
        measure(&events, &options),
        Err(MeasureError::InvalidSelector(_))
    ));
}

#[test]
fn exact_syscall_matching_does_not_cross_process_identity() {
    let mut exit = syscall_event(EventType::SyscallExit, 150, 10, "munmap");
    exit.process_start_time = Some(43);
    let events = vec![
        syscall_event(EventType::SyscallEntry, 100, 10, "munmap"),
        exit,
    ];
    let options = MeasureOptions {
        session_id: "xp_syscall".to_owned(),
        name: None,
        start_selector: "syscall:munmap:entry".to_owned(),
        end_selector: "syscall:munmap:exit".to_owned(),
        match_policy: MatchPolicy::Exact,
        samples: Some(1),
        duration: None,
        max_events: 100,
        dropped_events: 0,
    };

    assert_eq!(
        measure(&events, &options).unwrap_err(),
        MeasureError::NoMatchedSamples
    );
}

#[test]
fn exact_matching_never_pairs_across_cuda_contexts() {
    let mut events = vec![
        event(EventType::GpuKernelStart, 100, 7),
        event(EventType::GpuKernelEnd, 150, 7),
        event(EventType::GpuKernelStart, 200, 7),
        event(EventType::GpuKernelEnd, 280, 7),
    ];
    events[2].cuda.as_mut().unwrap().context_id = Some(2);
    events[3].cuda.as_mut().unwrap().context_id = Some(2);

    let result = measure(&events, &options(MatchPolicy::Exact)).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(result.measurement.latency_ns.max, 80);
}

#[test]
fn launch_api_pairs_runtime_and_driver_launches_with_their_kernels() {
    let api = |timestamp, correlation_id, domain: &str, name: &str| {
        let mut event = event(EventType::CudaApiExit, timestamp, correlation_id);
        event.source = EventSource::CuptiCallback;
        event.clock_domain = ClockDomain::HostMonotonic;
        event.attributes.insert(
            "cuda_api_domain".to_owned(),
            serde_json::Value::String(domain.to_owned()),
        );
        event.attributes.insert(
            "cuda_api_name".to_owned(),
            serde_json::Value::String(name.to_owned()),
        );
        event
    };
    let kernel = |timestamp, correlation_id| {
        let mut event = event(EventType::GpuKernelStart, timestamp, correlation_id);
        event.clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
        event
    };
    let events = vec![
        api(95, 1, "driver_api", "cuLaunchKernel"),
        api(100, 1, "runtime_api", "cudaLaunchKernel"),
        kernel(130, 1),
        api(200, 2, "driver_api", "cuLaunchKernelEx"),
        kernel(260, 2),
        api(300, 3, "driver_api", "cuLaunchKernel_ptsz"),
        kernel(390, 3),
        api(400, 4, "driver_api", "cuLaunchHostFunc"),
        api(410, 4, "runtime_api", "cuLaunchKernel"),
        kernel(450, 4),
    ];
    let mut options = options(MatchPolicy::Exact);
    options.start_selector = "cuda:launch_api:exit".to_owned();
    options.samples = None;
    options.duration = Some(Duration::from_secs(1));
    options.end_selector = "cuda:kernel_start:name~test.*".to_owned();

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 3);
    assert_eq!(result.measurement.samples.ambiguous, 0);
    assert_eq!(result.measurement.latency_ns.min, 30);
    assert_eq!(result.measurement.latency_ns.max, 90);
    assert_eq!(
        result.evidence.pairs.as_ref().unwrap()[0].start.attributes["cuda_api_name"],
        "cudaLaunchKernel"
    );

    options.start_selector = "cuda:launch_api:cuLaunchKernel:exit".to_owned();
    assert!(matches!(
        measure(&events, &options),
        Err(MeasureError::InvalidSelector(_))
    ));
}

#[test]
fn exact_matching_filters_memcpy_kind() {
    let events = vec![
        memcpy_event(EventType::GpuMemcpyStart, 100, 1, MemcpyKind::HostToDevice),
        memcpy_event(EventType::GpuMemcpyEnd, 160, 1, MemcpyKind::HostToDevice),
        memcpy_event(EventType::GpuMemcpyStart, 200, 2, MemcpyKind::DeviceToHost),
        memcpy_event(EventType::GpuMemcpyEnd, 290, 2, MemcpyKind::DeviceToHost),
    ];
    let mut options = options(MatchPolicy::Exact);
    options.start_selector = "cuda:memcpy_start:kind=HtoD".to_owned();
    options.end_selector = "cuda:memcpy_end:kind=HtoD".to_owned();
    options.samples = Some(1);

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 1);
    assert_eq!(result.measurement.latency_ns.min, 60);
}

#[test]
fn first_after_is_greedy_bounded_and_heuristic() {
    let events = vec![
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelStart, 200, 2),
        event(EventType::GpuKernelEnd, 150, 9),
        event(EventType::GpuKernelEnd, 260, 8),
    ];
    let mut options = options(MatchPolicy::FirstAfter);
    options.samples = Some(1);
    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 1);
    assert_eq!(result.measurement.latency_ns.min, 50);
    assert_eq!(
        result.correlation.confidence,
        xprobe_protocol::CorrelationConfidence::Heuristic
    );
    assert_eq!(result.warnings[0].code, "HEURISTIC_CORRELATION");
}

#[test]
fn rejects_cross_domain_subtraction() {
    let mut events = vec![
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelEnd, 150, 1),
    ];
    events[1].clock_domain = ClockDomain::HostMonotonic;
    assert!(matches!(
        measure(&events, &options(MatchPolicy::Exact)),
        Err(MeasureError::ClockDomainsDiffer { .. })
    ));
}

#[test]
fn accepts_cupti_timestamps_normalized_to_host_monotonic() {
    let mut events = vec![
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelEnd, 150, 1),
    ];
    events[0].clock_domain = ClockDomain::HostMonotonic;
    events[1].clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
    events[1].timestamp_error_ns = Some(7);

    let result = measure(&events, &options(MatchPolicy::Exact)).unwrap();
    assert_eq!(result.clock.alignment, "cupti_normalized_to_host_monotonic");
    assert_eq!(result.clock.estimated_error_ns, Some(7));
    assert_eq!(result.warnings, Vec::<xprobe_protocol::Warning>::new());
}

#[test]
fn first_after_measures_host_to_normalized_gpu_latency() {
    let mut kernel = event(EventType::GpuKernelStart, 175, 1);
    kernel.clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
    let events = vec![host_event(100), kernel];
    let mut options = options(MatchPolicy::FirstAfter);
    options.start_selector = "uprobe:/srv/libserver.so:handle_request:entry".to_owned();
    options.end_selector = "cuda:kernel_start:name~test.*".to_owned();
    options.samples = Some(1);

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.latency_ns.min, 75);
    assert_eq!(result.collection.host_events, 1);
    assert_eq!(result.collection.cuda_events, 1);
    assert_eq!(
        result.correlation.confidence,
        CorrelationConfidence::Heuristic
    );
}

#[test]
fn exact_rejects_host_selectors_without_a_correlation_key() {
    let events = vec![host_event(100), event(EventType::GpuKernelStart, 175, 1)];
    let mut options = options(MatchPolicy::Exact);
    options.start_selector = "uprobe:/srv/libserver.so:handle_request:entry".to_owned();
    options.end_selector = "cuda:kernel_start:name~test.*".to_owned();
    assert!(matches!(
        measure(&events, &options),
        Err(MeasureError::InvalidPolicy(_))
    ));
}

#[test]
fn duration_window_is_required_when_samples_are_absent() {
    let events = vec![
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelEnd, 150, 1),
    ];
    let mut options = options(MatchPolicy::Exact);
    options.samples = None;
    options.duration = Some(Duration::from_nanos(100));
    assert_eq!(
        measure(&events, &options)
            .unwrap()
            .measurement
            .samples
            .matched,
        1
    );
}

#[test]
fn nearest_consumes_each_end_once() {
    let events = vec![
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelStart, 210, 2),
        event(EventType::GpuKernelEnd, 90, 9),
        event(EventType::GpuKernelEnd, 230, 8),
    ];
    let result = measure(&events, &options(MatchPolicy::Nearest)).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 10);
    assert_eq!(result.measurement.latency_ns.max, 20);
    assert_eq!(result.correlation.method, "nearest");
    assert_eq!(result.warnings[0].code, "HEURISTIC_CORRELATION");
}

#[test]
fn stack_nested_pairs_host_returns_lifo_per_thread() {
    let entries = [host_event(100), host_event(120)];
    let mut first_exit = host_event(150);
    first_exit.event_type = EventType::HostFunctionExit;
    first_exit.host.as_mut().expect("host payload").probe_kind = HostProbeKind::Uretprobe;
    let mut second_exit = host_event(200);
    second_exit.event_type = EventType::HostFunctionExit;
    second_exit.host.as_mut().expect("host payload").probe_kind = HostProbeKind::Uretprobe;
    let events = vec![
        entries[0].clone(),
        entries[1].clone(),
        first_exit,
        second_exit,
    ];
    let mut options = options(MatchPolicy::StackNested);
    options.start_selector = "uprobe:/srv/libserver.so:handle_request:entry".to_owned();
    options.end_selector = "uprobe:/srv/libserver.so:handle_request:return".to_owned();

    let result = measure(&events, &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 2);
    assert_eq!(result.measurement.latency_ns.min, 30);
    assert_eq!(result.measurement.latency_ns.max, 100);
    assert_eq!(result.correlation.method, "stack_nested_tid_lifo");
    assert_eq!(result.correlation.confidence, CorrelationConfidence::High);
}

#[test]
fn demangled_cpp_selectors_match_mangled_host_events() {
    let mut entry = host_event(100);
    entry.host.as_mut().unwrap().symbol = Some("_ZN14xprobe_fixture15native_operatorEl".to_owned());
    entry.host.as_mut().unwrap().symbol_demangled =
        Some("xprobe_fixture::native_operator(long)".to_owned());
    let mut exit = entry.clone();
    exit.timestamp_raw = 160;
    exit.timestamp_ns = 160;
    exit.event_type = EventType::HostFunctionExit;
    exit.host.as_mut().unwrap().probe_kind = HostProbeKind::Uretprobe;
    let mut options = options(MatchPolicy::StackNested);
    options.start_selector =
        "uprobe:/srv/libserver.so:symbol=xprobe_fixture::native_operator(long):entry".to_owned();
    options.end_selector =
        "uprobe:/srv/libserver.so:symbol=xprobe_fixture::native_operator(long):return".to_owned();
    options.samples = Some(1);

    let result = measure(&[entry, exit], &options).unwrap();
    assert_eq!(result.measurement.samples.matched, 1);
    assert_eq!(result.measurement.latency_ns.min, 60);
}

/// One activity's start and end on `stream`, as the Agent records them.
fn activity(
    kinds: (EventType, EventType),
    span: (u64, u64),
    stream: u64,
    name: &str,
    correlation_id: u32,
) -> [Event; 2] {
    [(kinds.0, span.0), (kinds.1, span.1)].map(|(kind, timestamp)| {
        let mut event = event(kind, timestamp, correlation_id);
        let cuda = event.cuda.as_mut().expect("CUDA payload");
        cuda.stream_id = Some(stream);
        cuda.kernel_name = Some(name.to_owned());
        event
    })
}

fn kernel(start: u64, end: u64, stream: u64, name: &str, correlation_id: u32) -> [Event; 2] {
    activity(
        (EventType::GpuKernelStart, EventType::GpuKernelEnd),
        (start, end),
        stream,
        name,
        correlation_id,
    )
}

fn stream_order(from: &str, to: &str) -> MeasureOptions {
    let mut options = options(MatchPolicy::StreamOrder);
    options.start_selector = from.to_owned();
    options.end_selector = to.to_owned();
    options.samples = None;
    options.duration = Some(Duration::from_secs(1));
    options
}

fn gaps(result: &xprobe_protocol::MeasurementResult) -> Vec<(String, String, u64)> {
    let name = |event: &Event| {
        event
            .cuda
            .as_ref()
            .and_then(|cuda| cuda.kernel_name.clone())
            .unwrap_or_default()
    };
    result
        .evidence
        .pairs
        .as_ref()
        .expect("full evidence")
        .iter()
        .map(|pair| (name(&pair.start), name(&pair.end), pair.latency_ns))
        .collect()
}

#[test]
fn stream_order_pairs_each_end_with_the_next_activity_on_its_stream() {
    // A B flash1 C D flash2 on one stream, 2 ns apart: a narrower end
    // selector must not skip over the kernels in between.
    let events = [
        kernel(0, 10, 2, "A", 1),
        kernel(12, 20, 2, "B", 2),
        kernel(22, 30, 2, "flash1", 3),
        kernel(32, 40, 2, "C", 4),
        kernel(42, 50, 2, "D", 5),
        kernel(52, 60, 2, "flash2", 6),
    ]
    .concat();
    let result = measure(
        &events,
        &stream_order("cuda:kernel_end", "cuda:kernel_start:name~^flash"),
    )
    .unwrap();

    assert_eq!(
        gaps(&result),
        [
            ("B".to_owned(), "flash1".to_owned(), 2),
            ("D".to_owned(), "flash2".to_owned(), 2)
        ]
    );
    assert_eq!(result.measurement.samples.unmatched_start, 4);
    assert_eq!(result.measurement.samples.unmatched_end, 0);
    assert_eq!(result.correlation.method, "cuda_stream_order");
    assert_eq!(result.correlation.confidence, CorrelationConfidence::High);
}

#[test]
fn stream_order_keeps_zero_duration_activity_between_its_neighbours() {
    // B starts and ends at 10 ns, exactly when A ends and C starts.
    let events = [
        kernel(0, 10, 2, "A", 1),
        kernel(10, 10, 2, "B", 2),
        kernel(10, 20, 2, "C", 3),
        kernel(30, 40, 2, "D", 4),
    ]
    .concat();
    // Sequences follow the Agent's write order: each start, then its end.
    let events = events
        .into_iter()
        .zip(0..)
        .map(|(event, sequence)| Event { sequence, ..event })
        .collect::<Vec<_>>();
    let result = measure(
        &events,
        &stream_order("cuda:kernel_end", "cuda:kernel_start"),
    )
    .unwrap();

    assert_eq!(
        gaps(&result),
        [
            ("A".to_owned(), "B".to_owned(), 0),
            ("B".to_owned(), "C".to_owned(), 0),
            ("C".to_owned(), "D".to_owned(), 10)
        ]
    );
    assert_eq!(result.measurement.samples.ambiguous, 0);
}

#[test]
fn stream_order_keeps_back_to_back_runs_of_one_graph_kernel() {
    // One graph node runs twice back to back under one correlation ID.
    let events = [
        kernel(0, 10, 2, "node", 7),
        kernel(10, 20, 2, "node", 7),
        kernel(25, 30, 2, "node", 7),
    ]
    .concat();
    let result = measure(
        &events,
        &stream_order("cuda:kernel_end", "cuda:kernel_start"),
    )
    .unwrap();
    assert_eq!(
        gaps(&result),
        [
            ("node".to_owned(), "node".to_owned(), 0),
            ("node".to_owned(), "node".to_owned(), 5)
        ]
    );
}

#[test]
fn stream_order_successors_include_unselected_copies_but_not_other_streams() {
    let mut events = [
        kernel(0, 10, 2, "A", 1),
        activity(
            (EventType::GpuMemcpyStart, EventType::GpuMemcpyEnd),
            (12, 20),
            2,
            "",
            2,
        ),
        kernel(22, 30, 2, "B", 3),
        // A kernel on another stream between A and the copy is not A's
        // successor.
        kernel(11, 11, 3, "other", 4),
    ]
    .concat();
    events.sort_by_key(|event| event.timestamp_ns);

    // A is followed by the copy, not by B.
    assert!(matches!(
        measure(
            &events,
            &stream_order("cuda:kernel_end", "cuda:kernel_start")
        ),
        Err(MeasureError::NoMatchedSamples)
    ));
    let to_copy = measure(
        &events,
        &stream_order("cuda:kernel_end", "cuda:memcpy_start"),
    )
    .unwrap();
    assert_eq!(to_copy.measurement.samples.matched, 1);
    assert_eq!(to_copy.measurement.latency_ns.min, 2);
    let from_copy = measure(
        &events,
        &stream_order("cuda:memcpy_end", "cuda:kernel_start"),
    )
    .unwrap();
    assert_eq!(gaps(&from_copy), [(String::new(), "B".to_owned(), 2)]);
}

#[test]
fn stream_order_counts_overlap_ties_and_truncated_names() {
    let long = "k".repeat(xprobe_protocol::CUDA_RECORD_NAME_MAX_BYTES);
    let events = [
        kernel(0, 10, 2, "A", 1),
        kernel(5, 15, 2, "B", 2),
        kernel(20, 30, 2, "C", 3),
        kernel(20, 25, 2, "D", 4),
        kernel(40, 50, 2, "E", 5),
        kernel(50, 60, 2, "flash", 6),
        kernel(70, 80, 2, "F", 7),
        kernel(85, 90, 2, &long, 8),
    ]
    .concat();
    let result = measure(
        &events,
        &stream_order("cuda:kernel_end", "cuda:kernel_start:name~flash$"),
    )
    .unwrap();
    // E.end == flash.start is a valid zero gap.
    assert_eq!(gaps(&result), [("E".to_owned(), "flash".to_owned(), 0)]);
    let samples = &result.measurement.samples;
    // A and D end while another kernel runs, B is followed by tied C and
    // D, and F's successor name is truncated and may still end in "flash".
    assert_eq!(samples.ambiguous, 4);
    // C and flash are followed by unselected kernels; the long kernel
    // ends the capture.
    assert_eq!(samples.unmatched_start, 3);
}

#[test]
fn activity_without_a_captured_start_hides_the_gaps_it_overlaps() {
    let boundary = |kind, timestamp, correlation_id| {
        let mut event = event(kind, timestamp, correlation_id);
        event.cuda.as_mut().expect("CUDA payload").stream_id = Some(2);
        event
    };
    // B runs 5-30; A's start was trimmed, so A.end at 10 is no gap.
    let trimmed = [
        boundary(EventType::GpuKernelStart, 5, 2),
        boundary(EventType::GpuKernelEnd, 10, 1),
        boundary(EventType::GpuKernelStart, 15, 3),
        boundary(EventType::GpuKernelEnd, 30, 2),
    ];
    assert_eq!(super::spans::stream_gaps(&trimmed).len(), 0);

    // B started before the capture and ended at 30: every gap before 30
    // may overlap it; only the 35-40 gap after it is idle.
    let started_earlier = [
        boundary(EventType::GpuKernelStart, 0, 1),
        boundary(EventType::GpuKernelEnd, 10, 1),
        boundary(EventType::GpuKernelStart, 15, 3),
        boundary(EventType::GpuKernelEnd, 20, 3),
        boundary(EventType::GpuKernelEnd, 30, 2),
        boundary(EventType::GpuKernelStart, 32, 4),
        boundary(EventType::GpuKernelEnd, 35, 4),
        boundary(EventType::GpuKernelStart, 40, 5),
    ];
    let gaps = super::spans::stream_gaps(&started_earlier)
        .iter()
        .map(|span| (span.start.timestamp_ns, span.end.timestamp_ns))
        .collect::<Vec<_>>();
    assert_eq!(gaps, [(35, 40)]);
}

#[test]
fn stream_order_rejects_anything_but_an_end_followed_by_a_start() {
    let events = kernel(0, 10, 2, "A", 1);
    for (from, to) in [
        ("cuda:kernel_start", "cuda:kernel_end"),
        ("cuda:kernel_start", "cuda:kernel_start"),
        ("cuda:kernel_end", "cuda:kernel_end"),
    ] {
        assert!(
            matches!(
                measure(&events, &stream_order(from, to)),
                Err(MeasureError::InvalidPolicy(_))
            ),
            "{from} -> {to}"
        );
    }
}

#[test]
fn samples_limit_keeps_the_earliest_pairs_and_scores_the_whole_window() {
    let events = (0_u32..4)
        .flat_map(|index| {
            let start = u64::from(index) * 20;
            kernel(start, start + 10, 2, "k", index + 1)
        })
        .collect::<Vec<_>>();
    let mut options = stream_order("cuda:kernel_end", "cuda:kernel_start");
    options.samples = Some(2);
    let result = measure(&events, &options).unwrap();

    assert_eq!(result.measurement.samples.matched, 2);
    // Three gaps matched in the window; the last end has no successor
    // and the first start no predecessor.
    assert_eq!(result.measurement.samples.unmatched_start, 1);
    assert_eq!(result.measurement.samples.unmatched_end, 1);
    assert!((result.correlation.score - 3.0 / 5.0).abs() < f64::EPSILON);
    assert_eq!(
        result.evidence.pairs.as_ref().unwrap()[0]
            .start
            .timestamp_ns,
        10
    );
}

/// The same event as a ROCm capture reports it.
fn rocm(mut event: Event, api: Option<&str>) -> Event {
    event.source = if let Some(name) = api {
        event.attributes.insert(
            "cuda_api_domain".to_owned(),
            xprobe_protocol::HIP_RUNTIME_API.into(),
        );
        event
            .attributes
            .insert("cuda_api_name".to_owned(), name.into());
        EventSource::RocprofilerCallback
    } else {
        EventSource::RocprofilerBuffer
    };
    event
}

#[test]
fn hip_and_cuda_selectors_keep_to_their_own_events() {
    let events = [
        rocm(
            event(EventType::CudaApiEntry, 10, 1),
            Some("hipLaunchKernel"),
        ),
        rocm(
            event(EventType::CudaApiEntry, 11, 2),
            Some("hipLaunchHostFunc"),
        ),
        rocm(event(EventType::GpuKernelStart, 20, 1), None),
        rocm(event(EventType::GpuKernelEnd, 30, 1), None),
        // CUPTI's IDs are its own.
        event(EventType::GpuKernelStart, 100, 1),
        event(EventType::GpuKernelEnd, 107, 1),
    ];
    let run = |from: &str, to: &str| {
        let mut options = options(MatchPolicy::Exact);
        options.start_selector = from.to_owned();
        options.end_selector = to.to_owned();
        measure(&events, &options)
    };
    let launch = run("hip:launch_api:entry", "hip:kernel_start").unwrap();
    assert_eq!(launch.measurement.samples.matched, 1);
    assert_eq!(launch.measurement.latency_ns.max, 10);
    let hip = run("hip:kernel_start:name~^test", "hip:kernel_end").unwrap();
    assert_eq!(hip.measurement.latency_ns.max, 10);
    let cuda = run("cuda:kernel_start", "cuda:kernel_end").unwrap();
    assert_eq!(cuda.measurement.samples.matched, 1);
    assert_eq!(cuda.measurement.latency_ns.max, 7);
    for selector in [
        "hip:driver_api:hipLaunchKernel:entry",
        "hip:memset_start",
        "hip:graph_start",
        "hip:nvtx_range_start:name~^a$",
    ] {
        assert!(
            matches!(
                run(selector, "hip:kernel_start"),
                Err(MeasureError::InvalidSelector(_))
            ),
            "{selector}"
        );
    }
}
