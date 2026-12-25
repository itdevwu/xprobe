use xprobe_core::{graph, inspect, validate};

use super::{agent::cupti_arm_config, cupti};

#[test]
fn kernel_selector_clues_follow_the_failing_boundary() {
    let event: xprobe_protocol::Event = serde_json::from_str(
        r#"{"schema_version":"2.0","session_id":"s1","event_id":"e1","sequence":1,"source":"cupti_activity","event_type":"gpu_kernel_end","pid":4242,"tid":0,"timestamp_raw":1000,"timestamp_ns":1000,"clock_domain":"cupti_normalized_to_host_monotonic","cuda":{"device_id":0,"context_id":1,"stream_id":7,"correlation_id":99,"kernel_name":"_ZN6xprobe4gemmEPf","grid":{"x":64,"y":1,"z":1},"block":{"x":128,"y":1,"z":1}},"host":null,"nvtx":null,"attributes":{}}"#,
    )
    .unwrap();
    let failure = || {
        super::CommandFailure::new(
            xprobe_protocol::ErrorCode::NoMatchedSamples,
            "no event pairs matched the selectors",
            true,
        )
        .with_detail("start_selector", "cuda:launch_api:exit")
        .with_detail("end_selector", "cuda:kernel_end:name~xprobe::gemm")
    };
    // Only a kernel end was seen, and only the end selector names a kernel.
    let clued = super::kernel_selector_clues(failure(), std::slice::from_ref(&event), None);
    assert_eq!(
        clued.details["kernel_selector_hints"],
        serde_json::json!(["cuda:kernel_end:name~^_ZN6xprobe4gemmEPf$"])
    );
    assert!(
        clued
            .hints
            .iter()
            .any(|hint| hint.contains("mangled symbols"))
    );
    // Nothing seen offline: no inventory command without a PID.
    let empty = super::kernel_selector_clues(failure(), &[], None);
    assert!(!empty.details.contains_key("kernel_selector_hints"));
    assert!(
        empty
            .hints
            .iter()
            .all(|hint| !hint.contains("--aggregate --duration-ms"))
    );
    let live = super::kernel_selector_clues(failure(), &[], Some(42));
    assert!(live.hints.iter().any(|hint| hint.contains("--pid 42")));
}

fn capture_snapshot(unnamed: u64, attached: bool, peer: bool) -> cupti::CuptiCapture {
    cupti::CuptiCapture {
        nvtx_routing: if attached {
            cupti::NvtxRouting::AttachedAfterStart
        } else {
            cupti::NvtxRouting::Startup
        },
        kernel_activity_after_stop: cupti::KernelActivityAfterStop::Off,
        nvtx_unnamed_ranges: unnamed,
        nvtx_unknown_domain_ranges: unnamed / 2,
        clock: cupti::CuptiClockReport::default(),
        peer_memcpy_captured: peer,
        ring: false,
        record_offset: 0,
        state: cupti::CuptiCaptureState::Active,
        stop_reason: cupti::CuptiStopReason::None,
        rocm: None,
        unrecognized_memory_kinds: Vec::new(),
        record_capacity: 16,
        observed_records: 0,
        agent_dropped_records: 0,
        cupti_dropped_records: 0,
        dropped_records: 0,
        unknown_records: 0,
        devices: Vec::new(),
        events: Vec::new(),
        aggregate_groups: Vec::new(),
    }
}

#[test]
fn incremental_snapshots_carry_the_latest_nvtx_counters() {
    let mut accumulated = capture_snapshot(1, false, true);
    let mut later = capture_snapshot(9, true, false);
    later.kernel_activity_after_stop = cupti::KernelActivityAfterStop::LeftOn;
    super::sources::merge_incremental_capture(&mut accumulated, later).unwrap();

    assert_eq!(accumulated.nvtx_unnamed_ranges, 9);
    assert_eq!(accumulated.nvtx_unknown_domain_ranges, 4);
    assert_eq!(
        accumulated.nvtx_routing,
        cupti::NvtxRouting::AttachedAfterStart
    );
    assert_eq!(
        accumulated.kernel_activity_after_stop,
        cupti::KernelActivityAfterStop::LeftOn
    );
    assert!(accumulated.peer_memcpy_captured);

    let error = super::sources::merge_incremental_capture(
        &mut accumulated,
        capture_snapshot(2, true, false),
    )
    .unwrap_err();
    assert!(
        error.message.contains("moved backwards"),
        "{}",
        error.message
    );
}

#[test]
fn many_kernels_of_one_launch_report_the_cost_of_timing_graph_nodes() {
    let kernels = |launches: u32, nodes: u64| {
        let mut events = Vec::new();
        for launch in 0..launches {
            for node in 0..nodes {
                for event_type in ["gpu_kernel_start", "gpu_kernel_end"] {
                    events.push(
                        serde_json::from_value(serde_json::json!({
                            "schema_version": "2.0", "session_id": "s",
                            "event_id": format!("{launch}-{node}"), "sequence": node,
                            "source": "cupti_activity", "event_type": event_type,
                            "pid": 1, "tid": 1, "timestamp_raw": 1, "timestamp_ns": 1,
                            "clock_domain": "cupti",
                            "cuda": {"correlation_id": launch + 1}, "attributes": {},
                        }))
                        .expect("event"),
                    );
                }
            }
        }
        events
    };
    // Ordinary launches run one kernel each.
    assert!(super::diagnostics::graph_nodes_warning(&kernels(100, 1)).is_none());
    let warning = super::diagnostics::graph_nodes_warning(&kernels(3, 24)).expect("warning");
    assert_eq!(warning.code, "CUDA_GRAPH_NODES_TIMED");
    assert_eq!(warning.details["graph_launches"], 3);
    assert_eq!(warning.details["max_kernels_per_launch"], 24);
}

#[test]
fn host_event_limit_leaves_room_for_unpaired_events() {
    let limit = |samples, max_events, endpoints| {
        super::host::host_endpoint_event_limit(
            &xprobe_correlator::MeasureOptions {
                session_id: String::new(),
                name: None,
                start_selector: String::new(),
                end_selector: String::new(),
                match_policy: xprobe_protocol::MatchPolicy::Exact,
                samples,
                duration: None,
                max_events,
                dropped_events: 0,
            },
            endpoints,
        )
    };
    assert_eq!(limit(Some(100), 100_000, 2), 1224);
    // Two endpoints together stay within --max-events.
    assert_eq!(limit(Some(100), 1000, 2), 500);
    // Never fewer than the samples asked for.
    assert_eq!(limit(Some(100), 100, 2), 100);
    assert_eq!(limit(None, 1000, 2), 1000);
}

#[test]
fn records_a_stopped_capture_never_returned_count_as_dropped() {
    let mut capture = capture_snapshot(0, false, false);
    capture.observed_records = 10;
    assert_eq!(super::result::unreturned_records(&capture, 7), 0);
    capture.state = cupti::CuptiCaptureState::Stopped;
    assert_eq!(super::result::unreturned_records(&capture, 7), 3);
    assert_eq!(super::result::unreturned_records(&capture, 10), 0);
    capture.ring = true;
    assert_eq!(super::result::unreturned_records(&capture, 7), 0);
}

/// Graph validation predicts the filter count ARM lowers to.
#[test]
fn validation_filter_slots_match_the_armed_filters() {
    let report = inspect::run(std::process::id()).expect("inspect self");
    for (from, to, policy, expected) in [
        (
            "cuda:kernel_start:name~^a",
            "cuda:kernel_end:name~^a",
            "exact",
            2,
        ),
        ("cuda:launch_api:exit", "cuda:kernel_start", "exact", 3),
        (
            "cuda:kernel_end:name~^a",
            "cuda:kernel_start:name~^b",
            "stream-order",
            xprobe_core::graph::STREAM_ORDER_FILTERS,
        ),
        (
            "cuda:memcpy_end:kind=HtoD",
            "cuda:kernel_start",
            "stream-order",
            xprobe_core::graph::STREAM_ORDER_FILTERS,
        ),
    ] {
        let validation = validate::run(&report, from, to, policy, None).expect("validate");
        assert!(validation.valid, "{from} -> {to}: {:?}", validation.issues);
        let endpoints = [validation.start, validation.end];
        let stream_order = policy == "stream-order";
        let armed = cupti_arm_config(
            &endpoints,
            &validation.requirements,
            100,
            cupti::CuptiCaptureMode::Exact,
            stream_order,
        )
        .expect("arm config")
        .expect("CUDA endpoints need CUPTI");
        let predicted =
            graph::cuda_filter_slots(&endpoints.iter().collect::<Vec<_>>(), stream_order);
        assert_eq!(armed.filters.len(), expected, "{from} -> {to}");
        assert_eq!(predicted, expected, "{from} -> {to}");
        if stream_order {
            assert!(
                cupti::all_activity_filters()
                    .iter()
                    .all(|filter| armed.filters.contains(filter))
            );
        }
    }
}
