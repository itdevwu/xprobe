use std::{
    collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command,
};

use xprobe_protocol::{
    ClockDomain, Event, EventSource, EventType, ExportFormat, SchemaVersion, TraceExportResult,
};

fn path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("xprobe-export-{name}-{}", std::process::id()))
}

#[test]
fn exports_event_jsonl_as_chrome_trace() {
    let input = path("events.jsonl");
    let output = path("trace.json");
    let event = Event {
        schema_version: SchemaVersion::current(),
        session_id: "source".to_owned(),
        event_id: "evt_source".to_owned(),
        sequence: 0,
        source: EventSource::CuptiActivity,
        event_type: EventType::GpuKernelStart,
        pid: 1234,
        tid: 1235,
        cpu: None,
        timestamp_raw: 12_345,
        timestamp_ns: 12_345,
        clock_domain: ClockDomain::Cupti,
        timestamp_error_ns: None,
        process_start_time: None,
        host: None,
        cuda: None,
        nvtx: None,
        attributes: BTreeMap::new(),
    };
    fs::write(
        &input,
        format!("{}\n", serde_json::to_string(&event).unwrap()),
    )
    .expect("event fixture must be written");

    let completed = Command::new(env!("CARGO_BIN_EXE_xprobe"))
        .args([
            "export",
            "--input",
            input.to_str().expect("temporary path must be UTF-8"),
            "--format",
            "chrome",
            "--output",
            output.to_str().expect("temporary path must be UTF-8"),
            "--json",
            "--non-interactive",
            "--no-color",
        ])
        .output()
        .expect("xprobe export must run");
    fs::remove_file(input).expect("event fixture must be removed");

    assert!(
        completed.status.success(),
        "{}",
        String::from_utf8_lossy(&completed.stderr)
    );
    let result: TraceExportResult =
        serde_json::from_slice(&completed.stdout).expect("export result JSON");
    assert_eq!(result.format, ExportFormat::Chrome);
    assert_eq!(result.event_count, 1);
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let trace: serde_json::Value =
        serde_json::from_slice(&fs::read(&output).unwrap()).expect("Chrome trace JSON");
    fs::remove_file(output).expect("trace fixture must be removed");
    // A lone kernel start stays an instant marked unmatched, after the
    // process and track names.
    let instant = trace["traceEvents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["ph"] != "M")
        .unwrap();
    assert_eq!(instant["ph"], "i");
    assert_eq!(instant["args"]["timestamp_ns"], 12_345);
    assert_eq!(instant["args"]["unmatched"], true);
}

#[test]
fn measure_merges_captures_of_two_processes_into_one_trace() {
    let event = |pid: u32, sequence: u64, timestamp_ns: u64| Event {
        schema_version: SchemaVersion::current(),
        session_id: "source".to_owned(),
        event_id: format!("evt_{pid}_{sequence}"),
        sequence,
        source: EventSource::Marker,
        event_type: EventType::Marker,
        pid,
        tid: pid,
        cpu: None,
        timestamp_raw: timestamp_ns,
        timestamp_ns,
        clock_domain: ClockDomain::HostMonotonic,
        timestamp_error_ns: None,
        process_start_time: None,
        host: None,
        cuda: None,
        nvtx: None,
        attributes: BTreeMap::new(),
    };
    let rank0 = path("rank0.jsonl");
    let rank1 = path("rank1.jsonl");
    let output = path("ranks.json");
    for (file, pid) in [(&rank0, 4101), (&rank1, 4102)] {
        let lines = [event(pid, 0, 1_000 + u64::from(pid)), event(pid, 1, 9_000)]
            .iter()
            .map(|event| serde_json::to_string(event).unwrap() + "\n")
            .collect::<String>();
        fs::write(file, lines).unwrap();
    }
    let completed = Command::new(env!("CARGO_BIN_EXE_xprobe"))
        .args(["measure", "--input"])
        .arg(&rank0)
        .arg("--input")
        .arg(&rank1)
        .args(["--format", "chrome", "--events-out"])
        .arg(&output)
        .arg("--json")
        .output()
        .expect("xprobe measure must run");
    fs::remove_file(rank0).unwrap();
    fs::remove_file(rank1).unwrap();
    assert!(
        completed.status.success(),
        "{}{}",
        String::from_utf8_lossy(&completed.stdout),
        String::from_utf8_lossy(&completed.stderr)
    );
    let result: TraceExportResult = serde_json::from_slice(&completed.stdout).unwrap();
    assert_eq!(result.event_count, 4);
    let trace: serde_json::Value = serde_json::from_slice(&fs::read(&output).unwrap()).unwrap();
    fs::remove_file(output).unwrap();
    let processes = trace["traceEvents"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["name"] == "process_name")
        .map(|event| event["args"]["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(processes, ["pid 4101", "pid 4102"]);
}

#[test]
fn measure_input_without_edges_needs_an_output() {
    let input = path("no-output.jsonl");
    fs::write(&input, "").unwrap();
    let completed = Command::new(env!("CARGO_BIN_EXE_xprobe"))
        .args(["measure", "--input"])
        .arg(&input)
        .arg("--json")
        .output()
        .expect("xprobe measure must run");
    fs::remove_file(input).unwrap();
    // Without an output this stays a pair measurement, which needs --from.
    assert!(!completed.status.success());
    assert!(String::from_utf8_lossy(&completed.stdout).contains("--from"));
}

fn two_rank_inputs(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let rank0 = path(&format!("{name}-rank0.jsonl"));
    let rank1 = path(&format!("{name}-rank1.jsonl"));
    for (file, pid) in [(&rank0, 4101_u32), (&rank1, 4102)] {
        let lines = (0..2_u64)
            .map(|sequence| {
                serde_json::to_string(&Event {
                    schema_version: SchemaVersion::current(),
                    session_id: "source".to_owned(),
                    event_id: format!("evt_{sequence}"),
                    sequence,
                    source: EventSource::Marker,
                    event_type: EventType::Marker,
                    pid,
                    tid: pid,
                    cpu: None,
                    timestamp_raw: 1_000 * (sequence + 1) + u64::from(pid),
                    timestamp_ns: 1_000 * (sequence + 1) + u64::from(pid),
                    clock_domain: ClockDomain::HostMonotonic,
                    timestamp_error_ns: None,
                    process_start_time: None,
                    host: None,
                    cuda: None,
                    nvtx: None,
                    attributes: BTreeMap::new(),
                })
                .unwrap()
                    + "\n"
            })
            .collect::<String>();
        fs::write(file, lines).unwrap();
    }
    (rank0, rank1)
}

fn xprobe(arguments: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_xprobe"))
        .args(arguments)
        .arg("--json")
        .output()
        .expect("xprobe must run")
}

#[test]
fn a_merged_jsonl_of_two_processes_merges_again() {
    let (rank0, rank1) = two_rank_inputs("again");
    let merged = path("again-merged.jsonl");
    let trace = path("again-merged.json");
    let first = xprobe(&[
        "measure".as_ref(),
        "--input".as_ref(),
        rank0.as_os_str(),
        "--input".as_ref(),
        rank1.as_os_str(),
        "--events-out".as_ref(),
        merged.as_os_str(),
    ]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stdout)
    );
    let ids = fs::read_to_string(&merged)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Event>(line).unwrap().event_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 4, "{ids:?}");
    let second = xprobe(&[
        "measure".as_ref(),
        "--input".as_ref(),
        merged.as_os_str(),
        "--format".as_ref(),
        "chrome".as_ref(),
        "--events-out".as_ref(),
        trace.as_os_str(),
    ]);
    for file in [&rank0, &rank1, &merged, &trace] {
        let _ = fs::remove_file(file);
    }
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stdout)
    );
    let result: TraceExportResult = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(result.event_count, 4);
}

#[test]
fn merging_refuses_live_options_and_repeated_events() {
    let (rank0, rank1) = two_rank_inputs("refuse");
    let output = path("refuse.json");
    let with_agent = xprobe(&[
        "measure".as_ref(),
        "--input".as_ref(),
        rank0.as_os_str(),
        "--agent".as_ref(),
        "/nonexistent.so".as_ref(),
        "--events-out".as_ref(),
        output.as_os_str(),
    ]);
    assert!(!with_agent.status.success());
    assert!(String::from_utf8_lossy(&with_agent.stdout).contains("INVALID_EVENT_SELECTOR"));
    // The same event twice in one input.
    let doubled = fs::read_to_string(&rank1).unwrap();
    let first_line = doubled.lines().next().unwrap().to_owned();
    fs::write(&rank1, format!("{doubled}{first_line}\n")).unwrap();
    let repeated = xprobe(&[
        "measure".as_ref(),
        "--input".as_ref(),
        rank0.as_os_str(),
        "--input".as_ref(),
        rank1.as_os_str(),
        "--events-out".as_ref(),
        output.as_os_str(),
    ]);
    for file in [&rank0, &rank1, &output] {
        let _ = fs::remove_file(file);
    }
    assert!(!repeated.status.success());
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("repeats"));
}
