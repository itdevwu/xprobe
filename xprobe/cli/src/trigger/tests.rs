use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use xprobe_protocol::{
    ClockDomain, CudaEvent, Event, EventSource, EventType, SchemaVersion, TriggerCondition,
    TriggerKind,
};

use super::{engine::TriggerEngine, milliseconds_ns};

const MS: u64 = 1_000_000;

/// One kernel's start and end on stream 7, numbered from `sequence`.
fn kernel(start: u64, end: u64, sequence: u64) -> Vec<Event> {
    [
        (EventType::GpuKernelStart, start),
        (EventType::GpuKernelEnd, end),
    ]
    .into_iter()
    .zip(sequence..)
    .map(|((event_type, timestamp), sequence)| Event {
        schema_version: SchemaVersion::current(),
        session_id: "trigger".to_owned(),
        event_id: format!("evt_{sequence}"),
        sequence,
        source: EventSource::CuptiActivity,
        event_type,
        pid: 1,
        tid: 1,
        cpu: None,
        timestamp_raw: timestamp,
        timestamp_ns: timestamp,
        clock_domain: ClockDomain::CuptiNormalizedToHostMonotonic,
        timestamp_error_ns: None,
        process_start_time: None,
        host: None,
        cuda: Some(CudaEvent {
            device_id: Some(0),
            context_id: Some(1),
            stream_id: Some(7),
            correlation_id: u32::try_from(sequence / 2 + 1).ok(),
            runtime_correlation_id: None,
            callback_domain: None,
            callback_id: None,
            kernel_name: Some("k".to_owned()),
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
    })
    .collect()
}

fn condition(kind: TriggerKind, threshold_ms: u64, windows: u32) -> TriggerCondition {
    TriggerCondition {
        kind,
        threshold_ns: threshold_ms * MS,
        start_selector: None,
        end_selector: None,
        match_policy: None,
        pre_ns: MS,
        post_ns: MS,
        windows,
    }
}

/// Close the open window as if its post-roll had arrived.
fn close(engine: &mut TriggerEngine) {
    engine.close_window(Instant::now() + Duration::from_secs(3600), Duration::ZERO);
}

#[test]
fn a_gap_over_the_threshold_writes_the_window_around_it() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    // Kernels at 0–10, 10.5–11, and 30–31 ms: one 19 ms gap.
    let events = [kernel(0, 10 * MS, 0), kernel(10 * MS + MS / 2, 11 * MS, 2)].concat();
    engine.ingest(events, 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(!engine.done());

    engine.ingest(kernel(30 * MS, 31 * MS, 4), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    // The post-roll has not had time to arrive yet.
    engine.close_window(Instant::now(), Duration::from_secs(60));
    assert!(!engine.done());
    close(&mut engine);
    assert!(engine.done());
    let windows = engine.finish(u64::MAX);
    assert_eq!(windows.len(), 1);
    let window = &windows[0];
    assert_eq!(window.fired.latency_ns, 19 * MS);
    assert_eq!((window.start_ns, window.end_ns), (10 * MS, 31 * MS));
    // Every record from 10 ms through 31 ms: A's end, B, and C.
    assert_eq!(window.events.len(), 5);
    assert_eq!(window.longest[0].latency_ns, 19 * MS);

    let observation = engine.observation();
    assert_eq!(observation.spans, 2);
    assert_eq!(observation.over_threshold, 1);
}

#[test]
fn windows_are_clipped_to_what_the_capture_covered() {
    // Armed at 9.5 ms, stopped at 30.5 ms: the 1 ms pre- and post-roll
    // around the 10-30 ms gap are only partly captured.
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 9 * MS + MS / 2);
    engine.ingest(
        [
            kernel(9 * MS + MS / 2, 10 * MS, 0),
            kernel(30 * MS, 30 * MS + MS / 4, 2),
        ]
        .concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    let windows = engine.finish(30 * MS + MS / 2);
    assert!(windows[0].truncated);
    assert_eq!(
        (windows[0].start_ns, windows[0].end_ns),
        (9 * MS + MS / 2, 30 * MS + MS / 2)
    );
}

#[test]
fn a_span_that_began_before_arm_does_not_fire() {
    // A 19 ms gap from 1 ms, but the Agent acknowledged ARM at 5 ms.
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 5 * MS);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.observation().over_threshold, 1);
    assert_eq!(engine.finish(u64::MAX).len(), 0);
}

#[test]
fn spans_fire_once_and_later_windows_follow_the_previous_one() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 2), 100, 0);
    // The second window, 22-41 ms, starts after the first ends at 21 ms.
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 23 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // Re-evaluating the same records does not fire again.
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(!engine.done());

    engine.ingest(kernel(40 * MS, 41 * MS, 4), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    let windows = engine.finish(u64::MAX);
    assert_eq!(windows.len(), 2);
    assert_eq!(windows[1].fired.start.timestamp_ns, 23 * MS);
}

#[test]
fn a_window_that_lost_records_is_not_written() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    engine.ingest(kernel(0, MS, 0), 0, 0);
    // The ring overwrote records between the two reads.
    engine.ingest(kernel(20 * MS, 21 * MS, 10), 3, 0);
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    assert_eq!(engine.finish(u64::MAX).len(), 0);
    assert_eq!(engine.lost_windows(), 1);

    // Drops count the same way.
    let mut dropped = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    dropped.ingest(kernel(0, MS, 0), 0, 0);
    dropped.ingest(kernel(20 * MS, 21 * MS, 2), 0, 1);
    dropped.evaluate(Instant::now()).unwrap();
    assert_eq!(dropped.finish(u64::MAX).len(), 0);
    assert_eq!(dropped.lost_windows(), 1);

    // A loss reported after the window closed still invalidates it.
    let mut late = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    late.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    late.evaluate(Instant::now()).unwrap();
    close(&mut late);
    late.ingest(kernel(10 * MS, 11 * MS, 4), 0, 1);
    assert_eq!(late.finish(u64::MAX).len(), 0);
    assert_eq!(late.lost_windows(), 1);
}

#[test]
fn a_window_revoked_while_watching_frees_its_slot() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    assert_eq!(engine.observation().longest.unwrap().latency_ns, 19 * MS);
    // A late kernel from 9 to 12 ms splits the 19 ms gap.
    engine.ingest(kernel(9 * MS, 12 * MS, 4), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
    assert!(!engine.done(), "the slot is free to wait for a real gap");
    // The observation describes the records as they now stand.
    let observation = engine.observation();
    assert_eq!(observation.over_threshold, 0);
    assert_eq!(observation.longest.unwrap().latency_ns, 8 * MS);
    // A later real gap fires the window again.
    engine.ingest(kernel(40 * MS, 41 * MS, 6), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    let windows = engine.finish(u64::MAX);
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].fired.start.timestamp_ns, 21 * MS);
}

#[test]
fn a_slot_freed_by_revocation_takes_a_span_from_the_same_batch() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // One read brings both the kernel that splits the 19 ms gap and a
    // later real gap from 21 to 40 ms.
    engine.ingest(
        [kernel(9 * MS, 12 * MS, 4), kernel(40 * MS, 41 * MS, 6)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
    close(&mut engine);
    let windows = engine.finish(u64::MAX);
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].fired.start.timestamp_ns, 21 * MS);
}

#[test]
fn trimming_a_closed_windows_context_does_not_revoke_it() {
    // Room for five records: the first kernel's start is trimmed after
    // its gap's window closed.
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 5, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    engine.ingest(kernel(40 * MS, 41 * MS, 4), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 0);
    assert_eq!(engine.finish(u64::MAX).len(), 1);
    assert_eq!(engine.revoked_windows(), 0);
}

#[test]
fn activity_across_an_idle_span_on_another_stream_revokes_it() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Idle, 10, 1), 100, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // A kernel on stream 8 ran from before the gap to after it.
    let mut across = kernel(MS / 2, 25 * MS, 4);
    for event in &mut across {
        event.cuda.as_mut().unwrap().stream_id = Some(8);
    }
    engine.ingest(across, 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
    assert_eq!(engine.observation().over_threshold, 0);
}

#[test]
fn a_settled_span_stays_the_longest_after_later_ones_split() {
    // Room for six records. Gaps of 19 ms (1-20) and 49 ms (21-70).
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 100, 1), 6, 0);
    engine.ingest(
        [
            kernel(0, MS, 0),
            kernel(20 * MS, 21 * MS, 2),
            kernel(70 * MS, 71 * MS, 4),
        ]
        .concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    // The next read trims the first kernel, settling the 19 ms gap, and
    // splits the 49 ms one.
    engine.ingest(kernel(30 * MS, 60 * MS, 6), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    let observation = engine.observation();
    assert_eq!(observation.longest.unwrap().latency_ns, 19 * MS);
    // 1-20 settled; 21-30 and 60-70 remain.
    assert_eq!(observation.spans, 3);
}

/// Give a kernel's records one correlation ID, as CUDA Graph nodes do.
fn graph_node(mut events: Vec<Event>) -> Vec<Event> {
    for event in &mut events {
        event.cuda.as_mut().unwrap().correlation_id = Some(99);
    }
    events
}

#[test]
fn a_late_graph_node_with_a_shared_key_still_revokes_the_gap() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 5, 1), 100, 0);
    engine.ingest(
        graph_node([kernel(MS, 10 * MS, 0), kernel(20 * MS, 30 * MS, 2)].concat()),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // Another node of the graph ran from 5 to 25 ms on the stream.
    engine.ingest(graph_node(kernel(5 * MS, 25 * MS, 4)), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
}

#[test]
fn a_kernel_running_at_stop_from_before_the_span_revokes_idle() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Idle, 10, 1), 100, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // STOP's flush brings a kernel on stream 8 still running, placed at
    // its stream's previous end, 2 ms.
    let mut running = kernel(2 * MS, 3 * MS, 4);
    running.truncate(1);
    running[0].cuda.as_mut().unwrap().stream_id = Some(8);
    running[0].attributes.insert(
        xprobe_protocol::START_UNKNOWN_ATTRIBUTE.to_owned(),
        true.into(),
    );
    engine.ingest(running, 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.finish(u64::MAX).len(), 0);
    assert_eq!(engine.revoked_windows(), 1);
}

#[test]
fn a_second_window_fires_from_records_already_read() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 2), 100, 0);
    // Two gaps in one read: 1-20 and 23-40 ms.
    engine.ingest(
        [
            kernel(0, MS, 0),
            kernel(20 * MS, 23 * MS, 2),
            kernel(40 * MS, 41 * MS, 4),
        ]
        .concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // No new records: the second gap fires once the first window closes.
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    assert_eq!(engine.finish(u64::MAX).len(), 2);
}

#[test]
fn settled_spans_keep_counting_after_their_records_leave() {
    // Room for four records; each kernel adds two.
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 100, 1), 4, 0);
    for (index, start) in [0, 20, 40, 60].into_iter().enumerate() {
        engine.ingest(kernel(start * MS, start * MS + MS, index as u64 * 2), 0, 0);
        engine.evaluate(Instant::now()).unwrap();
    }
    let observation = engine.observation();
    assert_eq!(observation.spans, 3);
    assert_eq!(observation.longest.unwrap().latency_ns, 19 * MS);
}

#[test]
fn a_late_record_inside_the_gap_revokes_its_window() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // A kernel from 9 to 12 ms arrives after the window closed.
    engine.ingest(kernel(9 * MS, 12 * MS, 4), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.finish(u64::MAX).len(), 0);
    assert_eq!(engine.revoked_windows(), 1);
}

#[test]
fn retention_keeps_the_records_of_windows_not_yet_cut() {
    // Room for four records: each kernel adds two.
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 4, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    // While the window is open, later records exceed retention.
    engine.ingest(kernel(22 * MS, 23 * MS, 4), 0, 0);
    close(&mut engine);
    // After it closes, trimming moves its records aside.
    engine.ingest(
        [kernel(40 * MS, 41 * MS, 6), kernel(60 * MS, 61 * MS, 8)].concat(),
        0,
        0,
    );
    let windows = engine.finish(u64::MAX);
    assert_eq!(engine.lost_windows(), 0);
    assert_eq!(windows.len(), 1);
    // 0 to 21 ms: both records of A and of B.
    assert_eq!(windows[0].events.len(), 4);
}

#[test]
fn a_window_without_pre_roll_keeps_its_span() {
    // With no pre-roll the window starts at A's end, so A's start lies
    // outside it; the gap is still re-checked in context.
    let mut gap = condition(TriggerKind::Gap, 10, 1);
    gap.pre_ns = 0;
    let mut engine = TriggerEngine::new(gap, 100, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    let windows = engine.finish(u64::MAX);
    assert_eq!(engine.revoked_windows(), 0);
    assert_eq!(windows[0].start_ns, MS);
    assert_eq!(windows[0].longest[0].latency_ns, 19 * MS);
}

#[test]
fn an_open_window_beyond_twice_retention_is_lost() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 4, 0);
    // A 10 ms post-roll: the window runs to 30 ms.
    engine.condition.post_ns = 10 * MS;
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    // Five more kernels arrive inside the window before it closes.
    for index in 0..5 {
        engine.ingest(
            kernel(
                22 * MS + index * MS,
                22 * MS + index * MS + 1,
                4 + index * 2,
            ),
            0,
            0,
        );
        engine.evaluate(Instant::now()).unwrap();
    }
    assert!(engine.retained.len() <= 2 * 4 + 2);
    assert_eq!(engine.finish(u64::MAX).len(), 0);
    assert_eq!(engine.lost_windows(), 1);
}

#[test]
fn a_late_end_revokes_a_gap_its_earlier_start_spans() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 2, 0);
    // A kernel from 0.5 to 25 ms whose start is read, then trimmed by a
    // kernel on another stream, before the 2-20 ms gap fires.
    let across = kernel(MS / 2, 25 * MS, 10);
    engine.ingest(vec![across[0].clone()], 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    let mut other = kernel(MS * 6 / 10, MS * 7 / 10, 20);
    for event in &mut other {
        event.cuda.as_mut().unwrap().stream_id = Some(9);
    }
    engine.ingest(other, 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    engine.ingest(
        [kernel(MS, 2 * MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert_eq!(engine.closed.len(), 1);
    engine.ingest(vec![across[1].clone()], 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
    assert_eq!(engine.finish(u64::MAX).len(), 0);
}

#[test]
fn a_marker_on_a_new_stream_is_placed_before_trimmed_windows() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Idle, 10, 1), 4, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // Later reads trim the window's records out of retention.
    engine.ingest(
        [kernel(30 * MS, 31 * MS, 4), kernel(40 * MS, 41 * MS, 6)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    // A kernel still running at STOP on a stream with no earlier end may
    // have run since the first record read, across the idle span.
    let mut running = kernel(50 * MS, 51 * MS, 8);
    running.truncate(1);
    running[0].cuda.as_mut().unwrap().stream_id = Some(8);
    running[0].attributes.insert(
        xprobe_protocol::START_UNKNOWN_ATTRIBUTE.to_owned(),
        true.into(),
    );
    engine.ingest(running, 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
}

#[test]
fn an_end_pairs_with_the_latest_start_of_its_key() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 0);
    engine.ingest(
        [kernel(0, 10 * MS, 0), kernel(30 * MS, 31 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // Graph nodes 2-5 and 35-40 ms share a key and arrive out of order:
    // the first start, the whole second node, then the first end.
    let first = graph_node(kernel(2 * MS, 5 * MS, 10));
    engine.ingest(vec![first[0].clone()], 0, 0);
    engine.ingest(graph_node(kernel(35 * MS, 40 * MS, 12)), 0, 0);
    engine.ingest(vec![first[1].clone()], 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 0);
    assert_eq!(engine.finish(u64::MAX).len(), 1);
}

#[test]
fn a_revoked_settled_span_leaves_the_counts() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 4, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // Trimming settles the 19 ms gap; a kernel across it then arrives.
    engine.ingest(
        [kernel(30 * MS, 31 * MS, 4), kernel(40 * MS, 41 * MS, 6)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.observation().over_threshold, 1);
    engine.ingest(kernel(MS / 2, 25 * MS, 8), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    assert_eq!(engine.revoked_windows(), 1);
    let observation = engine.observation();
    assert_eq!(observation.over_threshold, 0);
    assert!(observation.longest.unwrap().latency_ns < 10 * MS);
}

#[test]
fn a_new_window_that_fits_after_trimming_is_not_lost() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 2), 4, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    // Ten records retained before trimming; the 33-50 ms gap's window
    // needs only the last four.
    engine.ingest(
        [
            kernel(30 * MS, 31 * MS, 4),
            kernel(32 * MS, 33 * MS, 6),
            kernel(50 * MS, 51 * MS, 8),
        ]
        .concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    assert_eq!(engine.finish(u64::MAX).len(), 2);
    assert_eq!(engine.lost_windows(), 0);
}

#[test]
fn open_starts_stay_within_retention() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 4, 0);
    let starts = (0..10)
        .map(|index| kernel(index * MS, index * MS + 1, index * 2).remove(0))
        .collect();
    engine.ingest(starts, 0, 0);
    assert!(engine.open_starts.values().map(Vec::len).sum::<usize>() <= 4);
    let mut latency = TriggerEngine::new(condition(TriggerKind::Duration, 10, 1), 4, 0);
    latency.ingest(kernel(0, MS, 0), 0, 0);
    assert!(latency.open_starts.is_empty());
}

#[test]
fn a_window_closed_by_later_traffic_lets_the_next_span_fire() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 2), 4, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    // One read past the first window holds a 28-40 ms gap.
    engine.ingest(
        [
            kernel(23 * MS, 24 * MS, 4),
            kernel(25 * MS, 26 * MS, 6),
            kernel(27 * MS, 28 * MS, 8),
            kernel(40 * MS, 41 * MS, 10),
        ]
        .concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    engine.evaluate(Instant::now()).unwrap();
    close(&mut engine);
    assert!(engine.done());
    assert_eq!(engine.finish(u64::MAX).len(), 2);
}

#[test]
fn records_after_an_open_window_close_it_instead_of_losing_it() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 4, 0);
    engine.ingest(
        [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
        0,
        0,
    );
    engine.evaluate(Instant::now()).unwrap();
    // The window runs to 22 ms; five kernels after it arrive before the
    // settle time has passed.
    for index in 0..5 {
        engine.ingest(
            kernel(
                23 * MS + index * MS,
                23 * MS + index * MS + 1,
                4 + index * 2,
            ),
            0,
            0,
        );
        engine.evaluate(Instant::now()).unwrap();
    }
    assert!(engine.retained.len() <= 2 * 4 + 2);
    assert!(engine.done());
    assert_eq!(engine.finish(u64::MAX).len(), 1);
    assert_eq!(engine.lost_windows(), 0);
}

#[test]
fn a_duration_trigger_fires_on_a_long_activity() {
    let mut engine = TriggerEngine::new(condition(TriggerKind::Duration, 5, 1), 100, 0);
    engine.ingest([kernel(0, MS, 0), kernel(2 * MS, 9 * MS, 2)].concat(), 0, 0);
    engine.evaluate(Instant::now()).unwrap();
    let windows = engine.finish(u64::MAX);
    assert_eq!(windows[0].fired.latency_ns, 7 * MS);
    assert_eq!(windows[0].fired.start.timestamp_ns, 2 * MS);
}

#[test]
fn millisecond_bounds_are_finite_and_positive() {
    assert_eq!(milliseconds_ns("x", 0.5, false).unwrap(), 500_000);
    assert_eq!(milliseconds_ns("x", 0.0, true).unwrap(), 0);
    for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY, 1e30] {
        assert!(milliseconds_ns("x", invalid, false).is_err(), "{invalid}");
    }
}
