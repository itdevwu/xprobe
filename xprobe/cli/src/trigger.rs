//! Triggered capture: keep a ring of recent GPU activity and write a window
//! around each span that crosses a threshold.
//!
//! The CUPTI Agent only keeps the newest records in a ring. Deciding when to
//! fire stays here, on the same span rules `measure` uses, so the hot path is
//! unchanged and every trigger rule is deterministic Rust.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use xprobe_correlator::{MeasureError, MeasureOptions, spans};
use xprobe_protocol::{
    ActivityBoundary, CaptureWindow, ClockDomain, ErrorCode, Event, EventType, EvidenceArtifact,
    ExportFormat, MatchPolicy, MatchedEventPair, MeasurementMode, SchemaVersion3, SessionStatus,
    TriggerCollection, TriggerCondition, TriggerKind, TriggerObservation, TriggerResult,
    TriggerWindow, Warning, activity_boundary,
};

use crate::coverage::CaptureRecord;
use crate::failure::{CommandFailure, emit_command_failure};
use crate::live::{
    LiveCollection, LiveMeasureRequest, SNAPSHOT_QUIET_PERIOD, injection_warning,
    match_policy_name, refresh_live_sources, single_edge_plan, start_live_collection,
    stop_cupti_agent,
};
use crate::{ExportFormatArg, export_measurement_capture, private_artifact_dir};

/// Longest spans of the trigger's kind listed per window.
const WINDOW_LONGEST: usize = 5;

/// A span that crossed the threshold and the window kept around it.
struct Pending {
    fired: MatchedEventPair,
    start_ns: u64,
    end_ns: u64,
    fired_at: Instant,
    /// Records the window may hold were lost: trimmed before it fired,
    /// reported lost after it fired, or beyond the retention bound.
    lost: bool,
    /// The window's records trimmed from retention after it closed.
    kept: Vec<Event>,
}

/// Spans over the retained records at the last evaluation.
#[derive(Default)]
struct CurrentSpans {
    spans: u64,
    over_threshold: u64,
    longest: Option<MatchedEventPair>,
}

impl CurrentSpans {
    fn record(&mut self, span: &spans::Span<'_>, threshold_ns: u64) {
        self.spans += 1;
        if span.latency_ns >= threshold_ns {
            self.over_threshold += 1;
        }
        if self
            .longest
            .as_ref()
            .is_none_or(|longest| span.latency_ns > longest.latency_ns)
        {
            self.longest = Some(pair(span));
        }
    }
}

/// What became of a closed window once the capture stopped.
enum Cut {
    Written(Box<CutWindow>),
    Lost,
    Revoked,
}

/// One window cut from the retained events.
pub(crate) struct CutWindow {
    pub(crate) fired: MatchedEventPair,
    pub(crate) start_ns: u64,
    pub(crate) end_ns: u64,
    pub(crate) truncated: bool,
    pub(crate) events: Vec<Event>,
    pub(crate) longest: Vec<MatchedEventPair>,
}

/// Trigger state over the records read so far. It performs no I/O.
pub(crate) struct TriggerEngine {
    condition: TriggerCondition,
    capacity: usize,
    retained: Vec<Event>,
    /// Spans already evaluated, by the sequence numbers of their events.
    seen: BTreeSet<(u64, u64)>,
    /// Timestamp intervals in which records were overwritten or dropped.
    losses: Vec<(u64, u64)>,
    /// Latest timestamp of a record trimmed from retention.
    trimmed_through_ns: Option<u64>,
    last_batch_min_ns: Option<u64>,
    last_dropped: u64,
    /// Spans whose records left retention; their counts are final.
    settled: TriggerObservation,
    /// Spans over the retained records as of the last evaluation, recomputed
    /// each time so late records revise them.
    current: CurrentSpans,
    pending: Option<Pending>,
    /// Windows whose post-roll has arrived. They are cut only after the
    /// capture stopped, once late records and losses are known.
    closed: Vec<Pending>,
    cooldown_until_ns: u64,
    lost_windows: u32,
    revoked_windows: u32,
    /// `CLOCK_MONOTONIC` time once the Agent acknowledged ARM.
    armed_ns: u64,
    /// Earliest and latest timestamps ever read.
    observed: Option<(u64, u64)>,
    /// New records arrived since the last evaluation.
    dirty: bool,
}

impl TriggerEngine {
    pub(crate) fn new(condition: TriggerCondition, capacity: usize, armed_ns: u64) -> Self {
        Self {
            armed_ns,
            observed: None,
            dirty: false,
            condition,
            capacity,
            retained: Vec::new(),
            seen: BTreeSet::new(),
            losses: Vec::new(),
            trimmed_through_ns: None,
            last_batch_min_ns: None,
            last_dropped: 0,
            settled: TriggerObservation {
                spans: 0,
                over_threshold: 0,
                longest: None,
            },
            current: CurrentSpans::default(),
            pending: None,
            closed: Vec::new(),
            cooldown_until_ns: 0,
            lost_windows: 0,
            revoked_windows: 0,
        }
    }

    /// Add newly read records. `overwritten` records were lost before this
    /// read and `dropped_total` is the capture's cumulative drop count; either
    /// marks the time this read covers as lost.
    pub(crate) fn ingest(&mut self, mut events: Vec<Event>, overwritten: u64, dropped_total: u64) {
        // Activity running at STOP is placed by its stream's earlier ends.
        xprobe_collector::cupti::place_unknown_starts(&mut events, &self.retained);
        let batch_min = events.iter().map(|event| event.timestamp_ns).min();
        let batch_max = events.iter().map(|event| event.timestamp_ns).max();
        if overwritten != 0 || dropped_total > self.last_dropped {
            // Lost records were delivered between the previous read and this
            // one; delivery is not time-ordered across streams, so the loss
            // covers both reads' events.
            let retained_max = self.retained.iter().map(|event| event.timestamp_ns).max();
            let from = [self.last_batch_min_ns, batch_min, retained_max]
                .into_iter()
                .flatten()
                .min();
            let to = [batch_max, retained_max].into_iter().flatten().max();
            if let (Some(from), Some(to)) = (from, to) {
                self.losses.push((from, to));
            } else {
                // Nothing was ever read: everything up to now is suspect.
                self.losses.push((0, u64::MAX));
            }
            // A loss cannot be placed in time, so one reported after a window
            // fired may belong to it.
            for window in self.closed.iter_mut().chain(&mut self.pending) {
                window.lost = true;
            }
        }
        self.last_dropped = self.last_dropped.max(dropped_total);
        if let (Some(low), Some(high)) = (batch_min, batch_max) {
            self.last_batch_min_ns = Some(low);
            self.observed = Some(
                self.observed
                    .map_or((low, high), |(min, max)| (min.min(low), max.max(high))),
            );
            self.dirty = true;
        }
        self.retained.extend(events);
        self.trim();
    }

    /// Keep at most `capacity` records. The open window's records stay
    /// retained until it closes; a closed window keeps its trimmed records,
    /// including late ones, until it is cut.
    fn trim(&mut self) {
        let Some(excess) = self.retained.len().checked_sub(self.capacity) else {
            return;
        };
        if excess == 0 {
            return;
        }
        // The open window holds retention up to twice the bound; beyond
        // that it is lost rather than grow without limit.
        if self.retained.len() > self.capacity.saturating_mul(2)
            && let Some(open) = self.pending.as_mut()
        {
            open.lost = true;
        }
        let protected_from = self
            .pending
            .as_ref()
            .filter(|open| !open.lost)
            .map_or(u64::MAX, |open| open.start_ns);
        self.retained.sort_by_key(|event| event.timestamp_ns);
        let removable = self
            .retained
            .iter()
            .take(excess)
            .take_while(|event| event.timestamp_ns < protected_from)
            .count();
        if removable == 0 {
            return;
        }
        self.settle_spans(removable);
        let removed = self.retained.drain(..removable).collect::<Vec<_>>();
        // The spans over what remains are recounted at the next evaluation.
        self.current = CurrentSpans::default();
        self.dirty = true;
        for window in self.closed.iter_mut().filter(|window| !window.lost) {
            window.kept.extend(
                removed
                    .iter()
                    .filter(|event| (window.start_ns..=window.end_ns).contains(&event.timestamp_ns))
                    .cloned(),
            );
            // A window keeps at most the retention bound of its own records.
            if window.kept.len() > self.capacity {
                window.lost = true;
                window.kept = Vec::new();
            }
        }
        let through = removed.iter().map(|event| event.timestamp_ns).max();
        self.trimmed_through_ns = self.trimmed_through_ns.max(through);
        let oldest = self
            .retained
            .iter()
            .map(|event| event.sequence)
            .min()
            .unwrap_or(u64::MAX);
        self.seen.retain(|(start, _)| *start >= oldest);
    }

    /// Count, as settled, every span that touches the first `removable`
    /// retained records, from spans over the records as they stand now.
    fn settle_spans(&mut self, removable: usize) {
        let gone = self.retained[..removable]
            .iter()
            .map(|event| event.sequence)
            .collect::<BTreeSet<_>>();
        // These records already passed evaluation, so this cannot fail.
        let spans = trigger_spans(&self.condition, &self.retained).unwrap_or_default();
        for span in spans
            .iter()
            .filter(|span| gone.contains(&span.start.sequence) || gone.contains(&span.end.sequence))
        {
            self.settled.spans += 1;
            if span.latency_ns >= self.condition.threshold_ns {
                self.settled.over_threshold += 1;
            }
            if self
                .settled
                .longest
                .as_ref()
                .is_none_or(|longest| span.latency_ns > longest.latency_ns)
            {
                self.settled.longest = Some(pair(span));
            }
        }
    }

    /// Recheck open and closed windows: one whose idle time or stream gap
    /// is now covered by activity is revoked at once and its slot freed, so
    /// the capture keeps waiting for a real one. Lost windows stay lost.
    fn revoke_stale_windows(&mut self) {
        let kind = self.condition.kind;
        let retained = &self.retained;
        let stale = |window: &Pending| {
            !window.lost
                && span_holds(kind, &window.fired, window.kept.iter().chain(retained))
                    == Some(false)
        };
        let before = self.closed.len();
        self.closed.retain(|window| !stale(window));
        let mut revoked = before - self.closed.len();
        if self.pending.as_ref().is_some_and(stale) {
            self.pending = None;
            revoked += 1;
        }
        if revoked != 0 {
            self.revoked_windows += u32::try_from(revoked).unwrap_or(u32::MAX);
            self.cooldown_until_ns = self
                .closed
                .iter()
                .map(|window| window.end_ns)
                .max()
                .unwrap_or(0);
        }
    }

    /// Evaluate spans not seen before and arm a window on the first one
    /// that crosses the threshold.
    ///
    /// # Errors
    ///
    /// Returns [`MeasureError`] when a latency trigger's selectors or policy
    /// cannot correlate the records.
    pub(crate) fn evaluate(&mut self, now: Instant) -> Result<(), MeasureError> {
        if !std::mem::take(&mut self.dirty) {
            return Ok(());
        }
        let Self {
            condition,
            retained,
            current,
            ..
        } = self;
        let mut found = trigger_spans(condition, retained)?;
        found.sort_by_key(|span| (span.start.timestamp_ns, span.end.timestamp_ns));
        *current = CurrentSpans::default();
        for span in &found {
            current.record(span, condition.threshold_ns);
        }
        let candidates = found
            .into_iter()
            .filter(|span| span.latency_ns >= condition.threshold_ns)
            .map(|span| pair(&span))
            .collect::<Vec<_>>();
        // Revoke first, so a slot it frees can take a span from this batch.
        self.revoke_stale_windows();
        let Self {
            condition,
            seen,
            pending,
            closed,
            cooldown_until_ns,
            armed_ns,
            trimmed_through_ns,
            ..
        } = self;
        for span in candidates {
            let key = (span.start.sequence, span.end.sequence);
            // A span that began before ARM has no captured pre-roll; one that
            // already fired, even if later revoked, never fires again.
            let before_arm = span.start.clock_domain != ClockDomain::Cupti
                && span.start.timestamp_ns < *armed_ns;
            if before_arm || seen.contains(&key) {
                continue;
            }
            if pending.is_none()
                && (closed.len() as u64) < u64::from(condition.windows)
                && span.start.timestamp_ns >= *cooldown_until_ns
            {
                seen.insert(key);
                let start_ns = span.start.timestamp_ns.saturating_sub(condition.pre_ns);
                *pending = Some(Pending {
                    start_ns,
                    end_ns: span.end.timestamp_ns.saturating_add(condition.post_ns),
                    fired: span,
                    fired_at: now,
                    lost: trimmed_through_ns.is_some_and(|through| through >= start_ns),
                    kept: Vec::new(),
                });
            }
        }
        Ok(())
    }

    /// Close the pending window once its post-roll has had time to arrive.
    pub(crate) fn close_window(&mut self, now: Instant, settle: Duration) {
        let Some(pending) = self.pending.as_ref() else {
            return;
        };
        if now < pending.fired_at + Duration::from_nanos(self.condition.post_ns) + settle {
            return;
        }
        let pending = self.pending.take().expect("pending window was checked");
        self.cooldown_until_ns = pending.end_ns;
        self.closed.push(pending);
    }

    /// Cut every window once the capture stopped at `stopped_ns`
    /// (`CLOCK_MONOTONIC`). Windows are clipped to what the capture covered.
    /// One that lost records is lost; one whose firing span no longer
    /// crosses the threshold with every record in is revoked.
    pub(crate) fn finish(&mut self, stopped_ns: u64) -> Vec<CutWindow> {
        let windows = std::mem::take(&mut self.closed)
            .into_iter()
            .chain(self.pending.take())
            .collect::<Vec<_>>();
        let mut cut = Vec::new();
        for window in windows {
            match self.cut(window, stopped_ns) {
                Cut::Written(window) => cut.push(*window),
                Cut::Lost => self.lost_windows += 1,
                Cut::Revoked => self.revoked_windows += 1,
            }
        }
        cut
    }

    fn cut(&self, window: Pending, stopped_ns: u64) -> Cut {
        // Host-clock events compare with the ARM and STOP times; raw CUPTI
        // time only with the records read.
        let host_clock = window.fired.start.clock_domain != ClockDomain::Cupti;
        let (first_seen, last_seen) = self.observed.unwrap_or((window.start_ns, window.end_ns));
        let (covered_from, covered_to) = if host_clock {
            (self.armed_ns, stopped_ns)
        } else {
            (first_seen, last_seen)
        };
        let start_ns = window.start_ns.max(covered_from);
        let end_ns = window.end_ns.min(covered_to);
        let truncated = start_ns > window.start_ns || end_ns < window.end_ns;
        let lost = window.lost
            || self
                .losses
                .iter()
                .any(|(from, to)| *from <= end_ns && start_ns <= *to);
        if lost {
            return Cut::Lost;
        }
        // Each record is either still retained or kept by the window. Spans
        // are re-evaluated on all of them, so boundaries outside the window
        // keep their context; only the export is cut to the window.
        let mut context = window
            .kept
            .into_iter()
            .chain(self.retained.iter().cloned())
            .collect::<Vec<_>>();
        context.sort_by_key(|event| (event.timestamp_ns, event.sequence));
        let inside = |event: &Event| (start_ns..=end_ns).contains(&event.timestamp_ns);
        // These records already passed evaluation, so this cannot fail.
        let spans = trigger_spans(&self.condition, &context).unwrap_or_default();
        let holds =
            span_holds(self.condition.kind, &window.fired, context.iter()).unwrap_or_else(|| {
                // A latency edge is re-paired with every record in.
                let fired = (window.fired.start.sequence, window.fired.end.sequence);
                spans.iter().any(|span| {
                    (span.start.sequence, span.end.sequence) == fired
                        && span.latency_ns >= self.condition.threshold_ns
                })
            });
        if !holds {
            return Cut::Revoked;
        }
        let mut longest = spans
            .iter()
            .filter(|span| inside(span.start) && inside(span.end))
            .map(pair)
            .collect::<Vec<_>>();
        longest.sort_by_key(|span| std::cmp::Reverse(span.latency_ns));
        longest.truncate(WINDOW_LONGEST);
        drop(spans);
        context.retain(|event| inside(event));
        let events = context;
        Cut::Written(Box::new(CutWindow {
            fired: window.fired,
            start_ns,
            end_ns,
            truncated,
            events,
            longest,
        }))
    }

    pub(crate) fn done(&self) -> bool {
        self.pending.is_none() && self.closed.len() as u64 >= u64::from(self.condition.windows)
    }

    pub(crate) const fn lost_windows(&self) -> u32 {
        self.lost_windows
    }

    pub(crate) const fn revoked_windows(&self) -> u32 {
        self.revoked_windows
    }

    /// Spans seen so far, as the latest records describe them.
    pub(crate) fn observation(&self) -> TriggerObservation {
        let longest = [self.settled.longest.as_ref(), self.current.longest.as_ref()]
            .into_iter()
            .flatten()
            .max_by_key(|span| span.latency_ns)
            .cloned();
        TriggerObservation {
            spans: self.settled.spans + self.current.spans,
            over_threshold: self.settled.over_threshold + self.current.over_threshold,
            longest,
        }
    }
}

/// Whether a fired idle span or stream gap still holds over `events`: no
/// other activity of its device (idle) or stream (gap) began or ended inside
/// it, and none ran across it. An activity's end with no start in `events`
/// began before them, and a start with no end was still running, so both run
/// across any span they bracket. `None` for kinds checked by re-pairing.
fn span_holds<'a>(
    kind: TriggerKind,
    fired: &MatchedEventPair,
    events: impl Iterator<Item = &'a Event>,
) -> Option<bool> {
    let device = |event: &Event| {
        event
            .cuda
            .as_ref()
            .map(|cuda| (event.pid, cuda.device_id, cuda.context_id, cuda.stream_id))
    };
    let scope = match kind {
        TriggerKind::Duration => return Some(true),
        TriggerKind::Latency => return None,
        TriggerKind::Gap => device(&fired.start),
        TriggerKind::Idle => {
            device(&fired.start).map(|(pid, device, _, _)| (pid, device, None, None))
        }
    }?;
    let in_scope = |event: &&Event| {
        activity_boundary(&event.event_type).is_some()
            && device(event).is_some_and(|(pid, device_id, context, stream)| match kind {
                TriggerKind::Idle => (pid, device_id) == (scope.0, scope.1),
                _ => (pid, device_id, context, stream) == scope,
            })
    };
    let (from, to) = (fired.start.timestamp_ns, fired.end.timestamp_ns);
    let activity = |event: &Event| {
        let cuda = event.cuda.as_ref();
        (
            matches!(
                event.event_type,
                EventType::GpuKernelStart | EventType::GpuKernelEnd
            ),
            matches!(
                event.event_type,
                EventType::GpuMemcpyStart | EventType::GpuMemcpyEnd
            ),
            device(event),
            cuda.and_then(|cuda| cuda.correlation_id),
            cuda.and_then(|cuda| cuda.kernel_name.clone()),
        )
    };
    let mut starts = BTreeMap::<_, Vec<u64>>::new();
    let mut ends = BTreeMap::<_, Vec<u64>>::new();
    for event in events.filter(in_scope) {
        let boundary = activity_boundary(&event.event_type);
        // The fired boundaries sit at the span's edges, never inside it.
        if (from + 1..to).contains(&event.timestamp_ns) {
            return Some(false);
        }
        let side = if boundary == Some(ActivityBoundary::Start) {
            &mut starts
        } else {
            &mut ends
        };
        side.entry(activity(event))
            .or_default()
            .push(event.timestamp_ns);
    }
    // An activity that started at or before the span and ended at or after
    // it, or whose other boundary is missing on the far side, covers it.
    let covered = ends.iter().any(|(key, ends)| {
        let starts = starts.get(key).map_or(&[][..], Vec::as_slice);
        ends.iter()
            .any(|end| *end >= to && !starts.iter().any(|start| *start > from && start <= end))
    }) || starts.iter().any(|(key, starts)| {
        let ends = ends.get(key).map_or(&[][..], Vec::as_slice);
        starts
            .iter()
            .any(|start| *start <= from && !ends.iter().any(|end| *end >= *start && *end <= from))
    });
    Some(!covered)
}

/// The trigger's spans over `events`.
fn trigger_spans<'a>(
    condition: &TriggerCondition,
    events: &'a [Event],
) -> Result<Vec<spans::Span<'a>>, MeasureError> {
    Ok(match condition.kind {
        TriggerKind::Gap => spans::stream_gaps(events),
        TriggerKind::Idle => spans::device_idle(events),
        TriggerKind::Duration => spans::activity_durations(events),
        TriggerKind::Latency => spans::edge_spans(
            events,
            condition.start_selector.as_deref().unwrap_or_default(),
            condition.end_selector.as_deref().unwrap_or_default(),
            condition.match_policy.unwrap_or(MatchPolicy::Exact),
        )?,
    })
}

fn pair(span: &spans::Span<'_>) -> MatchedEventPair {
    MatchedEventPair {
        start: span.start.clone(),
        end: span.end.clone(),
        latency_ns: span.latency_ns,
    }
}

/// Milliseconds from the command line as nanoseconds.
pub(crate) fn milliseconds_ns(
    name: &str,
    value: f64,
    allow_zero: bool,
) -> Result<u64, CommandFailure> {
    let nanoseconds = (value * 1_000_000.0).round();
    if !nanoseconds.is_finite() || nanoseconds < 0.0 || (!allow_zero && nanoseconds == 0.0) {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!(
                "--{name} must be a finite {} number of milliseconds",
                if allow_zero {
                    "non-negative"
                } else {
                    "positive"
                }
            ),
            true,
        ));
    }
    // A finite value this large is not a usable duration anyway.
    if nanoseconds >= 1.8e19 {
        return Err(CommandFailure::new(
            ErrorCode::SessionLimitExceeded,
            format!("--{name} exceeds the nanosecond range"),
            true,
        ));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked non-negative, finite, and below u64::MAX above"
    )]
    Ok(nanoseconds as u64)
}

/// A request for one triggered capture.
pub(crate) struct TriggerRequest<'a> {
    pub(crate) live: LiveMeasureRequest,
    pub(crate) condition: TriggerCondition,
    pub(crate) events_out: Option<&'a Path>,
}

pub(crate) fn run_trigger(request: &TriggerRequest<'_>, json: bool) -> ExitCode {
    match collect_trigger(request) {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).expect("trigger result must serialize")
                );
            } else {
                print_trigger_result(&result);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_command_failure(error, json),
    }
}

fn print_trigger_result(result: &TriggerResult) {
    println!(
        "Trigger {:?} >= {} ns: {} window(s), {} span(s) evaluated, {} over threshold",
        result.trigger.kind,
        result.trigger.threshold_ns,
        result.windows.len(),
        result.observed.spans,
        result.observed.over_threshold
    );
    for window in &result.windows {
        println!(
            "  window {}: fired at {} ns for {} ns; {} events in {}",
            window.index,
            window.fired.start.timestamp_ns,
            window.fired.latency_ns,
            window.artifact.events,
            window.artifact.path
        );
    }
}

fn collect_trigger(request: &TriggerRequest<'_>) -> Result<TriggerResult, CommandFailure> {
    let condition = &request.condition;
    let mut plan = single_edge_plan(&request.live)?;
    if plan.requirements.needs_ebpf || !plan.requirements.needs_cupti {
        return Err(CommandFailure::new(
            ErrorCode::InvalidEventSelector,
            "triggered capture supports CUDA endpoints only",
            true,
        )
        .with_hint("measure host endpoints with a bounded --samples or --duration-ms capture"));
    }
    // Gap and duration triggers read every activity; a latency trigger reads
    // every activity only when its policy needs it.
    plan.stream_order = condition.kind != TriggerKind::Latency
        || condition.match_policy == Some(MatchPolicy::StreamOrder);
    let directory = window_directory(request.events_out)?;
    let mut collection = start_live_collection(plan, &request.live)?;
    let mut engine = TriggerEngine::new(
        condition.clone(),
        request.live.options.max_events,
        collection.capture_plan.start_ns,
    );
    let outcome = watch(&mut collection, request, &mut engine);
    let timed_out = Instant::now() >= collection.deadline;
    // Activity after this instant may miss the capture.
    let stopped_ns = crate::live::monotonic_now();
    let stopped = stop_cupti_agent(&mut collection, &request.live);
    let mut windows = Vec::new();
    let mut wall_clock = None;
    outcome.and_then(|()| {
        stopped?;
        let stopped_ns = stopped_ns?;
        let clock = xprobe_protocol::WallClock {
            start: collection.wall_clock_start,
            end: crate::live::clock_anchor()?,
        };
        wall_clock = Some(clock);
        check_capture(&collection)?;
        // The final drain may complete windows; cut them only now.
        drain_into(&mut collection, &mut engine);
        engine
            .evaluate(Instant::now())
            .map_err(|error| trigger_failure(&error))?;
        for window in engine.finish(stopped_ns) {
            windows.push(write_window(
                &collection,
                &directory,
                window,
                windows.len(),
                clock,
            )?);
        }
        Ok(())
    })?;
    let observation = engine.observation();
    if windows.is_empty() {
        return Err(no_window_failure(&engine, condition, &collection));
    }
    let warnings = trigger_warnings(&engine, &collection);
    let cuda = collection.latest_cuda.as_ref();
    Ok(TriggerResult {
        schema_version: SchemaVersion3::current(),
        ok: true,
        session_id: request.live.options.session_id.clone(),
        // Fewer windows than asked for is a timeout only if the deadline
        // passed; otherwise windows were lost or revoked after closing.
        status: if timed_out
            && u32::try_from(windows.len()).is_ok_and(|written| written < condition.windows)
        {
            SessionStatus::TimedOut
        } else {
            SessionStatus::Completed
        },
        target: collection.report.target.clone(),
        trigger: condition.clone(),
        observed: observation,
        windows,
        collection: TriggerCollection {
            wall_clock,
            ring_capacity: request.live.options.max_events as u64,
            observed_records: cuda.map_or(0, |cuda| cuda.observed_records),
            overwritten_records: collection.ring_overwritten,
            dropped_records: cuda.map_or(0, |cuda| cuda.dropped_records),
            lost_windows: engine.lost_windows(),
            revoked_windows: engine.revoked_windows(),
        },
        warnings,
    })
}

fn trigger_warnings(engine: &TriggerEngine, collection: &LiveCollection) -> Vec<Warning> {
    let mut warnings = Vec::new();
    if collection.agent_injected {
        warnings.push(injection_warning(collection));
    }
    if engine.lost_windows() != 0 {
        warnings.push(Warning {
            code: "TRIGGER_WINDOWS_LOST".to_owned(),
            message: format!(
                "{} triggered window(s) lost records to ring overwrites or drops and were not written; raise --max-events",
                engine.lost_windows()
            ),
            details: std::collections::BTreeMap::new(),
        });
    }
    if engine.revoked_windows() != 0 {
        warnings.push(Warning {
            code: "TRIGGER_WINDOWS_REVOKED".to_owned(),
            message: format!(
                "{} triggered window(s) were not written because their firing span fell below the threshold once late records arrived",
                engine.revoked_windows()
            ),
            details: std::collections::BTreeMap::new(),
        });
    }
    warnings
}

/// Why no window was written: nothing fired, or every fired window lost
/// records. A lost window is a loss, not an absence.
fn no_window_failure(
    engine: &TriggerEngine,
    condition: &TriggerCondition,
    collection: &LiveCollection,
) -> CommandFailure {
    let observation = engine.observation();
    let lost = engine.lost_windows() != 0;
    let mut failure = if lost {
        CommandFailure::new(
            ErrorCode::EventsDropped,
            format!(
                "{} span(s) reached {} ns, but their windows lost records to ring overwrites or drops",
                observation.over_threshold, condition.threshold_ns
            ),
            true,
        )
        .with_hint("raise --max-events so the ring holds the records between snapshots")
    } else if engine.revoked_windows() != 0 {
        CommandFailure::new(
            ErrorCode::TriggerNotObserved,
            format!(
                "{} window(s) fired at {} ns but their spans fell below it once every record arrived",
                engine.revoked_windows(),
                condition.threshold_ns
            ),
            true,
        )
        .with_hint("the longest span is the observed bound; lower the threshold or wait longer with --timeout-ms")
    } else {
        CommandFailure::new(
            ErrorCode::TriggerNotObserved,
            format!(
                "no span reached {} ns before the timeout; {} span(s) evaluated",
                condition.threshold_ns, observation.spans
            ),
            true,
        )
        .with_hint(
            "the longest span is the observed bound; lower the threshold or wait longer with --timeout-ms",
        )
    }
    .with_detail("spans", observation.spans)
    .with_detail("over_threshold", observation.over_threshold)
    .with_detail("lost_windows", engine.lost_windows())
    .with_detail("revoked_windows", engine.revoked_windows())
    .with_detail("overwritten_records", collection.ring_overwritten);
    if let Some(longest) = observation.longest.as_ref() {
        failure = failure
            .with_detail("longest_ns", longest.latency_ns)
            .with_detail("longest_start_ns", longest.start.timestamp_ns);
    }
    failure
}

/// Read snapshots until every window is closed or the timeout passes.
fn watch(
    collection: &mut LiveCollection,
    request: &TriggerRequest<'_>,
    engine: &mut TriggerEngine,
) -> Result<(), CommandFailure> {
    // Two snapshot periods let the post-roll's records reach the ring.
    let settle = SNAPSHOT_QUIET_PERIOD * 2;
    // Once every window closed, read once more before stopping: records that
    // arrive late can still revoke a window while there is time to replace it.
    let mut confirming = false;
    loop {
        refresh_live_sources(collection, &request.live)?;
        check_capture(collection)?;
        drain_into(collection, engine);
        let now = Instant::now();
        engine
            .evaluate(now)
            .map_err(|error| trigger_failure(&error))?;
        engine.close_window(now, settle);
        if now >= collection.deadline || (engine.done() && confirming) {
            return Ok(());
        }
        confirming = engine.done();
        thread::sleep(SNAPSHOT_QUIET_PERIOD);
    }
}

/// A failed capture or unknown records invalidate every window.
fn check_capture(collection: &LiveCollection) -> Result<(), CommandFailure> {
    let Some(cuda) = collection.latest_cuda.as_ref() else {
        return Ok(());
    };
    if matches!(
        cuda.state,
        xprobe_collector::cupti::CuptiCaptureState::Failed
            | xprobe_collector::cupti::CuptiCaptureState::Idle
    ) {
        return Err(CommandFailure::new(
            ErrorCode::CuptiNotAvailable,
            "CUPTI capture entered a failed state during triggered capture",
            true,
        ));
    }
    // ARM resets the Agent's counters, so every unknown record, including
    // any in the ARM reply, belongs to this capture.
    let unknown = cuda.unknown_records;
    if unknown != 0 {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!("triggered capture holds {unknown} unknown CUPTI activity records"),
            false,
        )
        .with_hint("rebuild xprobe and the CUPTI Agent from the same release"));
    }
    Ok(())
}

/// Move newly appended CUDA events from the collection into the engine.
fn drain_into(collection: &mut LiveCollection, engine: &mut TriggerEngine) {
    let overwritten = collection.ring_overwritten;
    let Some(cuda) = collection.latest_cuda.as_mut() else {
        return;
    };
    let events = std::mem::take(&mut cuda.events);
    // Counters restart at ARM; a drop reported with ARM is a loss too.
    let dropped = cuda.dropped_records;
    let new_overwrites = overwritten - collection.ring_overwritten_seen;
    collection.ring_overwritten_seen = overwritten;
    engine.ingest(events, new_overwrites, dropped);
}

fn trigger_failure(error: &MeasureError) -> CommandFailure {
    CommandFailure::new(error.code(), error.to_string(), error.recoverable())
}

fn window_directory(events_out: Option<&Path>) -> Result<PathBuf, CommandFailure> {
    let Some(directory) = events_out else {
        return private_artifact_dir();
    };
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|error| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!(
                    "failed to create window directory {}: {error}",
                    directory.display()
                ),
                true,
            )
        })?;
    Ok(directory.to_path_buf())
}

/// Write one window's events and manifest and describe it.
fn write_window(
    collection: &LiveCollection,
    directory: &Path,
    window: CutWindow,
    written: usize,
    wall_clock: xprobe_protocol::WallClock,
) -> Result<TriggerWindow, CommandFailure> {
    let index = u32::try_from(written + 1).unwrap_or(u32::MAX);
    let path = directory.join(format!("window-{index}.events.jsonl"));
    let clock_domain = window.fired.start.clock_domain.clone();
    let peer_copies = collection
        .latest_cuda
        .as_ref()
        .is_some_and(|cuda| cuda.peer_memcpy_captured);
    // The manifest window is CLOCK_MONOTONIC; GPU timestamps qualify only
    // when CUPTI normalized them to it.
    let window_bounds = match clock_domain {
        ClockDomain::Cupti => CaptureWindow {
            start_ns: collection.capture_plan.start_ns,
            end_ns: crate::live::monotonic_now()?,
        },
        ClockDomain::HostMonotonic | ClockDomain::CuptiNormalizedToHostMonotonic => CaptureWindow {
            start_ns: window.start_ns,
            end_ns: window.end_ns,
        },
    };
    let record = CaptureRecord {
        target: collection.report.target.clone(),
        window: window_bounds,
        selectors: collection.capture_plan.selectors.clone(),
        all_gpu_activity: collection.capture_plan.stream_order && peer_copies,
        peer_copies,
        // A window that lost records is never written.
        dropped_records: 0,
        unknown_records: 0,
        record_limit_reached: None,
        capture_failed: false,
        cuda_devices: collection
            .latest_cuda
            .as_ref()
            .map(|cuda| cuda.devices.clone())
            .unwrap_or_default(),
        wall_clock: Some(wall_clock),
    };
    export_measurement_capture(&window.events, &path, ExportFormatArg::Jsonl, Some(&record))?;
    Ok(TriggerWindow {
        index,
        fired: window.fired,
        start_ns: window.start_ns,
        end_ns: window.end_ns,
        clock_domain,
        truncated: window.truncated,
        longest: window.longest,
        artifact: EvidenceArtifact {
            path: path.display().to_string(),
            format: ExportFormat::Jsonl,
            events: window.events.len() as u64,
        },
    })
}

/// Build the request for `measure --pid ... --trigger-*`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn trigger_request(
    pid: u32,
    cupti_socket: Option<PathBuf>,
    agent_path: Option<PathBuf>,
    timeout_ms: u64,
    max_events: usize,
    session_id: String,
    condition: TriggerCondition,
    events_out: Option<&Path>,
) -> TriggerRequest<'_> {
    // Gap and duration triggers arm on activity endpoints; a latency trigger
    // arms on its own edge.
    let (start_selector, end_selector, match_policy) = match condition.kind {
        TriggerKind::Gap | TriggerKind::Idle | TriggerKind::Duration => (
            "cuda:kernel_end".to_owned(),
            "cuda:kernel_start".to_owned(),
            MatchPolicy::StreamOrder,
        ),
        TriggerKind::Latency => (
            condition.start_selector.clone().unwrap_or_default(),
            condition.end_selector.clone().unwrap_or_default(),
            condition.match_policy.unwrap_or(MatchPolicy::Exact),
        ),
    };
    TriggerRequest {
        live: LiveMeasureRequest {
            pid,
            expected_target: None,
            cupti_socket,
            agent_path,
            timeout: Duration::from_millis(timeout_ms),
            match_policy_text: match_policy_name(match_policy),
            mode: MeasurementMode::Exact,
            ring: true,
            options: MeasureOptions {
                session_id,
                name: None,
                start_selector,
                end_selector,
                match_policy,
                samples: None,
                duration: None,
                max_events,
                dropped_events: 0,
            },
        },
        condition,
        events_out,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use xprobe_protocol::{
        ClockDomain, CudaEvent, Event, EventSource, EventType, SchemaVersion, TriggerCondition,
        TriggerKind,
    };

    use super::{TriggerEngine, milliseconds_ns};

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
        let mut engine =
            TriggerEngine::new(condition(TriggerKind::Gap, 10, 1), 100, 9 * MS + MS / 2);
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
        engine.ingest(
            [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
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
        assert_eq!(windows[1].fired.start.timestamp_ns, 21 * MS);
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
        engine.ingest(
            [kernel(0, MS, 0), kernel(20 * MS, 21 * MS, 2)].concat(),
            0,
            0,
        );
        engine.evaluate(Instant::now()).unwrap();
        // Five more kernels arrive before the window closes.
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
        }
        assert!(engine.retained.len() <= 2 * 4 + 2);
        assert_eq!(engine.finish(u64::MAX).len(), 0);
        assert_eq!(engine.lost_windows(), 1);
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
}
