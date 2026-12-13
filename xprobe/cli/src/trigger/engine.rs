//! Trigger decisions over the records read so far; no I/O.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use xprobe_correlator::{MeasureError, spans};
use xprobe_protocol::{
    ActivityBoundary, ClockDomain, Event, EventType, MatchPolicy, MatchedEventPair,
    TriggerCondition, TriggerKind, TriggerObservation, activity_boundary,
};

/// Longest spans of the trigger's kind listed per window.
const WINDOW_LONGEST: usize = 5;

/// A span that crossed the threshold and the window kept around it.
pub(super) struct Pending {
    fired: MatchedEventPair,
    start_ns: u64,
    end_ns: u64,
    fired_at: Instant,
    /// The span left retention and was counted in the settled spans.
    settled: bool,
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

/// One GPU activity: process, device, context, stream, kind, correlation
/// ID, and kernel name.
type ActivityKey = (
    u32,
    Option<u32>,
    Option<u32>,
    Option<u64>,
    u8,
    Option<u32>,
    Option<String>,
);

fn activity_key(event: &Event) -> Option<ActivityKey> {
    let cuda = event.cuda.as_ref()?;
    let family = match event.event_type {
        EventType::GpuKernelStart | EventType::GpuKernelEnd => 0,
        EventType::GpuMemcpyStart | EventType::GpuMemcpyEnd => 1,
        EventType::GpuMemsetStart | EventType::GpuMemsetEnd => 2,
        _ => return None,
    };
    Some((
        event.pid,
        cuda.device_id,
        cuda.context_id,
        cuda.stream_id,
        family,
        cuda.correlation_id,
        cuda.kernel_name.clone(),
    ))
}

/// One stream of one process, and whether its time is raw CUPTI time.
type StreamKey = (u32, Option<u32>, Option<u32>, Option<u64>, bool);

fn stream_key(event: &Event) -> Option<StreamKey> {
    let cuda = event.cuda.as_ref()?;
    Some((
        event.pid,
        cuda.device_id,
        cuda.context_id,
        cuda.stream_id,
        event.clock_domain == ClockDomain::Cupti,
    ))
}

/// How many of the longest settled spans to keep, so `longest` can fall back
/// to the next one when a window is revoked.
const SETTLED_TOP: usize = 16;

/// Trigger state over the records read so far. It performs no I/O.
pub(crate) struct TriggerEngine {
    pub(super) condition: TriggerCondition,
    capacity: usize,
    pub(super) retained: Vec<Event>,
    /// Spans that fired a window, by the sequence numbers of their events.
    seen: BTreeSet<(u64, u64)>,
    /// Timestamp intervals in which records were overwritten or dropped.
    losses: Vec<(u64, u64)>,
    /// Latest timestamp of a record trimmed from retention.
    trimmed_through_ns: Option<u64>,
    last_batch_min_ns: Option<u64>,
    last_dropped: u64,
    /// Reads ingested so far.
    reads: u64,
    /// Activity starts whose end has not arrived (idle and gap triggers).
    pub(super) open_starts: BTreeMap<ActivityKey, Vec<u64>>,
    /// Latest activity end on each stream, kept across trimming, to place
    /// starts known only as running at STOP.
    last_end: BTreeMap<StreamKey, u64>,
    /// The longest settled spans, longest first, so a revoked one can be
    /// replaced as the longest.
    settled_top: Vec<MatchedEventPair>,
    /// Spans whose records left retention; their counts are final.
    settled: TriggerObservation,
    /// Spans over the retained records as of the last evaluation.
    current: CurrentSpans,
    pending: Option<Pending>,
    /// Windows whose post-roll has arrived. They are cut only after the
    /// capture stopped, once late records and losses are known.
    pub(super) closed: Vec<Pending>,
    cooldown_until_ns: u64,
    lost_windows: u32,
    revoked_windows: u32,
    /// `CLOCK_MONOTONIC` time once the Agent acknowledged ARM.
    armed_ns: u64,
    /// Earliest and latest timestamps ever read.
    observed: Option<(u64, u64)>,
    /// Records or window slots changed since the last evaluation.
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
            reads: 0,
            open_starts: BTreeMap::new(),
            last_end: BTreeMap::new(),
            settled_top: Vec::new(),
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
        self.place_unknown_starts(&mut events);
        events.sort_by_key(|event| (event.timestamp_ns, event.sequence));
        self.reads += 1;
        let batch_min = events.first().map(|event| event.timestamp_ns);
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
        self.revoke_by_late_records(&events);
        if let (Some(low), Some(high)) = (batch_min, batch_max) {
            self.last_batch_min_ns = Some(low);
            self.observed = Some(
                self.observed
                    .map_or((low, high), |(min, max)| (min.min(low), max.max(high))),
            );
            self.dirty = true;
        }
        self.retained.extend(events);
    }

    /// Place each start known only as running at STOP at its stream's latest
    /// end, the earliest it can have started, remembered across trimming;
    /// with none, at the earliest record read, or for host-clock records at
    /// ARM. A raw-clock one with neither is dropped.
    fn place_unknown_starts(&mut self, events: &mut Vec<Event>) {
        for event in events.iter() {
            if activity_boundary(&event.event_type) == Some(ActivityBoundary::End)
                && let Some(key) = stream_key(event)
            {
                let end = self.last_end.entry(key).or_insert(0);
                *end = (*end).max(event.timestamp_ns);
            }
        }
        let earliest = self
            .observed
            .map(|(min, _)| min)
            .into_iter()
            .chain(
                events
                    .iter()
                    .filter(|event| !xprobe_protocol::start_unknown(event))
                    .map(|event| event.timestamp_ns),
            )
            .min();
        events.retain_mut(|event| {
            if !xprobe_protocol::start_unknown(event) {
                return true;
            }
            let placed = stream_key(event)
                .and_then(|key| self.last_end.get(&key).copied())
                .or(earliest)
                .or((event.clock_domain != ClockDomain::Cupti).then_some(self.armed_ns));
            let Some(time) = placed else {
                return false;
            };
            event.timestamp_ns = time;
            event.timestamp_raw = time;
            if let Some(cuda) = event.cuda.as_mut() {
                cuda.start_ns = Some(time);
            }
            true
        });
    }

    /// Revoke idle and gap windows that records from this read show were
    /// busy. Everything read before a window fired was already part of the
    /// spans that fired it, so only later records can contradict it: a
    /// boundary inside the span, a later activity that ran across it, or a
    /// start still running at STOP that began before its end.
    fn revoke_by_late_records(&mut self, batch: &[Event]) {
        let kind = self.condition.kind;
        if !matches!(kind, TriggerKind::Idle | TriggerKind::Gap) {
            return;
        }
        // Pair each end with the latest open start of its activity at or
        // before it: activities of one key on one stream do not overlap.
        let mut arrivals = Vec::new();
        for event in batch {
            let Some(key) = activity_key(event) else {
                continue;
            };
            let interval = match activity_boundary(&event.event_type) {
                Some(ActivityBoundary::Start) => {
                    if !xprobe_protocol::start_unknown(event) {
                        self.open_starts
                            .entry(key.clone())
                            .or_default()
                            .push(event.timestamp_ns);
                    }
                    None
                }
                _ => self.open_starts.get_mut(&key).and_then(|starts| {
                    let (index, _) = starts
                        .iter()
                        .enumerate()
                        .filter(|(_, start)| **start <= event.timestamp_ns)
                        .max_by_key(|(_, start)| **start)?;
                    Some(starts.swap_remove(index))
                }),
            };
            arrivals.push((event, key, interval));
        }
        self.bound_open_starts();
        let busy = |window: &Pending| {
            if window.lost {
                return false;
            }
            let Some(scope) = activity_key(&window.fired.start) else {
                return false;
            };
            let (from, to) = (
                window.fired.start.timestamp_ns,
                window.fired.end.timestamp_ns,
            );
            // A boundary inside the span, a marker of activity running from
            // before its end, or an activity that ran across it.
            arrivals.iter().any(|(event, key, interval)| {
                let same_place = (key.0, key.1) == (scope.0, scope.1)
                    && (kind == TriggerKind::Idle || (key.2, key.3) == (scope.2, scope.3));
                let at = event.timestamp_ns;
                same_place
                    && ((at < to && (from < at || xprobe_protocol::start_unknown(event)))
                        || interval.is_some_and(|start| start <= from && at >= to))
            })
        };
        let mut revoked = Vec::new();
        let mut index = 0;
        while index < self.closed.len() {
            if busy(&self.closed[index]) {
                revoked.push(self.closed.remove(index));
            } else {
                index += 1;
            }
        }
        if self.pending.as_ref().is_some_and(busy) {
            revoked.extend(self.pending.take());
        }
        self.revoke(&revoked);
    }

    /// Keep at most `capacity` open starts, dropping the oldest. An end whose
    /// start was dropped pairs with nothing and only counts if it falls
    /// inside a span.
    fn bound_open_starts(&mut self) {
        self.open_starts.retain(|_, starts| !starts.is_empty());
        let mut total = self.open_starts.values().map(Vec::len).sum::<usize>();
        while total > self.capacity {
            let Some(key) = self
                .open_starts
                .iter()
                .min_by_key(|(_, starts)| starts.iter().min().copied().unwrap_or(u64::MAX))
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            let starts = self.open_starts.get_mut(&key).expect("key was found");
            let (oldest, _) = starts
                .iter()
                .enumerate()
                .min_by_key(|(_, start)| **start)
                .expect("an empty entry was removed");
            starts.swap_remove(oldest);
            if starts.is_empty() {
                self.open_starts.remove(&key);
            }
            total -= 1;
        }
    }

    /// Count the `revoked` windows, take their spans out of the settled
    /// counts, and reopen their slots.
    fn revoke(&mut self, revoked: &[Pending]) {
        if revoked.is_empty() {
            return;
        }
        self.revoked_windows += u32::try_from(revoked.len()).unwrap_or(u32::MAX);
        for window in revoked {
            let key = (window.fired.start.sequence, window.fired.end.sequence);
            if window.settled {
                self.settled.spans -= 1;
                self.settled.over_threshold -= 1;
            }
            self.settled_top
                .retain(|top| (top.start.sequence, top.end.sequence) != key);
        }
        self.settled.longest = self.settled_top.first().cloned();
        self.cooldown_until_ns = self
            .closed
            .iter()
            .map(|window| window.end_ns)
            .max()
            .unwrap_or(0);
        self.dirty = true;
    }

    /// Evaluate the spans over the retained records once: count them, arm a
    /// window on the first new span that crosses the threshold while a slot
    /// is free, and trim retention to `capacity`, settling the spans of the
    /// records it drops.
    ///
    /// # Errors
    ///
    /// Returns [`MeasureError`] when a latency trigger's selectors or policy
    /// cannot correlate the records.
    pub(crate) fn evaluate(&mut self, now: Instant) -> Result<(), MeasureError> {
        if !std::mem::take(&mut self.dirty) {
            return Ok(());
        }
        self.retained
            .sort_by_key(|event| (event.timestamp_ns, event.sequence));
        let Self {
            condition,
            capacity,
            retained,
            seen,
            settled,
            settled_top,
            current,
            pending,
            closed,
            cooldown_until_ns,
            armed_ns,
            trimmed_through_ns,
            ..
        } = self;
        let threshold = condition.threshold_ns;
        let mut reopened = false;
        let mut found = trigger_spans(condition, retained)?;
        found.sort_by_key(|span| (span.start.timestamp_ns, span.end.timestamp_ns));
        *current = CurrentSpans::default();
        for span in &found {
            current.record(span, threshold);
        }
        for span in found.iter().filter(|span| span.latency_ns >= threshold) {
            if pending.is_some() || (closed.len() as u64) >= u64::from(condition.windows) {
                break;
            }
            let key = (span.start.sequence, span.end.sequence);
            // A span that began before ARM has no captured pre-roll; one that
            // already fired, even if later revoked, never fires again.
            let before_arm = span.start.clock_domain != ClockDomain::Cupti
                && span.start.timestamp_ns < *armed_ns;
            let start_ns = span.start.timestamp_ns.saturating_sub(condition.pre_ns);
            if before_arm || seen.contains(&key) || start_ns < *cooldown_until_ns {
                continue;
            }
            seen.insert(key);
            *pending = Some(Pending {
                start_ns,
                end_ns: span.end.timestamp_ns.saturating_add(condition.post_ns),
                fired: pair(span),
                fired_at: now,
                settled: false,
                lost: trimmed_through_ns.is_some_and(|through| through >= start_ns),
                kept: Vec::new(),
            });
        }
        // Keep `capacity` records; the open window, including one just armed,
        // holds its records until it closes, up to twice the bound. Past the
        // bound, a window whose post-roll records already arrived closes and
        // keeps its own records.
        if retained.len() > capacity.saturating_mul(2)
            && let Some(last) = retained.last()
            && pending
                .as_ref()
                .is_some_and(|open| !open.lost && last.timestamp_ns > open.end_ns)
        {
            let open = pending.take().expect("pending window was checked");
            *cooldown_until_ns = open.end_ns;
            closed.push(open);
            // A span read earlier may take the next slot without new records.
            reopened = true;
        }
        let excess = retained.len().saturating_sub(*capacity);
        let removable_before = |from: u64| {
            retained
                .iter()
                .take(excess)
                .take_while(|event| event.timestamp_ns < from)
                .count()
        };
        let mut removable = pending
            .as_ref()
            .filter(|open| !open.lost)
            .map_or(excess, |open| removable_before(open.start_ns));
        if retained.len() - removable > capacity.saturating_mul(2)
            && let Some(open) = pending.as_mut()
        {
            open.lost = true;
            removable = excess;
        }
        // Spans that touch records about to leave retention are settled.
        if removable != 0 {
            let leaving = retained[..removable]
                .iter()
                .map(|event| event.sequence)
                .collect::<BTreeSet<_>>();
            let fired = closed.iter_mut().chain(pending.as_mut());
            settle(
                settled,
                settled_top,
                current,
                fired,
                &found,
                &leaving,
                threshold,
            );
        }
        drop(found);
        self.dirty |= reopened;
        self.trim(removable);
        Ok(())
    }

    /// Drop the oldest `removable` retained records. A closed window keeps
    /// its own records, including late ones, until it is cut.
    fn trim(&mut self, removable: usize) {
        if removable == 0 {
            return;
        }
        let removed = self.retained.drain(..removable).collect::<Vec<_>>();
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
        // A span read earlier may take the next slot without new records.
        self.dirty = true;
    }

    /// Cut every window once the capture stopped at `stopped_ns`
    /// (`CLOCK_MONOTONIC`). Windows are clipped to what the capture covered.
    /// A window that lost records is not written.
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
        let mut context = window
            .kept
            .into_iter()
            .chain(self.retained.iter().cloned())
            .collect::<Vec<_>>();
        context.sort_by_key(|event| (event.timestamp_ns, event.sequence));
        let inside = |event: &Event| (start_ns..=end_ns).contains(&event.timestamp_ns);
        // These records already passed evaluation, so this cannot fail.
        let spans = trigger_spans(&self.condition, &context).unwrap_or_default();
        let mut longest = spans
            .iter()
            .filter(|span| inside(span.start) && inside(span.end))
            .map(pair)
            .collect::<Vec<_>>();
        longest.sort_by_key(|span| std::cmp::Reverse(span.latency_ns));
        longest.truncate(WINDOW_LONGEST);
        drop(spans);
        context.retain(|event| inside(event));
        Cut::Written(Box::new(CutWindow {
            fired: window.fired,
            start_ns,
            end_ns,
            truncated,
            events: context,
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

/// Move the spans that touch `leaving` records from the current counts to
/// the settled ones, marking the `fired` windows whose span settled.
fn settle<'w>(
    settled: &mut TriggerObservation,
    top: &mut Vec<MatchedEventPair>,
    current: &mut CurrentSpans,
    fired: impl Iterator<Item = &'w mut Pending>,
    found: &[spans::Span<'_>],
    leaving: &BTreeSet<u64>,
    threshold: u64,
) {
    let mut fired = fired
        .map(|window| {
            (
                (window.fired.start.sequence, window.fired.end.sequence),
                window,
            )
        })
        .collect::<BTreeMap<_, _>>();
    for span in found.iter().filter(|span| {
        leaving.contains(&span.start.sequence) || leaving.contains(&span.end.sequence)
    }) {
        let key = (span.start.sequence, span.end.sequence);
        settled.spans += 1;
        current.spans -= 1;
        if span.latency_ns >= threshold {
            settled.over_threshold += 1;
            current.over_threshold -= 1;
        }
        if let Some(window) = fired.get_mut(&key) {
            window.settled = true;
        }
        if top.len() < SETTLED_TOP
            || top
                .last()
                .is_some_and(|shortest| span.latency_ns > shortest.latency_ns)
        {
            let at = top.partition_point(|kept| kept.latency_ns >= span.latency_ns);
            top.insert(at, pair(span));
            top.truncate(SETTLED_TOP);
        }
        if current
            .longest
            .as_ref()
            .is_some_and(|longest| (longest.start.sequence, longest.end.sequence) == key)
        {
            current.longest = None;
        }
    }
    settled.longest = top.first().cloned();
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
