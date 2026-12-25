//! Pairing algorithms behind each match policy.

use std::{
    collections::{BTreeMap, BTreeSet},
    ptr,
};

use xprobe_protocol::{
    ActivityBoundary, CUDA_RECORD_NAME_MAX_BYTES, Event, EventType, NvtxRangeKind,
    activity_boundary,
};

use super::{Inversions, Outcome, Pair, Selected, selector::Selector};

pub(super) fn correlate_exact<'a>(starts: &[&'a Event], ends: &[&'a Event]) -> Outcome<'a> {
    let mut start_groups: BTreeMap<CorrelationKey, Vec<&Event>> = BTreeMap::new();
    let mut end_groups: BTreeMap<CorrelationKey, Vec<&Event>> = BTreeMap::new();
    let mut unmatched_start = 0_u64;
    let mut unmatched_end = 0_u64;
    for event in starts {
        if let Some(key) = correlation_key(event) {
            start_groups.entry(key).or_default().push(event);
        } else {
            unmatched_start += 1;
        }
    }
    for event in ends {
        if let Some(key) = correlation_key(event) {
            end_groups.entry(key).or_default().push(event);
        } else {
            unmatched_end += 1;
        }
    }

    let mut pairs = Vec::new();
    let mut ambiguous = 0_u64;
    let mut inverted = Inversions::default();
    for (key, group) in &start_groups {
        let Some(end_group) = end_groups.remove(key) else {
            unmatched_start += group.len() as u64;
            continue;
        };
        // One API call issues every activity under its correlation ID, as a
        // CUDA Graph launch does for each node: pair it with each of them.
        let fan_out = group.len() == 1
            && is_cuda_api(group[0])
            && end_group.iter().all(|end| is_gpu_activity(end));
        if group.len() != end_group.len() && !fan_out {
            ambiguous += group.len().max(end_group.len()) as u64;
            continue;
        }
        let starts = std::iter::repeat_n(group[0], usize::from(fan_out) * end_group.len())
            .chain(if fan_out { &[][..] } else { &group[..] }.iter().copied());
        for (start, end) in starts.zip(end_group) {
            if let Some(latency) = end.timestamp_ns.checked_sub(start.timestamp_ns) {
                pairs.push(Pair {
                    start,
                    end,
                    latency_ns: latency,
                });
            } else {
                unmatched_start += 1;
                unmatched_end += 1;
                // GPU work cannot start before the API call that issued it,
                // so only there, across the host and GPU clocks, does an
                // inverted pair mean clock drift. An API exit may follow its
                // kernel's start.
                if start.event_type == EventType::CudaApiEntry
                    && is_gpu_activity(end)
                    && start.clock_domain != end.clock_domain
                {
                    inverted.pairs += 1;
                    inverted.max_ns = inverted.max_ns.max(start.timestamp_ns - end.timestamp_ns);
                }
            }
        }
    }
    unmatched_end += end_groups.values().map(Vec::len).sum::<usize>() as u64;
    pairs.sort_by_key(|pair| pair.start.timestamp_ns);
    Outcome {
        pairs,
        unmatched_start,
        unmatched_end,
        ambiguous,
        beyond_limit: 0,
        inverted,
    }
}

pub(super) fn correlate_first_after<'a>(starts: &[&'a Event], ends: &[&'a Event]) -> Outcome<'a> {
    let mut pairs = Vec::new();
    let mut unmatched_start = 0_u64;
    let mut unmatched_end = 0_u64;
    let mut end_index = 0;
    for (start_index, start) in starts.iter().enumerate() {
        while end_index < ends.len() && ends[end_index].timestamp_ns < start.timestamp_ns {
            unmatched_end += 1;
            end_index += 1;
        }
        if let Some(end) = ends.get(end_index) {
            pairs.push(Pair {
                start,
                end,
                latency_ns: end.timestamp_ns - start.timestamp_ns,
            });
            end_index += 1;
        } else {
            unmatched_start += (starts.len() - start_index) as u64;
            break;
        }
    }
    unmatched_end += (ends.len() - end_index) as u64;
    Outcome {
        pairs,
        unmatched_start,
        unmatched_end,
        ambiguous: 0,
        beyond_limit: 0,
        inverted: Inversions::default(),
    }
}

pub(super) fn correlate_nearest<'a>(starts: &[&'a Event], ends: &[&'a Event]) -> Outcome<'a> {
    let mut available = BTreeMap::<u64, Vec<&Event>>::new();
    for end in ends {
        available.entry(end.timestamp_ns).or_default().push(end);
    }
    let mut pairs = Vec::new();
    let mut unmatched_start = 0_u64;
    for (index, start) in starts.iter().enumerate() {
        let before = available
            .range(..=start.timestamp_ns)
            .next_back()
            .map(|(timestamp, _)| *timestamp);
        let after = available
            .range(start.timestamp_ns..)
            .next()
            .map(|(timestamp, _)| *timestamp);
        let selected = match (before, after) {
            (Some(before), Some(after)) => {
                if start.timestamp_ns - before < after - start.timestamp_ns {
                    before
                } else {
                    after
                }
            }
            (Some(timestamp), None) | (None, Some(timestamp)) => timestamp,
            (None, None) => {
                unmatched_start += (starts.len() - index) as u64;
                break;
            }
        };
        let bucket = available
            .get_mut(&selected)
            .expect("selected timestamp must remain available");
        let end = bucket.pop().expect("timestamp bucket must be nonempty");
        pairs.push(Pair {
            start,
            end,
            latency_ns: selected.abs_diff(start.timestamp_ns),
        });
        if bucket.is_empty() {
            available.remove(&selected);
        }
    }
    Outcome {
        pairs,
        unmatched_start,
        unmatched_end: available.values().map(Vec::len).sum::<usize>() as u64,
        ambiguous: 0,
        beyond_limit: 0,
        inverted: Inversions::default(),
    }
}

pub(super) fn correlate_stack_nested<'a>(starts: &[&'a Event], ends: &[&'a Event]) -> Outcome<'a> {
    let mut timeline = starts
        .iter()
        .map(|event| (event.timestamp_ns, 0_u8, *event))
        .chain(ends.iter().map(|event| (event.timestamp_ns, 1_u8, *event)))
        .collect::<Vec<_>>();
    timeline.sort_by_key(|(timestamp, boundary, _)| (*timestamp, *boundary));
    let mut stacks = BTreeMap::<(u32, u32), Vec<&Event>>::new();
    let mut pairs = Vec::new();
    let mut unmatched_end = 0_u64;
    for (_, boundary, event) in timeline {
        let key = (event.pid, event.tid);
        if boundary == 0 {
            stacks.entry(key).or_default().push(event);
        } else if let Some(start) = stacks.get_mut(&key).and_then(Vec::pop) {
            pairs.push(Pair {
                start,
                end: event,
                latency_ns: event.timestamp_ns - start.timestamp_ns,
            });
        } else {
            unmatched_end += 1;
        }
    }
    pairs.sort_by_key(|pair| pair.start.timestamp_ns);
    Outcome {
        pairs,
        unmatched_start: stacks.values().map(Vec::len).sum::<usize>() as u64,
        unmatched_end,
        ambiguous: 0,
        beyond_limit: 0,
        inverted: Inversions::default(),
    }
}

type StreamKey = (u32, u32, u32, u64);

/// Pair an activity end with the start of the next activity on its stream.
///
/// Successors come from every kernel, copy, and memset on the stream in the
/// capture, not only the selected endpoints, so a narrower end selector never
/// skips over activity that ran in between. An end that overlaps other
/// activity on its stream (CUDA Graph nodes or programmatic dependent launch),
/// whose successor ties with another start, or whose successor's truncated
/// kernel name cannot decide the end selector is ambiguous. An end whose
/// successor is not selected, or that has no successor in the capture, is an
/// unmatched start.
pub(super) fn correlate_stream_order<'a>(selected: &Selected<'_, 'a>) -> Outcome<'a> {
    let chosen = |events: &[&Event]| {
        events
            .iter()
            .map(|event| ptr::from_ref(*event))
            .collect::<BTreeSet<_>>()
    };
    let from = chosen(selected.starts);
    let to = chosen(selected.ends);
    let mut timelines = BTreeMap::<StreamKey, Vec<&Event>>::new();
    for event in selected.events {
        if activity_boundary(&event.event_type).is_some()
            && let Some(key) = stream_key(event)
        {
            timelines.entry(key).or_default().push(event);
        }
    }
    let mut pairs = Vec::new();
    let mut unmatched_start = selected
        .starts
        .iter()
        .filter(|event| stream_key(event).is_none())
        .count() as u64;
    let mut ambiguous = 0_u64;
    for timeline in timelines.values_mut() {
        sort_timeline(timeline);
        // Track running activity by identity. An end whose start is not in
        // the capture began earlier and ran until then, so no gap before the
        // latest such end can be shown idle.
        let mut open = BTreeMap::<ActivityKey, u64>::new();
        let mut orphan_horizon = None::<u64>;
        for event in timeline.iter() {
            let key = activity_key(event);
            if activity_boundary(&event.event_type) == Some(ActivityBoundary::Start) {
                *open.entry(key).or_default() += 1;
            } else if let Some(count) = open.get_mut(&key).filter(|count| **count > 0) {
                *count -= 1;
            } else {
                orphan_horizon = orphan_horizon.max(Some(event.timestamp_ns));
            }
        }
        open.clear();
        let mut running = 0_u64;
        for (index, event) in timeline.iter().enumerate() {
            let key = activity_key(event);
            if activity_boundary(&event.event_type) == Some(ActivityBoundary::Start) {
                *open.entry(key).or_default() += 1;
                running += 1;
                continue;
            }
            let started = open.get_mut(&key).filter(|count| **count > 0).map(|count| {
                *count -= 1;
                running -= 1;
            });
            if !from.contains(&ptr::from_ref(*event)) {
                continue;
            }
            let overlapped = orphan_horizon.is_some_and(|horizon| event.timestamp_ns < horizon);
            let alone = started.is_some() && running == 0 && !overlapped;
            match stream_successor(timeline, index, alone) {
                Successor::Next(next) if to.contains(&ptr::from_ref(next)) => pairs.push(Pair {
                    start: event,
                    end: next,
                    latency_ns: next.timestamp_ns - event.timestamp_ns,
                }),
                Successor::Next(next) if name_undecidable(selected.end_selector, next) => {
                    ambiguous += 1;
                }
                Successor::Next(_) | Successor::None => unmatched_start += 1,
                Successor::Ambiguous => ambiguous += 1,
            }
        }
    }
    let paired = pairs
        .iter()
        .map(|pair| ptr::from_ref(pair.end))
        .collect::<BTreeSet<_>>();
    Outcome {
        unmatched_end: to.difference(&paired).count() as u64,
        pairs,
        unmatched_start,
        ambiguous,
        beyond_limit: 0,
        inverted: Inversions::default(),
    }
}

/// Order one stream's boundaries in time. At one timestamp, ends come before
/// starts, so A.end == B.start is a valid zero gap rather than an overlap. A
/// zero-duration activity's own start and end sit together between them: the
/// Agent records an activity's start before its end, so a start that shares
/// an end's timestamp and key and precedes it in sequence is that end's own.
fn sort_timeline(timeline: &mut [&Event]) {
    let is_start =
        |event: &Event| activity_boundary(&event.event_type) == Some(ActivityBoundary::Start);
    // Per timestamp and key: the earliest start and the latest end sequence.
    let mut boundaries = BTreeMap::<(u64, ActivityKey<'_>), (u64, u64)>::new();
    for event in timeline.iter() {
        let seen = boundaries
            .entry((event.timestamp_ns, activity_key(event)))
            .or_insert((u64::MAX, 0));
        if is_start(event) {
            seen.0 = seen.0.min(event.sequence);
        } else {
            seen.1 = seen.1.max(event.sequence);
        }
    }
    timeline.sort_by_cached_key(|event| {
        let key = activity_key(event);
        let (first_start, last_end) = boundaries[&(event.timestamp_ns, key)];
        let instant = if is_start(event) {
            last_end > event.sequence
        } else {
            first_start < event.sequence
        };
        let rank = match (instant, is_start(event)) {
            (false, false) => 0_u8,
            (true, _) => 1,
            (false, true) => 2,
        };
        (
            event.timestamp_ns,
            rank,
            instant.then_some(key),
            event.sequence,
        )
    });
}

fn is_cuda_api(event: &Event) -> bool {
    matches!(
        event.event_type,
        EventType::CudaApiEntry | EventType::CudaApiExit
    )
}

fn is_gpu_activity(event: &Event) -> bool {
    matches!(
        event.event_type,
        EventType::GpuKernelStart
            | EventType::GpuKernelEnd
            | EventType::GpuMemcpyStart
            | EventType::GpuMemcpyEnd
            | EventType::GpuMemsetStart
            | EventType::GpuMemsetEnd
            | EventType::GpuGraphStart
            | EventType::GpuGraphEnd
    )
}

/// An activity's family, correlation ID, and kernel name. Graph nodes can
/// share one correlation ID, so running activity is counted per key.
type ActivityKey<'a> = (u8, u32, Option<&'a str>);

fn activity_key(event: &Event) -> ActivityKey<'_> {
    let family = match event.event_type {
        EventType::GpuKernelStart | EventType::GpuKernelEnd => 0,
        EventType::GpuMemcpyStart | EventType::GpuMemcpyEnd => 1,
        EventType::GpuGraphStart | EventType::GpuGraphEnd => 3,
        _ => 2,
    };
    let correlation = event
        .cuda
        .as_ref()
        .and_then(|cuda| cuda.correlation_id)
        .unwrap_or(0);
    let name = event
        .cuda
        .as_ref()
        .and_then(|cuda| cuda.kernel_name.as_deref());
    (family, correlation, name)
}

enum Successor<'a> {
    Next(&'a Event),
    None,
    Ambiguous,
}

/// The activity start that follows the end at `index` on one stream timeline.
fn stream_successor<'a>(timeline: &[&'a Event], index: usize, alone: bool) -> Successor<'a> {
    if !alone {
        return Successor::Ambiguous;
    }
    let Some(next) = timeline.get(index + 1) else {
        return Successor::None;
    };
    let is_start =
        |event: &Event| activity_boundary(&event.event_type) == Some(ActivityBoundary::Start);
    // A start known only as a lower bound gives no measurable gap.
    if !is_start(next) || xprobe_protocol::start_unknown(next) {
        return Successor::Ambiguous;
    }
    // A zero-duration activity's start is followed by its own end at the
    // same instant. Two zero-duration activities at one instant, or two
    // starts that are not, could be in either order; a zero-duration one
    // still precedes an activity that starts then and runs on.
    let same_instant = timeline[index + 2..]
        .iter()
        .take_while(|after| after.timestamp_ns == next.timestamp_ns)
        .collect::<Vec<_>>();
    let instant = |start: &Event, rest: &[&&Event]| {
        rest.iter().any(|after| {
            !is_start(after)
                && activity_key(after) == activity_key(start)
                && after.sequence > start.sequence
        })
    };
    let next_instant = instant(next, &same_instant);
    let rival = same_instant.iter().enumerate().any(|(offset, after)| {
        is_start(after) && instant(after, &same_instant[offset + 1..]) == next_instant
    });
    if rival {
        return Successor::Ambiguous;
    }
    Successor::Next(next)
}

/// Whether a kernel's name may have been truncated past what the selector's
/// regex needs, so a non-match does not prove the kernel is not selected.
fn name_undecidable(selector: Option<&Selector>, event: &Event) -> bool {
    let Some(Selector::Kernel {
        event_type,
        name: Some(pattern),
        ..
    }) = selector
    else {
        return false;
    };
    event.event_type == *event_type
        && event
            .cuda
            .as_ref()
            .and_then(|cuda| cuda.kernel_name.as_deref())
            .is_some_and(|name| name.len() >= CUDA_RECORD_NAME_MAX_BYTES && !pattern.is_match(name))
}

fn stream_key(event: &Event) -> Option<StreamKey> {
    let cuda = event.cuda.as_ref()?;
    Some((
        event.pid,
        cuda.device_id?,
        cuda.context_id?,
        cuda.stream_id?,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CorrelationKey {
    /// CUPTI correlation IDs are unique within a process. The context is
    /// left out: an API call that creates its thread's context reports none.
    Cuda { pid: u32, correlation_id: u32 },
    Nvtx {
        pid: u32,
        range_kind: NvtxRangeKind,
        range_id: u64,
    },
}

pub(super) fn correlation_key(event: &Event) -> Option<CorrelationKey> {
    if let Some(nvtx) = event.nvtx.as_ref() {
        return Some(CorrelationKey::Nvtx {
            pid: event.pid,
            range_kind: nvtx.range_kind,
            range_id: nvtx.range_id,
        });
    }
    let cuda = event.cuda.as_ref()?;
    Some(CorrelationKey::Cuda {
        pid: event.pid,
        correlation_id: cuda.correlation_id?,
    })
}
