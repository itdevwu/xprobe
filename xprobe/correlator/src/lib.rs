//! Cross-domain event correlation and latency statistics.

use std::{collections::BTreeMap, error::Error, fmt, time::Duration};

use xprobe_protocol::{
    ActivityBoundary, CaptureCompleteness, CaptureCoverage, ClockDomain, ClockQuality,
    CollectionSummary, CorrelationConfidence, CorrelationSummary, CoverageSource, ErrorCode, Event,
    EventSource, LatencyStatistics, MatchPolicy, MatchedEventPair, Measurement, MeasurementResult,
    QualityVerdict, ResultQuality, SampleSummary, SchemaVersion3, SessionStatus, Warning,
};

use self::{
    policies::{
        CorrelationKey, correlate_exact, correlate_first_after, correlate_nearest,
        correlate_stack_nested, correlate_stream_order, correlation_key,
    },
    selector::{Selector, drop_nested_driver_launches},
};

mod policies;
mod quality;
mod selector;
pub mod spans;

pub use quality::{apply_coverage, assess as assess_quality, finalize};

#[derive(Debug, Clone)]
pub struct MeasureOptions {
    pub session_id: String,
    pub name: Option<String>,
    pub start_selector: String,
    pub end_selector: String,
    pub match_policy: MatchPolicy,
    pub samples: Option<usize>,
    pub duration: Option<Duration>,
    pub max_events: usize,
    pub dropped_events: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasureError {
    InvalidSelector(String),
    InvalidPolicy(String),
    InvalidLimit(String),
    EventLimitExceeded {
        actual: usize,
        maximum: usize,
    },
    EventsDropped {
        count: u64,
    },
    ClockDomainsDiffer {
        start: ClockDomain,
        end: ClockDomain,
    },
    NoMatchedSamples,
    /// Every exact pair ended before it started.
    ClockInverted {
        pairs: u64,
        max_ns: u64,
    },
}

impl MeasureError {
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidSelector(_) => ErrorCode::InvalidEventSelector,
            Self::InvalidPolicy(_) => ErrorCode::InvalidCorrelationPolicy,
            Self::InvalidLimit(_) => ErrorCode::SessionLimitExceeded,
            Self::EventLimitExceeded { .. } => ErrorCode::EventRateTooHigh,
            Self::EventsDropped { .. } => ErrorCode::EventsDropped,
            Self::ClockDomainsDiffer { .. } | Self::ClockInverted { .. } => {
                ErrorCode::ClockAlignmentFailed
            }
            Self::NoMatchedSamples => ErrorCode::NoMatchedSamples,
        }
    }

    #[must_use]
    pub const fn recoverable(&self) -> bool {
        true
    }
}

impl fmt::Display for MeasureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSelector(reason) => write!(formatter, "invalid event selector: {reason}"),
            Self::InvalidPolicy(reason) => {
                write!(formatter, "invalid correlation policy: {reason}")
            }
            Self::InvalidLimit(reason) => write!(formatter, "invalid measurement limit: {reason}"),
            Self::EventLimitExceeded { actual, maximum } => write!(
                formatter,
                "capture contains {actual} events, exceeding the maximum of {maximum}"
            ),
            Self::EventsDropped { count } => write!(
                formatter,
                "capture dropped {count} events before correlation"
            ),
            Self::ClockDomainsDiffer { start, end } => write!(
                formatter,
                "cannot subtract unaligned {start:?} and {end:?} timestamps"
            ),
            Self::NoMatchedSamples => formatter.write_str("no event pairs matched the selectors"),
            Self::ClockInverted { pairs, max_ns } => write!(
                formatter,
                "{pairs} pairs share a correlation key but each ends before it starts, by up to {max_ns} ns: the GPU timestamps drifted from the host clock"
            ),
        }
    }
}

impl Error for MeasureError {}

#[derive(Debug)]
struct Pair<'a> {
    start: &'a Event,
    end: &'a Event,
    latency_ns: u64,
}

#[derive(Debug)]
struct Outcome<'a> {
    pairs: Vec<Pair<'a>>,
    unmatched_start: u64,
    unmatched_end: u64,
    ambiguous: u64,
    /// Matched pairs beyond the samples limit; counted in the score only.
    beyond_limit: u64,
    /// CUDA API entries paired with GPU activity that starts before them,
    /// counted in `unmatched_start` and `unmatched_end` too.
    inverted: Inversions,
}

/// Exact pairs whose end precedes their start: the GPU timestamps drifted
/// from the host clock they were normalized to.
#[derive(Debug, Clone, Copy, Default)]
struct Inversions {
    pairs: u64,
    max_ns: u64,
}

/// The capture and the endpoints selected from it.
struct Selected<'s, 'a> {
    events: &'a [Event],
    starts: &'s [&'a Event],
    ends: &'s [&'a Event],
    /// The end selector, when names in the ends came from one.
    end_selector: Option<&'s Selector>,
}

#[derive(Debug, Clone, Copy)]
struct LifecycleKinds {
    syscall: bool,
    nvtx: bool,
    python_gc: bool,
}

/// Correlate a bounded event capture and calculate latency statistics.
///
/// # Errors
///
/// Returns [`MeasureError`] for invalid selectors or limits, unsupported match
/// policies, unaligned clock domains, excessive input, or no matched pairs.
pub fn measure(
    events: &[Event],
    options: &MeasureOptions,
) -> Result<MeasurementResult, MeasureError> {
    validate_options(options)?;
    if events.len() > options.max_events {
        return Err(MeasureError::EventLimitExceeded {
            actual: events.len(),
            maximum: options.max_events,
        });
    }
    if options.dropped_events != 0 {
        return Err(MeasureError::EventsDropped {
            count: options.dropped_events,
        });
    }
    let start_selector = Selector::parse(&options.start_selector)?;
    let end_selector = Selector::parse(&options.end_selector)?;
    validate_policy(&start_selector, &end_selector, options.match_policy)?;
    let (starts, ends, clock_domain) =
        select_endpoints(events, &start_selector, &end_selector, options.duration)?;

    let lifecycles = LifecycleKinds {
        syscall: start_selector.is_syscall_lifecycle(&end_selector),
        nvtx: start_selector.is_nvtx_lifecycle(&end_selector),
        python_gc: start_selector.is_python_gc_lifecycle(&end_selector),
    };
    let outcome = correlate_selected(
        &Selected {
            events,
            starts: &starts,
            ends: &ends,
            end_selector: Some(&end_selector),
        },
        options.match_policy,
        options.samples,
        lifecycles,
    );
    if outcome.pairs.is_empty() {
        return Err(no_pairs(outcome.inverted));
    }

    let matched = outcome.pairs.len() as u64;
    let latencies = outcome
        .pairs
        .iter()
        .map(|pair| pair.latency_ns)
        .collect::<Vec<_>>();
    let denominator = matched
        + outcome.beyond_limit
        + outcome.unmatched_start
        + outcome.unmatched_end
        + outcome.ambiguous;
    let (method, confidence) = correlation_metadata(options.match_policy, lifecycles);
    let mut warnings = measurement_warnings(options, &starts, &ends);
    warnings.extend(inverted_pairs_warning(outcome.inverted));

    let (host_events, cuda_events) = collection_event_counts(events);
    let estimated_error_ns = maximum_timestamp_error(&outcome.pairs);
    let pairs = matched_pairs(outcome.pairs);
    let mut result = MeasurementResult {
        schema_version: SchemaVersion3::current(),
        ok: true,
        session_id: options.session_id.clone(),
        status: SessionStatus::Completed,
        measurement: Measurement {
            name: options.name.clone(),
            samples: SampleSummary {
                matched,
                unmatched_start: outcome.unmatched_start,
                unmatched_end: outcome.unmatched_end,
                ambiguous: outcome.ambiguous,
                dropped: options.dropped_events,
            },
            latency_ns: statistics(&latencies),
        },
        quality: ResultQuality {
            verdict: QualityVerdict::Good,
            issues: Vec::new(),
        },
        correlation: CorrelationSummary {
            method: method.to_owned(),
            confidence,
            score: ratio(matched + outcome.beyond_limit, denominator),
        },
        clock: ClockQuality {
            alignment: clock_alignment(&clock_domain).to_owned(),
            estimated_error_ns,
        },
        collection: CollectionSummary {
            cuda_devices: Vec::new(),
            wall_clock: None,
            completeness: CaptureCompleteness::Complete,
            // The caller knows how the events were collected and replaces this.
            coverage: CaptureCoverage {
                source: CoverageSource::Unverified,
                all_gpu_activity: false,
            },
            host_events,
            cuda_events,
            dropped_events: options.dropped_events,
            cupti: None,
        },
        evidence: quality::full_evidence(pairs),
        warnings,
    };
    result.quality = assess_quality(&result);
    Ok(result)
}

/// The start and end events each selector picks, in time order and within
/// the duration window, with the clock domain they share.
fn select_endpoints<'a>(
    events: &'a [Event],
    start_selector: &Selector,
    end_selector: &Selector,
    duration: Option<Duration>,
) -> Result<(Vec<&'a Event>, Vec<&'a Event>, ClockDomain), MeasureError> {
    let select = |selector: &Selector| {
        // A start known only as running at STOP marks its stream busy; it
        // is never a measured endpoint.
        let mut selected = events
            .iter()
            .filter(|event| selector.matches(event) && !xprobe_protocol::start_unknown(event))
            .collect::<Vec<_>>();
        if matches!(selector, Selector::LaunchApi { .. }) {
            drop_nested_driver_launches(&mut selected);
        }
        selected.sort_by_key(|event| event.timestamp_ns);
        selected
    };
    let mut starts = select(start_selector);
    let mut ends = select(end_selector);
    let clock_domain = common_clock_domain(&starts, &ends)?;
    apply_duration_window(&mut starts, &mut ends, duration)?;
    Ok((starts, ends, clock_domain))
}

fn matched_pairs(pairs: Vec<Pair<'_>>) -> Vec<MatchedEventPair> {
    pairs
        .into_iter()
        .map(|pair| MatchedEventPair {
            start: pair.start.clone(),
            end: pair.end.clone(),
            latency_ns: pair.latency_ns,
        })
        .collect()
}

const fn clock_alignment(domain: &ClockDomain) -> &'static str {
    match domain {
        ClockDomain::HostMonotonic => "host_monotonic",
        ClockDomain::Cupti => "cupti_same_domain",
        ClockDomain::CuptiNormalizedToHostMonotonic => "cupti_normalized_to_host_monotonic",
    }
}

fn collection_event_counts(events: &[Event]) -> (u64, u64) {
    let host = events
        .iter()
        .filter(|event| event.source == EventSource::Ebpf)
        .count() as u64;
    (host, events.len() as u64 - host)
}

/// Correlate the whole window, then keep the earliest `limit` pairs so the
/// unmatched counts and the score describe the same window for every policy.
fn correlate_selected<'a>(
    selected: &Selected<'_, 'a>,
    policy: MatchPolicy,
    limit: Option<usize>,
    lifecycles: LifecycleKinds,
) -> Outcome<'a> {
    let (starts, ends) = (selected.starts, selected.ends);
    let mut outcome = match policy {
        MatchPolicy::Exact if lifecycles.syscall || lifecycles.python_gc => {
            correlate_thread_lifecycle(starts, ends)
        }
        MatchPolicy::Exact if lifecycles.nvtx => correlate_nvtx_lifecycle(starts, ends),
        MatchPolicy::Exact => correlate_exact(starts, ends),
        MatchPolicy::FirstAfter => correlate_first_after(starts, ends),
        MatchPolicy::Nearest => correlate_nearest(starts, ends),
        MatchPolicy::StackNested => correlate_stack_nested(starts, ends),
        MatchPolicy::StreamOrder => correlate_stream_order(selected),
    };
    outcome.pairs.sort_by_key(|pair| pair.start.timestamp_ns);
    if let Some(limit) = limit.filter(|limit| outcome.pairs.len() > *limit) {
        outcome.beyond_limit = (outcome.pairs.len() - limit) as u64;
        outcome.pairs.truncate(limit);
    }
    outcome
}

fn validate_policy(
    start: &Selector,
    end: &Selector,
    policy: MatchPolicy,
) -> Result<(), MeasureError> {
    let message = match policy {
        MatchPolicy::Exact if !start.supports_exact(end) => {
            Some("exact matching requires endpoints with a deterministic correlation key")
        }
        MatchPolicy::StackNested if !start.supports_stack_nested(end) => {
            Some("stack-nested requires entry and return selectors for the same host function")
        }
        MatchPolicy::StreamOrder
            if matches!(start, Selector::Graph { .. }) || matches!(end, Selector::Graph { .. }) =>
        {
            Some(
                "stream-order pairs kernels, copies, and memsets on a stream; a whole CUDA Graph replay hides the kernels inside it, so use exact for graph durations",
            )
        }
        MatchPolicy::StreamOrder
            if start.activity_boundary() != Some(ActivityBoundary::End)
                || end.activity_boundary() != Some(ActivityBoundary::Start) =>
        {
            Some(
                "stream-order pairs a GPU activity end with the next activity start on its stream; use exact for an activity's own duration",
            )
        }
        _ => None,
    };
    if let Some(message) = message {
        return Err(MeasureError::InvalidPolicy(message.to_owned()));
    }
    Ok(())
}

const fn correlation_metadata(
    policy: MatchPolicy,
    lifecycles: LifecycleKinds,
) -> (&'static str, CorrelationConfidence) {
    match policy {
        MatchPolicy::Exact if lifecycles.syscall => {
            ("exact_syscall_tid_lifecycle", CorrelationConfidence::Exact)
        }
        MatchPolicy::Exact if lifecycles.nvtx => {
            ("exact_nvtx_range_id", CorrelationConfidence::Exact)
        }
        MatchPolicy::Exact if lifecycles.python_gc => (
            "exact_python_gc_tid_lifecycle",
            CorrelationConfidence::Exact,
        ),
        MatchPolicy::Exact => ("exact_cupti_correlation_id", CorrelationConfidence::Exact),
        MatchPolicy::FirstAfter => ("first_after", CorrelationConfidence::Heuristic),
        MatchPolicy::Nearest => ("nearest", CorrelationConfidence::Heuristic),
        MatchPolicy::StackNested => ("stack_nested_tid_lifo", CorrelationConfidence::High),
        MatchPolicy::StreamOrder => (quality::STREAM_ORDER_METHOD, CorrelationConfidence::High),
    }
}

fn correlate_thread_lifecycle<'a>(starts: &[&'a Event], ends: &[&'a Event]) -> Outcome<'a> {
    let mut timeline = starts
        .iter()
        .map(|event| (event.timestamp_ns, 0_u8, *event))
        .chain(ends.iter().map(|event| (event.timestamp_ns, 1_u8, *event)))
        .collect::<Vec<_>>();
    timeline.sort_by_key(|(timestamp, boundary, event)| (*timestamp, *boundary, event.sequence));

    let mut pending = BTreeMap::<(u32, u32, Option<u64>), &Event>::new();
    let mut pairs = Vec::new();
    let mut unmatched_end = 0_u64;
    let mut ambiguous = 0_u64;
    for (_, boundary, event) in timeline {
        let key = (event.pid, event.tid, event.process_start_time);
        if boundary == 0 {
            if pending.insert(key, event).is_some() {
                ambiguous += 1;
            }
        } else if let Some(start) = pending.remove(&key) {
            if let Some(latency_ns) = event.timestamp_ns.checked_sub(start.timestamp_ns) {
                pairs.push(Pair {
                    start,
                    end: event,
                    latency_ns,
                });
            } else {
                ambiguous += 1;
            }
        } else {
            unmatched_end += 1;
        }
    }
    pairs.sort_by_key(|pair| pair.start.timestamp_ns);
    Outcome {
        pairs,
        unmatched_start: pending.len() as u64,
        unmatched_end,
        ambiguous,
        beyond_limit: 0,
        inverted: Inversions::default(),
    }
}

fn correlate_nvtx_lifecycle<'a>(starts: &[&'a Event], ends: &[&'a Event]) -> Outcome<'a> {
    let mut timeline = starts
        .iter()
        .map(|event| (event.timestamp_ns, 0_u8, *event))
        .chain(ends.iter().map(|event| (event.timestamp_ns, 1_u8, *event)))
        .collect::<Vec<_>>();
    timeline.sort_by_key(|(timestamp, boundary, event)| (*timestamp, *boundary, event.sequence));

    let mut pending = BTreeMap::<CorrelationKey, &Event>::new();
    let mut pairs = Vec::new();
    let mut unmatched_start = 0_u64;
    let mut unmatched_end = 0_u64;
    let mut ambiguous = 0_u64;
    for (_, boundary, event) in timeline {
        let Some(key) = correlation_key(event) else {
            if boundary == 0 {
                unmatched_start += 1;
            } else {
                unmatched_end += 1;
            }
            continue;
        };
        if boundary == 0 {
            if pending.insert(key, event).is_some() {
                ambiguous += 1;
            }
        } else if let Some(start) = pending.remove(&key) {
            if let Some(latency_ns) = event.timestamp_ns.checked_sub(start.timestamp_ns) {
                pairs.push(Pair {
                    start,
                    end: event,
                    latency_ns,
                });
            } else {
                ambiguous += 1;
            }
        } else {
            unmatched_end += 1;
        }
    }
    unmatched_start += pending.len() as u64;
    pairs.sort_by_key(|pair| pair.start.timestamp_ns);
    Outcome {
        pairs,
        unmatched_start,
        unmatched_end,
        ambiguous,
        beyond_limit: 0,
        inverted: Inversions::default(),
    }
}

/// Completed captures are already bounded, so samples and duration are
/// optional here; live collection requires one of them before capturing.
fn validate_options(options: &MeasureOptions) -> Result<(), MeasureError> {
    if options.samples == Some(0) {
        return Err(MeasureError::InvalidLimit(
            "samples must be greater than zero".to_owned(),
        ));
    }
    if options.duration.is_some_and(|duration| duration.is_zero()) {
        return Err(MeasureError::InvalidLimit(
            "duration must be greater than zero".to_owned(),
        ));
    }
    if options.max_events == 0 {
        return Err(MeasureError::InvalidLimit(
            "max-events must be greater than zero".to_owned(),
        ));
    }
    if options.session_id.is_empty() {
        return Err(MeasureError::InvalidLimit(
            "session ID must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Why no pair is left: every exact pair inverted, or none matched.
const fn no_pairs(inverted: Inversions) -> MeasureError {
    if inverted.pairs == 0 {
        MeasureError::NoMatchedSamples
    } else {
        MeasureError::ClockInverted {
            pairs: inverted.pairs,
            max_ns: inverted.max_ns,
        }
    }
}

fn inverted_pairs_warning(inverted: Inversions) -> Option<Warning> {
    if inverted.pairs == 0 {
        return None;
    }
    let mut inverted_warning = warning(
        "CLOCK_INVERTED_PAIRS",
        &format!(
            "{} pairs share a correlation key but end up to {} ns before they start; the GPU timestamps drifted from the host clock, so these pairs count as unmatched and cross-clock latencies carry that error",
            inverted.pairs, inverted.max_ns
        ),
    );
    for (name, value) in [
        ("inverted_pairs", inverted.pairs),
        ("max_inversion_ns", inverted.max_ns),
    ] {
        inverted_warning
            .details
            .insert(name.to_owned(), serde_json::Value::from(value));
    }
    Some(inverted_warning)
}

fn measurement_warnings(
    options: &MeasureOptions,
    starts: &[&Event],
    ends: &[&Event],
) -> Vec<Warning> {
    let mut warnings = Vec::new();
    if matches!(
        options.match_policy,
        MatchPolicy::FirstAfter | MatchPolicy::Nearest
    ) {
        warnings.push(warning(
            "HEURISTIC_CORRELATION",
            "temporal matching does not prove request-level causality",
        ));
    }
    if starts.iter().chain(ends).any(|event| {
        event.clock_domain == ClockDomain::CuptiNormalizedToHostMonotonic
            && event.timestamp_error_ns.is_none()
    }) {
        warnings.push(warning(
            "CLOCK_ERROR_UNAVAILABLE",
            "CUPTI does not report an error bound for GPU-to-host timestamp interpolation",
        ));
    }
    warnings
}

fn apply_duration_window<'a>(
    starts: &mut Vec<&'a Event>,
    ends: &mut Vec<&'a Event>,
    duration: Option<Duration>,
) -> Result<(), MeasureError> {
    let Some(duration) = duration else {
        return Ok(());
    };
    let Some(first_timestamp) = starts
        .first()
        .into_iter()
        .chain(ends.first())
        .map(|event| event.timestamp_ns)
        .min()
    else {
        return Ok(());
    };
    let duration_ns = u64::try_from(duration.as_nanos())
        .map_err(|_| MeasureError::InvalidLimit("duration exceeds nanosecond range".to_owned()))?;
    let end_timestamp = first_timestamp.checked_add(duration_ns).ok_or_else(|| {
        MeasureError::InvalidLimit("duration window overflows timestamp range".to_owned())
    })?;
    starts.retain(|event| event.timestamp_ns <= end_timestamp);
    ends.retain(|event| event.timestamp_ns <= end_timestamp);
    Ok(())
}

fn common_clock_domain(starts: &[&Event], ends: &[&Event]) -> Result<ClockDomain, MeasureError> {
    let mut events = starts.iter().chain(ends);
    let Some(first) = events.next() else {
        return Err(MeasureError::NoMatchedSamples);
    };
    let first_group = clock_group(&first.clock_domain);
    let mut has_normalized_cupti =
        first.clock_domain == ClockDomain::CuptiNormalizedToHostMonotonic;
    for event in events {
        if clock_group(&event.clock_domain) != first_group {
            return Err(MeasureError::ClockDomainsDiffer {
                start: first.clock_domain.clone(),
                end: event.clock_domain.clone(),
            });
        }
        has_normalized_cupti |= event.clock_domain == ClockDomain::CuptiNormalizedToHostMonotonic;
    }
    if first_group == 1 {
        Ok(ClockDomain::Cupti)
    } else if has_normalized_cupti {
        Ok(ClockDomain::CuptiNormalizedToHostMonotonic)
    } else {
        Ok(ClockDomain::HostMonotonic)
    }
}

const fn clock_group(domain: &ClockDomain) -> u8 {
    match domain {
        ClockDomain::HostMonotonic | ClockDomain::CuptiNormalizedToHostMonotonic => 0,
        ClockDomain::Cupti => 1,
    }
}

fn statistics(values: &[u64]) -> LatencyStatistics {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let sum = sorted.iter().map(|value| u128::from(*value)).sum::<u128>();
    LatencyStatistics {
        min: sorted[0],
        mean: mean(sum, sorted.len()),
        p50: percentile(&sorted, 50),
        p90: percentile(&sorted, 90),
        p95: percentile(&sorted, 95),
        p99: percentile(&sorted, 99),
        max: *sorted.last().expect("latency list is nonempty"),
    }
}

#[allow(clippy::cast_precision_loss)]
fn ratio(numerator: u64, denominator: u64) -> f64 {
    numerator as f64 / denominator as f64
}

#[allow(clippy::cast_precision_loss)]
fn mean(sum: u128, count: usize) -> f64 {
    sum as f64 / count as f64
}

fn percentile(sorted: &[u64], percentile: usize) -> u64 {
    sorted[quality::rank_index(sorted.len(), percentile)]
}

fn maximum_timestamp_error(pairs: &[Pair<'_>]) -> Option<u64> {
    pairs
        .iter()
        .flat_map(|pair| [pair.start, pair.end])
        .map(|event| {
            if event.clock_domain == ClockDomain::CuptiNormalizedToHostMonotonic {
                event.timestamp_error_ns
            } else {
                Some(event.timestamp_error_ns.unwrap_or(0))
            }
        })
        .try_fold(0_u64, |maximum, error| {
            error.map(|error| maximum.max(error))
        })
}

fn warning(code: &str, message: &str) -> Warning {
    Warning {
        code: code.to_owned(),
        message: message.to_owned(),
        details: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests;
