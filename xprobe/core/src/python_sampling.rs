//! CPython stack samples and their aggregation.
//!
//! The collector reads samples from a live interpreter; this module holds
//! their data and turns a finished capture into a `PythonSampleResult`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::time::Duration;

use xprobe_protocol::{
    CpuStackFrame, PythonFrame, PythonHotspot, PythonNativeLeaf, PythonNativeWait,
    PythonSampleCollection, PythonSampleInventory, PythonSampleRecord, PythonSampleResult,
    PythonStackGroup, PythonTidSource, QualityIssue, QualitySeverity, QualityVerdict, ReadLatency,
    ResultQuality, SchemaVersion3, SessionStatus, TargetIdentity, Warning,
};

/// A function in a sampled stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// `co_qualname` (3.11+) or `co_name`.
    pub function: String,
    pub file: String,
    /// `co_firstlineno`: the line where the function starts.
    pub first_line: u32,
}

/// One stack, innermost frame first.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Stack {
    pub frames: Vec<u32>,
    pub truncated: bool,
}

/// One stack read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonSample {
    /// `CLOCK_MONOTONIC` time just before the read.
    pub timestamp_ns: u64,
    pub tid: Option<u32>,
    /// Taken as the GIL holder rather than in an all-thread sweep.
    pub gil: bool,
    /// Index into [`PythonCapture::stacks`].
    pub stack: u32,
    /// The sweep it was taken in, an index into [`PythonCapture::sweeps`];
    /// `None` for a GIL sample.
    pub sweep: Option<u32>,
    /// Where a blocked thread waits in native code (sweep samples only).
    pub native: Option<NativeLeaf>,
}

/// A blocked thread's system call and user-space program counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeLeaf {
    pub syscall: Option<u32>,
    pub pc: u64,
}

/// Parse `/proc/<pid>/task/<tid>/syscall`: `running`, `-1 sp pc` for a
/// thread blocked outside a system call, or `nr args... sp pc`.
#[must_use]
pub fn parse_task_syscall(text: &str) -> Option<NativeLeaf> {
    let fields = text.split_whitespace().collect::<Vec<_>>();
    let first = *fields.first()?;
    if first == "running" || fields.len() < 3 {
        return None;
    }
    let pc = u64::from_str_radix(fields.last()?.trim_start_matches("0x"), 16).ok()?;
    let syscall = if first == "-1" {
        None
    } else {
        Some(first.parse().ok()?)
    };
    Some(NativeLeaf { syscall, pc })
}

/// How many reads of each kind happened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SamplerCounters {
    pub gil_ticks: u64,
    /// GIL ticks on which no thread held the GIL.
    pub gil_idle: u64,
    pub thread_sweeps: u64,
    /// Stacks that changed while they were read.
    pub inconsistent: u64,
    /// Ticks that started after their deadline had passed.
    pub late_ticks: u64,
    /// Swept threads whose native state could not be read or parsed.
    pub native_unreadable: u64,
}

/// How thread states were mapped to Linux TIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TidSource {
    /// `PyThreadState.native_thread_id` (3.11+).
    Native,
    /// A TID found in `struct pthread` at this offset.
    Pthread(u64),
    Unmapped,
}

/// Stack read times in log-linear buckets, 16 per power of two, so memory
/// stays fixed and a percentile is within about 6% of the exact value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadTimes {
    counts: BTreeMap<u32, u64>,
    total: u64,
    max: u64,
}

impl ReadTimes {
    pub fn record(&mut self, ns: u64) {
        *self.counts.entry(Self::bucket(ns)).or_default() += 1;
        self.total += 1;
        self.max = self.max.max(ns);
    }

    fn bucket(ns: u64) -> u32 {
        if ns < 16 {
            return u32::try_from(ns).expect("below 16");
        }
        let exponent = ns.ilog2();
        let step = u32::try_from((ns >> (exponent - 4)) & 15).expect("four bits");
        exponent * 16 + step
    }

    /// The largest value in `bucket`.
    fn upper(bucket: u32) -> u64 {
        if bucket < 16 {
            return u64::from(bucket);
        }
        let (exponent, step) = (bucket / 16, u64::from(bucket % 16));
        ((17 + step) << (exponent - 4)) - 1
    }

    fn percentile(&self, percentile: u64) -> u64 {
        let rank = (percentile * self.total).div_ceil(100).max(1);
        let mut seen = 0;
        for (bucket, count) in &self.counts {
            seen += count;
            if seen >= rank {
                return Self::upper(*bucket).min(self.max);
            }
        }
        self.max
    }
}

/// A finished sampling run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonCapture {
    pub samples: Vec<PythonSample>,
    /// Distinct stacks, which samples index.
    pub stacks: Vec<Stack>,
    /// `CLOCK_MONOTONIC` start of each sweep of every thread.
    pub sweeps: Vec<u64>,
    /// `CLOCK_MONOTONIC` end of the run.
    pub end_ns: u64,
    pub codes: Vec<Code>,
    pub counters: SamplerCounters,
    /// Wall time of the kept stack reads.
    pub read_times: ReadTimes,
    pub elapsed: Duration,
    pub tid_source: TidSource,
    /// Every TID seen in the interpreter's thread list.
    pub threads: BTreeSet<u32>,
}

/// Stack groups and hotspots kept per list.
const LIST_LIMIT: usize = 50;
/// Share of discarded reads above which the result notes them.
const INCONSISTENT_NOTE_SHARE: f64 = 0.05;
/// Share of held GIL ticks without a stack above which the verdict is
/// caution.
const UNATTRIBUTED_CAUTION_SHARE: f64 = 0.5;
/// Held GIL ticks needed before that share can turn the verdict: a mostly
/// idle interpreter holds the GIL too rarely for the share to mean much.
const HELD_TICKS_FOR_CAUTION: u64 = 100;
/// Share of the requested rate below which the result warns.
const RATE_WARNING_SHARE: f64 = 0.9;

/// What the sampler was asked to do and where it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamplingRequest {
    pub session_id: String,
    pub name: Option<String>,
    pub target: TargetIdentity,
    pub python_minor: u8,
    pub python_binary: String,
    pub duration: Duration,
    pub gil_hz: u32,
    /// The sweep rate, or its cap when `sweep_reads_per_second` adapts it.
    pub threads_hz: u32,
    /// Stack reads per second that sweeps of every thread may spend; the
    /// sweep rate drops as the thread count grows.
    pub sweep_reads_per_second: Option<u32>,
    pub stack_depth: u32,
}

fn frame(codes: &[Code], index: u32) -> PythonFrame {
    codes.get(index as usize).map_or_else(
        || PythonFrame {
            function: "<unknown>".to_owned(),
            file: String::new(),
            first_line: 0,
        },
        |code| PythonFrame {
            function: code.function.clone(),
            file: code.file.clone(),
            first_line: code.first_line,
        },
    )
}

#[allow(
    clippy::cast_precision_loss,
    reason = "sample counts stay far below 2^52"
)]
fn ratio(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

/// Time one sample stands for: a GIL tick's or a sweep's share of the run.
#[allow(
    clippy::cast_precision_loss,
    reason = "nanosecond and tick counts stay far below 2^52"
)]
fn sample_ns(elapsed: Duration, ticks: u64) -> f64 {
    if ticks == 0 {
        0.0
    } else {
        elapsed.as_nanos() as f64 / ticks as f64
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "estimates are rounded nonnegative nanoseconds"
)]
fn estimate(samples: u64, sample_ns: f64) -> u64 {
    (samples as f64 * sample_ns).round() as u64
}

/// How a list's proportions and time estimates are computed. A GIL sample
/// stands for one average tick; a sweep sample for its own sweep's interval,
/// since sweeps slow down as threads are added.
#[derive(Clone, Copy)]
struct Scale<'s> {
    total: u64,
    gil_ns: f64,
    sweep_ns: &'s [f64],
}

impl Scale<'_> {
    fn weight(&self, sample: &PythonSample) -> f64 {
        sample
            .sweep
            .and_then(|sweep| self.sweep_ns.get(sweep as usize).copied())
            .unwrap_or(self.gil_ns)
    }
}

/// Each sweep's interval: until the next sweep starts, or the run ends.
#[allow(
    clippy::cast_precision_loss,
    reason = "nanosecond intervals stay far below 2^52"
)]
fn sweep_intervals(capture: &PythonCapture) -> Vec<f64> {
    capture
        .sweeps
        .iter()
        .enumerate()
        .map(|(index, start)| {
            let next = capture
                .sweeps
                .get(index + 1)
                .copied()
                .unwrap_or(capture.end_ns);
            next.saturating_sub(*start) as f64
        })
        .collect()
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "estimates are rounded nonnegative nanoseconds"
)]
fn rounded(ns: f64) -> u64 {
    ns.round() as u64
}

fn groups<'a>(
    samples: impl Iterator<Item = &'a PythonSample>,
    capture: &PythonCapture,
    scale: Scale,
) -> Vec<PythonStackGroup> {
    let mut counts = BTreeMap::<&[u32], (u64, f64)>::new();
    for sample in samples {
        let entry = counts
            .entry(capture.stacks[sample.stack as usize].frames.as_slice())
            .or_default();
        entry.0 += 1;
        entry.1 += scale.weight(sample);
    }
    let mut groups = counts
        .into_iter()
        .map(|(frames, (samples, ns))| PythonStackGroup {
            frames: frames
                .iter()
                .map(|index| frame(&capture.codes, *index))
                .collect(),
            samples,
            proportion: ratio(samples, scale.total),
            estimated_ns: rounded(ns),
        })
        .collect::<Vec<_>>();
    groups.sort_by(|left, right| {
        right
            .samples
            .cmp(&left.samples)
            .then_with(|| left.frames.cmp(&right.frames))
    });
    groups.truncate(LIST_LIMIT);
    groups
}

fn hotspots<'a>(
    samples: impl Iterator<Item = &'a PythonSample>,
    capture: &PythonCapture,
    scale: Scale,
) -> Vec<PythonHotspot> {
    let mut inclusive = BTreeMap::<u32, (u64, f64)>::new();
    let mut exclusive = BTreeMap::<u32, (u64, f64)>::new();
    for sample in samples {
        let frames = &capture.stacks[sample.stack as usize].frames;
        let weight = scale.weight(sample);
        // A recursive function counts once per sample.
        for index in frames.iter().collect::<BTreeSet<_>>() {
            let entry = inclusive.entry(*index).or_default();
            entry.0 += 1;
            entry.1 += weight;
        }
        if let Some(leaf) = frames.first() {
            let entry = exclusive.entry(*leaf).or_default();
            entry.0 += 1;
            entry.1 += weight;
        }
    }
    let mut hotspots = inclusive
        .into_iter()
        .map(|(index, (inclusive_samples, inclusive_ns))| {
            let (exclusive_samples, exclusive_ns) =
                exclusive.get(&index).copied().unwrap_or_default();
            PythonHotspot {
                frame: frame(&capture.codes, index),
                inclusive_samples,
                exclusive_samples,
                inclusive_proportion: ratio(inclusive_samples, scale.total),
                exclusive_proportion: ratio(exclusive_samples, scale.total),
                inclusive_estimated_ns: rounded(inclusive_ns),
                exclusive_estimated_ns: rounded(exclusive_ns),
            }
        })
        .collect::<Vec<_>>();
    hotspots.sort_by(|left, right| {
        right
            .exclusive_samples
            .cmp(&left.exclusive_samples)
            .then(right.inclusive_samples.cmp(&left.inclusive_samples))
            .then_with(|| left.frame.cmp(&right.frame))
    });
    hotspots.truncate(LIST_LIMIT);
    hotspots
}

fn latency(times: &ReadTimes) -> Option<ReadLatency> {
    (times.total != 0).then(|| ReadLatency {
        p50_ns: times.percentile(50),
        p99_ns: times.percentile(99),
        max_ns: times.max,
    })
}

fn warning(code: &str, message: String) -> Warning {
    Warning {
        code: code.to_owned(),
        message,
        details: BTreeMap::new(),
    }
}

/// Quality issues and warnings for discarded reads, missed rates, and
/// unmapped TIDs.
///
/// A read whose stack changed while it was read is discarded, and a
/// short-lived frame changes more often than a long-lived one, so discarded
/// GIL ticks under-count short-lived frames. That is noted as info with the
/// unattributed share of all GIL ticks and of the ticks a thread held the
/// GIL. The verdict turns to caution when more than half of the held ticks,
/// over at least [`HELD_TICKS_FOR_CAUTION`] of them, have no stack.
fn quality(
    request: &SamplingRequest,
    capture: &PythonCapture,
    gil_samples: u64,
    gil_hz_achieved: f64,
    threads_hz_achieved: f64,
) -> (ResultQuality, Vec<Warning>) {
    let counters = capture.counters;
    let mut issues = Vec::new();
    let mut warnings = Vec::new();
    let attempted = capture.samples.len() as u64 + counters.inconsistent;
    let held = counters.gil_ticks.saturating_sub(counters.gil_idle);
    let unattributed = held.saturating_sub(gil_samples);
    let held_share = ratio(unattributed, held);
    let low_coverage = held >= HELD_TICKS_FOR_CAUTION && held_share > UNATTRIBUTED_CAUTION_SHARE;
    if low_coverage || ratio(counters.inconsistent, attempted) > INCONSISTENT_NOTE_SHARE {
        issues.push(QualityIssue {
            code: "PYTHON_READS_INCONSISTENT".to_owned(),
            severity: if low_coverage {
                QualitySeverity::Caution
            } else {
                QualitySeverity::Info
            },
            message: format!(
                "{} of {attempted} stack reads changed while they were read and were discarded; \
                 {unattributed} GIL ticks have no stack ({:.1}% of all GIL ticks, {:.1}% of \
                 those a thread held the GIL), and short-lived frames are under-counted",
                counters.inconsistent,
                ratio(unattributed, counters.gil_ticks) * 100.0,
                held_share * 100.0
            ),
        });
    }
    // An adaptive sweep rate drops below its cap by design.
    let fixed_threads_hz = if request.sweep_reads_per_second.is_some() {
        0
    } else {
        request.threads_hz
    };
    for (what, requested, achieved) in [
        ("GIL", request.gil_hz, gil_hz_achieved),
        ("thread", fixed_threads_hz, threads_hz_achieved),
    ] {
        if requested != 0 && achieved < f64::from(requested) * RATE_WARNING_SHARE {
            warnings.push(warning(
                "PYTHON_RATE_BELOW_REQUEST",
                format!("{what} sampling reached {achieved:.0} Hz of the requested {requested} Hz"),
            ));
        }
    }
    if capture.tid_source == TidSource::Unmapped {
        warnings.push(warning(
            "PYTHON_TIDS_UNMAPPED",
            "thread states could not be mapped to Linux TIDs; samples carry no TID".to_owned(),
        ));
    }
    // Fewer samples or missing TIDs leave the proportions unbiased.
    issues.extend(warnings.iter().map(|warning| QualityIssue {
        code: warning.code.clone(),
        severity: QualitySeverity::Info,
        message: warning.message.clone(),
    }));
    let verdict = if low_coverage {
        QualityVerdict::Caution
    } else {
        QualityVerdict::Good
    };
    (ResultQuality { verdict, issues }, warnings)
}

/// Aggregate a finished capture.
#[must_use]
pub fn analyze(
    request: &SamplingRequest,
    capture: &PythonCapture,
    native: &BTreeMap<u64, CpuStackFrame>,
) -> PythonSampleResult {
    let counters = capture.counters;
    let gil = || capture.samples.iter().filter(|sample| sample.gil);
    let threads = || capture.samples.iter().filter(|sample| !sample.gil);
    let gil_samples = gil().count() as u64;
    let thread_samples = threads().count() as u64;
    let seconds = capture.elapsed.as_secs_f64();
    #[allow(
        clippy::cast_precision_loss,
        reason = "tick counts stay far below 2^52"
    )]
    let per_second = |count: u64| {
        if seconds > 0.0 {
            count as f64 / seconds
        } else {
            0.0
        }
    };
    let gil_hz_achieved = per_second(counters.gil_ticks);
    let threads_hz_achieved = per_second(counters.thread_sweeps);

    let (quality, warnings) = quality(
        request,
        capture,
        gil_samples,
        gil_hz_achieved,
        threads_hz_achieved,
    );
    let truncated_stacks = capture
        .samples
        .iter()
        .filter(|sample| capture.stacks[sample.stack as usize].truncated)
        .count() as u64;
    let sweep_ns = sweep_intervals(capture);
    let gil_scale = Scale {
        total: counters.gil_ticks,
        gil_ns: sample_ns(capture.elapsed, counters.gil_ticks),
        sweep_ns: &sweep_ns,
    };
    let thread_scale = Scale {
        total: thread_samples,
        ..gil_scale
    };
    PythonSampleResult {
        schema_version: SchemaVersion3::current(),
        ok: true,
        session_id: request.session_id.clone(),
        status: SessionStatus::Completed,
        target: request.target.clone(),
        inventory: PythonSampleInventory {
            name: request.name.clone(),
            duration_ms: u64::try_from(request.duration.as_millis()).unwrap_or(u64::MAX),
            gil_stack_groups: groups(gil(), capture, gil_scale),
            gil_hotspots: hotspots(gil(), capture, gil_scale),
            gil_released_proportion: ratio(counters.gil_idle, counters.gil_ticks),
            gil_released_estimated_ns: estimate(counters.gil_idle, gil_scale.gil_ns),
            thread_stack_groups: groups(threads(), capture, thread_scale),
            native_waits: native_waits(threads(), native, thread_scale),
        },
        collection: PythonSampleCollection {
            wall_clock: None,
            python_version: format!("3.{}", request.python_minor),
            python_binary: request.python_binary.clone(),
            tid_source: match capture.tid_source {
                TidSource::Native => PythonTidSource::Native,
                TidSource::Pthread(_) => PythonTidSource::Pthread,
                TidSource::Unmapped => PythonTidSource::Unmapped,
            },
            elapsed_ns: u64::try_from(capture.elapsed.as_nanos()).unwrap_or(u64::MAX),
            gil_hz_requested: request.gil_hz,
            gil_hz_achieved,
            threads_hz_requested: request.threads_hz,
            threads_hz_achieved,
            sweep_reads_per_second: request.sweep_reads_per_second,
            gil_ticks: counters.gil_ticks,
            gil_samples,
            gil_released_ticks: counters.gil_idle,
            thread_sweeps: counters.thread_sweeps,
            thread_samples,
            threads: u32::try_from(capture.threads.len()).unwrap_or(u32::MAX),
            inconsistent_reads: counters.inconsistent,
            native_unreadable: counters.native_unreadable,
            late_ticks: counters.late_ticks,
            stack_depth: request.stack_depth,
            truncated_stacks,
            read_latency: latency(&capture.read_times),
        },
        artifact: None,
        quality,
        warnings,
    }
}

/// The program counters of every native leaf, to symbolize while the
/// target's mappings are still live.
#[must_use]
pub fn native_addresses(capture: &PythonCapture) -> BTreeSet<u64> {
    capture
        .samples
        .iter()
        .filter_map(|sample| sample.native.map(|leaf| leaf.pc))
        .collect()
}

fn native_leaf(leaf: NativeLeaf, native: &BTreeMap<u64, CpuStackFrame>) -> PythonNativeLeaf {
    let frame = native.get(&leaf.pc);
    PythonNativeLeaf {
        syscall: leaf.syscall.map(|number| {
            crate::syscall_aggregate::syscall_name(number)
                .map_or_else(|| format!("syscall {number}"), str::to_owned)
        }),
        module: frame.and_then(|frame| frame.module_path.clone()),
        symbol: frame.and_then(|frame| frame.symbol.clone()),
    }
}

fn native_waits<'a>(
    samples: impl Iterator<Item = &'a PythonSample>,
    native: &BTreeMap<u64, CpuStackFrame>,
    scale: Scale,
) -> Vec<PythonNativeWait> {
    let mut counts = BTreeMap::<PythonNativeLeaf, (u64, f64)>::new();
    for sample in samples {
        if let Some(leaf) = sample.native {
            let entry = counts.entry(native_leaf(leaf, native)).or_default();
            entry.0 += 1;
            entry.1 += scale.weight(sample);
        }
    }
    let mut waits = counts
        .into_iter()
        .map(|(leaf, (samples, ns))| PythonNativeWait {
            leaf,
            samples,
            proportion: ratio(samples, scale.total),
            estimated_ns: rounded(ns),
        })
        .collect::<Vec<_>>();
    waits.sort_by(|left, right| {
        right
            .samples
            .cmp(&left.samples)
            .then_with(|| left.leaf.cmp(&right.leaf))
    });
    waits.truncate(LIST_LIMIT);
    waits
}

/// Write every sample as one JSON line to `writer`, returning how many.
///
/// # Errors
///
/// Returns the writer's I/O error.
pub fn write_records(
    capture: &PythonCapture,
    pid: u32,
    native: &BTreeMap<u64, CpuStackFrame>,
    writer: &mut impl Write,
) -> io::Result<u64> {
    for sample in &capture.samples {
        let stack = &capture.stacks[sample.stack as usize];
        let record = PythonSampleRecord {
            timestamp_ns: sample.timestamp_ns,
            pid,
            tid: sample.tid,
            gil: sample.gil,
            truncated: stack.truncated,
            frames: stack
                .frames
                .iter()
                .map(|index| frame(&capture.codes, *index))
                .collect(),
            native: sample.native.map(|leaf| native_leaf(leaf, native)),
        };
        serde_json::to_writer(&mut *writer, &record).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
    }
    Ok(capture.samples.len() as u64)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use xprobe_protocol::{QualitySeverity, QualityVerdict, TargetIdentity};

    use super::{
        Code, NativeLeaf, PythonCapture, PythonSample, ReadTimes, SamplerCounters, SamplingRequest,
        Stack, TidSource, analyze, parse_task_syscall, write_records,
    };

    /// A GIL sample, or a sample of the first sweep.
    fn sample(gil: bool, stack: u32) -> PythonSample {
        PythonSample {
            timestamp_ns: 1,
            tid: Some(7),
            gil,
            stack,
            sweep: (!gil).then_some(0),
            native: None,
        }
    }

    fn stack(frames: &[u32]) -> Stack {
        Stack {
            frames: frames.to_vec(),
            truncated: false,
        }
    }

    #[test]
    fn read_time_percentiles_stay_within_a_bucket() {
        let mut times = ReadTimes::default();
        for ns in 1..=10_000 {
            times.record(ns);
        }
        // Exact p50 is 5000 and p99 9900; buckets are within 1/16.
        let p50 = times.percentile(50);
        let p99 = times.percentile(99);
        assert!((5000..=5000 + 5000 / 16).contains(&p50), "{p50}");
        assert!((9900..=10_000).contains(&p99), "{p99}");
        assert_eq!(times.max, 10_000);
    }

    #[test]
    fn parses_task_syscall_states() {
        assert_eq!(parse_task_syscall("running\n"), None);
        assert_eq!(
            parse_task_syscall("-1 0x7ffc1234 0x7f00aa\n"),
            Some(NativeLeaf {
                syscall: None,
                pc: 0x7f_00aa
            })
        );
        assert_eq!(
            parse_task_syscall("202 0x1 0x80 0x0 0x0 0x0 0x0 0x7ffc1234 0x7f00bb\n"),
            Some(NativeLeaf {
                syscall: Some(202),
                pc: 0x7f_00bb
            })
        );
    }

    /// Four GIL samples and one sweep sample over a 2 ms run.
    fn two_ms_capture() -> PythonCapture {
        let code = |function: &str| Code {
            function: function.to_owned(),
            file: "app.py".to_owned(),
            first_line: 1,
        };
        PythonCapture {
            // Three GIL samples in `step` under `main`, one in `load`; the
            // fifth GIL tick found the GIL released.
            samples: vec![
                sample(true, 0),
                sample(true, 0),
                sample(true, 0),
                sample(true, 1),
                sample(false, 1),
            ],
            stacks: vec![stack(&[0, 2]), stack(&[1, 2])],
            // One sweep over the whole 2 ms run.
            sweeps: vec![0],
            end_ns: 2_000_000,
            codes: vec![code("step"), code("load"), code("main")],
            counters: SamplerCounters {
                gil_ticks: 5,
                gil_idle: 1,
                thread_sweeps: 1,
                ..SamplerCounters::default()
            },
            read_times: [10, 20, 30, 40, 1000].into_iter().fold(
                ReadTimes::default(),
                |mut times, ns| {
                    times.record(ns);
                    times
                },
            ),
            elapsed: Duration::from_millis(2),
            tid_source: TidSource::Native,
            threads: BTreeSet::from([7]),
        }
    }

    fn two_ms_request() -> SamplingRequest {
        SamplingRequest {
            session_id: "xp".to_owned(),
            name: None,
            target: TargetIdentity {
                pid: 1,
                process_start_time: 2,
            },
            python_minor: 12,
            python_binary: "/usr/bin/python3.12".to_owned(),
            duration: Duration::from_millis(2),
            gil_hz: 2500,
            threads_hz: 500,
            sweep_reads_per_second: None,
            stack_depth: 128,
        }
    }

    #[test]
    fn aggregates_gil_and_thread_samples_separately() {
        let capture = two_ms_capture();
        let request = two_ms_request();
        let result = analyze(&request, &capture, &std::collections::BTreeMap::new());
        let inventory = &result.inventory;
        assert_eq!(inventory.gil_stack_groups[0].samples, 3);
        assert!((inventory.gil_stack_groups[0].proportion - 0.6).abs() < 1e-9);
        assert!((inventory.gil_released_proportion - 0.2).abs() < 1e-9);
        // Five GIL ticks over 2 ms: 0.4 ms each.
        assert_eq!(inventory.gil_stack_groups[0].estimated_ns, 1_200_000);
        assert_eq!(inventory.gil_released_estimated_ns, 400_000);
        // One sweep over 2 ms: each thread sample stands for 2 ms.
        assert_eq!(inventory.thread_stack_groups[0].estimated_ns, 2_000_000);
        let step = &inventory.gil_hotspots[0];
        assert_eq!(step.frame.function, "step");
        assert_eq!((step.exclusive_samples, step.inclusive_samples), (3, 3));
        let main = inventory
            .gil_hotspots
            .iter()
            .find(|hotspot| hotspot.frame.function == "main")
            .unwrap();
        assert_eq!((main.exclusive_samples, main.inclusive_samples), (0, 4));
        assert_eq!(main.inclusive_estimated_ns, 1_600_000);
        assert_eq!(inventory.thread_stack_groups[0].frames[0].function, "load");
        let collection = &result.collection;
        assert_eq!((collection.gil_samples, collection.thread_samples), (4, 1));
        assert!((collection.gil_hz_achieved - 2500.0).abs() < 1e-6);
        let latency = collection.read_latency.unwrap();
        assert_eq!(
            (latency.p50_ns, latency.p99_ns, latency.max_ns),
            (30, 1000, 1000)
        );
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        assert_eq!(result.quality.verdict, QualityVerdict::Good);
        assert_eq!(result.quality.issues, Vec::new());

        let mut text = Vec::new();
        let written =
            write_records(&capture, 1, &std::collections::BTreeMap::new(), &mut text).unwrap();
        assert_eq!(written, 5);
        let lines = String::from_utf8(text).unwrap();
        let first: xprobe_protocol::PythonSampleRecord =
            serde_json::from_str(lines.lines().next().unwrap()).unwrap();
        assert_eq!(lines.lines().count(), 5);
        assert_eq!(first.frames[0].function, "step");
        assert_eq!(first.frames[1].function, "main");
    }

    #[test]
    fn notes_discarded_reads_and_cautions_when_most_held_gil_ticks_lack_a_stack() {
        let request = two_ms_request();
        let native = std::collections::BTreeMap::new();
        let mut capture = two_ms_capture();
        let mut verdict = |gil_ticks, gil_idle, inconsistent| {
            capture.counters.gil_ticks = gil_ticks;
            capture.counters.gil_idle = gil_idle;
            capture.counters.inconsistent = inconsistent;
            let result = analyze(&request, &capture, &native);
            assert!(result.warnings.is_empty(), "{:?}", result.warnings);
            let issue = result.quality.issues[0].clone();
            assert_eq!(issue.code, "PYTHON_READS_INCONSISTENT");
            (result.quality.verdict, issue.severity, issue.message)
        };

        // Four GIL samples, one released tick, two discarded: 2 of 6 held
        // ticks lack a stack.
        let (result, severity, message) = verdict(7, 1, 2);
        assert_eq!(
            (result, severity),
            (QualityVerdict::Good, QualitySeverity::Info)
        );
        assert!(
            message.contains("2 GIL ticks have no stack (28.6% of all GIL ticks, 33.3% of"),
            "{message}"
        );

        // The GIL is released on 80% of ticks, and 196 of the 200 held ticks
        // lack a stack: under a fifth of all ticks, but most held ones.
        let (result, severity, _) = verdict(1000, 800, 196);
        assert_eq!(
            (result, severity),
            (QualityVerdict::Caution, QualitySeverity::Caution)
        );

        // An interpreter that held the GIL on only 50 ticks stays good.
        let (result, severity, _) = verdict(1000, 950, 46);
        assert_eq!(
            (result, severity),
            (QualityVerdict::Good, QualitySeverity::Info)
        );
    }

    #[test]
    fn notes_rate_warnings_as_info() {
        let mut request = two_ms_request();
        request.gil_hz = 5000;
        let result = analyze(
            &request,
            &two_ms_capture(),
            &std::collections::BTreeMap::new(),
        );
        assert_eq!(result.warnings[0].code, "PYTHON_RATE_BELOW_REQUEST");
        assert_eq!(result.quality.verdict, QualityVerdict::Good);
        assert_eq!(
            (
                result.quality.issues[0].code.as_str(),
                result.quality.issues[0].severity
            ),
            ("PYTHON_RATE_BELOW_REQUEST", QualitySeverity::Info)
        );
    }

    #[test]
    fn weights_each_sweep_sample_by_its_own_sweep() {
        // Sweeps that slow down as threads are added: a sample of the second,
        // 9 ms sweep stands for 9 ms, not the 5 ms average.
        let mut slowing = two_ms_capture();
        slowing.samples = vec![
            sample(false, 0),
            PythonSample {
                sweep: Some(1),
                ..sample(false, 1)
            },
        ];
        slowing.sweeps = vec![0, 1_000_000];
        slowing.end_ns = 10_000_000;
        slowing.elapsed = Duration::from_millis(10);
        slowing.counters.thread_sweeps = 2;
        let groups = analyze(
            &two_ms_request(),
            &slowing,
            &std::collections::BTreeMap::new(),
        )
        .inventory
        .thread_stack_groups;
        let by_leaf = groups
            .iter()
            .map(|group| (group.frames[0].function.as_str(), group.estimated_ns))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(by_leaf["step"], 1_000_000);
        assert_eq!(by_leaf["load"], 9_000_000);
    }
}
