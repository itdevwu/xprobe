use std::{
    collections::HashMap,
    error::Error,
    fmt, io, thread,
    time::{Duration, Instant},
};

use perf_event_open::{
    config::{
        CallChain as CallChainConfig, Clock, Cpu, Opts, Priv as ExcludedPriv, Proc, SampleOn,
    },
    count::Counter,
    event::sw::Software,
    sample::{
        Sampler,
        record::{Record, sample::CallChain},
    },
};
/// Bytes of samples each thread's perf ring holds: eight 4 KiB pages. On a
/// 64 KiB page kernel one page already holds more, and eight would lock
/// nine times the memory per thread against the perf mlock limit.
const RING_BYTES: u64 = 32 * 1024;
/// The power of two of data pages that holds [`RING_BYTES`], at least one.
fn ring_page_exponent() -> Result<u8, CpuSamplingError> {
    let page = nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
        .ok()
        .flatten()
        .and_then(|page| u64::try_from(page).ok())
        .filter(|page| page.is_power_of_two())
        .ok_or(CpuSamplingError::InvalidRequest(
            "the system page size is unknown",
        ))?;
    let pages = (RING_BYTES / page).max(1);
    Ok(u8::try_from(pages.trailing_zeros()).expect("a page count's exponent fits u8"))
}

const DRAIN_INTERVAL: Duration = Duration::from_millis(10);
const ESRCH: i32 = 3;

#[derive(Debug, Clone)]
pub struct CpuSamplingRequest {
    pub thread_ids: Vec<u32>,
    pub frequency_hz: u64,
    pub duration: Duration,
    pub timeout: Duration,
    pub max_threads: usize,
    pub stack_depth: u16,
}

/// One sample: its thread, `CLOCK_MONOTONIC` time, perf period (on-CPU
/// nanoseconds it stands for), and index into the distinct stacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawCpuSample {
    pub thread_id: u32,
    pub timestamp_ns: u64,
    pub period_ns: u64,
    pub stack: u32,
}

/// Every sample is kept: memory grows by a sample's few dozen bytes plus
/// each distinct stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuSampleCapture {
    pub samples: Vec<RawCpuSample>,
    /// Distinct user-space callchains, innermost address first.
    pub stacks: Vec<Vec<u64>>,
    pub observed_samples: u64,
    pub lost_samples: u64,
    pub truncated_stacks: u64,
    pub throttled_records: u64,
    pub threads_observed: usize,
    pub threads_attached: usize,
    pub skipped_threads: Vec<u32>,
    pub elapsed: Duration,
}

impl CpuSampleCapture {
    fn intern(&mut self, ids: &mut HashMap<Vec<u64>, u32>, addresses: Vec<u64>) -> u32 {
        if let Some(id) = ids.get(&addresses) {
            return *id;
        }
        let id = u32::try_from(self.stacks.len()).unwrap_or(u32::MAX);
        self.stacks.push(addresses.clone());
        ids.insert(addresses, id);
        id
    }
}

#[derive(Debug)]
pub enum CpuSamplingError {
    InvalidRequest(&'static str),
    Open { thread_id: u32, source: io::Error },
    Ring { thread_id: u32, source: io::Error },
    Arm { thread_id: u32, source: io::Error },
    Cleanup { failures: Vec<String> },
    Timeout,
    NoThreadsAttached { skipped_threads: Vec<u32> },
}

impl fmt::Display for CpuSamplingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => {
                write!(formatter, "invalid CPU sampling request: {message}")
            }
            Self::Open { thread_id, source } => {
                write!(
                    formatter,
                    "failed to open perf event for thread {thread_id}: {source}"
                )
            }
            Self::Ring { thread_id, source } => {
                write!(
                    formatter,
                    "failed to map perf ring for thread {thread_id}: {source}"
                )
            }
            Self::Arm { thread_id, source } => {
                write!(
                    formatter,
                    "failed to enable perf event for thread {thread_id}: {source}"
                )
            }
            Self::Cleanup { failures } => {
                write!(
                    formatter,
                    "failed to disable perf events: {}",
                    failures.join("; ")
                )
            }
            Self::Timeout => formatter.write_str("CPU sampling timed out"),
            Self::NoThreadsAttached { skipped_threads } => write!(
                formatter,
                "no target threads remained attachable; exited threads: {skipped_threads:?}"
            ),
        }
    }
}

impl Error for CpuSamplingError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Open { source, .. } | Self::Ring { source, .. } | Self::Arm { source, .. } => {
                Some(source)
            }
            Self::InvalidRequest(_)
            | Self::Cleanup { .. }
            | Self::Timeout
            | Self::NoThreadsAttached { .. } => None,
        }
    }
}

struct ThreadSampler {
    thread_id: u32,
    counter: Counter,
    sampler: Sampler,
}

/// Collect bounded user-space CPU call chains from a fixed target thread snapshot.
///
/// # Errors
///
/// Returns [`CpuSamplingError`] for invalid bounds, perf setup failures, timeout,
/// or deterministic cleanup failures.
pub fn collect(request: &CpuSamplingRequest) -> Result<CpuSampleCapture, CpuSamplingError> {
    validate_request(request)?;
    let started = Instant::now();
    let deadline = started
        .checked_add(request.timeout)
        .ok_or(CpuSamplingError::InvalidRequest(
            "timeout overflows the monotonic clock",
        ))?;
    let observed = request.thread_ids.len();
    let selected = request.thread_ids.iter().copied().take(request.max_threads);
    let mut skipped_threads = request
        .thread_ids
        .iter()
        .copied()
        .skip(request.max_threads)
        .collect::<Vec<_>>();
    let opts = sampling_options(request);
    let mut samplers = Vec::new();

    for thread_id in selected {
        if Instant::now() >= deadline {
            return Err(CpuSamplingError::Timeout);
        }
        let counter = match Counter::new(Software::CpuClock, (Proc(thread_id), Cpu::ALL), &opts) {
            Ok(counter) => counter,
            Err(source) if source.raw_os_error() == Some(ESRCH) => {
                skipped_threads.push(thread_id);
                continue;
            }
            Err(source) => return Err(CpuSamplingError::Open { thread_id, source }),
        };
        let sampler = counter
            .sampler(ring_page_exponent()?)
            .map_err(|source| CpuSamplingError::Ring { thread_id, source })?;
        samplers.push(ThreadSampler {
            thread_id,
            counter,
            sampler,
        });
    }
    if samplers.is_empty() {
        return Err(CpuSamplingError::NoThreadsAttached { skipped_threads });
    }

    arm_all(&samplers)?;
    let capture_started = Instant::now();
    let capture_deadline =
        capture_started
            .checked_add(request.duration)
            .ok_or(CpuSamplingError::InvalidRequest(
                "duration overflows the monotonic clock",
            ))?;
    let mut capture = CpuSampleCapture {
        samples: Vec::new(),
        stacks: Vec::new(),
        observed_samples: 0,
        lost_samples: 0,
        truncated_stacks: 0,
        throttled_records: 0,
        threads_observed: observed,
        threads_attached: samplers.len(),
        skipped_threads,
        elapsed: Duration::ZERO,
    };
    let mut stack_ids = HashMap::new();

    while Instant::now() < capture_deadline {
        if Instant::now() >= deadline {
            disable_all(&samplers)?;
            return Err(CpuSamplingError::Timeout);
        }
        drain(&samplers, request, &mut capture, &mut stack_ids);
        let now = Instant::now();
        if now < capture_deadline {
            thread::sleep(DRAIN_INTERVAL.min(capture_deadline.duration_since(now)));
        }
    }

    disable_all(&samplers)?;
    drain(&samplers, request, &mut capture, &mut stack_ids);
    capture.elapsed = capture_started.elapsed();
    Ok(capture)
}

fn validate_request(request: &CpuSamplingRequest) -> Result<(), CpuSamplingError> {
    if request.thread_ids.is_empty() {
        return Err(CpuSamplingError::InvalidRequest(
            "thread_ids must not be empty",
        ));
    }
    if request.frequency_hz == 0 {
        return Err(CpuSamplingError::InvalidRequest(
            "frequency_hz must be positive",
        ));
    }
    if request.duration.is_zero() {
        return Err(CpuSamplingError::InvalidRequest(
            "duration must be positive",
        ));
    }
    if request.timeout < request.duration {
        return Err(CpuSamplingError::InvalidRequest(
            "timeout must be at least the capture duration",
        ));
    }
    if request.max_threads == 0 {
        return Err(CpuSamplingError::InvalidRequest(
            "max_threads must be positive",
        ));
    }
    if request.stack_depth == 0 {
        return Err(CpuSamplingError::InvalidRequest(
            "stack_depth must be positive",
        ));
    }
    Ok(())
}

fn sampling_options(request: &CpuSamplingRequest) -> Opts {
    let mut opts = Opts {
        sample_on: SampleOn::Freq(request.frequency_hz),
        exclude: ExcludedPriv {
            kernel: true,
            hv: true,
            host: false,
            guest: true,
            idle: true,
            user: false,
        },
        // Sample times on CLOCK_MONOTONIC line up with GPU and Python records.
        timer: Some(Clock::Monotonic),
        ..Opts::default()
    };
    opts.record_id_format.time = true;
    opts.sample_format.period = true;
    opts.sample_format.code_addr = true;
    opts.sample_format.call_chain = Some(CallChainConfig {
        exclude_user: false,
        exclude_kernel: true,
        defer_user: false,
        max_stack_frames: request.stack_depth,
    });
    opts
}

fn arm_all(samplers: &[ThreadSampler]) -> Result<(), CpuSamplingError> {
    for (index, sampler) in samplers.iter().enumerate() {
        if let Err(source) = sampler.counter.enable() {
            let mut cleanup = disable_subset(&samplers[..index]);
            if cleanup.is_empty() {
                return Err(CpuSamplingError::Arm {
                    thread_id: sampler.thread_id,
                    source,
                });
            }
            cleanup.push(format!(
                "original enable failure for thread {}: {source}",
                sampler.thread_id
            ));
            return Err(CpuSamplingError::Cleanup { failures: cleanup });
        }
    }
    Ok(())
}

fn disable_all(samplers: &[ThreadSampler]) -> Result<(), CpuSamplingError> {
    let failures = disable_subset(samplers);
    if failures.is_empty() {
        Ok(())
    } else {
        Err(CpuSamplingError::Cleanup { failures })
    }
}

fn disable_subset(samplers: &[ThreadSampler]) -> Vec<String> {
    samplers
        .iter()
        .filter_map(|sampler| {
            sampler
                .counter
                .disable()
                .err()
                .map(|error| format!("thread {}: {error}", sampler.thread_id))
        })
        .collect()
}

fn drain(
    samplers: &[ThreadSampler],
    request: &CpuSamplingRequest,
    capture: &mut CpuSampleCapture,
    stack_ids: &mut HashMap<Vec<u64>, u32>,
) {
    for sampler in samplers {
        for (_, record) in sampler.sampler.iter() {
            match record {
                Record::Sample(sample) => {
                    capture.observed_samples += 1;
                    if let Some((addresses, truncated)) =
                        user_addresses(&sample, request.stack_depth)
                    {
                        capture.truncated_stacks += u64::from(truncated);
                        let stack = capture.intern(stack_ids, addresses);
                        capture.samples.push(RawCpuSample {
                            thread_id: sampler.thread_id,
                            timestamp_ns: sample.record_id.time.unwrap_or(0),
                            period_ns: sample.period.unwrap_or(0),
                            stack,
                        });
                    }
                }
                Record::LostRecords(lost) => {
                    capture.lost_samples = capture.lost_samples.saturating_add(lost.lost_records);
                }
                Record::LostSamples(lost) => {
                    capture.lost_samples = capture.lost_samples.saturating_add(lost.lost_samples);
                }
                Record::Throttle(_) => {
                    capture.throttled_records = capture.throttled_records.saturating_add(1);
                }
                _ => {}
            }
        }
    }
}

fn user_addresses(
    sample: &perf_event_open::sample::record::sample::Sample,
    stack_depth: u16,
) -> Option<(Vec<u64>, bool)> {
    let mut addresses = sample
        .call_chain
        .as_ref()
        .and_then(|chains| {
            chains.iter().find_map(|chain| match chain {
                CallChain::User(addresses) => Some(addresses.clone()),
                _ => None,
            })
        })
        .unwrap_or_default();
    if addresses.is_empty() {
        addresses.extend(sample.code_addr.map(|(address, _)| address));
    }
    addresses.retain(|address| *address != 0);
    let truncated = addresses.len() >= usize::from(stack_depth);
    addresses.truncate(usize::from(stack_depth));
    (!addresses.is_empty()).then_some((addresses, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> CpuSamplingRequest {
        CpuSamplingRequest {
            thread_ids: vec![1],
            frequency_hz: 99,
            duration: Duration::from_millis(10),
            timeout: Duration::from_millis(20),
            max_threads: 8,
            stack_depth: 64,
        }
    }

    #[test]
    fn rejects_zero_resource_bounds() {
        let mut value = request();
        value.max_threads = 0;
        assert!(matches!(
            validate_request(&value),
            Err(CpuSamplingError::InvalidRequest(_))
        ));

        value = request();
        value.stack_depth = 0;
        assert!(matches!(
            validate_request(&value),
            Err(CpuSamplingError::InvalidRequest(_))
        ));
    }

    #[test]
    fn rejects_a_timeout_shorter_than_capture() {
        let mut value = request();
        value.timeout = Duration::from_millis(9);
        assert!(matches!(
            validate_request(&value),
            Err(CpuSamplingError::InvalidRequest(_))
        ));
    }
}
