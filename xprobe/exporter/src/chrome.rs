//! Chrome Trace Event Format export for Perfetto and `chrome://tracing`.
//!
//! Paired start and end events become duration slices on named tracks: one
//! process per target with a track per thread, and one process per target
//! and GPU with a track per stream. Flows link each CUDA API call to the GPU
//! work it issued, and derived slices show device idle time and stream gaps.
//! Every slice carries its start event in `args`. This is a viewing format;
//! Event JSONL stays the record to analyze.

use std::collections::{BTreeMap, HashMap, VecDeque};

use serde_json::{Map, Value, json};
use xprobe_protocol::{ClockDomain, Event, EventSource, EventType, NvtxRangeKind};

/// Stream gaps and device idle periods shorter than this are not drawn: a
/// burst of short kernels would otherwise add one slice per launch.
pub const DERIVED_GAP_MIN_NS: u64 = 10_000;
/// GPU processes are numbered from here, above every Linux PID (`pid_max`
/// is at most 2^22) and within the 32 bits Perfetto keeps.
const GPU_PROCESS_BASE: u32 = 1 << 30;
/// The track of derived device idle slices in a GPU process; streams are
/// numbered after it.
const IDLE_TRACK: u32 = 1;
/// The track of NVTX process ranges in a target process, above every TID.
const NVTX_PROCESS_TRACK: u32 = 0x7fff_fffe;

/// What the capture covered, which decides how derived slices are named.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChromeTraceOptions {
    /// Every GPU activity kind was captured and none was lost, so a gap in
    /// the activity is idle time rather than activity the capture did not
    /// record.
    pub all_gpu_activity: bool,
}

/// Serialize events as a Chrome Trace Event Format document.
///
/// # Errors
///
/// Returns a serialization error if an event or the document cannot be
/// encoded as JSON.
pub fn events_to_chrome_trace(
    events: &[Event],
    options: ChromeTraceOptions,
) -> Result<String, serde_json::Error> {
    let mut builder = Builder::default();
    let mut order = (0..events.len()).collect::<Vec<_>>();
    order.sort_by_key(|&index| (events[index].timestamp_ns, events[index].sequence));
    for index in order {
        builder.add(&events[index])?;
    }
    builder.finish(options)
}

/// One side of a start/end pair.
type Pending<'a> = HashMap<PairKey, VecDeque<&'a Event>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PairKey {
    /// GPU activity on one stream and clock; activities on a stream run in
    /// order.
    Gpu {
        kind: u8,
        clock: u8,
        pid: u32,
        device: Option<u32>,
        context: Option<u32>,
        stream: Option<u64>,
        correlation: Option<u32>,
    },
    /// A CUDA API call on one thread.
    Api {
        pid: u32,
        tid: u32,
        correlation: Option<u32>,
    },
    /// A host span on one thread: syscall, function, or GC; nested spans
    /// close innermost first.
    Host {
        kind: u8,
        pid: u32,
        tid: u32,
        name: String,
    },
    /// An NVTX thread range at one push level, closed innermost first on
    /// its thread. Two domain handles with one name push to separate
    /// levels, which keeps their ranges apart.
    NvtxThread {
        pid: u32,
        tid: u32,
        domain: Option<String>,
        level: u64,
    },
    /// An NVTX process range, which may end on another thread.
    NvtxProcess {
        pid: u32,
        domain: Option<String>,
        range: u64,
    },
}

/// A GPU slice kept for flows and derived gaps.
struct GpuSlice {
    target: u32,
    process: u32,
    stream: u32,
    start: u64,
    end: u64,
    clock: ClockDomain,
    /// The ID of the API call that issued it; a copy also has the ID of
    /// the runtime call above that driver call.
    correlation: Option<u32>,
    runtime_correlation: Option<u32>,
}

/// Where a CUDA API call ran, for flows to the GPU work it issued.
struct ApiSlice {
    pid: u32,
    tid: u32,
    start: u64,
    clock: ClockDomain,
}

#[derive(Default)]
struct Builder<'a> {
    trace: Vec<Value>,
    pending: Pending<'a>,
    /// Process ID to (name, sort index).
    processes: BTreeMap<u32, (String, u32)>,
    /// (process, track) to (name, sort index).
    tracks: BTreeMap<(u32, u32), (String, u32)>,
    /// (target, device, clock group) to the GPU process numbered for it.
    gpu_processes: HashMap<(u32, Option<u32>, u8), u32>,
    /// (GPU process, context, stream) to the track numbered for it.
    gpu_tracks: HashMap<(u32, Option<u32>, Option<u64>), u32>,
    gpu_slices: Vec<GpuSlice>,
    api_slices: HashMap<(u32, u32), ApiSlice>,
}

impl<'a> Builder<'a> {
    fn add(&mut self, event: &'a Event) -> Result<(), serde_json::Error> {
        let Some((key, starts)) = pair_key(event) else {
            return self.instant(event, false);
        };
        if starts {
            // Activity still running at STOP never gets its end.
            if event.attributes.get("start_unknown") == Some(&Value::Bool(true)) {
                return self.instant(event, false);
            }
            self.pending.entry(key).or_default().push_back(event);
            return Ok(());
        }
        let queue = self.pending.get_mut(&key);
        // GPU work on a stream finishes in order; host spans nest.
        let start = match (&key, queue) {
            (
                PairKey::Gpu { .. } | PairKey::Api { .. } | PairKey::NvtxProcess { .. },
                Some(queue),
            ) => queue.pop_front(),
            (_, Some(queue)) => queue.pop_back(),
            (_, None) => None,
        };
        match start {
            Some(start) if start.clock_domain == event.clock_domain => {
                self.slice(start, event, &key)
            }
            Some(start) => {
                self.instant(start, true)?;
                self.instant(event, true)
            }
            None => self.instant(event, true),
        }
    }

    fn slice(
        &mut self,
        start: &Event,
        end: &Event,
        key: &PairKey,
    ) -> Result<(), serde_json::Error> {
        let (pid, tid) = self.track(start);
        let mut args = event_args(start)?;
        args.insert("end_event_id".to_owned(), json!(end.event_id));
        args.insert("end_timestamp_ns".to_owned(), json!(end.timestamp_ns));
        let duration = end.timestamp_ns.saturating_sub(start.timestamp_ns);
        if let PairKey::NvtxProcess { range, .. } = key {
            let id = format!("nvtx-{}-{range}", start.pid);
            let name = event_name(start);
            let category = category(start);
            self.trace.push(json!({
                "name": name, "cat": category, "ph": "b", "id": id,
                "ts": micros(start.timestamp_ns), "pid": pid, "tid": tid, "args": args,
            }));
            self.trace.push(json!({
                "name": name, "cat": category, "ph": "e", "id": id,
                "ts": micros(end.timestamp_ns), "pid": pid, "tid": tid,
            }));
            return Ok(());
        }
        self.trace.push(json!({
            "name": event_name(start),
            "cat": category(start),
            "ph": "X",
            "ts": micros(start.timestamp_ns),
            "dur": micros(duration),
            "pid": pid,
            "tid": tid,
            "args": args,
        }));
        match key {
            PairKey::Gpu { .. } => self.gpu_slices.push(GpuSlice {
                target: start.pid,
                process: pid,
                stream: tid,
                start: start.timestamp_ns,
                end: end.timestamp_ns,
                clock: start.clock_domain.clone(),
                correlation: start.cuda.as_ref().and_then(|cuda| cuda.correlation_id),
                runtime_correlation: start
                    .cuda
                    .as_ref()
                    .and_then(|cuda| cuda.runtime_correlation_id),
            }),
            PairKey::Api {
                correlation: Some(correlation),
                ..
            } => {
                self.api_slices.insert(
                    (start.pid, *correlation),
                    ApiSlice {
                        pid,
                        tid,
                        start: start.timestamp_ns,
                        clock: start.clock_domain.clone(),
                    },
                );
            }
            _ => {}
        }
        Ok(())
    }

    fn instant(&mut self, event: &Event, unmatched: bool) -> Result<(), serde_json::Error> {
        let (pid, tid) = self.track(event);
        // A capture that selects only API entries still links them to GPU
        // work.
        let correlation = event.cuda.as_ref().and_then(|cuda| cuda.correlation_id);
        if let (EventType::CudaApiEntry, Some(correlation)) = (&event.event_type, correlation) {
            self.api_slices
                .entry((event.pid, correlation))
                .or_insert(ApiSlice {
                    pid,
                    tid,
                    start: event.timestamp_ns,
                    clock: event.clock_domain.clone(),
                });
        }
        let mut args = event_args(event)?;
        if unmatched {
            args.insert("unmatched".to_owned(), Value::Bool(true));
        }
        self.trace.push(json!({
            "name": event_name(event),
            "cat": category(event),
            "ph": "i",
            "s": "t",
            "ts": micros(event.timestamp_ns),
            "pid": pid,
            "tid": tid,
            "args": args,
        }));
        Ok(())
    }

    /// The process and track an event belongs to, numbered and named on
    /// first use. GPU work goes to one process per target, device, and
    /// clock, with a track per context and stream.
    fn track(&mut self, event: &Event) -> (u32, u32) {
        let target = event.pid;
        self.processes
            .entry(target)
            .or_insert_with(|| (format!("pid {target}"), 0));
        if is_gpu_activity(event) {
            let cuda = event.cuda.as_ref();
            let device = cuda.and_then(|cuda| cuda.device_id);
            let clock = clock_group(&event.clock_domain);
            let next = GPU_PROCESS_BASE
                .saturating_add(u32::try_from(self.gpu_processes.len()).unwrap_or(u32::MAX));
            let process = *self
                .gpu_processes
                .entry((target, device, clock))
                .or_insert(next);
            let device_name = device.map_or_else(|| "?".to_owned(), |device| device.to_string());
            let clock_name = if clock == 0 {
                ""
            } else {
                " · CUPTI clock, not aligned to host time"
            };
            self.processes
                .entry(process)
                .or_insert_with(|| (format!("GPU {device_name} · pid {target}{clock_name}"), 1));
            let context = cuda.and_then(|cuda| cuda.context_id);
            let stream = cuda.and_then(|cuda| cuda.stream_id);
            let next = IDLE_TRACK
                .saturating_add(1)
                .saturating_add(u32::try_from(self.gpu_tracks.len()).unwrap_or(u32::MAX));
            let track = *self
                .gpu_tracks
                .entry((process, context, stream))
                .or_insert(next);
            self.tracks.entry((process, track)).or_insert_with(|| {
                let stream = stream.map_or_else(|| "?".to_owned(), |stream| stream.to_string());
                let name = context.map_or_else(
                    || format!("stream {stream}"),
                    |context| format!("stream {stream} · context {context}"),
                );
                (name, track)
            });
            return (process, track);
        }
        if event
            .nvtx
            .as_ref()
            .is_some_and(|nvtx| nvtx.range_kind == NvtxRangeKind::Process)
        {
            self.tracks
                .entry((target, NVTX_PROCESS_TRACK))
                .or_insert_with(|| ("NVTX process ranges".to_owned(), NVTX_PROCESS_TRACK));
            return (target, NVTX_PROCESS_TRACK);
        }
        let thread = event.tid;
        self.tracks
            .entry((target, thread))
            .or_insert_with(|| (format!("thread {thread}"), thread));
        (target, thread)
    }

    fn finish(mut self, options: ChromeTraceOptions) -> Result<String, serde_json::Error> {
        let pending = std::mem::take(&mut self.pending);
        let mut unmatched = pending.into_values().flatten().collect::<Vec<_>>();
        unmatched.sort_by_key(|event| (event.timestamp_ns, event.sequence));
        for event in unmatched {
            self.instant(event, true)?;
        }
        self.flows();
        self.derived_gaps(options);
        let mut trace = Vec::with_capacity(self.trace.len() + 2 * self.processes.len());
        for (pid, (name, sort)) in &self.processes {
            trace.push(json!({"name": "process_name", "ph": "M", "pid": pid, "tid": 0, "args": {"name": name}}));
            trace.push(json!({"name": "process_sort_index", "ph": "M", "pid": pid, "tid": 0, "args": {"sort_index": sort}}));
        }
        for ((pid, tid), (name, sort)) in &self.tracks {
            trace.push(json!({"name": "thread_name", "ph": "M", "pid": pid, "tid": tid, "args": {"name": name}}));
            trace.push(json!({"name": "thread_sort_index", "ph": "M", "pid": pid, "tid": tid, "args": {"sort_index": sort}}));
        }
        trace.append(&mut self.trace);
        // Write each event once instead of building a second document tree.
        let metadata = json!({
            "xprobe": {
                "all_gpu_activity": options.all_gpu_activity,
                "derived_gap_min_ns": DERIVED_GAP_MIN_NS,
            }
        });
        let mut output = format!(
            "{{\"displayTimeUnit\":\"ns\",\"metadata\":{},\"traceEvents\":[",
            serde_json::to_string(&metadata)?
        );
        for (index, event) in trace.iter().enumerate() {
            if index != 0 {
                output.push(',');
            }
            output.push_str(&serde_json::to_string(event)?);
        }
        output.push_str("]}");
        Ok(output)
    }

    /// An arrow from each CUDA API call to every GPU slice that carries its
    /// correlation ID (or, for a copy, its runtime correlation ID), when
    /// both sit on the same clock in that order.
    fn flows(&mut self) {
        let mut next_id = 0_u64;
        for slice in &self.gpu_slices {
            let Some(api) = [slice.correlation, slice.runtime_correlation]
                .into_iter()
                .flatten()
                .find_map(|correlation| self.api_slices.get(&(slice.target, correlation)))
            else {
                continue;
            };
            // GPU work cannot start before the call that issued it; one that
            // seems to has a clock error the arrow would hide.
            if clock_group(&api.clock) != clock_group(&slice.clock) || slice.start < api.start {
                continue;
            }
            next_id += 1;
            self.trace.push(json!({
                "name": "launch", "cat": "cuda.correlation", "ph": "s", "id": next_id,
                "ts": micros(api.start), "pid": api.pid, "tid": api.tid,
            }));
            self.trace.push(json!({
                "name": "launch", "cat": "cuda.correlation", "ph": "f", "bp": "e", "id": next_id,
                "ts": micros(slice.start), "pid": slice.process, "tid": slice.stream,
            }));
        }
    }

    /// Device idle time and stream gaps of at least `DERIVED_GAP_MIN_NS`
    /// between GPU slices on the same clock.
    fn derived_gaps(&mut self, options: ChromeTraceOptions) {
        let idle_name = if options.all_gpu_activity {
            "GPU idle"
        } else {
            "no captured GPU activity"
        };
        let mut devices = BTreeMap::<(u32, u8), Vec<(u64, u64)>>::new();
        let mut streams = BTreeMap::<(u32, u32, u8), Vec<(u64, u64)>>::new();
        for slice in &self.gpu_slices {
            let clock = clock_group(&slice.clock);
            devices
                .entry((slice.process, clock))
                .or_default()
                .push((slice.start, slice.end));
            streams
                .entry((slice.process, slice.stream, clock))
                .or_default()
                .push((slice.start, slice.end));
        }
        for ((process, _), mut spans) in devices {
            spans.sort_unstable();
            let gaps = gaps(&spans);
            if gaps.is_empty() {
                continue;
            }
            self.tracks
                .entry((process, IDLE_TRACK))
                .or_insert_with(|| (idle_name.to_owned(), 0));
            for (start, end) in gaps {
                self.trace.push(derived_slice(
                    idle_name, process, IDLE_TRACK, start, end, options,
                ));
            }
        }
        for ((process, stream, _), mut spans) in streams {
            spans.sort_unstable();
            for (start, end) in gaps(&spans) {
                self.trace.push(derived_slice(
                    "stream gap",
                    process,
                    stream,
                    start,
                    end,
                    options,
                ));
            }
        }
    }
}

/// Gaps of at least `DERIVED_GAP_MIN_NS` between sorted spans.
fn gaps(spans: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut gaps = Vec::new();
    let Some(&(_, mut busy_until)) = spans.first() else {
        return gaps;
    };
    for &(start, end) in &spans[1..] {
        if start >= busy_until.saturating_add(DERIVED_GAP_MIN_NS) {
            gaps.push((busy_until, start));
        }
        busy_until = busy_until.max(end);
    }
    gaps
}

fn derived_slice(
    name: &str,
    pid: u32,
    tid: u32,
    start: u64,
    end: u64,
    options: ChromeTraceOptions,
) -> Value {
    json!({
        "name": name,
        "cat": "derived",
        "ph": "X",
        "ts": micros(start),
        "dur": micros(end - start),
        "pid": pid,
        "tid": tid,
        "args": {
            "start_ns": start,
            "end_ns": end,
            "duration_ns": end - start,
            "all_gpu_activity": options.all_gpu_activity,
        },
    })
}

/// The pair an event opens (`true`) or closes (`false`), if it is half of
/// one.
fn pair_key(event: &Event) -> Option<(PairKey, bool)> {
    let cuda = event.cuda.as_ref();
    let gpu = |kind| PairKey::Gpu {
        kind,
        clock: clock_group(&event.clock_domain),
        pid: event.pid,
        device: cuda.and_then(|cuda| cuda.device_id),
        context: cuda.and_then(|cuda| cuda.context_id),
        stream: cuda.and_then(|cuda| cuda.stream_id),
        correlation: cuda.and_then(|cuda| cuda.correlation_id),
    };
    // Functions nest, so their spans match by name; syscalls and GC do not.
    let host = |kind, named: bool| PairKey::Host {
        kind,
        pid: event.pid,
        tid: event.tid,
        name: if named {
            event_name(event).to_owned()
        } else {
            String::new()
        },
    };
    Some(match event.event_type {
        EventType::GpuKernelStart => (gpu(0), true),
        EventType::GpuKernelEnd => (gpu(0), false),
        EventType::GpuMemcpyStart => (gpu(1), true),
        EventType::GpuMemcpyEnd => (gpu(1), false),
        EventType::GpuMemsetStart => (gpu(2), true),
        EventType::GpuMemsetEnd => (gpu(2), false),
        EventType::GpuGraphStart => (gpu(3), true),
        EventType::GpuGraphEnd => (gpu(3), false),
        EventType::CudaApiEntry | EventType::CudaApiExit => (
            PairKey::Api {
                pid: event.pid,
                tid: event.tid,
                correlation: cuda.and_then(|cuda| cuda.correlation_id),
            },
            event.event_type == EventType::CudaApiEntry,
        ),
        EventType::SyscallEntry => (host(0, false), true),
        EventType::SyscallExit => (host(0, false), false),
        EventType::HostFunctionEntry => (host(1, true), true),
        EventType::HostFunctionExit => (host(1, true), false),
        EventType::KernelFunctionEntry => (host(2, true), true),
        EventType::KernelFunctionExit => (host(2, true), false),
        EventType::PythonGcStart => (host(3, false), true),
        EventType::PythonGcEnd => (host(3, false), false),
        EventType::NvtxRangeStart | EventType::NvtxRangeEnd => {
            let nvtx = event.nvtx.as_ref()?;
            let key = match nvtx.range_kind {
                NvtxRangeKind::Thread => PairKey::NvtxThread {
                    pid: event.pid,
                    tid: event.tid,
                    domain: nvtx.domain.clone(),
                    level: nvtx.range_id,
                },
                NvtxRangeKind::Process => PairKey::NvtxProcess {
                    pid: event.pid,
                    domain: nvtx.domain.clone(),
                    range: nvtx.range_id,
                },
            };
            (key, event.event_type == EventType::NvtxRangeStart)
        }
        EventType::Tracepoint | EventType::Marker => return None,
    })
}

fn is_gpu_activity(event: &Event) -> bool {
    matches!(
        event.source,
        EventSource::CuptiActivity | EventSource::RocprofilerBuffer
    )
}

/// Timestamps in the same group compare directly: CUPTI timestamps
/// normalized to `CLOCK_MONOTONIC` share the host's clock, raw ones do not.
const fn clock_group(clock: &ClockDomain) -> u8 {
    match clock {
        ClockDomain::HostMonotonic | ClockDomain::CuptiNormalizedToHostMonotonic => 0,
        ClockDomain::Cupti => 1,
    }
}

/// Chrome timestamps are microseconds; a fraction keeps nanoseconds.
#[allow(clippy::cast_precision_loss, reason = "timestamps stay below 2^53 ns")]
fn micros(nanoseconds: u64) -> f64 {
    nanoseconds as f64 / 1_000.0
}

fn event_args(event: &Event) -> Result<Map<String, Value>, serde_json::Error> {
    match serde_json::to_value(event)? {
        Value::Object(map) => Ok(map),
        _ => Ok(Map::new()),
    }
}

fn event_name(event: &Event) -> &str {
    event
        .host
        .as_ref()
        .and_then(|host| host.symbol.as_deref())
        .or_else(|| {
            event
                .attributes
                .get("cuda_api_name")
                .and_then(Value::as_str)
        })
        .or_else(|| {
            event
                .cuda
                .as_ref()
                .and_then(|cuda| cuda.kernel_name.as_deref())
        })
        .or_else(|| event.nvtx.as_ref().map(|nvtx| nvtx.name.as_str()))
        .unwrap_or_else(|| event_type_name(&event.event_type))
}

const fn category(event: &Event) -> &'static str {
    match event.source {
        EventSource::Ebpf => "host",
        EventSource::CuptiCallback => match event.event_type {
            EventType::NvtxRangeStart | EventType::NvtxRangeEnd => "nvtx",
            _ => "cuda.api",
        },
        EventSource::CuptiActivity => "cuda.activity",
        EventSource::RocprofilerCallback => "hip.api",
        EventSource::RocprofilerBuffer => "hip.activity",
        EventSource::Marker => "marker",
    }
}

const fn event_type_name(event_type: &EventType) -> &'static str {
    match event_type {
        EventType::HostFunctionEntry => "host_function_entry",
        EventType::HostFunctionExit => "host_function_exit",
        EventType::KernelFunctionEntry => "kernel_function_entry",
        EventType::KernelFunctionExit => "kernel_function_exit",
        EventType::Tracepoint => "tracepoint",
        EventType::SyscallEntry => "syscall_entry",
        EventType::SyscallExit => "syscall_exit",
        EventType::CudaApiEntry => "cuda_api_entry",
        EventType::CudaApiExit => "cuda_api_exit",
        EventType::GpuKernelStart => "gpu_kernel_start",
        EventType::GpuKernelEnd => "gpu_kernel_end",
        EventType::GpuMemcpyStart => "gpu_memcpy_start",
        EventType::GpuMemcpyEnd => "gpu_memcpy_end",
        EventType::GpuMemsetStart => "gpu_memset_start",
        EventType::GpuMemsetEnd => "gpu_memset_end",
        EventType::GpuGraphStart => "gpu_graph_start",
        EventType::GpuGraphEnd => "gpu_graph_end",
        EventType::NvtxRangeStart => "nvtx_range_start",
        EventType::NvtxRangeEnd => "nvtx_range_end",
        EventType::PythonGcStart => "python_gc_start",
        EventType::PythonGcEnd => "python_gc_end",
        EventType::Marker => "marker",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;
    use xprobe_protocol::{
        ClockDomain, CudaEvent, Event, EventSource, EventType, HostEvent, HostProbeKind,
        SchemaVersion,
    };

    use super::{ChromeTraceOptions, events_to_chrome_trace};

    fn event(sequence: u64, event_type: EventType, timestamp_ns: u64) -> Event {
        Event {
            schema_version: SchemaVersion::current(),
            session_id: "xp_test".to_owned(),
            event_id: format!("evt_{sequence}"),
            sequence,
            source: EventSource::Ebpf,
            event_type,
            pid: 1234,
            tid: 1240,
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
        }
    }

    fn cuda(stream: u64, correlation: u32) -> CudaEvent {
        CudaEvent {
            device_id: Some(0),
            context_id: Some(1),
            stream_id: Some(stream),
            correlation_id: Some(correlation),
            runtime_correlation_id: None,
            callback_domain: None,
            callback_id: None,
            kernel_name: Some("gemm".to_owned()),
            kernel_name_mangled: None,
            start_ns: None,
            end_ns: None,
            grid: None,
            block: None,
            bytes: None,
            memcpy_kind: None,
            kernel_resources: None,
        }
    }

    fn kernel(
        sequence: u64,
        start: bool,
        timestamp_ns: u64,
        stream: u64,
        correlation: u32,
    ) -> Event {
        let mut event = event(
            sequence,
            if start {
                EventType::GpuKernelStart
            } else {
                EventType::GpuKernelEnd
            },
            timestamp_ns,
        );
        event.source = EventSource::CuptiActivity;
        event.cuda = Some(cuda(stream, correlation));
        event
    }

    fn api(sequence: u64, entry: bool, timestamp_ns: u64, correlation: u32) -> Event {
        let mut event = event(
            sequence,
            if entry {
                EventType::CudaApiEntry
            } else {
                EventType::CudaApiExit
            },
            timestamp_ns,
        );
        event.source = EventSource::CuptiCallback;
        event.cuda = Some(cuda(0, correlation));
        event.attributes.insert(
            "cuda_api_name".to_owned(),
            Value::String("cudaLaunchKernel".to_owned()),
        );
        event
    }

    fn trace(events: &[Event], all_gpu_activity: bool) -> Value {
        let text = events_to_chrome_trace(events, ChromeTraceOptions { all_gpu_activity }).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn with_phase<'a>(trace: &'a Value, phase: &str) -> Vec<&'a Value> {
        trace["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["ph"] == phase)
            .collect()
    }

    fn metadata<'a>(trace: &'a Value, name: &str, pid: &Value, tid: Option<&Value>) -> &'a Value {
        trace["traceEvents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| {
                event["ph"] == "M"
                    && event["name"] == name
                    && &event["pid"] == pid
                    && tid.is_none_or(|tid| &event["tid"] == tid)
            })
            .map(|event| &event["args"])
            .unwrap()
    }

    #[test]
    fn pairs_gpu_activity_into_a_named_stream_slice() {
        let mut start = kernel(0, true, 10_500, 7, 42);
        start.cuda.as_mut().unwrap().grid = Some(xprobe_protocol::Dim3 { x: 4, y: 1, z: 1 });
        let trace = trace(&[start, kernel(1, false, 13_250, 7, 42)], false);
        let slices = with_phase(&trace, "X");
        assert_eq!(slices.len(), 1);
        let slice = slices[0];
        assert_eq!(slice["name"], "gemm");
        assert_eq!(slice["ts"], 10.5);
        assert_eq!(slice["dur"], 2.75);
        assert!(slice["pid"].as_u64().unwrap() < 1 << 32);
        assert_eq!(slice["args"]["cuda"]["grid"]["x"], 4);
        assert_eq!(slice["args"]["end_event_id"], "evt_1");
        let gpu = &slice["pid"];
        assert_eq!(
            metadata(&trace, "process_name", gpu, None)["name"],
            "GPU 0 · pid 1234"
        );
        assert_eq!(
            metadata(&trace, "thread_name", gpu, Some(&slice["tid"]))["name"],
            "stream 7 · context 1"
        );
        assert_eq!(
            metadata(&trace, "process_sort_index", gpu, None)["sort_index"],
            1
        );
        assert_eq!(with_phase(&trace, "i").len(), 0);
    }

    #[test]
    fn places_hip_activity_like_cuda_activity() {
        let cuda = [
            api(0, true, 1_000, 42),
            api(1, false, 3_000, 42),
            kernel(2, true, 5_000, 7, 42),
            kernel(3, false, 6_000, 7, 42),
            kernel(4, true, 9_000, 7, 43),
            kernel(5, false, 9_500, 7, 43),
        ];
        let mut hip = cuda.clone();
        for event in &mut hip {
            event.source = if event.source == EventSource::CuptiActivity {
                EventSource::RocprofilerBuffer
            } else {
                EventSource::RocprofilerCallback
            };
        }
        let places = |events: &[Event]| {
            trace(events, true)["traceEvents"]
                .as_array()
                .unwrap()
                .iter()
                .map(|event| {
                    ["ph", "name", "pid", "tid", "ts", "dur"].map(|field| event[field].clone())
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(places(&hip), places(&cuda));
    }

    #[test]
    fn links_an_api_call_to_each_gpu_activity_it_issued() {
        let events = [
            api(0, true, 1_000, 42),
            api(1, false, 3_000, 42),
            kernel(2, true, 5_000, 7, 42),
            kernel(3, false, 6_000, 7, 42),
            kernel(4, true, 6_000, 7, 42),
            kernel(5, false, 7_000, 7, 42),
        ];
        let trace = trace(&events, true);
        let starts = with_phase(&trace, "s");
        let finishes = with_phase(&trace, "f");
        assert_eq!((starts.len(), finishes.len()), (2, 2));
        let api_slice = with_phase(&trace, "X")
            .into_iter()
            .find(|slice| slice["cat"] == "cuda.api")
            .unwrap();
        assert_eq!(api_slice["name"], "cudaLaunchKernel");
        assert_eq!(api_slice["pid"], 1234);
        assert_eq!(api_slice["tid"], 1240);
        for (start, finish) in starts.iter().zip(&finishes) {
            assert_eq!(start["id"], finish["id"]);
            assert_eq!(start["pid"], 1234);
            assert_eq!(start["ts"], 1.0);
            assert_eq!(finish["bp"], "e");
        }
        assert_eq!(finishes[0]["ts"], 5.0);
        assert_eq!(finishes[1]["ts"], 6.0);
    }

    #[test]
    fn links_an_unpaired_api_entry_on_the_normalized_clock() {
        let mut gpu = [
            kernel(1, true, 5_000, 7, 42),
            kernel(2, false, 6_000, 7, 42),
        ];
        for event in &mut gpu {
            event.clock_domain = ClockDomain::CuptiNormalizedToHostMonotonic;
        }
        let events = [api(0, true, 1_000, 42), gpu[0].clone(), gpu[1].clone()];
        let trace = trace(&events, true);
        assert_eq!(with_phase(&trace, "i").len(), 1);
        let starts = with_phase(&trace, "s");
        assert_eq!(starts.len(), 1);
        assert_eq!(starts[0]["ts"], 1.0);
        assert_eq!(with_phase(&trace, "f").len(), 1);
    }

    #[test]
    fn numbers_gpu_tracks_within_32_bits_per_device_and_context() {
        let mut events = Vec::new();
        for (sequence, (device, context)) in [(0, 1), (1, 1), (0, 2)].into_iter().enumerate() {
            let sequence = sequence as u64 * 2;
            for (offset, start) in [(0, true), (1, false)] {
                let mut event = kernel(sequence + offset, start, 1_000 + offset * 1_000, 7, 1);
                let cuda = event.cuda.as_mut().unwrap();
                cuda.device_id = Some(device);
                cuda.context_id = Some(context);
                cuda.stream_id = Some(u64::MAX - 1);
                events.push(event);
            }
        }
        let trace = trace(&events, false);
        let slices = with_phase(&trace, "X");
        let places = slices
            .iter()
            .map(|slice| {
                (
                    slice["pid"].as_u64().unwrap(),
                    slice["tid"].as_u64().unwrap(),
                )
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(places.len(), 3, "{places:?}");
        assert!(
            places
                .iter()
                .all(|&(pid, tid)| pid < 1 << 32 && tid < 1 << 32)
        );
        let devices = places
            .iter()
            .map(|&(pid, _)| pid)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(devices.len(), 2);
    }

    #[test]
    fn links_a_copy_through_its_runtime_correlation_id() {
        let mut copy = [
            kernel(1, true, 5_000, 7, 900),
            kernel(2, false, 6_000, 7, 900),
        ];
        for event in &mut copy {
            event.event_type = if event.event_type == EventType::GpuKernelStart {
                EventType::GpuMemcpyStart
            } else {
                EventType::GpuMemcpyEnd
            };
            event.cuda.as_mut().unwrap().runtime_correlation_id = Some(42);
        }
        let events = [api(0, true, 1_000, 42), copy[0].clone(), copy[1].clone()];
        assert_eq!(with_phase(&trace(&events, true), "f").len(), 1);
    }

    #[test]
    fn draws_no_flow_to_work_that_seems_to_start_first() {
        let events = [
            kernel(0, true, 500, 7, 42),
            kernel(1, false, 900, 7, 42),
            api(2, true, 1_000, 42),
            api(3, false, 2_000, 42),
        ];
        assert_eq!(with_phase(&trace(&events, true), "s").len(), 0);
    }

    #[test]
    fn keeps_unaligned_gpu_time_in_its_own_process() {
        let mut gpu = [
            kernel(0, true, 5_000, 7, 42),
            kernel(1, false, 6_000, 7, 42),
        ];
        for event in &mut gpu {
            event.clock_domain = ClockDomain::Cupti;
        }
        let trace = trace(&gpu, false);
        let slice = with_phase(&trace, "X")[0];
        let name = metadata(&trace, "process_name", &slice["pid"], None)["name"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(name.contains("not aligned"), "{name}");
    }

    #[test]
    fn nvtx_ranges_pair_by_push_level() {
        let range = |sequence, start, timestamp_ns, level| {
            let mut event = event(
                sequence,
                if start {
                    EventType::NvtxRangeStart
                } else {
                    EventType::NvtxRangeEnd
                },
                timestamp_ns,
            );
            event.source = EventSource::CuptiCallback;
            event.nvtx = Some(xprobe_protocol::NvtxEvent {
                name: format!("level {level}"),
                name_complete: true,
                range_kind: xprobe_protocol::NvtxRangeKind::Thread,
                range_id: level,
                start_tid: 1240,
                domain: Some("serving".to_owned()),
            });
            event
        };
        // Two handles named "serving" keep separate push stacks, so their
        // ranges can close out of order; each pairs by its push level.
        let events = [
            range(0, true, 1_000, 0),
            range(1, true, 2_000, 1),
            range(2, false, 3_000, 0),
            range(3, false, 4_000, 1),
        ];
        let trace = trace(&events, false);
        let slices = with_phase(&trace, "X");
        let duration = |name: &str| {
            slices
                .iter()
                .find(|slice| slice["name"] == name)
                .map(|slice| slice["dur"].as_f64().unwrap())
                .unwrap()
        };
        assert!((duration("level 0") - 2.0).abs() < 1e-9);
        assert!((duration("level 1") - 2.0).abs() < 1e-9);
    }

    #[test]
    fn pairs_raw_and_aligned_gpu_activity_apart() {
        // Interleaved timestamps: a raw-clock kernel around an aligned one on
        // the same stream must not close each other.
        let mut events = vec![
            kernel(0, true, 1_000, 7, 0),
            kernel(1, true, 2_000, 7, 0),
            kernel(2, false, 3_000, 7, 0),
            kernel(3, false, 4_000, 7, 0),
        ];
        for event in &mut events {
            event.cuda.as_mut().unwrap().correlation_id = None;
        }
        events[0].clock_domain = ClockDomain::Cupti;
        events[3].clock_domain = ClockDomain::Cupti;
        let trace = trace(&events, false);
        let mut durations = with_phase(&trace, "X")
            .into_iter()
            .filter(|slice| slice["cat"] != "derived")
            .map(|slice| slice["dur"].as_f64().unwrap())
            .collect::<Vec<_>>();
        durations.sort_by(f64::total_cmp);
        assert_eq!(durations, [1.0, 3.0]);
        assert_eq!(with_phase(&trace, "i").len(), 0);
    }

    #[test]
    fn draws_no_flow_across_clock_domains() {
        let mut gpu = [
            kernel(2, true, 5_000, 7, 42),
            kernel(3, false, 6_000, 7, 42),
        ];
        for event in &mut gpu {
            event.clock_domain = ClockDomain::Cupti;
        }
        let events = [
            api(0, true, 1_000, 42),
            api(1, false, 3_000, 42),
            gpu[0].clone(),
            gpu[1].clone(),
        ];
        let trace = trace(&events, true);
        assert_eq!(with_phase(&trace, "X").len(), 2);
        assert_eq!(with_phase(&trace, "s").len(), 0);
    }

    #[test]
    fn nested_host_functions_close_innermost_first() {
        let function = |sequence, entry, timestamp_ns, symbol: &str| {
            let mut event = event(
                sequence,
                if entry {
                    EventType::HostFunctionEntry
                } else {
                    EventType::HostFunctionExit
                },
                timestamp_ns,
            );
            event.host = Some(HostEvent {
                probe_kind: if entry {
                    HostProbeKind::Uprobe
                } else {
                    HostProbeKind::Uretprobe
                },
                binary_path: None,
                build_id: None,
                symbol: Some(symbol.to_owned()),
                symbol_demangled: None,
                offset: None,
                return_value: None,
                arguments: Vec::new(),
            });
            event
        };
        let events = [
            function(0, true, 1_000, "outer"),
            function(1, true, 2_000, "inner"),
            function(2, false, 3_000, "inner"),
            function(3, false, 9_000, "outer"),
        ];
        let trace = trace(&events, false);
        let slices = with_phase(&trace, "X");
        let duration = |name: &str| {
            slices
                .iter()
                .find(|slice| slice["name"] == name)
                .map(|slice| slice["dur"].as_f64().unwrap())
                .unwrap()
        };
        assert!((duration("inner") - 1.0).abs() < 1e-9);
        assert!((duration("outer") - 8.0).abs() < 1e-9);
        assert_eq!(
            metadata(
                &trace,
                "thread_name",
                &Value::from(1234),
                Some(&Value::from(1240))
            )["name"],
            "thread 1240"
        );
    }

    #[test]
    fn keeps_unpaired_events_as_marked_instants() {
        let trace = trace(
            &[kernel(0, false, 5_000, 7, 42), api(1, true, 6_000, 9)],
            false,
        );
        let instants = with_phase(&trace, "i");
        assert_eq!(instants.len(), 2);
        assert!(
            instants
                .iter()
                .all(|instant| instant["args"]["unmatched"] == true)
        );
        assert_eq!(with_phase(&trace, "X").len(), 0);
    }

    #[test]
    fn derives_idle_and_stream_gaps_from_ten_microseconds() {
        let events = [
            kernel(0, true, 0, 7, 1),
            kernel(1, false, 10_000, 7, 1),
            // 5 us later: too short to draw.
            kernel(2, true, 15_000, 7, 2),
            kernel(3, false, 20_000, 7, 2),
            // 30 us later.
            kernel(4, true, 50_000, 7, 3),
            kernel(5, false, 60_000, 7, 3),
        ];
        for (all_gpu_activity, idle) in [(true, "GPU idle"), (false, "no captured GPU activity")] {
            let trace = trace(&events, all_gpu_activity);
            let derived = with_phase(&trace, "X")
                .into_iter()
                .filter(|slice| slice["cat"] == "derived")
                .collect::<Vec<_>>();
            let names = derived
                .iter()
                .map(|slice| slice["name"].as_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(names.len(), 2, "{names:?}");
            assert!(
                names.contains(&idle) && names.contains(&"stream gap"),
                "{names:?}"
            );
            for slice in derived {
                assert_eq!(slice["ts"], 20.0);
                assert_eq!(slice["dur"], 30.0);
            }
            assert_eq!(
                trace["metadata"]["xprobe"]["all_gpu_activity"],
                all_gpu_activity
            );
        }
    }
}
