use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use cpp_demangle::{DemangleOptions, Symbol as CppSymbol};
use object::{Object, ObjectSegment, ObjectSymbol, SymbolKind};
use xprobe_protocol::{
    CpuCaptureCompleteness, CpuFrameLanguage, CpuHotspot, CpuSampleCollectionSummary,
    CpuSampleEvent, CpuSampleInventory, CpuSampleInventoryResult, CpuSampleLine, CpuSampleRecord,
    CpuSamplingSpec, CpuStackFrame, CpuStackGroup, CpuStackRecord, CpuSymbolizationSummary,
    ErrorCode, ProcessReport, PythonSymbolizationStatus, SchemaVersion, SessionStatus, Warning,
};

use crate::inspect::{self, InspectError};

const MAX_PERF_MAP_BYTES: u64 = 16 * 1024 * 1024;

/// One sample: its thread, `CLOCK_MONOTONIC` time, perf period (on-CPU
/// nanoseconds it stands for), and index into [`CpuCaptureData::stacks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawCpuSample {
    pub thread_id: u32,
    pub timestamp_ns: u64,
    pub period_ns: u64,
    pub stack: u32,
}

#[derive(Debug, Clone)]
pub struct CpuCaptureData {
    pub samples: Vec<RawCpuSample>,
    /// Distinct user-space callchains, innermost address first.
    pub stacks: Vec<Vec<u64>>,
    pub elapsed: Duration,
    pub observed_samples: u64,
    pub lost_samples: u64,
    pub truncated_stacks: u64,
    pub throttled_records: u64,
    pub threads_observed: usize,
    pub threads_attached: usize,
    pub skipped_threads: Vec<u32>,
    pub python_status: PythonSymbolizationStatus,
}

/// An analyzed capture and the symbolized frame of each distinct address,
/// for [`write_records`].
pub struct CpuAnalysis {
    pub result: CpuSampleInventoryResult,
    pub frames: BTreeMap<u64, CpuStackFrame>,
}

/// One distinct stack: its samples and their summed perf periods.
struct StackTotal {
    stack: u32,
    samples: u64,
    period_ns: u64,
}

#[derive(Debug)]
pub enum CpuAnalysisError {
    Inspect(InspectError),
    Io { path: PathBuf, source: io::Error },
    InvalidMaps { path: PathBuf, reason: String },
    InvalidPerfMap { path: PathBuf, reason: String },
    InvalidUtf8 { path: PathBuf },
    Limit { name: &'static str, value: u64 },
}

impl CpuAnalysisError {
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Inspect(error) => error.code(),
            Self::Io { source, .. } if source.kind() == io::ErrorKind::PermissionDenied => {
                ErrorCode::PermissionDenied
            }
            Self::Limit { .. } => ErrorCode::SessionLimitExceeded,
            Self::Io { .. }
            | Self::InvalidMaps { .. }
            | Self::InvalidPerfMap { .. }
            | Self::InvalidUtf8 { .. } => ErrorCode::Internal,
        }
    }

    #[must_use]
    pub fn recoverable(&self) -> bool {
        match self {
            Self::Inspect(error) => error.recoverable(),
            Self::Io { source, .. } => matches!(
                source.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ),
            Self::Limit { .. } => true,
            Self::InvalidMaps { .. } | Self::InvalidPerfMap { .. } | Self::InvalidUtf8 { .. } => {
                false
            }
        }
    }
}

impl fmt::Display for CpuAnalysisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inspect(error) => error.fmt(formatter),
            Self::Io { path, source } => {
                write!(formatter, "failed to read {}: {source}", path.display())
            }
            Self::InvalidMaps { path, reason } => {
                write!(formatter, "invalid {}: {reason}", path.display())
            }
            Self::InvalidPerfMap { path, reason } => {
                write!(
                    formatter,
                    "invalid Python perf map {}: {reason}",
                    path.display()
                )
            }
            Self::InvalidUtf8 { path } => {
                write!(formatter, "{} is not valid UTF-8", path.display())
            }
            Self::Limit { name, value } => {
                write!(
                    formatter,
                    "CPU analysis {name} exceeds the supported bound: {value}"
                )
            }
        }
    }
}

impl Error for CpuAnalysisError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inspect(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::InvalidMaps { .. }
            | Self::InvalidPerfMap { .. }
            | Self::InvalidUtf8 { .. }
            | Self::Limit { .. } => None,
        }
    }
}

impl From<InspectError> for CpuAnalysisError {
    fn from(error: InspectError) -> Self {
        Self::Inspect(error)
    }
}

#[derive(Debug, Clone)]
struct MapRegion {
    start: u64,
    end: u64,
    file_offset: u64,
    path: PathBuf,
}

/// One text symbol borrowed from a parsed ELF image.
#[derive(Debug, Clone, Copy)]
struct RawSymbol<'a> {
    file_offset: u64,
    size: u64,
    name: &'a str,
}

/// The symbol containing one sampled file offset, demangled once.
#[derive(Debug, Clone)]
struct ResolvedSymbol {
    file_offset: u64,
    name: String,
}

/// A mapped module, resolved only at the file offsets that were sampled.
#[derive(Debug, Clone)]
struct Module {
    build_id: Option<String>,
    symbols: BTreeMap<u64, ResolvedSymbol>,
}

#[derive(Debug, Clone)]
struct PerfMapSymbol {
    start: u64,
    end: u64,
    name: String,
}

struct Symbolizer {
    maps: Vec<MapRegion>,
    modules: BTreeMap<PathBuf, Module>,
    python_symbols: Vec<PerfMapSymbol>,
    python_status: PythonSymbolizationStatus,
    warnings: Vec<Warning>,
}

/// Resolve native addresses of a live process to their module and symbol.
///
/// # Errors
///
/// Returns [`CpuAnalysisError`] when the process mappings are unreadable.
pub fn symbolize_native(
    report: &ProcessReport,
    addresses: &BTreeSet<u64>,
) -> Result<BTreeMap<u64, CpuStackFrame>, CpuAnalysisError> {
    let symbolizer = Symbolizer::load(report, PythonSymbolizationStatus::NotDetected, addresses)?;
    Ok(addresses
        .iter()
        .map(|address| (*address, symbolizer.symbolize(*address)))
        .collect())
}

/// Aggregate and symbolize one completed bounded CPU capture.
///
/// # Errors
///
/// Returns [`CpuAnalysisError`] when target identity, procfs mappings, Python
/// perf-map data, or public integer bounds are invalid.
pub fn analyze(
    report: &ProcessReport,
    spec: &CpuSamplingSpec,
    session_id: String,
    capture: &CpuCaptureData,
) -> Result<CpuAnalysis, CpuAnalysisError> {
    inspect::verify_target(&report.target)?;
    let totals = stack_totals(capture);
    let sampled = capture
        .stacks
        .iter()
        .flat_map(|addresses| addresses.iter().copied())
        .collect::<BTreeSet<_>>();
    let mut symbolizer = Symbolizer::load(report, capture.python_status, &sampled)?;
    // Leaf addresses differ from sample to sample, so stacks repeat far less
    // than the addresses in them: symbolize each address once.
    let frames = sampled
        .iter()
        .map(|address| (*address, symbolizer.symbolize(*address)))
        .collect::<BTreeMap<_, _>>();
    let sample_denominator = capture.observed_samples.max(1);
    let listed = usize::try_from(spec.max_groups).unwrap_or(usize::MAX);
    let stack_groups = totals
        .iter()
        .take(listed)
        .map(|total| CpuStackGroup {
            frames: capture.stacks[total.stack as usize]
                .iter()
                .map(|address| frames[address].clone())
                .collect(),
            samples: total.samples,
            proportion: ratio(total.samples, sample_denominator),
            estimated_ns: total.period_ns,
        })
        .collect::<Vec<_>>();
    let symbolization =
        summarize_symbolization(&totals, capture, &frames, symbolizer.python_status);
    let hotspots = aggregate_hotspots(
        &totals,
        capture,
        &symbolizer,
        sample_denominator,
        spec.max_groups,
    );
    let mut warnings = std::mem::take(&mut symbolizer.warnings);
    append_capture_warnings(capture, &mut warnings);
    if symbolization.python_status == PythonSymbolizationStatus::Active
        && symbolization.resolved_python_frames == 0
    {
        warnings.push(warning(
            "PYTHON_FRAMES_UNRESOLVED",
            "the CPython perf map is active, but sampled callchains contained no resolvable Python trampoline frames",
        ));
    }
    inspect::verify_target(&report.target)?;

    let result = CpuSampleInventoryResult {
        schema_version: SchemaVersion::current(),
        ok: true,
        session_id,
        status: SessionStatus::Completed,
        target: report.target.clone(),
        inventory: CpuSampleInventory {
            name: spec.name.clone(),
            sample_event: CpuSampleEvent::CpuClock,
            frequency_hz: spec.frequency_hz,
            duration_ms: spec.duration_ms,
            stack_groups,
            hotspots,
        },
        collection: collection_summary(spec, capture, &totals)?,
        symbolization,
        artifact: None,
        warnings,
    };
    Ok(CpuAnalysis { result, frames })
}

fn collection_summary(
    spec: &CpuSamplingSpec,
    capture: &CpuCaptureData,
    totals: &[StackTotal],
) -> Result<CpuSampleCollectionSummary, CpuAnalysisError> {
    let grouped_samples = totals.iter().map(|total| total.samples).sum::<u64>();
    let cpu_time_ns = totals.iter().map(|total| total.period_ns).sum::<u64>();
    Ok(CpuSampleCollectionSummary {
        completeness: if capture_is_complete(capture, grouped_samples) {
            CpuCaptureCompleteness::Complete
        } else {
            CpuCaptureCompleteness::Incomplete
        },
        observed_samples: capture.observed_samples,
        grouped_samples,
        lost_samples: capture.lost_samples,
        groups: u64::try_from(totals.len()).map_err(|_| CpuAnalysisError::Limit {
            name: "group count",
            value: u64::MAX,
        })?,
        elapsed_ns: u64::try_from(capture.elapsed.as_nanos()).unwrap_or(u64::MAX),
        cpu_time_ns,
        stack_depth: spec.stack_depth,
        truncated_stacks: capture.truncated_stacks,
        threads_observed: u32::try_from(capture.threads_observed).map_err(|_| {
            CpuAnalysisError::Limit {
                name: "observed thread count",
                value: u64::MAX,
            }
        })?,
        threads_attached: u32::try_from(capture.threads_attached).map_err(|_| {
            CpuAnalysisError::Limit {
                name: "attached thread count",
                value: u64::MAX,
            }
        })?,
        thread_capacity: spec.max_threads,
    })
}

/// Every distinct stack's samples and periods, most samples first.
fn stack_totals(capture: &CpuCaptureData) -> Vec<StackTotal> {
    let mut totals = BTreeMap::<u32, (u64, u64)>::new();
    for sample in &capture.samples {
        let entry = totals.entry(sample.stack).or_default();
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(sample.period_ns);
    }
    let mut totals = totals
        .into_iter()
        .map(|(stack, (samples, period_ns))| StackTotal {
            stack,
            samples,
            period_ns,
        })
        .collect::<Vec<_>>();
    totals.sort_by(|left, right| {
        right.samples.cmp(&left.samples).then_with(|| {
            capture.stacks[left.stack as usize].cmp(&capture.stacks[right.stack as usize])
        })
    });
    totals
}

/// Write every sample in time order as JSON lines: each frame once, before
/// the first stack with its address, and each stack once, before the first
/// sample that uses it. Returns the lines written.
///
/// # Errors
///
/// Returns the writer's I/O error.
pub fn write_records(
    capture: &CpuCaptureData,
    frames: &BTreeMap<u64, CpuStackFrame>,
    pid: u32,
    writer: &mut impl Write,
) -> io::Result<u64> {
    let mut order = (0..capture.samples.len()).collect::<Vec<_>>();
    order.sort_by_key(|index| capture.samples[*index].timestamp_ns);
    let mut written = BTreeSet::new();
    let mut frames_written = BTreeSet::new();
    let mut lines = 0_u64;
    let mut line = |record: &CpuSampleRecord, writer: &mut dyn Write| -> io::Result<()> {
        serde_json::to_writer(&mut *writer, record).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
        lines += 1;
        Ok(())
    };
    for index in order {
        let sample = capture.samples[index];
        if written.insert(sample.stack) {
            let addresses = &capture.stacks[sample.stack as usize];
            for address in addresses {
                if frames_written.insert(*address)
                    && let Some(frame) = frames.get(address)
                {
                    line(&CpuSampleRecord::Frame(frame.clone()), writer)?;
                }
            }
            line(
                &CpuSampleRecord::Stack(CpuStackRecord {
                    stack: sample.stack,
                    addresses: addresses.clone(),
                }),
                writer,
            )?;
        }
        line(
            &CpuSampleRecord::Sample(CpuSampleLine {
                timestamp_ns: sample.timestamp_ns,
                pid,
                tid: sample.thread_id,
                cpu_ns: sample.period_ns,
                stack: sample.stack,
            }),
            writer,
        )?;
    }
    Ok(lines)
}

impl Symbolizer {
    /// Load symbols only for modules and offsets that appear in `sampled`.
    /// Large runtimes map gigabytes of libraries; reading and demangling every
    /// symbol of every mapping dominated analysis time.
    fn load(
        report: &ProcessReport,
        python_status: PythonSymbolizationStatus,
        sampled: &BTreeSet<u64>,
    ) -> Result<Self, CpuAnalysisError> {
        let maps_path = PathBuf::from(format!("/proc/{}/maps", report.target.pid));
        let maps_text = fs::read_to_string(&maps_path).map_err(|source| CpuAnalysisError::Io {
            path: maps_path.clone(),
            source,
        })?;
        let maps = parse_executable_maps(&maps_text, &maps_path)?;
        let mut modules = BTreeMap::new();
        let mut warnings = Vec::new();
        let mut offsets = BTreeMap::<&PathBuf, BTreeSet<u64>>::new();
        for address in sampled {
            if let Some(mapping) = maps
                .iter()
                .find(|mapping| *address >= mapping.start && *address < mapping.end)
            {
                offsets
                    .entry(&mapping.path)
                    .or_default()
                    .insert(mapping.file_offset + (address - mapping.start));
            }
        }
        for (path, offsets) in offsets {
            match load_module(path, &offsets) {
                Ok(module) => {
                    modules.insert(path.clone(), module);
                }
                Err(message) => warnings.push(warning(
                    "NATIVE_MODULE_UNAVAILABLE",
                    &format!("could not symbolize {}: {message}", path.display()),
                )),
            }
        }
        let (python_symbols, python_status) = load_python_symbols(report, python_status)?;
        Ok(Self {
            maps,
            modules,
            python_symbols,
            python_status,
            warnings,
        })
    }

    fn symbolize(&self, address: u64) -> CpuStackFrame {
        if let Some(symbol) = find_perf_symbol(&self.python_symbols, address) {
            return CpuStackFrame {
                address,
                module_path: None,
                build_id: None,
                file_offset: None,
                symbol: Some(symbol.name.clone()),
                symbol_offset: Some(address - symbol.start),
                language: CpuFrameLanguage::Python,
                source_path: None,
                line: None,
            };
        }
        let Some(mapping) = self
            .maps
            .iter()
            .find(|mapping| address >= mapping.start && address < mapping.end)
        else {
            return unresolved_frame(address);
        };
        let file_offset = mapping.file_offset + (address - mapping.start);
        let module = self.modules.get(&mapping.path);
        let symbol = module.and_then(|module| module.symbols.get(&file_offset));
        CpuStackFrame {
            address,
            module_path: Some(mapping.path.to_string_lossy().into_owned()),
            build_id: module.and_then(|module| module.build_id.clone()),
            file_offset: Some(file_offset),
            symbol: symbol.map(|symbol| symbol.name.clone()),
            symbol_offset: symbol.map(|symbol| file_offset - symbol.file_offset),
            language: CpuFrameLanguage::Native,
            source_path: None,
            line: None,
        }
    }
}

/// Samples and on-CPU time with an address on the stack (inclusive) and as
/// the leaf (exclusive).
#[derive(Default)]
struct AddressTotal {
    inclusive: u64,
    exclusive: u64,
    inclusive_ns: u64,
    exclusive_ns: u64,
}

/// Hotspots over every stack; `max_hotspots` of them are listed.
fn aggregate_hotspots(
    totals: &[StackTotal],
    capture: &CpuCaptureData,
    symbolizer: &Symbolizer,
    denominator: u64,
    max_hotspots: u64,
) -> Vec<CpuHotspot> {
    let mut counts = BTreeMap::<u64, AddressTotal>::new();
    for total in totals {
        let stack = &capture.stacks[total.stack as usize];
        if let Some(address) = stack.first() {
            let entry = counts.entry(*address).or_default();
            entry.exclusive = entry.exclusive.saturating_add(total.samples);
            entry.exclusive_ns = entry.exclusive_ns.saturating_add(total.period_ns);
        }
        let mut seen = BTreeSet::new();
        for address in stack {
            if seen.insert(*address) {
                let entry = counts.entry(*address).or_default();
                entry.inclusive = entry.inclusive.saturating_add(total.samples);
                entry.inclusive_ns = entry.inclusive_ns.saturating_add(total.period_ns);
            }
        }
    }
    let mut hotspots = counts
        .into_iter()
        .map(|(address, total)| {
            let (inclusive, exclusive) = (total.inclusive, total.exclusive);
            let frame = symbolizer.symbolize(address);
            let (entry_selector_hint, return_selector_hint) = selector_hints(&frame);
            CpuHotspot {
                frame,
                inclusive_samples: inclusive,
                exclusive_samples: exclusive,
                inclusive_proportion: ratio(inclusive, denominator),
                exclusive_proportion: ratio(exclusive, denominator),
                inclusive_estimated_ns: total.inclusive_ns,
                exclusive_estimated_ns: total.exclusive_ns,
                entry_selector_hint,
                return_selector_hint,
            }
        })
        .collect::<Vec<_>>();
    hotspots.sort_by(|left, right| {
        right
            .inclusive_samples
            .cmp(&left.inclusive_samples)
            .then_with(|| right.exclusive_samples.cmp(&left.exclusive_samples))
            .then_with(|| left.frame.address.cmp(&right.frame.address))
    });
    hotspots.truncate(usize::try_from(max_hotspots).unwrap_or(usize::MAX));
    hotspots
}

fn selector_hints(frame: &CpuStackFrame) -> (Option<String>, Option<String>) {
    if frame.language != CpuFrameLanguage::Native {
        return (None, None);
    }
    let (Some(path), Some(offset), Some(symbol_offset)) =
        (&frame.module_path, frame.file_offset, frame.symbol_offset)
    else {
        return (None, None);
    };
    let Some(symbol_start) = offset.checked_sub(symbol_offset) else {
        return (None, None);
    };
    (
        Some(format!("uprobe:{path}:+0x{symbol_start:x}:entry")),
        Some(format!("uprobe:{path}:+0x{symbol_start:x}:return")),
    )
}

/// Frames over every distinct stack, resolved or not.
fn summarize_symbolization(
    totals: &[StackTotal],
    capture: &CpuCaptureData,
    frames: &BTreeMap<u64, CpuStackFrame>,
    python_status: PythonSymbolizationStatus,
) -> CpuSymbolizationSummary {
    let mut summary = CpuSymbolizationSummary {
        total_frames: 0,
        resolved_native_frames: 0,
        resolved_python_frames: 0,
        unresolved_frames: 0,
        python_status,
    };
    for total in totals {
        for frame in capture.stacks[total.stack as usize]
            .iter()
            .filter_map(|address| frames.get(address))
        {
            summary.total_frames += 1;
            match (frame.language, frame.symbol.is_some()) {
                (CpuFrameLanguage::Native, true) => summary.resolved_native_frames += 1,
                (CpuFrameLanguage::Python, true) => summary.resolved_python_frames += 1,
                _ => summary.unresolved_frames += 1,
            }
        }
    }
    summary
}

fn append_capture_warnings(capture: &CpuCaptureData, warnings: &mut Vec<Warning>) {
    if capture.lost_samples != 0 {
        warnings.push(warning(
            "CPU_SAMPLES_LOST",
            &format!("perf reported {} lost samples", capture.lost_samples),
        ));
    }
    if capture.throttled_records != 0 {
        warnings.push(warning(
            "CPU_SAMPLING_THROTTLED",
            &format!(
                "perf reported {} throttle records",
                capture.throttled_records
            ),
        ));
    }
    if !capture.skipped_threads.is_empty() {
        warnings.push(warning(
            "CPU_THREADS_NOT_ATTACHED",
            &format!(
                "{} observed threads exited or exceeded max_threads before attachment",
                capture.skipped_threads.len()
            ),
        ));
    }
}

fn capture_is_complete(capture: &CpuCaptureData, grouped_samples: u64) -> bool {
    capture.lost_samples == 0
        && capture.throttled_records == 0
        && capture.skipped_threads.is_empty()
        && grouped_samples == capture.observed_samples
}

fn parse_executable_maps(text: &str, path: &Path) -> Result<Vec<MapRegion>, CpuAnalysisError> {
    text.lines()
        .filter_map(|line| match parse_map_line(line, path) {
            Ok(Some(mapping)) => Some(Ok(mapping)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn parse_map_line(line: &str, path: &Path) -> Result<Option<MapRegion>, CpuAnalysisError> {
    let mut fields = line.split_whitespace();
    let range = required_field(&mut fields, path, "address range")?;
    let permissions = required_field(&mut fields, path, "permissions")?;
    let offset = required_field(&mut fields, path, "file offset")?;
    let _device = required_field(&mut fields, path, "device")?;
    let _inode = required_field(&mut fields, path, "inode")?;
    let mapped_path = fields.collect::<Vec<_>>().join(" ");
    if mapped_path.is_empty() {
        return Ok(None);
    }
    if !permissions.contains('x') || !mapped_path.starts_with('/') {
        return Ok(None);
    }
    let mapped_path = mapped_path
        .strip_suffix(" (deleted)")
        .unwrap_or(&mapped_path);
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| invalid_maps(path, "invalid address range"))?;
    let start = parse_hex(start, path, "invalid mapping start")?;
    let end = parse_hex(end, path, "invalid mapping end")?;
    let file_offset = parse_hex(offset, path, "invalid mapping file offset")?;
    if start >= end {
        return Err(invalid_maps(path, "mapping start must precede its end"));
    }
    Ok(Some(MapRegion {
        start,
        end,
        file_offset,
        path: PathBuf::from(mapped_path),
    }))
}

fn required_field<'a>(
    fields: &mut impl Iterator<Item = &'a str>,
    path: &Path,
    name: &str,
) -> Result<&'a str, CpuAnalysisError> {
    fields
        .next()
        .ok_or_else(|| invalid_maps(path, &format!("missing {name}")))
}

fn invalid_maps(path: &Path, reason: &str) -> CpuAnalysisError {
    CpuAnalysisError::InvalidMaps {
        path: path.to_owned(),
        reason: reason.to_owned(),
    }
}

fn parse_hex(value: &str, path: &Path, reason: &str) -> Result<u64, CpuAnalysisError> {
    u64::from_str_radix(value, 16).map_err(|_| invalid_maps(path, reason))
}

fn load_module(path: &Path, offsets: &BTreeSet<u64>) -> Result<Module, String> {
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let file = object::File::parse(bytes.as_slice()).map_err(|error| error.to_string())?;
    let build_id = file
        .build_id()
        .map_err(|error| error.to_string())?
        .map(hex_encode);
    let mut table = BTreeMap::<u64, RawSymbol<'_>>::new();
    for symbol in file.dynamic_symbols().chain(file.symbols()) {
        if !symbol.is_definition() || symbol.kind() != SymbolKind::Text {
            continue;
        }
        let Ok(name) = symbol.name() else {
            continue;
        };
        let Some(file_offset) = virtual_address_to_file_offset(&file, symbol.address()) else {
            continue;
        };
        table
            .entry(file_offset)
            .and_modify(|current| current.size = current.size.max(symbol.size()))
            .or_insert(RawSymbol {
                file_offset,
                size: symbol.size(),
                name,
            });
    }
    let table = table.into_values().collect::<Vec<_>>();
    let mut demangled = BTreeMap::<u64, String>::new();
    let mut symbols = BTreeMap::new();
    for &offset in offsets {
        let Some(symbol) = find_module_symbol(&table, offset) else {
            continue;
        };
        let name = demangled
            .entry(symbol.file_offset)
            .or_insert_with(|| demangle_cpp(symbol.name).unwrap_or_else(|| symbol.name.to_owned()))
            .clone();
        symbols.insert(
            offset,
            ResolvedSymbol {
                file_offset: symbol.file_offset,
                name,
            },
        );
    }
    Ok(Module { build_id, symbols })
}

fn virtual_address_to_file_offset(file: &object::File<'_>, address: u64) -> Option<u64> {
    file.segments().find_map(|segment| {
        let delta = address.checked_sub(segment.address())?;
        let (file_offset, file_size) = segment.file_range();
        (delta < file_size).then(|| file_offset + delta)
    })
}

fn find_module_symbol<'s, 'a>(
    symbols: &'s [RawSymbol<'a>],
    offset: u64,
) -> Option<&'s RawSymbol<'a>> {
    let index = symbols.partition_point(|symbol| symbol.file_offset <= offset);
    let symbol = symbols.get(index.checked_sub(1)?)?;
    let next_start = symbols.get(index).map(|next| next.file_offset);
    let within_size = symbol.size != 0 && offset - symbol.file_offset < symbol.size;
    let before_next = symbol.size == 0 && next_start.is_none_or(|next| offset < next);
    (within_size || before_next).then_some(symbol)
}

fn load_python_symbols(
    report: &ProcessReport,
    detected_status: PythonSymbolizationStatus,
) -> Result<(Vec<PerfMapSymbol>, PythonSymbolizationStatus), CpuAnalysisError> {
    if matches!(
        detected_status,
        PythonSymbolizationStatus::NotDetected | PythonSymbolizationStatus::Unsupported
    ) {
        return Ok((Vec::new(), detected_status));
    }
    let path = PathBuf::from(format!(
        "/proc/{}/root/tmp/perf-{}.map",
        report.target.pid, report.target.pid
    ));
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Ok((Vec::new(), PythonSymbolizationStatus::Inactive));
        }
        Err(source) => return Err(CpuAnalysisError::Io { path, source }),
    };
    if metadata.len() > MAX_PERF_MAP_BYTES {
        return Err(CpuAnalysisError::Limit {
            name: "Python perf map bytes",
            value: metadata.len(),
        });
    }
    let bytes = fs::read(&path).map_err(|source| CpuAnalysisError::Io {
        path: path.clone(),
        source,
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CpuAnalysisError::InvalidUtf8 { path: path.clone() })?;
    let symbols = parse_perf_map(text, &path)?;
    let status = if symbols.is_empty() {
        PythonSymbolizationStatus::Inactive
    } else {
        PythonSymbolizationStatus::Active
    };
    Ok((symbols, status))
}

fn parse_perf_map(text: &str, path: &Path) -> Result<Vec<PerfMapSymbol>, CpuAnalysisError> {
    let mut symbols = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.splitn(3, ' ');
        let start = fields.next().unwrap_or_default();
        let size = fields.next().unwrap_or_default();
        let name = fields.next().unwrap_or_default();
        let start =
            u64::from_str_radix(start, 16).map_err(|_| CpuAnalysisError::InvalidPerfMap {
                path: path.to_owned(),
                reason: format!("line {} has an invalid address", index + 1),
            })?;
        let size = u64::from_str_radix(size, 16).map_err(|_| CpuAnalysisError::InvalidPerfMap {
            path: path.to_owned(),
            reason: format!("line {} has an invalid size", index + 1),
        })?;
        if size == 0 || name.is_empty() {
            return Err(CpuAnalysisError::InvalidPerfMap {
                path: path.to_owned(),
                reason: format!("line {} has an empty symbol or zero size", index + 1),
            });
        }
        let end = start
            .checked_add(size)
            .ok_or_else(|| CpuAnalysisError::InvalidPerfMap {
                path: path.to_owned(),
                reason: format!("line {} address range overflows", index + 1),
            })?;
        symbols.push(PerfMapSymbol {
            start,
            end,
            name: name.to_owned(),
        });
    }
    symbols.sort_by_key(|symbol| symbol.start);
    Ok(symbols)
}

fn find_perf_symbol(symbols: &[PerfMapSymbol], address: u64) -> Option<&PerfMapSymbol> {
    let index = symbols.partition_point(|symbol| symbol.start <= address);
    let symbol = symbols.get(index.checked_sub(1)?)?;
    (address < symbol.end).then_some(symbol)
}

fn unresolved_frame(address: u64) -> CpuStackFrame {
    CpuStackFrame {
        address,
        module_path: None,
        build_id: None,
        file_offset: None,
        symbol: None,
        symbol_offset: None,
        language: CpuFrameLanguage::Unknown,
        source_path: None,
        line: None,
    }
}

fn warning(code: &str, message: &str) -> Warning {
    Warning {
        code: code.to_owned(),
        message: message.to_owned(),
        details: BTreeMap::new(),
    }
}

fn demangle_cpp(name: &str) -> Option<String> {
    if !name.starts_with("_Z") {
        return None;
    }
    CppSymbol::new(name)
        .ok()?
        .demangle(&DemangleOptions::default())
        .ok()
}

fn hex_encode(bytes: &[u8]) -> String {
    use fmt::Write as _;

    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    output
}

#[allow(clippy::cast_precision_loss)]
fn ratio(numerator: u64, denominator: u64) -> f64 {
    numerator as f64 / denominator as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[inline(never)]
    fn xprobe_lazy_symbol_marker() -> u64 {
        std::hint::black_box(7)
    }

    #[test]
    fn resolves_only_sampled_offsets_against_the_full_symbol_table() {
        let marker: fn() -> u64 = xprobe_lazy_symbol_marker;
        let address = marker as usize as u64;
        let maps_path = PathBuf::from("/proc/self/maps");
        let maps = parse_executable_maps(&fs::read_to_string(&maps_path).unwrap(), &maps_path)
            .expect("own maps parse");
        let mapping = maps
            .iter()
            .find(|mapping| address >= mapping.start && address < mapping.end)
            .expect("marker is mapped executable code");
        let offset = mapping.file_offset + (address - mapping.start);
        let module = load_module(&mapping.path, &BTreeSet::from([offset, offset + 1]))
            .expect("test binary loads");
        assert_eq!(module.symbols.len(), 2);
        let symbol = &module.symbols[&offset];
        assert!(
            symbol.name.contains("xprobe_lazy_symbol_marker"),
            "{}",
            symbol.name
        );
        assert_eq!(symbol.file_offset, offset);
        assert_eq!(module.symbols[&(offset + 1)].file_offset, offset);
    }

    /// Stacks 0 = [1, 2], 1 = [3, 4], 2 = [5, 6]; each sample one 1 ms
    /// period, at the time given.
    fn capture(samples: &[(u32, u64)]) -> CpuCaptureData {
        CpuCaptureData {
            samples: samples
                .iter()
                .map(|(stack, timestamp_ns)| RawCpuSample {
                    thread_id: 1,
                    timestamp_ns: *timestamp_ns,
                    period_ns: 1_000_000,
                    stack: *stack,
                })
                .collect(),
            stacks: vec![vec![1, 2], vec![3, 4], vec![5, 6]],
            elapsed: Duration::from_secs(1),
            observed_samples: samples.len() as u64,
            lost_samples: 0,
            truncated_stacks: 0,
            throttled_records: 0,
            threads_observed: 1,
            threads_attached: 1,
            skipped_threads: Vec::new(),
            python_status: PythonSymbolizationStatus::NotDetected,
        }
    }

    #[test]
    fn counts_every_stack_heaviest_first_with_its_cpu_time() {
        let capture = capture(&[(0, 1), (1, 2), (0, 3), (2, 4), (1, 5), (0, 6)]);
        let totals = stack_totals(&capture)
            .into_iter()
            .map(|total| (total.stack, total.samples, total.period_ns))
            .collect::<Vec<_>>();
        assert_eq!(
            totals,
            [(0, 3, 3_000_000), (1, 2, 2_000_000), (2, 1, 1_000_000)]
        );
    }

    #[test]
    fn writes_samples_in_time_order_with_each_stack_first() {
        let capture = capture(&[(1, 20), (0, 10), (1, 30)]);
        let frames = capture
            .stacks
            .iter()
            .flatten()
            .map(|address| (*address, unresolved_frame(*address)))
            .collect::<BTreeMap<_, _>>();
        let mut text = Vec::new();
        assert_eq!(write_records(&capture, &frames, 7, &mut text).unwrap(), 9);
        let shape = String::from_utf8(text)
            .unwrap()
            .lines()
            .map(
                |line| match serde_json::from_str::<CpuSampleRecord>(line).unwrap() {
                    CpuSampleRecord::Frame(frame) => format!("frame {}", frame.address),
                    CpuSampleRecord::Stack(stack) => format!("stack {}", stack.stack),
                    CpuSampleRecord::Sample(sample) => {
                        format!("sample {} at {}", sample.stack, sample.timestamp_ns)
                    }
                },
            )
            .collect::<Vec<_>>();
        assert_eq!(
            shape,
            [
                "frame 1",
                "frame 2",
                "stack 0",
                "sample 0 at 10",
                "frame 3",
                "frame 4",
                "stack 1",
                "sample 1 at 20",
                "sample 1 at 30"
            ]
        );
    }

    #[test]
    fn parses_executable_maps_with_spaces_and_deleted_suffixes() {
        let mappings = parse_executable_maps(
            "55550000-55551000 r-xp 00001000 08:01 42 /tmp/app name (deleted)\n\
             7fff0000-7fff1000 rw-p 00000000 00:00 0 [stack]\n",
            Path::new("maps"),
        )
        .unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].path, PathBuf::from("/tmp/app name"));
        assert_eq!(mappings[0].file_offset, 0x1000);
    }

    #[test]
    fn parses_and_resolves_python_perf_map_symbols() {
        let symbols = parse_perf_map(
            "7f000000 20 py::worker (/srv/app.py:7)\n7f000020 10 py::leaf\n",
            Path::new("perf.map"),
        )
        .unwrap();
        assert_eq!(
            find_perf_symbol(&symbols, 0x7f00_0005).unwrap().name,
            "py::worker (/srv/app.py:7)"
        );
        assert!(find_perf_symbol(&symbols, 0x7f00_0030).is_none());
    }

    #[test]
    fn selector_hints_use_the_resolved_symbol_start() {
        let frame = CpuStackFrame {
            address: 0x7f00_0042,
            module_path: Some("/tmp/native workload".to_owned()),
            build_id: None,
            file_offset: Some(0x1642),
            symbol: Some("hot_loop".to_owned()),
            symbol_offset: Some(0x42),
            language: CpuFrameLanguage::Native,
            source_path: None,
            line: None,
        };
        assert_eq!(
            selector_hints(&frame),
            (
                Some("uprobe:/tmp/native workload:+0x1600:entry".to_owned()),
                Some("uprobe:/tmp/native workload:+0x1600:return".to_owned()),
            )
        );
    }

    #[test]
    fn unresolved_native_frames_do_not_claim_function_boundaries() {
        let frame = CpuStackFrame {
            address: 0x7f00_0042,
            module_path: Some("/tmp/native".to_owned()),
            build_id: None,
            file_offset: Some(0x1642),
            symbol: None,
            symbol_offset: None,
            language: CpuFrameLanguage::Native,
            source_path: None,
            line: None,
        };
        assert_eq!(selector_hints(&frame), (None, None));
    }
}
