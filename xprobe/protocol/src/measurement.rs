use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{Event, ExportFormat, SchemaVersion, SchemaVersion3, Warning};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetIdentity {
    pub pid: u32,
    pub process_start_time: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchPolicy {
    Exact,
    FirstAfter,
    Nearest,
    StackNested,
    StreamOrder,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementMode {
    #[default]
    Exact,
    Aggregate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MeasurementSpec {
    pub schema_version: SchemaVersion,
    pub name: Option<String>,
    pub target: TargetIdentity,
    pub start_selector: String,
    pub end_selector: String,
    pub match_policy: MatchPolicy,
    pub samples: Option<u64>,
    pub duration_ms: Option<u64>,
    pub timeout_ms: u64,
    #[serde(default)]
    pub max_events: Option<u64>,
    #[serde(default)]
    pub measurement_mode: MeasurementMode,
    #[serde(default)]
    pub max_groups: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Completed,
    TimedOut,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MeasurementResult {
    pub schema_version: SchemaVersion3,
    pub ok: bool,
    pub session_id: String,
    pub status: SessionStatus,
    pub measurement: Measurement,
    pub quality: ResultQuality,
    pub correlation: CorrelationSummary,
    pub clock: ClockQuality,
    pub collection: CollectionSummary,
    pub evidence: Evidence,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}

/// Matched pair evidence. `summary` keeps representative exemplars inline and
/// references the bounded capture artifact; `full` also inlines every pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub mode: EvidenceMode,
    pub exemplars: Vec<EvidenceExemplar>,
    pub pairs: Option<Vec<MatchedEventPair>>,
    pub artifact: Option<EvidenceArtifact>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMode {
    #[default]
    Summary,
    Full,
}

/// One matched pair selected for a latency rank. Ranks use the same
/// nearest-rank indices as `measurement.latency_ns`, so an exemplar's latency
/// equals the reported statistic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceExemplar {
    pub ranks: Vec<LatencyRank>,
    pub pair: MatchedEventPair,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LatencyRank {
    Min,
    P50,
    P90,
    P99,
    Max,
}

/// Bounded capture written by `measure`; re-correlate it with `measure --input`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceArtifact {
    pub path: String,
    pub format: ExportFormat,
    pub events: u64,
}

/// Deterministic interpretation of the result's quality fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResultQuality {
    pub verdict: QualityVerdict,
    pub issues: Vec<QualityIssue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QualityVerdict {
    /// No caution-level issue; info issues may still be listed.
    Good,
    /// At least one issue limits how the latency may be interpreted.
    Caution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QualityIssue {
    pub code: String,
    pub severity: QualitySeverity,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QualitySeverity {
    Info,
    Caution,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MatchedEventPair {
    pub start: Event,
    pub end: Event,
    pub latency_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Measurement {
    pub name: Option<String>,
    pub samples: SampleSummary,
    pub latency_ns: LatencyStatistics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SampleSummary {
    pub matched: u64,
    pub unmatched_start: u64,
    pub unmatched_end: u64,
    pub ambiguous: u64,
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LatencyStatistics {
    pub min: u64,
    pub mean: f64,
    pub p50: u64,
    pub p90: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationConfidence {
    Exact,
    High,
    Heuristic,
    Ambiguous,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CorrelationSummary {
    pub method: String,
    pub confidence: CorrelationConfidence,
    pub score: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClockQuality {
    pub alignment: String,
    pub estimated_error_ns: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CollectionSummary {
    pub completeness: CaptureCompleteness,
    /// The UUID behind each CUDA device ordinal in the events; empty when the
    /// capture had no CUDA source or the driver did not report UUIDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cuda_devices: Vec<CudaDevice>,
    /// Maps the events' host-clock timestamps to wall time, for live
    /// captures and inputs whose manifest recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wall_clock: Option<WallClock>,
    /// Results written before xprobe recorded coverage read as unverified.
    #[serde(default)]
    pub coverage: CaptureCoverage,
    pub host_events: u64,
    pub cuda_events: u64,
    pub dropped_events: u64,
    pub cupti: Option<CuptiCollectionSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCompleteness {
    Complete,
}

/// The wall clock read against `CLOCK_MONOTONIC`: `realtime_ns` is
/// `CLOCK_REALTIME` (nanoseconds since the Unix epoch, UTC) when
/// `CLOCK_MONOTONIC` was `monotonic_ns`, to within `uncertainty_ns`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClockAnchor {
    pub monotonic_ns: u64,
    pub realtime_ns: u64,
    pub uncertainty_ns: u64,
}

/// Wall-clock anchors at the start and end of a capture. A host-clock
/// timestamp `t` is `realtime_ns + (t - monotonic_ns)` from the nearer
/// anchor; when the two anchors' offsets differ, the wall clock was stepped
/// or slewed during the capture and wall times carry that error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WallClock {
    pub start: ClockAnchor,
    pub end: ClockAnchor,
}

/// One CUDA device as the target saw it. `device_id` is the process's CUDA
/// ordinal, which `CUDA_VISIBLE_DEVICES` renumbers; the UUID names the
/// physical GPU across processes and in `nvidia-smi`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CudaDevice {
    pub device_id: u32,
    /// `GPU-…`, or `MIG-…` for a MIG instance, as `nvidia-smi -L` prints.
    pub uuid: String,
    /// The physical GPU's `GPU-…` UUID when `uuid` names a MIG instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_uuid: Option<String>,
    /// The device attributes a theoretical occupancy needs, from
    /// `cuDeviceGetAttribute`; absent when the driver did not report them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<CudaDeviceLimits>,
}

/// Per-device limits from `cuDeviceGetAttribute`. Under MIG they describe
/// the instance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CudaDeviceLimits {
    pub compute_capability_major: u32,
    pub compute_capability_minor: u32,
    pub multiprocessor_count: u32,
    pub warp_size: u32,
    pub max_threads_per_multiprocessor: u32,
    pub max_blocks_per_multiprocessor: u32,
    pub max_registers_per_multiprocessor: u32,
    pub max_registers_per_block: u32,
    /// Bytes.
    pub max_shared_memory_per_multiprocessor: u32,
    /// Bytes a block can use after opting in.
    pub max_shared_memory_per_block_optin: u32,
    /// Bytes the driver reserves for each block.
    pub reserved_shared_memory_per_block: u32,
}

/// What is known about which events the capture could have recorded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureCoverage {
    pub source: CoverageSource,
    /// Every kernel, copy, and memset on the target was recorded, so stream
    /// order can see each activity's true successor.
    pub all_gpu_activity: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageSource {
    /// Collected live by this command.
    Live,
    /// Read from one artifact without a manifest.
    #[default]
    Unverified,
    /// Read from artifacts whose capture manifests match them.
    Manifest,
    /// Merged from artifacts without manifests that place them in one window
    /// of one target.
    UnverifiedMerge,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CuptiCollectionSummary {
    pub record_capacity: u64,
    pub observed_records: u64,
    pub retained_records: u64,
    pub dropped_records: u64,
    pub buffer_utilization: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateInventoryResult {
    pub schema_version: SchemaVersion3,
    pub ok: bool,
    pub session_id: String,
    pub status: SessionStatus,
    pub inventory: AggregateInventory,
    pub collection: AggregateCollectionSummary,
    /// An aggregate that returns has every activity counted; issues are
    /// limits on reading the groups.
    pub quality: ResultQuality,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateInventory {
    pub name: Option<String>,
    pub start_selector: String,
    pub end_selector: String,
    pub groups: Vec<AggregateGroup>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateGroup {
    pub activity: AggregateActivity,
    pub name: Option<String>,
    pub name_complete: Option<bool>,
    pub device_id: Option<u32>,
    pub memcpy_kind: Option<crate::MemcpyKind>,
    /// Source and destination memory of memcpy groups; `null` for other
    /// activity or when the Agent did not report memory kinds.
    pub src_memory: Option<crate::MemoryKind>,
    pub dst_memory: Option<crate::MemoryKind>,
    pub start_selector_hint: String,
    pub end_selector_hint: String,
    pub count: u64,
    pub duration_ns: AggregateDuration,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AggregateActivity {
    Kernel,
    Memcpy,
    Memset,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateDuration {
    pub min: u64,
    pub mean: f64,
    pub max: u64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AggregateCollectionSummary {
    pub completeness: CaptureCompleteness,
    /// The UUID behind each CUDA device ordinal in the groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cuda_devices: Vec<CudaDevice>,
    pub observed_activities: u64,
    pub grouped_activities: u64,
    pub dropped_activities: u64,
    pub group_capacity: u64,
    pub groups: u64,
    pub occupied_slots: u64,
    pub table_utilization: f64,
}
