use schemars::{Schema, schema_for};

use crate::{
    AggregateInventoryResult, CapabilityReport, CaptureManifest, CpuSampleInventoryResult,
    CpuSampleRecord, CpuSamplingSpec, CpuSamplingValidationResult, DiscoveryResult, ErrorResponse,
    Event, HostCaptureResult, MeasurementGraphResult, MeasurementGraphSpec,
    MeasurementGraphValidationResult, MeasurementResult, MeasurementSpec, ProcessReport,
    PythonSampleRecord, PythonSampleResult, ResolvedProbe, SyscallAggregateResult,
    SyscallAggregateSpec, SyscallAggregateValidationResult, TraceExportResult, TriageResult,
    TriggerResult, ValidationResult,
};

#[must_use]
pub fn generated_schemas() -> [(&'static str, Schema); 27] {
    [
        ("event.schema.json", schema_for!(Event)),
        ("capture-manifest.schema.json", schema_for!(CaptureManifest)),
        ("error.schema.json", schema_for!(ErrorResponse)),
        ("measurement-spec.schema.json", schema_for!(MeasurementSpec)),
        (
            "measurement-result.schema.json",
            schema_for!(MeasurementResult),
        ),
        (
            "aggregate-inventory-result.schema.json",
            schema_for!(AggregateInventoryResult),
        ),
        (
            "cpu-sampling-spec.schema.json",
            schema_for!(CpuSamplingSpec),
        ),
        (
            "cpu-sample-inventory-result.schema.json",
            schema_for!(CpuSampleInventoryResult),
        ),
        (
            "cpu-sampling-validate.schema.json",
            schema_for!(CpuSamplingValidationResult),
        ),
        (
            "syscall-aggregate-spec.schema.json",
            schema_for!(SyscallAggregateSpec),
        ),
        (
            "syscall-aggregate-result.schema.json",
            schema_for!(SyscallAggregateResult),
        ),
        (
            "syscall-aggregate-validate.schema.json",
            schema_for!(SyscallAggregateValidationResult),
        ),
        ("capability.schema.json", schema_for!(CapabilityReport)),
        ("discover.schema.json", schema_for!(DiscoveryResult)),
        ("inspect.schema.json", schema_for!(ProcessReport)),
        ("host-capture.schema.json", schema_for!(HostCaptureResult)),
        ("resolve.schema.json", schema_for!(ResolvedProbe)),
        ("validate.schema.json", schema_for!(ValidationResult)),
        ("trace-export.schema.json", schema_for!(TraceExportResult)),
        (
            "python-sample-result.schema.json",
            schema_for!(PythonSampleResult),
        ),
        (
            "python-sample-record.schema.json",
            schema_for!(PythonSampleRecord),
        ),
        (
            "cpu-sample-record.schema.json",
            schema_for!(CpuSampleRecord),
        ),
        ("triage-result.schema.json", schema_for!(TriageResult)),
        ("trigger-result.schema.json", schema_for!(TriggerResult)),
        (
            "measurement-graph-spec.schema.json",
            schema_for!(MeasurementGraphSpec),
        ),
        (
            "measurement-graph-validate.schema.json",
            schema_for!(MeasurementGraphValidationResult),
        ),
        (
            "measurement-graph-result.schema.json",
            schema_for!(MeasurementGraphResult),
        ),
    ]
}
