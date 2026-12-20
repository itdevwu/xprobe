//! Evidence output: artifact paths, finishing a measurement, and trace export.

use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use xprobe_exporter::{ChromeTraceOptions, events_to_chrome_trace, events_to_jsonl};
use xprobe_protocol::{ErrorCode, Event, EvidenceArtifact, EvidenceMode, ExportFormat};

use super::{MeasurementExecution, emit_measurement};
use crate::{
    args::ExportFormatArg,
    coverage::{self, CaptureRecord},
    dev::write_export_file,
    failure::{CommandFailure, emit_command_failure},
};

#[derive(Debug, Clone, Copy)]
pub(super) struct EvidenceOutput<'a> {
    pub(super) events_out: Option<&'a Path>,
    pub(super) format: Option<ExportFormatArg>,
    pub(super) mode: EvidenceMode,
}

impl EvidenceOutput<'_> {
    pub(super) const fn requests_artifact(&self) -> bool {
        self.events_out.is_some() || self.format.is_some()
    }

    /// Resolve where the bounded capture goes. Live captures default to a
    /// private temporary file so summary output never loses evidence.
    pub(super) fn artifact_path(&self, live: bool) -> Result<Option<PathBuf>, CommandFailure> {
        if self.format.is_some() && self.events_out.is_none() {
            return Err(CommandFailure::new(
                ErrorCode::TraceExportFailed,
                "--format requires --events-out",
                true,
            ));
        }
        match self.events_out {
            Some(path) => Ok(Some(path.to_path_buf())),
            None if live => default_artifact_path().map(Some),
            None => Ok(None),
        }
    }
}

fn default_artifact_path() -> Result<PathBuf, CommandFailure> {
    Ok(private_artifact_dir()?.join("events.jsonl"))
}

/// Create a new mode `0700` directory for one command's artifacts.
pub(super) fn private_artifact_dir() -> Result<PathBuf, CommandFailure> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let directory = std::env::temp_dir().join(format!("xprobe-{}-{nanos}", std::process::id()));
    DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .map_err(|error| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!(
                    "failed to create evidence directory {}: {error}",
                    directory.display()
                ),
                true,
            )
            .with_hint("pass --events-out PATH to choose a writable artifact location")
        })?;
    Ok(directory)
}

pub(super) fn finish_measurement(
    execution: &MeasurementExecution,
    output: EvidenceOutput<'_>,
    live: bool,
    json: bool,
) -> ExitCode {
    let mut result = execution.result.clone();
    let path = match output.artifact_path(live) {
        Ok(path) => path,
        Err(error) => return emit_command_failure(error, json),
    };
    if let Some(path) = path {
        let format = output.format.unwrap_or(ExportFormatArg::Jsonl);
        if let Err(error) =
            export_measurement_capture(&execution.events, &path, format, execution.capture.as_ref())
        {
            return emit_command_failure(error, json);
        }
        result.evidence.artifact = Some(EvidenceArtifact {
            path: path.display().to_string(),
            format: protocol_export_format(format),
            events: execution.events.len() as u64,
        });
    }
    emit_measurement(result, output.mode, json)
}

pub(super) fn finish_measurement_failure(
    mut error: CommandFailure,
    output: EvidenceOutput<'_>,
    live: bool,
    json: bool,
) -> ExitCode {
    let Some(events) = error.artifact_events.take() else {
        if let Err(invalid) = output.artifact_path(false) {
            return emit_command_failure(invalid, json);
        }
        return emit_command_failure(error, json);
    };
    let path = match output.artifact_path(live) {
        Ok(Some(path)) => path,
        Ok(None) => return emit_command_failure(error, json),
        Err(invalid) => return emit_command_failure(invalid, json),
    };
    let format = output.format.unwrap_or(ExportFormatArg::Jsonl);
    if let Err(export) =
        export_measurement_capture(&events, &path, format, error.artifact_capture.as_deref())
    {
        return emit_command_failure(
            export
                .with_detail("original_error_code", error.code.to_string())
                .with_hint("the measurement also failed; rerun after fixing artifact output"),
            json,
        );
    }
    error = error
        .with_detail("artifact_path", path.display().to_string())
        .with_detail("artifact_format", export_format_name(format))
        .with_detail("artifact_event_count", events.len() as u64);
    emit_command_failure(error, json)
}

pub(super) const fn protocol_export_format(format: ExportFormatArg) -> ExportFormat {
    match format {
        ExportFormatArg::Jsonl => ExportFormat::Jsonl,
        ExportFormatArg::Chrome => ExportFormat::Chrome,
    }
}

/// Write the capture's events and, for Event JSONL, the coverage manifest
/// that lets `measure --input` reuse what the collectors reported.
pub(super) fn export_measurement_capture(
    events: &[Event],
    path: &Path,
    format: ExportFormatArg,
    capture: Option<&CaptureRecord>,
) -> Result<(), CommandFailure> {
    let artifact = match format {
        ExportFormatArg::Jsonl => events_to_jsonl(events),
        ExportFormatArg::Chrome => events_to_chrome_trace(
            events,
            ChromeTraceOptions {
                // Only a complete, loss-free capture of every activity kind
                // shows idle time.
                all_gpu_activity: capture.is_some_and(|record| {
                    record.all_gpu_activity
                        && record.dropped_records == 0
                        && record.unknown_records == 0
                        && record.record_limit_reached.is_none()
                        && !record.capture_failed
                }),
            },
        ),
    }
    .map_err(|error| CommandFailure::new(ErrorCode::TraceExportFailed, error.to_string(), false))?;
    write_export_file(path, artifact.as_bytes()).map_err(|error| {
        CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!("failed to write {}: {error}", path.display()),
            false,
        )
    })?;
    let format = protocol_export_format(format);
    // Only an Event JSONL artifact with known coverage gets a manifest; the
    // digest is computed for it alone.
    let record = capture.filter(|_| format == ExportFormat::Jsonl);
    coverage::write_manifest(
        path,
        record.map(|record| {
            (
                record,
                xprobe_exporter::manifest_artifact(
                    format,
                    events.len() as u64,
                    artifact.as_bytes(),
                ),
            )
        }),
    )
}

const fn export_format_name(format: ExportFormatArg) -> &'static str {
    match format {
        ExportFormatArg::Jsonl => "jsonl",
        ExportFormatArg::Chrome => "chrome",
    }
}

/// What an event records, apart from the session, ID, and sequence that a
/// re-export or re-decode assigns anew.
pub(super) fn event_content(event: &xprobe_protocol::Event) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut canonical = event.clone();
    canonical.session_id.clear();
    canonical.event_id.clear();
    canonical.sequence = 0;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(&canonical)
        .expect("a decoded event serializes")
        .hash(&mut hasher);
    hasher.finish()
}
