//! `measure --input A --input B --events-out PATH` without `--from`/`--to`:
//! merge saved captures of one or more processes on one host into one Event
//! JSONL or Chrome trace. Host-clock timestamps share `CLOCK_MONOTONIC`, so
//! the processes line up on one timeline.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use xprobe_collector::completed;
use xprobe_exporter::{ChromeTraceOptions, events_to_chrome_trace, events_to_jsonl};
use xprobe_protocol::{
    CaptureManifest, ErrorCode, Event, ExportFormat, SchemaVersion, TraceExportResult,
};

use crate::{
    args::ExportFormatArg,
    coverage,
    dev::write_export_file,
    evidence::{event_content, protocol_export_format},
    failure::{CommandFailure, emit_command_failure},
};

/// Captures whose wall-clock anchors put boot this far apart come from
/// different hosts or boots, where `CLOCK_MONOTONIC` times do not compare.
const BOOT_OFFSET_TOLERANCE_NS: u64 = 1_000_000_000;

pub(crate) fn run_merged_export(
    input: &[PathBuf],
    events_out: Option<&Path>,
    format: Option<ExportFormatArg>,
    json: bool,
) -> ExitCode {
    let format = format.unwrap_or(ExportFormatArg::Jsonl);
    let result = events_out
        .ok_or_else(|| {
            CommandFailure::new(
                ErrorCode::TraceExportFailed,
                "measure --input without --from and --to merges the inputs and needs --events-out",
                true,
            )
        })
        .and_then(|output| merge_export(input, output, format));
    match result {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).expect("export result must serialize")
                );
            } else {
                println!(
                    "Merged {} events into {} ({:?})",
                    result.event_count, result.output, result.format
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_command_failure(error, json),
    }
}

fn merge_export(
    input: &[PathBuf],
    output: &Path,
    format: ExportFormatArg,
) -> Result<TraceExportResult, CommandFailure> {
    let session_id = format!("xp_merge_{}", std::process::id());
    let mut by_process = BTreeMap::<u32, Vec<completed::CompletedCapture>>::new();
    let mut manifests = Vec::<Option<CaptureManifest>>::with_capacity(input.len());
    let mut identities = BTreeSet::new();
    for path in input {
        let bytes = fs::read(path)
            .map_err(|error| failure(format!("failed to read {}: {error}", path.display())))?;
        let mut capture = completed::decode(&bytes, &session_id)
            .map_err(|error| failure(format!("failed to decode {}: {error}", path.display())))?;
        let manifest = coverage::read_manifest(path, &bytes)?;
        if let Some(manifest) = manifest.as_ref() {
            coverage::check_manifest(path, manifest, &capture.events)?;
            coverage::apply_manifest(&mut capture, manifest);
        }
        let own = capture
            .events
            .iter()
            .map(event_content)
            .collect::<BTreeSet<_>>();
        if !own.is_disjoint(&identities) {
            return Err(CommandFailure::new(
                ErrorCode::TraceExportFailed,
                format!("{} repeats events given in another input", path.display()),
                true,
            ));
        }
        identities.extend(own);
        let Some(pid) = capture.events.first().map(|event| event.pid) else {
            manifests.push(manifest);
            continue;
        };
        by_process.entry(pid).or_default().push(capture);
        manifests.push(manifest);
    }
    check_one_host(&manifests)?;
    // Captures of one process merge as `measure --input` merges them, which
    // also refuses two processes that reused a PID.
    let mut events = Vec::<Event>::new();
    for (_, captures) in by_process {
        let merged =
            completed::merge(captures, &session_id).map_err(|error| failure(error.to_string()))?;
        events.extend(merged.events);
    }
    events.sort_by_key(|event| (event.timestamp_ns, event.pid, event.sequence));
    let options = ChromeTraceOptions {
        all_gpu_activity: !manifests.is_empty()
            && manifests.iter().all(|manifest| {
                manifest.as_ref().is_some_and(|manifest| {
                    manifest.all_gpu_activity
                        && manifest.dropped_records == 0
                        && manifest.unknown_records == 0
                        && manifest.record_limit_reached.is_none()
                        && !manifest.capture_failed
                })
            }),
    };
    let artifact = match format {
        ExportFormatArg::Jsonl => events_to_jsonl(&events),
        ExportFormatArg::Chrome => events_to_chrome_trace(&events, options),
    }
    .map_err(|error| failure(error.to_string()))?;
    write_export_file(output, artifact.as_bytes())
        .map_err(|error| failure(format!("failed to write {}: {error}", output.display())))?;
    let format: ExportFormat = protocol_export_format(format);
    Ok(TraceExportResult {
        schema_version: SchemaVersion::current(),
        ok: true,
        format,
        output: output.to_string_lossy().into_owned(),
        event_count: events.len() as u64,
    })
}

/// Wall-clock anchors give each capture's boot time (`realtime -
/// monotonic`). Inputs whose boot times differ by more than a second come
/// from different hosts or boots and cannot share a timeline.
fn check_one_host(manifests: &[Option<CaptureManifest>]) -> Result<(), CommandFailure> {
    let spread = boot_spread(
        manifests
            .iter()
            .flatten()
            .filter_map(|manifest| manifest.wall_clock.as_ref())
            .map(|clock| (clock.start.realtime_ns, clock.start.monotonic_ns)),
    );
    if spread > BOOT_OFFSET_TOLERANCE_NS {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!(
                "inputs come from different hosts or boots (boot times {spread} ns apart), so their CLOCK_MONOTONIC times do not line up"
            ),
            false,
        )
        .with_detail("boot_offset_spread_ns", spread));
    }
    Ok(())
}

/// How far apart the boot times (`realtime - monotonic`) of the anchors are.
fn boot_spread(anchors: impl Iterator<Item = (u64, u64)>) -> u64 {
    let boots = anchors
        .map(|(realtime, monotonic)| i128::from(realtime) - i128::from(monotonic))
        .collect::<Vec<_>>();
    match (boots.iter().min(), boots.iter().max()) {
        (Some(first), Some(last)) => u64::try_from(last - first).unwrap_or(u64::MAX),
        _ => 0,
    }
}

fn failure(message: String) -> CommandFailure {
    CommandFailure::new(ErrorCode::TraceExportFailed, message, false)
}

#[cfg(test)]
mod tests {
    use super::{BOOT_OFFSET_TOLERANCE_NS, boot_spread};

    #[test]
    fn captures_from_one_boot_share_a_boot_time() {
        // Two captures a minute apart on one host: realtime and monotonic
        // advance together, apart from anchor jitter.
        let one_boot = [
            (1_000_000_000_000, 5_000_000_000),
            (1_060_000_000_200, 65_000_000_000),
        ];
        assert!(boot_spread(one_boot.into_iter()) <= BOOT_OFFSET_TOLERANCE_NS);
        // A second host booted an hour later.
        let two_hosts = [
            (1_000_000_000_000, 5_000_000_000),
            (1_000_000_000_000, 3_605_000_000_000),
        ];
        assert!(boot_spread(two_hosts.into_iter()) > BOOT_OFFSET_TOLERANCE_NS);
        assert_eq!(boot_spread(std::iter::empty()), 0);
    }
}
