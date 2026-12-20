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
    coverage::{self, CaptureRecord},
    dev::write_export_file,
    evidence::{event_content, protocol_export_format},
    failure::{CommandFailure, emit_command_failure},
};

/// Captures whose wall-clock anchors put boot this far apart come from
/// different hosts or boots, where `CLOCK_MONOTONIC` times do not compare.
const BOOT_OFFSET_TOLERANCE_NS: u64 = 1_000_000_000;

pub(crate) fn run_merged_export(
    input: &[PathBuf],
    output: &Path,
    format: Option<ExportFormatArg>,
    json: bool,
) -> ExitCode {
    match merge_export(input, output, format.unwrap_or(ExportFormatArg::Jsonl)) {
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

/// One input: its capture split by target PID, and its manifest.
struct Input {
    processes: Vec<completed::CompletedCapture>,
    manifest: Option<CaptureManifest>,
}

fn read_input(
    path: &Path,
    session_id: &str,
    identities: &mut BTreeSet<u64>,
) -> Result<Input, CommandFailure> {
    let bytes = fs::read(path)
        .map_err(|error| failure(format!("failed to read {}: {error}", path.display())))?;
    let mut capture = completed::decode(&bytes, session_id)
        .map_err(|error| failure(format!("failed to decode {}: {error}", path.display())))?;
    let manifest = coverage::read_manifest(path, &bytes)?;
    if let Some(manifest) = manifest.as_ref() {
        coverage::check_manifest(path, manifest, &capture.events)?;
        coverage::apply_manifest(&mut capture, manifest);
    }
    // An event repeated inside one input, or given again in another input
    // (where re-exports renumber IDs), would be drawn twice.
    let mut ids = BTreeSet::new();
    if let Some(event) = capture
        .events
        .iter()
        .find(|event| !ids.insert(&event.event_id))
    {
        return Err(repeated(format!(
            "{} repeats event {}",
            path.display(),
            event.event_id
        )));
    }
    let own = capture
        .events
        .iter()
        .map(event_content)
        .collect::<BTreeSet<_>>();
    if !own.is_disjoint(identities) {
        return Err(repeated(format!(
            "{} repeats events given in another input",
            path.display()
        )));
    }
    identities.extend(own);
    // A merged multi-process artifact splits back into its processes; the
    // input's counters stay with the first of them.
    let mut by_pid = BTreeMap::<u32, Vec<Event>>::new();
    for event in std::mem::take(&mut capture.events) {
        by_pid.entry(event.pid).or_default().push(event);
    }
    let processes = by_pid
        .into_values()
        .enumerate()
        .map(|(index, events)| {
            let mut part = capture.clone();
            if index != 0 {
                part.dropped_records = 0;
                part.unknown_records = 0;
                part.record_limit_reached = None;
            }
            part.events = events;
            part
        })
        .collect();
    Ok(Input {
        processes,
        manifest,
    })
}

fn merge_export(
    input: &[PathBuf],
    output: &Path,
    format: ExportFormatArg,
) -> Result<TraceExportResult, CommandFailure> {
    let session_id = format!("xp_merge_{}", std::process::id());
    let mut identities = BTreeSet::new();
    let inputs = input
        .iter()
        .map(|path| read_input(path, &session_id, &mut identities))
        .collect::<Result<Vec<_>, _>>()?;
    let manifests = inputs
        .iter()
        .map(|input| input.manifest.clone())
        .collect::<Vec<_>>();
    crate::reject_mixed_manifest_targets(&manifests)?;
    check_one_host(&manifests)?;
    let mut by_process = BTreeMap::<u32, Vec<completed::CompletedCapture>>::new();
    for input in &inputs {
        for part in &input.processes {
            if let Some(pid) = part.events.first().map(|event| event.pid) {
                by_process.entry(pid).or_default().push(part.clone());
            }
        }
    }
    // A process captured more than once has unobserved time between its
    // captures, which must not read as idle.
    let one_capture_each = by_process.values().all(|captures| captures.len() == 1);
    // Captures of one process merge as `measure --input` merges them, which
    // also refuses two processes that reused a PID.
    let mut events = Vec::<Event>::new();
    for (_, captures) in by_process {
        let merged =
            completed::merge(captures, &session_id).map_err(|error| failure(error.to_string()))?;
        events.extend(merged.events);
    }
    if events.is_empty() {
        return Err(failure("the inputs hold no events to merge".to_owned()));
    }
    events.sort_by_key(|event| (event.timestamp_ns, event.pid, event.sequence));
    for (index, event) in events.iter_mut().enumerate() {
        event.sequence = index as u64;
        event.event_id = format!("evt_{index}");
    }
    let lossless = |manifest: &CaptureManifest| {
        manifest.all_gpu_activity
            && manifest.dropped_records == 0
            && manifest.unknown_records == 0
            && manifest.record_limit_reached.is_none()
            && !manifest.capture_failed
    };
    let options = ChromeTraceOptions {
        all_gpu_activity: one_capture_each
            && manifests
                .iter()
                .all(|manifest| manifest.as_ref().is_some_and(lossless)),
    };
    let artifact = match format {
        ExportFormatArg::Jsonl => events_to_jsonl(&events),
        ExportFormatArg::Chrome => events_to_chrome_trace(&events, options),
    }
    .map_err(|error| failure(error.to_string()))?;
    write_export_file(output, artifact.as_bytes())
        .map_err(|error| failure(format!("failed to write {}: {error}", output.display())))?;
    let format: ExportFormat = protocol_export_format(format);
    // One input re-exported as Event JSONL keeps its coverage; any other
    // output gets no manifest, and a stale one beside it is removed.
    let record = match (format, manifests.as_slice()) {
        (ExportFormat::Jsonl, [Some(manifest)]) => Some(CaptureRecord::from_manifest(manifest)),
        _ => None,
    };
    coverage::write_manifest(
        output,
        record.as_ref().map(|record| {
            (
                record,
                xprobe_exporter::manifest_artifact(
                    format,
                    events.len() as u64,
                    artifact.as_bytes(),
                ),
            )
        }),
    )?;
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
/// from different hosts or boots, or the wall clock was stepped between
/// them; either way their timelines cannot be checked to line up. An input
/// without anchors cannot be checked, which stderr notes.
fn check_one_host(manifests: &[Option<CaptureManifest>]) -> Result<(), CommandFailure> {
    let anchors = manifests
        .iter()
        .map(|manifest| {
            manifest
                .as_ref()
                .and_then(|manifest| manifest.wall_clock.as_ref())
        })
        .collect::<Vec<_>>();
    let unchecked = anchors.iter().filter(|anchor| anchor.is_none()).count();
    if manifests.len() > 1 && unchecked != 0 {
        eprintln!(
            "xprobe: {unchecked} of {} inputs carry no wall-clock anchors, so whether they come from this host's current boot is not checked",
            manifests.len()
        );
    }
    let spread = boot_spread(
        anchors
            .iter()
            .flatten()
            .map(|clock| (clock.start.realtime_ns, clock.start.monotonic_ns)),
    );
    if spread > BOOT_OFFSET_TOLERANCE_NS {
        return Err(CommandFailure::new(
            ErrorCode::TraceExportFailed,
            format!(
                "the inputs' wall-clock anchors put boot {spread} ns apart: they come from different hosts or boots, or the wall clock was stepped between them, so their CLOCK_MONOTONIC times cannot be shown to line up"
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

fn repeated(message: String) -> CommandFailure {
    CommandFailure::new(ErrorCode::TraceExportFailed, message, true)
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
