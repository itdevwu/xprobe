//! Structured result and trace exporters.

mod chrome;

use sha2::{Digest, Sha256};
use xprobe_protocol::{Event, ExportFormat, ManifestArtifact};

pub use chrome::{ChromeTraceOptions, DERIVED_GAP_MIN_NS, events_to_chrome_trace};

/// Lowercase hexadecimal SHA-256 of artifact bytes.
#[must_use]
pub fn artifact_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;

    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut hex, byte| {
            write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
            hex
        })
}

/// Describe artifact bytes holding `events` events for their manifest.
#[must_use]
pub fn manifest_artifact(format: ExportFormat, events: u64, bytes: &[u8]) -> ManifestArtifact {
    ManifestArtifact {
        format,
        events,
        bytes: bytes.len() as u64,
        sha256: artifact_sha256(bytes),
    }
}

/// Whether `bytes` are the artifact a manifest describes.
#[must_use]
pub fn artifact_matches(artifact: &ManifestArtifact, bytes: &[u8]) -> bool {
    artifact.bytes == bytes.len() as u64 && artifact.sha256 == artifact_sha256(bytes)
}

/// Serialize events as one compact, versioned JSON object per line.
///
/// # Errors
///
/// Returns a serialization error if an event cannot be encoded as JSON.
pub fn events_to_jsonl(events: &[Event]) -> Result<String, serde_json::Error> {
    let mut output = String::new();
    for event in events {
        output.push_str(&serde_json::to_string(event)?);
        output.push('\n');
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use xprobe_protocol::{ClockDomain, Event, EventSource, EventType, SchemaVersion};

    use super::events_to_jsonl;

    #[test]
    fn writes_one_event_per_line() {
        let event = Event {
            schema_version: SchemaVersion::current(),
            session_id: "xp_test".to_owned(),
            event_id: "evt_0".to_owned(),
            sequence: 0,
            source: EventSource::CuptiActivity,
            event_type: EventType::GpuKernelStart,
            pid: 1234,
            tid: 1234,
            cpu: None,
            timestamp_raw: 10,
            timestamp_ns: 10,
            clock_domain: ClockDomain::Cupti,
            timestamp_error_ns: None,
            process_start_time: None,
            host: None,
            cuda: None,
            nvtx: None,
            attributes: BTreeMap::new(),
        };

        let output = events_to_jsonl(&[event.clone(), event]).expect("events must serialize");
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|line| !line.contains('\n')));
        assert!(output.ends_with('\n'));
    }
}
