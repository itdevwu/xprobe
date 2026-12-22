//! Host collectors that run beside the CUPTI Agent.

use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool, mpsc},
    thread,
    time::Duration,
};

use xprobe_collector::{
    linux::{self, LinuxCaptureRequest},
    uprobe::{self, UprobeRequest},
};
use xprobe_core::inspect;
use xprobe_correlator::MeasureOptions;
use xprobe_protocol::{
    ErrorCode, Event, HostCaptureResult, ProcessReport, ResolvedLinuxSelector, ResolvedProbe,
    SchemaVersion, TargetIdentity, ValidatedEndpoint,
};

use super::{HostCaptureHandle, HostCollectors, LiveMeasureRequest};
use crate::failure::CommandFailure;

/// Room for host events without a partner, on top of twice `--samples`.
const UNPAIRED_EVENT_ROOM: usize = 1024;

pub(crate) fn start_host_collectors(
    report: &ProcessReport,
    endpoints: &[ValidatedEndpoint],
    request: &LiveMeasureRequest,
) -> Result<HostCollectors, CommandFailure> {
    inspect::verify_target(&report.target).map_err(|error| {
        CommandFailure::new(error.code(), error.to_string(), error.recoverable())
    })?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut probes = Vec::new();
    let mut linux_probes = Vec::new();
    for endpoint in endpoints {
        if let Some(probe) = endpoint.host.as_ref()
            && !probes
                .iter()
                .any(|existing: &ResolvedProbe| existing.selector == probe.selector)
        {
            probes.push(probe.clone());
        }
        if let Some(probe) = endpoint.linux.as_ref()
            && !linux_probes
                .iter()
                .any(|existing: &ResolvedLinuxSelector| existing == probe)
        {
            linux_probes.push(probe.clone());
        }
    }
    let host_timeout = request
        .options
        .duration
        .map_or(request.timeout, |duration| duration.min(request.timeout));
    let endpoint_limit = host_endpoint_event_limit(&request.options, endpoints.len());
    let mut published = Vec::new();
    let mut receivers = Vec::with_capacity(probes.len() + usize::from(!linux_probes.is_empty()));
    let mut handles = probes
        .into_iter()
        .enumerate()
        .map(|(index, probe)| {
            let (ready, receiver) = mpsc::sync_channel(1);
            receivers.push(receiver);
            let offset = if probe.symbol.is_some() {
                0
            } else {
                probe.file_offset
            };
            spawn_uprobe_collector(UprobeRequest {
                target: report.target.clone(),
                binary: PathBuf::from(&probe.binary_path),
                symbol: probe.symbol,
                symbol_demangled: probe.symbol_demangled,
                offset,
                probe_kind: probe.probe_kind,
                probe_id: u32::try_from(index + 1).expect("bounded endpoints fit u32"),
                samples: endpoint_limit,
                timeout: host_timeout,
                cancelled: Arc::clone(&cancelled),
                ready: Some(ready),
                publish: event_channel(&request.options, &mut published),
            })
        })
        .collect::<Vec<_>>();
    if !linux_probes.is_empty() {
        let (ready, receiver) = mpsc::sync_channel(1);
        receivers.push(receiver);
        let event_limit = endpoint_limit
            .saturating_mul(linux_probes.len())
            .min(request.options.max_events);
        let capture_request = LinuxCaptureRequest {
            target: report.target.clone(),
            probes: linux_probes,
            event_limit,
            capacity_limit: request.options.samples.is_none(),
            timeout: host_timeout,
            cancelled: Arc::clone(&cancelled),
            ready: Some(ready),
            publish: event_channel(&request.options, &mut published),
        };
        handles.push(thread::spawn(move || {
            linux::capture(&capture_request).map_err(|error| {
                CommandFailure::new(error.code(), error.to_string(), error.recoverable())
            })
        }));
    }
    let mut collectors = HostCollectors {
        cancelled,
        handles,
        so_far: vec![empty_host_capture(&report.target); published.len()],
        published,
    };
    wait_for_host_collectors(&mut collectors, receivers, request.timeout)?;
    if let Err(error) = inspect::verify_target(&report.target) {
        collectors.cancel();
        collectors.join()?;
        return Err(CommandFailure::new(
            error.code(),
            error.to_string(),
            error.recoverable(),
        ));
    }
    Ok(collectors)
}

/// Only `--samples` looks at events before the capture ends; otherwise the
/// collector keeps them until then.
fn event_channel(
    options: &MeasureOptions,
    published: &mut Vec<mpsc::Receiver<Vec<Event>>>,
) -> Option<mpsc::Sender<Vec<Event>>> {
    options.samples.is_some().then(|| {
        let (publish, events) = mpsc::channel();
        published.push(events);
        publish
    })
}

fn spawn_uprobe_collector(request: UprobeRequest) -> HostCaptureHandle {
    thread::spawn(move || {
        uprobe::capture(&request).map_err(|error| {
            CommandFailure::new(error.code(), error.to_string(), error.recoverable())
        })
    })
}

fn empty_host_capture(target: &TargetIdentity) -> HostCaptureResult {
    HostCaptureResult {
        schema_version: SchemaVersion::current(),
        ok: true,
        session_id: String::new(),
        target: target.clone(),
        probe_id: 0,
        captured: 0,
        dropped: 0,
        timed_out: false,
        record_limit_reached: false,
        events: Vec::new(),
    }
}

/// Events to collect per host endpoint. With `--samples` the live loop stops
/// the collectors once enough pairs match. This cap only has to leave room
/// for events without a partner: calls in progress at attach, and probes that
/// attach one after another.
pub(crate) fn host_endpoint_event_limit(options: &MeasureOptions, endpoint_count: usize) -> usize {
    let Some(samples) = options.samples else {
        return options.max_events;
    };
    let share = options.max_events / endpoint_count.max(1);
    samples
        .saturating_mul(2)
        .saturating_add(UNPAIRED_EVENT_ROOM)
        .min(share)
        .max(samples)
        .min(options.max_events)
}

pub(crate) fn wait_for_host_collectors(
    collectors: &mut HostCollectors,
    receivers: Vec<mpsc::Receiver<()>>,
    timeout: Duration,
) -> Result<(), CommandFailure> {
    for receiver in receivers {
        match receiver.recv_timeout(timeout) {
            Ok(()) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                collectors.cancel();
                return match collectors.join() {
                    Err(error) => Err(error),
                    Ok(_) => Err(CommandFailure::new(
                        ErrorCode::Internal,
                        "host collector exited before reporting readiness",
                        false,
                    )),
                };
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                collectors.cancel();
                collectors.join()?;
                return Err(CommandFailure::new(
                    ErrorCode::SessionLimitExceeded,
                    "timed out waiting for host collector readiness",
                    true,
                ));
            }
        }
    }
    Ok(())
}
