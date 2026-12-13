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
    ErrorCode, ProcessReport, ResolvedLinuxSelector, ResolvedProbe, ValidatedEndpoint,
};

use super::{HostCollectors, LiveMeasureRequest};
use crate::failure::CommandFailure;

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
    let host_samples = request
        .options
        .samples
        .unwrap_or(request.options.max_events);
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
            let capture_request = UprobeRequest {
                target: report.target.clone(),
                binary: PathBuf::from(&probe.binary_path),
                symbol: probe.symbol,
                symbol_demangled: probe.symbol_demangled,
                offset,
                probe_kind: probe.probe_kind,
                probe_id: u32::try_from(index + 1).expect("bounded endpoints fit u32"),
                samples: host_samples,
                timeout: host_timeout,
                cancelled: Arc::clone(&cancelled),
                ready: Some(ready),
            };
            thread::spawn(move || {
                uprobe::capture(&capture_request).map_err(|error| {
                    CommandFailure::new(error.code(), error.to_string(), error.recoverable())
                })
            })
        })
        .collect::<Vec<_>>();
    if !linux_probes.is_empty() {
        let (ready, receiver) = mpsc::sync_channel(1);
        receivers.push(receiver);
        let endpoint_count = linux_probes.len();
        let event_limit = linux_capture_event_limit(&request.options, endpoint_count);
        let capture_request = LinuxCaptureRequest {
            target: report.target.clone(),
            probes: linux_probes,
            event_limit,
            capacity_limit: request.options.samples.is_none(),
            timeout: host_timeout,
            cancelled: Arc::clone(&cancelled),
            ready: Some(ready),
        };
        handles.push(thread::spawn(move || {
            linux::capture(&capture_request).map_err(|error| {
                CommandFailure::new(error.code(), error.to_string(), error.recoverable())
            })
        }));
    }
    let mut collectors = HostCollectors { cancelled, handles };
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

pub(crate) fn linux_capture_event_limit(options: &MeasureOptions, endpoint_count: usize) -> usize {
    options
        .samples
        .and_then(|samples| {
            samples
                .checked_mul(endpoint_count)
                .and_then(|events| events.checked_add(endpoint_count))
        })
        .unwrap_or(options.max_events)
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
