//! Requests over the Agent's control socket.

use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use super::{
    CONTROL_MAGIC, CONTROL_SIZE, CONTROL_VERSION, CUPTI_FILTER_COUNT, CUPTI_NAME_CAPACITY,
    CuptiArmConfig, CuptiCapture, CuptiNameFilter, CuptiSnapshotError, CuptiStopReason,
    FILTER_SIZE, decode::decode_capture,
};

/// Arm a bounded capture with filters for the two measurement endpoints.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the configuration is invalid or the
/// request cannot be sent or decoded.
pub fn arm(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    config: &CuptiArmConfig,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 1, 0, Some(config))
}

/// Request one immutable capture snapshot from a running CUPTI agent.
///
/// The agent flushes pending activity records and sends one ABI capture before
/// closing the socket.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the socket cannot be connected or read,
/// or when the agent sends an invalid capture.
pub fn snapshot(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    record_offset: u64,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 2, record_offset, None)
}

/// Request a final snapshot and logically disable a running CUPTI agent.
///
/// The shared object remains mapped so a later measurement can reactivate it.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the request cannot be sent or decoded.
pub fn stop(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    record_offset: u64,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 3, record_offset, None)
}

/// Stop capture and close the Agent control socket.
///
/// # Errors
///
/// Returns [`CuptiSnapshotError`] when the request cannot be sent or decoded.
pub fn close(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    record_offset: u64,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    request(socket_path, timeout, session_id, 4, record_offset, None)
}

fn request(
    socket_path: &Path,
    timeout: Duration,
    session_id: &str,
    command: u32,
    record_offset: u64,
    config: Option<&CuptiArmConfig>,
) -> Result<CuptiCapture, CuptiSnapshotError> {
    let control = encode_control(command, record_offset, config)?;
    let mut stream =
        UnixStream::connect(socket_path).map_err(|source| CuptiSnapshotError::Connect {
            path: socket_path.to_owned(),
            source,
        })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(CuptiSnapshotError::Configure)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(CuptiSnapshotError::Configure)?;
    stream
        .write_all(&control)
        .map_err(CuptiSnapshotError::Write)?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(CuptiSnapshotError::Write)?;
    let mut bytes = Vec::new();
    read_snapshot(&mut stream, &mut bytes)?;
    let capture = decode_capture(&bytes, session_id).map_err(CuptiSnapshotError::Decode)?;
    if capture.stop_reason == CuptiStopReason::SessionBusy {
        return Err(CuptiSnapshotError::SessionBusy);
    }
    Ok(capture)
}

pub(super) fn encode_control(
    command: u32,
    record_offset: u64,
    config: Option<&CuptiArmConfig>,
) -> Result<[u8; CONTROL_SIZE], CuptiSnapshotError> {
    let mut control = [0_u8; CONTROL_SIZE];
    control[..8].copy_from_slice(CONTROL_MAGIC);
    control[8..12].copy_from_slice(&CONTROL_VERSION.to_ne_bytes());
    control[12..16].copy_from_slice(&command.to_ne_bytes());
    control[24..32].copy_from_slice(&record_offset.to_ne_bytes());
    let Some(config) = config else {
        return Ok(control);
    };
    if config.record_capacity == 0 {
        return Err(CuptiSnapshotError::InvalidControl(
            "CUPTI record capacity must be positive".to_owned(),
        ));
    }
    if config.filters.is_empty() || config.filters.len() > CUPTI_FILTER_COUNT {
        return Err(CuptiSnapshotError::InvalidControl(format!(
            "CUPTI capture requires between one and {CUPTI_FILTER_COUNT} endpoint filters, found {}",
            config.filters.len()
        )));
    }
    if record_offset != 0 {
        return Err(CuptiSnapshotError::InvalidControl(
            "CUPTI ARM record offset must be zero".to_owned(),
        ));
    }
    control[16..24].copy_from_slice(&config.record_capacity.to_ne_bytes());
    control[32..36].copy_from_slice(&(config.capture_mode as u32).to_ne_bytes());
    let filter_count = u32::try_from(config.filters.len()).expect("filter count is bounded");
    control[36..40].copy_from_slice(&filter_count.to_ne_bytes());
    for (index, filter) in config.filters.iter().enumerate() {
        let offset = 40 + index * FILTER_SIZE;
        control[offset..offset + 4].copy_from_slice(&(filter.record_kind as u32).to_ne_bytes());
        control[offset + 4..offset + 8].copy_from_slice(&(filter.api_domain as u32).to_ne_bytes());
        control[offset + 8..offset + 12]
            .copy_from_slice(&(filter.memcpy_kind as u32).to_ne_bytes());
        let (name_match, name) = match &filter.name {
            CuptiNameFilter::Any => (0_u32, ""),
            CuptiNameFilter::Exact(name) => (1, name.as_str()),
            CuptiNameFilter::Prefix(name) => (2, name.as_str()),
            CuptiNameFilter::Suffix(name) => (3, name.as_str()),
            CuptiNameFilter::Contains(name) => (4, name.as_str()),
        };
        let name_bytes = name.as_bytes();
        if name_bytes.len() >= CUPTI_NAME_CAPACITY || name_bytes.contains(&0) {
            return Err(CuptiSnapshotError::InvalidControl(format!(
                "CUPTI filter name must be a NUL-free string shorter than {CUPTI_NAME_CAPACITY} bytes"
            )));
        }
        control[offset + 12..offset + 16].copy_from_slice(&name_match.to_ne_bytes());
        control[offset + 16..offset + 16 + name_bytes.len()].copy_from_slice(name_bytes);
    }
    Ok(control)
}

pub(super) fn read_snapshot(
    reader: &mut impl Read,
    bytes: &mut Vec<u8>,
) -> Result<(), CuptiSnapshotError> {
    reader
        .read_to_end(bytes)
        .map_err(CuptiSnapshotError::Read)?;
    Ok(())
}
