use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, fs, io,
    path::Path,
    process::Command,
};

use xprobe_protocol::{
    CudaProcessCandidate, DiscoveryResult, ErrorCode, ProcessReport, ProcfsCudaHint, SchemaVersion,
    Warning,
};

use crate::inspect::{self, InspectError};

#[derive(Debug)]
pub enum DiscoverError {
    Inspect(InspectError),
    InvalidLimit,
    NvmlCommand(io::Error),
    NvmlFailed { status: Option<i32>, stderr: String },
    InvalidNvmlOutput(String),
    Procfs(String),
}

impl DiscoverError {
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Inspect(error) => error.code(),
            Self::InvalidLimit => ErrorCode::SessionLimitExceeded,
            Self::NvmlCommand(_) | Self::NvmlFailed { .. } => ErrorCode::CuptiNotAvailable,
            Self::InvalidNvmlOutput(_) | Self::Procfs(_) => ErrorCode::Internal,
        }
    }

    #[must_use]
    pub const fn recoverable(&self) -> bool {
        match self {
            Self::Inspect(error) => error.recoverable(),
            Self::InvalidLimit | Self::NvmlCommand(_) | Self::NvmlFailed { .. } => true,
            Self::InvalidNvmlOutput(_) | Self::Procfs(_) => false,
        }
    }
}

impl fmt::Display for DiscoverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inspect(error) => error.fmt(formatter),
            Self::InvalidLimit => formatter.write_str("discover limit must be greater than zero"),
            Self::NvmlCommand(error) => write!(formatter, "failed to execute nvidia-smi: {error}"),
            Self::NvmlFailed { status, stderr } => write!(
                formatter,
                "nvidia-smi compute-process query failed with status {status:?}: {stderr}"
            ),
            Self::Procfs(error) => write!(formatter, "failed to list /proc: {error}"),
            Self::InvalidNvmlOutput(line) => {
                write!(
                    formatter,
                    "nvidia-smi returned an invalid compute-process row: {line:?}"
                )
            }
        }
    }
}

impl Error for DiscoverError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inspect(error) => Some(error),
            Self::NvmlCommand(error) => Some(error),
            Self::InvalidLimit
            | Self::NvmlFailed { .. }
            | Self::InvalidNvmlOutput(_)
            | Self::Procfs(_) => None,
        }
    }
}

impl From<InspectError> for DiscoverError {
    fn from(error: InspectError) -> Self {
        Self::Inspect(error)
    }
}

/// List CUDA compute-context holders at or below one process-tree root.
///
/// # Errors
///
/// Returns [`DiscoverError`] when NVML cannot enumerate compute processes,
/// procfs identity changes, or the requested result limit is zero.
pub fn run(report: &ProcessReport, limit: usize) -> Result<DiscoveryResult, DiscoverError> {
    if limit == 0 {
        return Err(DiscoverError::InvalidLimit);
    }
    inspect::verify_target(&report.target)?;
    let output = Command::new("nvidia-smi")
        .args([
            "--query-compute-apps=pid,gpu_uuid",
            "--format=csv,noheader,nounits",
        ])
        .output()
        .map_err(DiscoverError::NvmlCommand)?;
    if !output.status.success() {
        return Err(DiscoverError::NvmlFailed {
            status: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    let rows = String::from_utf8(output.stdout)
        .map_err(|error| DiscoverError::InvalidNvmlOutput(error.to_string()))?;
    let processes = parse_compute_processes(&rows)?;
    let mut candidates = Vec::new();
    let mut unavailable = Vec::new();
    for (pid, gpu_uuids) in processes {
        match ancestry(pid, report.target.pid, inspect::read_parent_pid)? {
            Ancestry::Descendant => {}
            Ancestry::Unrelated => continue,
            Ancestry::Unavailable => {
                unavailable.push(pid);
                continue;
            }
        }
        let candidate = match inspect::run(pid).and_then(|candidate_report| {
            Ok(CudaProcessCandidate {
                parent_pid: inspect::read_parent_pid(pid)?,
                target: candidate_report.target,
                executable: candidate_report.executable,
                command_line: candidate_report.command_line,
                gpu_uuids: gpu_uuids.into_iter().collect(),
            })
        }) {
            Ok(candidate) => candidate,
            Err(InspectError::TargetExited { .. } | InspectError::TargetNotFound { .. }) => {
                unavailable.push(pid);
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        candidates.push(candidate);
    }
    candidates.sort_by_key(|candidate| candidate.target.pid);
    let total_candidates = candidates.len();
    candidates.truncate(limit);
    // NVML names processes by host PID; inside a container procfs is all
    // this namespace can see.
    let mut procfs_hints = if candidates.is_empty() && !unavailable.is_empty() {
        procfs_hints(report.target.pid)?
    } else {
        Vec::new()
    };
    procfs_hints.truncate(limit);
    inspect::verify_target(&report.target)?;
    Ok(DiscoveryResult {
        schema_version: SchemaVersion::current(),
        ok: true,
        root: report.target.clone(),
        limit: limit as u64,
        total_candidates: total_candidates as u64,
        truncated: total_candidates > candidates.len(),
        candidates,
        procfs_hints,
        warnings: discovery_warnings(&unavailable, total_candidates),
    })
}

/// Processes at or below `root` that map `libcuda` or hold an NVIDIA device
/// file, by PID. A process that exits during the scan is skipped.
fn procfs_hints(root: u32) -> Result<Vec<ProcfsCudaHint>, DiscoverError> {
    let mut pids = fs::read_dir("/proc")
        .map_err(|source| DiscoverError::Procfs(source.to_string()))?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .collect::<Vec<_>>();
    pids.sort_unstable();
    let mut hints = Vec::new();
    for pid in pids {
        if ancestry(pid, root, inspect::read_parent_pid)? != Ancestry::Descendant {
            continue;
        }
        let Some((libcuda_mapped, nvidia_device_fds)) = cuda_evidence(pid) else {
            continue;
        };
        if !libcuda_mapped && nvidia_device_fds.unwrap_or(0) == 0 {
            continue;
        }
        let hint = inspect::run(pid).and_then(|process| {
            Ok(ProcfsCudaHint {
                parent_pid: inspect::read_parent_pid(pid)?,
                target: process.target,
                executable: process.executable,
                command_line: process.command_line,
                libcuda_mapped,
                nvidia_device_fds,
            })
        });
        match hint {
            Ok(hint) => hints.push(hint),
            Err(InspectError::TargetExited { .. } | InspectError::TargetNotFound { .. }) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(hints)
}

/// Whether an open file is an NVIDIA device: `/dev/nvidia0`,
/// `/dev/nvidiactl`, `/dev/nvidia-uvm`, and the like. The prefix is a name
/// prefix, not a path component.
fn nvidia_device(target: &Path) -> bool {
    target
        .to_str()
        .is_some_and(|path| path.starts_with("/dev/nvidia"))
}

/// Whether a `/proc/<pid>/maps` text maps a `libcuda.so`.
fn maps_libcuda(maps: &str) -> bool {
    maps.lines().any(|line| {
        line.split_whitespace()
            .last()
            .and_then(|path| Path::new(path).file_name()?.to_str())
            .is_some_and(|name| name.starts_with("libcuda.so"))
    })
}

/// Whether `pid` maps `libcuda.so`, and how many `/dev/nvidia*` files it
/// holds open (`None` when its fd directory is not readable). `None`
/// overall when its maps cannot be read, as when it exited.
fn cuda_evidence(pid: u32) -> Option<(bool, Option<u32>)> {
    let maps = fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let libcuda_mapped = maps_libcuda(&maps);
    let fds = fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|entries| {
        let count = entries
            .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
            .filter(|target| nvidia_device(target))
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    });
    Some((libcuda_mapped, fds))
}

/// Relationship between an NVML compute PID and the requested root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ancestry {
    Descendant,
    Unrelated,
    /// The PID is not visible in this PID namespace or exited before its
    /// ancestry could be read. Either way it cannot be inspected as a worker.
    Unavailable,
}

/// Walk parent links from `pid` to `root`. NVML reports compute processes from
/// every container sharing the GPU, so a PID that this namespace cannot see is
/// not a descendant of `root`. If an ancestor exits mid-walk the candidate has
/// been reparented; walk once more from the candidate.
fn ancestry(
    pid: u32,
    root: u32,
    parent_of: impl Fn(u32) -> Result<u32, InspectError>,
) -> Result<Ancestry, DiscoverError> {
    for _ in 0..2 {
        match walk_ancestry(pid, root, &parent_of) {
            Ok(true) => return Ok(Ancestry::Descendant),
            Ok(false) => return Ok(Ancestry::Unrelated),
            Err(InspectError::TargetExited { pid: missing }) if missing == pid => {
                return Ok(Ancestry::Unavailable);
            }
            Err(InspectError::TargetExited { .. }) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Ancestry::Unavailable)
}

fn walk_ancestry(
    mut pid: u32,
    root: u32,
    parent_of: &impl Fn(u32) -> Result<u32, InspectError>,
) -> Result<bool, InspectError> {
    let mut visited = BTreeSet::new();
    loop {
        if pid == root {
            return Ok(true);
        }
        if pid == 0 || !visited.insert(pid) {
            return Ok(false);
        }
        pid = parent_of(pid)?;
    }
}

fn discovery_warnings(unavailable: &[u32], candidates: usize) -> Vec<Warning> {
    let mut warnings = unavailable_warning(unavailable)
        .into_iter()
        .collect::<Vec<_>>();
    if candidates == 0 && !unavailable.is_empty() {
        warnings.push(Warning {
            code: "NVML_PID_NAMESPACE_MISMATCH".to_owned(),
            message: "NVML reports CUDA processes by host PID, and none are visible here; \
                      procfs_hints lists processes under the root that loaded libcuda or hold \
                      an NVIDIA device file; pass a namespace-local PID to validate and \
                      measure, or run discover in the host PID namespace"
                .to_owned(),
            details: [("nvml_pids".to_owned(), serde_json::json!(unavailable))]
                .into_iter()
                .collect(),
        });
    }
    warnings
}

fn unavailable_warning(pids: &[u32]) -> Option<Warning> {
    if pids.is_empty() {
        return None;
    }
    Some(Warning {
        code: "NVML_PROCESS_UNAVAILABLE".to_owned(),
        message: format!(
            "{} NVML compute processes are not visible in this PID namespace or exited before inspection",
            pids.len()
        ),
        details: [("nvml_pids".to_owned(), serde_json::json!(pids))]
            .into_iter()
            .collect(),
    })
}

fn parse_compute_processes(output: &str) -> Result<BTreeMap<u32, BTreeSet<String>>, DiscoverError> {
    let mut processes = BTreeMap::<u32, BTreeSet<String>>::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let (pid, uuid) = line
            .split_once(',')
            .ok_or_else(|| DiscoverError::InvalidNvmlOutput(line.to_owned()))?;
        let pid = pid
            .trim()
            .parse::<u32>()
            .map_err(|_| DiscoverError::InvalidNvmlOutput(line.to_owned()))?;
        let uuid = uuid.trim();
        if uuid.is_empty() {
            return Err(DiscoverError::InvalidNvmlOutput(line.to_owned()));
        }
        processes.entry(pid).or_default().insert(uuid.to_owned());
    }
    Ok(processes)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::inspect::InspectError;

    use super::{
        Ancestry, DiscoverError, ancestry, maps_libcuda, nvidia_device, parse_compute_processes,
        unavailable_warning,
    };

    #[test]
    fn nvidia_devices_match_by_name_prefix() {
        for device in [
            "/dev/nvidia0",
            "/dev/nvidiactl",
            "/dev/nvidia-uvm",
            "/dev/nvidia-caps/nvidia-cap1",
        ] {
            assert!(nvidia_device(std::path::Path::new(device)), "{device}");
        }
        assert!(!nvidia_device(std::path::Path::new("/dev/null")));
        assert!(!nvidia_device(std::path::Path::new("/tmp/dev/nvidia0")));
    }

    #[test]
    fn procfs_hints_find_a_descendant_that_maps_libcuda() {
        let directory =
            std::env::temp_dir().join(format!("xprobe-discover-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let library = directory.join("libcuda.so.1");
        std::fs::write(&library, [0_u8; 4096]).unwrap();
        // A child that maps a file named like the CUDA driver library.
        let mut child = std::process::Command::new("python3")
            .args([
                "-c",
                "import mmap,sys,time\n\
                 f=open(sys.argv[1],'rb'); m=mmap.mmap(f.fileno(),0,prot=mmap.PROT_READ)\n\
                 print('ready',flush=True); time.sleep(30)",
            ])
            .arg(&library)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.as_mut().unwrap()),
            &mut ready,
        )
        .unwrap();
        let hints = super::procfs_hints(std::process::id());
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        let hint = hints
            .unwrap()
            .into_iter()
            .find(|hint| hint.target.pid == child.id())
            .expect("the child maps libcuda");
        assert!(hint.libcuda_mapped);
        assert_eq!(hint.parent_pid, std::process::id());
        assert_eq!(hint.nvidia_device_fds, Some(0));
    }

    #[test]
    fn finds_libcuda_by_file_name_only() {
        assert!(maps_libcuda(
            "7f00-7f10 r-xp 00000000 08:01 42 /usr/lib/x86_64-linux-gnu/libcuda.so.580.95.05\n"
        ));
        assert!(!maps_libcuda(
            "7f00-7f10 r-xp 00000000 08:01 42 /opt/libcudart.so.12\n\
             7f10-7f20 r-xp 00000000 08:01 43 /srv/libcuda.so-notes/app\n"
        ));
    }

    fn tree(edges: &[(u32, u32)]) -> impl Fn(u32) -> Result<u32, InspectError> {
        let parents = edges.iter().copied().collect::<BTreeMap<_, _>>();
        move |pid| {
            parents
                .get(&pid)
                .copied()
                .ok_or(InspectError::TargetExited { pid })
        }
    }

    #[test]
    fn classifies_descendants_unrelated_and_invisible_processes() {
        let parents = tree(&[(30, 20), (20, 10), (10, 1), (40, 1), (1, 0)]);
        assert_eq!(ancestry(30, 10, &parents).unwrap(), Ancestry::Descendant);
        assert_eq!(ancestry(10, 10, &parents).unwrap(), Ancestry::Descendant);
        assert_eq!(ancestry(40, 10, &parents).unwrap(), Ancestry::Unrelated);
        assert_eq!(ancestry(111, 10, &parents).unwrap(), Ancestry::Unavailable);
    }

    #[test]
    fn rewalks_once_when_an_ancestor_exits_mid_walk() {
        let calls = std::cell::Cell::new(0);
        let parents = |pid: u32| {
            calls.set(calls.get() + 1);
            match (pid, calls.get()) {
                (30, 1) => Ok(20),
                (20, 2) => Err(InspectError::TargetExited { pid: 20 }),
                (30, _) => Ok(10),
                (pid, _) => Err(InspectError::TargetExited { pid }),
            }
        };
        assert_eq!(ancestry(30, 10, parents).unwrap(), Ancestry::Descendant);
    }

    #[test]
    fn propagates_other_inspection_failures() {
        let denied = |pid: u32| {
            Err(InspectError::PermissionDenied {
                pid,
                path: format!("/proc/{pid}/stat").into(),
            })
        };
        assert!(matches!(
            ancestry(30, 10, denied),
            Err(DiscoverError::Inspect(
                InspectError::PermissionDenied { .. }
            ))
        ));
    }

    #[test]
    fn guides_containers_when_no_nvml_process_is_visible() {
        let codes = |unavailable: &[u32], candidates| {
            super::discovery_warnings(unavailable, candidates)
                .into_iter()
                .map(|warning| warning.code)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            codes(&[446], 0),
            ["NVML_PROCESS_UNAVAILABLE", "NVML_PID_NAMESPACE_MISMATCH"]
        );
        assert_eq!(codes(&[446], 1), ["NVML_PROCESS_UNAVAILABLE"]);
        assert_eq!(codes(&[], 0), Vec::<String>::new());
    }

    #[test]
    fn reports_unavailable_nvml_processes() {
        assert!(unavailable_warning(&[]).is_none());
        let warning = unavailable_warning(&[111, 222]).unwrap();
        assert_eq!(warning.code, "NVML_PROCESS_UNAVAILABLE");
        assert_eq!(warning.details["nvml_pids"], serde_json::json!([111, 222]));
    }

    #[test]
    fn groups_compute_processes_across_devices() {
        let processes =
            parse_compute_processes("42, GPU-b\n7, GPU-a\n42, GPU-a\n42, GPU-a\n").unwrap();
        assert_eq!(
            processes[&42]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["GPU-a", "GPU-b"]
        );
    }

    #[test]
    fn rejects_malformed_nvml_rows() {
        assert!(matches!(
            parse_compute_processes("not-a-pid, GPU-a"),
            Err(DiscoverError::InvalidNvmlOutput(_))
        ));
    }
}
