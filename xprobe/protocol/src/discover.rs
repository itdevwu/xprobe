use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{SchemaVersion, TargetIdentity, Warning};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CudaProcessCandidate {
    pub target: TargetIdentity,
    pub parent_pid: u32,
    pub executable: String,
    pub command_line: Vec<String>,
    pub gpu_uuids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryResult {
    pub schema_version: SchemaVersion,
    pub ok: bool,
    pub root: TargetIdentity,
    pub limit: u64,
    pub total_candidates: u64,
    pub truncated: bool,
    pub candidates: Vec<CudaProcessCandidate>,
    /// When NVML's processes are not visible in this PID namespace: processes
    /// at or below the root that mapped `libcuda` or hold an NVIDIA device
    /// file. Each loaded CUDA or opened a device; neither shows a context.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub procfs_hints: Vec<ProcfsCudaHint>,
    #[serde(default)]
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcfsCudaHint {
    pub target: TargetIdentity,
    pub parent_pid: u32,
    pub executable: String,
    pub command_line: Vec<String>,
    /// `/proc/<pid>/maps` maps a `libcuda.so`.
    pub libcuda_mapped: bool,
    /// Open `/dev/nvidia*` files, or `None` when `/proc/<pid>/fd` is not
    /// readable.
    pub nvidia_device_fds: Option<u32>,
}
