//! What xprobe needs to know about an AMD GPU target: which ROCm libraries it
//! maps, and which rocprofiler-sdk its ROCm Agent will load.

use std::{
    fs,
    path::{Path, PathBuf},
};

use xprobe_protocol::ProcessReport;

/// Prefix of selectors for HIP calls and AMD GPU activity.
pub const SELECTOR_PREFIX: &str = "hip:";
/// File name of the ROCm Agent.
pub const AGENT_LIBRARY: &str = "libxprobe-rocm.so";
/// Entry point xprobe calls in the ROCm Agent.
pub const AGENT_START_SYMBOL: &str = "xprobe_rocm_agent_start";
/// rocprofiler-sdk adopts queues that existed before it from this version on.
const ADOPTS_QUEUES: (u32, u32, u32) = (1, 5, 2);
/// rocprofiler-sdk accepts a tool after another one initialized it from this
/// version on.
const TAKES_LATE_TOOLS: (u32, u32, u32) = (1, 4, 1);

#[must_use]
pub fn is_hip_selector(selector: &str) -> bool {
    selector.starts_with(SELECTOR_PREFIX)
}

/// The mapped file whose name starts with `library`, without ` (deleted)`.
#[must_use]
pub fn mapped_library<'a>(report: &'a ProcessReport, library: &str) -> Option<&'a str> {
    report
        .loaded_libraries
        .iter()
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(path))
        .find(|path| {
            Path::new(path)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(library))
        })
}

/// Whether the target maps the HIP runtime.
#[must_use]
pub fn hip_loaded(report: &ProcessReport) -> bool {
    mapped_library(report, "libamdhip64.so").is_some()
}

/// Whether the target uses HIP and not CUDA.
#[must_use]
pub fn hip_only(report: &ProcessReport) -> bool {
    hip_loaded(report)
        && mapped_library(report, "libcuda.so").is_none()
        && mapped_library(report, "libcudart.so").is_none()
}

#[must_use]
pub fn agent_loaded(report: &ProcessReport) -> bool {
    mapped_library(report, AGENT_LIBRARY).is_some()
}

/// The rocprofiler-sdk the Agent will use: the mapped one, else the one
/// beside the target's ROCm libraries, in the target's mount namespace.
#[must_use]
pub fn sdk_library(report: &ProcessReport) -> Option<PathBuf> {
    if let Some(mapped) = mapped_library(report, "librocprofiler-sdk.so") {
        return Some(PathBuf::from(mapped));
    }
    let root = PathBuf::from(format!("/proc/{}/root", report.target.pid));
    [
        "librocprofiler-register.so",
        "libhsa-runtime64.so",
        "libamdhip64.so",
    ]
    .iter()
    .filter_map(|library| Path::new(mapped_library(report, library)?).parent())
    .flat_map(|directory| {
        ["librocprofiler-sdk.so.1", "librocprofiler-sdk.so"].map(|name| directory.join(name))
    })
    .find(|path| root.join(path.strip_prefix("/").unwrap_or(path)).exists())
}

/// The SDK's version from its file name (`librocprofiler-sdk.so.1.4.2`),
/// following symbolic links in the target's mount namespace. `None` for a
/// name without one, as in Python wheels.
#[must_use]
pub fn sdk_version(report: &ProcessReport, library: &Path) -> Option<(u32, u32, u32)> {
    let root = PathBuf::from(format!("/proc/{}/root", report.target.pid));
    let mut path = library.to_owned();
    // An SONAME link, then at most a few more.
    for _ in 0..4 {
        if let Some(version) = version_from_name(&path) {
            return Some(version);
        }
        let link = fs::read_link(root.join(path.strip_prefix("/").unwrap_or(&path))).ok()?;
        path = path.parent()?.join(link);
    }
    None
}

fn version_from_name(path: &Path) -> Option<(u32, u32, u32)> {
    let version = path
        .file_name()?
        .to_str()?
        .strip_prefix("librocprofiler-sdk.so.")?;
    let mut parts = version.split('.').map(str::parse::<u32>);
    let version = (
        parts.next()?.ok()?,
        parts.next()?.ok()?,
        parts.next()?.ok()?,
    );
    parts.next().is_none().then_some(version)
}

/// Whether kernels on HSA queues the target already created may be missed:
/// the Agent is not loaded yet, the SDK is older than the first one that
/// adopts such queues, and `ROCP_TOOL_ATTACH=1` did not load rocprofiler's
/// own attach library at startup. `None` when the SDK's version is unknown.
#[must_use]
pub fn may_miss_existing_queues(report: &ProcessReport) -> Option<bool> {
    if agent_loaded(report)
        || mapped_library(report, "libhsa-runtime64.so").is_none()
        || mapped_library(report, "librocprofiler-sdk-attach.so").is_some()
    {
        return Some(false);
    }
    let version = sdk_version(report, &sdk_library(report)?)?;
    Some(version < ADOPTS_QUEUES)
}

/// Whether another tool may already hold the target's rocprofiler-sdk: only a
/// tool loads the SDK, and before 1.4.1 it accepts no second one later. An SDK
/// in a Python wheel has no version in its name and counts as older.
#[must_use]
pub fn sdk_may_be_in_use(report: &ProcessReport) -> bool {
    !agent_loaded(report)
        && mapped_library(report, "librocprofiler-sdk.so").is_some_and(|library| {
            sdk_version(report, Path::new(library)).is_none_or(|version| version < TAKES_LATE_TOOLS)
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{agent_loaded, hip_loaded, hip_only, mapped_library, may_miss_existing_queues};
    use super::{sdk_library, sdk_may_be_in_use, sdk_version, version_from_name};
    use crate::inspect;

    #[test]
    fn reads_the_sdk_version_from_its_file_name() {
        let version = |name: &str| version_from_name(Path::new(name));
        assert_eq!(
            version("/opt/rocm/lib/librocprofiler-sdk.so.1.4.2"),
            Some((1, 4, 2))
        );
        assert_eq!(version("/opt/rocm/lib/librocprofiler-sdk.so.1"), None);
        assert_eq!(version("/venv/torch/lib/librocprofiler-sdk.so"), None);
        assert_eq!(
            version("/opt/rocm/lib/librocprofiler-sdk-roctx.so.1.4.2"),
            None
        );
    }

    #[test]
    fn finds_the_sdk_beside_the_targets_rocm() {
        let directory = std::env::temp_dir().join(format!("xprobe-rocm-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let mut report = inspect::run(std::process::id()).unwrap();
        assert!(!hip_loaded(&report) && !agent_loaded(&report));
        assert_eq!(sdk_library(&report), None);
        for library in ["libamdhip64.so.7.2.70204", "libhsa-runtime64.so.1.18.70204"] {
            report
                .loaded_libraries
                .push(directory.join(library).display().to_string());
        }
        assert!(hip_loaded(&report) && hip_only(&report));
        report
            .loaded_libraries
            .push("/usr/lib/libcuda.so.1".to_owned());
        assert!(!hip_only(&report));
        report.loaded_libraries.pop();
        // No SDK installed there: nothing to say about queues.
        assert_eq!(sdk_library(&report), None);
        assert_eq!(may_miss_existing_queues(&report), None);

        let link = directory.join("librocprofiler-sdk.so.1");
        for (file, version, missed) in [
            ("librocprofiler-sdk.so.1.1.0", (1, 1, 0), true),
            ("librocprofiler-sdk.so.1.5.2", (1, 5, 2), false),
        ] {
            std::fs::write(directory.join(file), "").unwrap();
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(file, &link).unwrap();
            assert_eq!(sdk_library(&report).as_deref(), Some(link.as_path()));
            assert_eq!(sdk_version(&report, &link), Some(version));
            assert_eq!(may_miss_existing_queues(&report), Some(missed));
        }
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("librocprofiler-sdk.so.1.1.0", &link).unwrap();
        // rocprofiler's attach library wrapped the queues from the start.
        report
            .loaded_libraries
            .push("/opt/rocm/lib/librocprofiler-sdk-attach.so.1.1.0 (deleted)".to_owned());
        assert_eq!(may_miss_existing_queues(&report), Some(false));
        assert_eq!(
            mapped_library(&report, "librocprofiler-sdk-attach.so"),
            Some("/opt/rocm/lib/librocprofiler-sdk-attach.so.1.1.0")
        );
        // Nothing has loaded the SDK, then a tool did.
        assert!(!sdk_may_be_in_use(&report));
        for (file, in_use) in [
            ("librocprofiler-sdk.so.1.1.0", true),
            ("librocprofiler-sdk.so", true),
            ("librocprofiler-sdk.so.1.5.2", false),
        ] {
            report
                .loaded_libraries
                .push(directory.join(file).display().to_string());
            assert_eq!(sdk_may_be_in_use(&report), in_use, "{file}");
            report.loaded_libraries.pop();
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
