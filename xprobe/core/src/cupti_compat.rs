use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use xprobe_protocol::{ErrorCode, ProcessReport};

const SUPPORTED_MAJORS: [u32; 2] = [12, 13];
/// The toolkit's per-target directory: aarch64 server toolkits use SBSA.
#[cfg(target_arch = "x86_64")]
const CUDA_TARGET_DIRECTORY: &str = "x86_64-linux";
#[cfg(target_arch = "aarch64")]
const CUDA_TARGET_DIRECTORY: &str = "sbsa-linux";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuptiLibrary {
    pub major: u32,
    pub path: PathBuf,
    pub already_loaded: bool,
}

#[derive(Debug)]
pub enum CuptiCompatibilityError {
    /// The target maps more than one major of `library` (`libcupti` or,
    /// when no CUPTI is loaded, `libcudart`).
    ConflictingTargetVersions {
        library: &'static str,
        majors: Vec<u32>,
        /// The mapped files of `library`, one or more per major.
        paths: Vec<PathBuf>,
    },
    /// The Agent chosen to settle conflicting majors links a libcupti major
    /// the target does not map.
    AgentMajorNotMapped {
        agent: PathBuf,
        major: u32,
        mapped: Vec<u32>,
    },
    /// An Agent whose ELF does not link a `libcupti.so.N`.
    InvalidAgent(PathBuf),
    UnsupportedMajor(u32),
    AmbiguousInstalledVersions(Vec<u32>),
    LibraryNotFound(Option<u32>),
    LinkerCache {
        detail: String,
    },
    /// A mapped libcupti whose ELF SONAME does not name its major.
    InvalidLibrary(PathBuf),
    /// A calendar-versioned libcupti deleted after the target loaded it, so
    /// its SONAME cannot be read.
    DeletedLibrary(PathBuf),
    Io {
        path: PathBuf,
        source: io::Error,
    },
}

impl CuptiCompatibilityError {
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::UnsupportedMajor(_)
            | Self::ConflictingTargetVersions { .. }
            | Self::AgentMajorNotMapped { .. }
            | Self::AmbiguousInstalledVersions(_) => ErrorCode::UnsupportedCudaVersion,
            Self::LibraryNotFound(_)
            | Self::InvalidAgent(_)
            | Self::LinkerCache { .. }
            | Self::InvalidLibrary(_)
            | Self::DeletedLibrary(_)
            | Self::Io { .. } => ErrorCode::CuptiNotAvailable,
        }
    }

    /// Structured context for the error JSON `details`.
    #[must_use]
    pub fn details(&self) -> BTreeMap<String, serde_json::Value> {
        let mut details = BTreeMap::new();
        match self {
            Self::ConflictingTargetVersions {
                library,
                majors,
                paths,
            } => {
                details.insert("library".to_owned(), serde_json::Value::from(*library));
                details.insert("majors".to_owned(), serde_json::Value::from(majors.clone()));
                details.insert("paths".to_owned(), path_list(paths));
            }
            Self::AgentMajorNotMapped {
                agent,
                major,
                mapped,
            } => {
                details.insert(
                    "agent_path".to_owned(),
                    serde_json::Value::from(agent.display().to_string()),
                );
                details.insert(
                    "agent_cuda_major".to_owned(),
                    serde_json::Value::from(*major),
                );
                details.insert("majors".to_owned(), serde_json::Value::from(mapped.clone()));
            }
            _ => {}
        }
        details
    }

    /// What the user can change to get past the error.
    #[must_use]
    pub fn hints(&self) -> Vec<String> {
        match self {
            Self::ConflictingTargetVersions { library, .. } => {
                let mut hints = vec![
                    "pass measure --agent (or set XPROBE_CUPTI_AGENT_PATH) to the cudaN/libxprobe-cupti.so for the CUDA major the workload runs on; xprobe then traces with the libcupti major that Agent links".to_owned(),
                ];
                if *library == "libcupti" {
                    hints.push("a libcupti of another CUDA major (for example from a leftover nvidia-cuda-cupti-cu12 wheel beside a CUDA 13 build) also causes this; once it is uninstalled and the target restarted, the target maps one major".to_owned());
                }
                hints
            }
            Self::AgentMajorNotMapped { mapped, .. } => vec![format!(
                "pass the Agent built for one of the mapped majors {mapped:?}"
            )],
            _ => Vec::new(),
        }
    }
}

fn path_list(paths: &[PathBuf]) -> serde_json::Value {
    serde_json::Value::from(
        paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>(),
    )
}

impl fmt::Display for CuptiCompatibilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingTargetVersions {
                library: "libcupti",
                majors,
                ..
            } => write!(formatter, "target maps libcupti majors {majors:?}"),
            Self::ConflictingTargetVersions {
                library, majors, ..
            } => write!(
                formatter,
                "target maps {library} majors {majors:?} and no libcupti, so the CUDA major to trace is unknown"
            ),
            Self::AgentMajorNotMapped {
                agent,
                major,
                mapped,
            } => write!(
                formatter,
                "the Agent {} links libcupti.so.{major}, but the target maps libcupti majors {mapped:?}",
                agent.display()
            ),
            Self::InvalidAgent(path) => {
                write!(formatter, "{} links no libcupti.so.N", path.display())
            }
            Self::UnsupportedMajor(major) => {
                write!(
                    formatter,
                    "CUDA/CUPTI major {major} is unsupported; expected 12 or 13"
                )
            }
            Self::AmbiguousInstalledVersions(majors) => write!(
                formatter,
                "target CUDA major is not observable and installed CUPTI majors {majors:?} are ambiguous"
            ),
            Self::LibraryNotFound(Some(major)) => {
                write!(formatter, "libcupti.so.{major} was not found")
            }
            Self::LibraryNotFound(None) => {
                formatter.write_str("no supported libcupti.so.12 or libcupti.so.13 was found")
            }
            Self::LinkerCache { detail } => {
                write!(
                    formatter,
                    "failed to inspect the dynamic linker cache: {detail}"
                )
            }
            Self::DeletedLibrary(path) => write!(
                formatter,
                "the target maps {} but the file was deleted, so its CUDA major cannot be read",
                path.display()
            ),
            Self::InvalidLibrary(path) => {
                write!(formatter, "{} has no libcupti.so.N SONAME", path.display())
            }
            Self::Io { path, source } => {
                write!(formatter, "failed to inspect {}: {source}", path.display())
            }
        }
    }
}

impl Error for CuptiCompatibilityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Return the CUDA major to trace in a target: the major of its loaded
/// libcupti, or of its libcudart when no CUPTI is loaded.
///
/// # Errors
///
/// Returns an error if the deciding library is mapped in more than one major
/// or if the major is unsupported.
pub fn target_major(report: &ProcessReport) -> Result<Option<u32>, CuptiCompatibilityError> {
    target_major_from_libraries(&report.loaded_libraries, &loaded_cupti(report)?)
}

/// The CUDA major to trace and, when the target maps two majors, the Agent
/// whose libcupti settled it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetMajor {
    pub major: Option<u32>,
    /// Set only when the target maps more than one major and this Agent's
    /// `libcupti.so.N` dependency picked one of them.
    pub settled_by: Option<SettledMajor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledMajor {
    pub agent: PathBuf,
    pub library: &'static str,
    pub majors: Vec<u32>,
    pub paths: Vec<PathBuf>,
}

/// Like [`target_major`], but when the target maps more than one major, the
/// `libcupti.so.N` an Agent links picks the major to trace: the Agent the
/// target already maps, else `agent`.
///
/// # Errors
///
/// Returns the conflict when no Agent decides, when the Agent cannot be read,
/// or when it links a major the target does not map.
pub fn target_major_with_agent(
    report: &ProcessReport,
    agent: Option<&Path>,
) -> Result<TargetMajor, CuptiCompatibilityError> {
    match target_major(report) {
        Ok(major) => Ok(TargetMajor {
            major,
            settled_by: None,
        }),
        Err(CuptiCompatibilityError::ConflictingTargetVersions {
            library,
            majors,
            paths,
        }) => {
            // A mapped Agent is the one measure reuses, so it decides first.
            let Some(agent) = loaded_agent_path(report).or_else(|| agent.map(Path::to_owned))
            else {
                return Err(CuptiCompatibilityError::ConflictingTargetVersions {
                    library,
                    majors,
                    paths,
                });
            };
            let major = agent_cupti_major(&agent)?;
            if !majors.contains(&major) {
                return Err(CuptiCompatibilityError::AgentMajorNotMapped {
                    agent,
                    major,
                    mapped: majors,
                });
            }
            ensure_supported(major)?;
            Ok(TargetMajor {
                major: Some(major),
                settled_by: Some(SettledMajor {
                    agent,
                    library,
                    majors,
                    paths,
                }),
            })
        }
        Err(error) => Err(error),
    }
}

/// The Agent an earlier measure left mapped, read through the target's root.
/// `None` when no Agent is mapped or its file was deleted.
fn loaded_agent_path(report: &ProcessReport) -> Option<PathBuf> {
    let path = report.loaded_libraries.iter().find(|path| {
        !path.ends_with(" (deleted)")
            && Path::new(path)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("libxprobe-cupti.so"))
    })?;
    let path = Path::new(path);
    Some(
        PathBuf::from(format!("/proc/{}/root", report.target.pid))
            .join(path.strip_prefix("/").unwrap_or(path)),
    )
}

/// The `libcupti.so.N` major an Agent links, from its `DT_NEEDED` entries.
fn agent_cupti_major(path: &Path) -> Result<u32, CuptiCompatibilityError> {
    let invalid = || CuptiCompatibilityError::InvalidAgent(path.to_owned());
    dynamic_strings(path, object::elf::DT_NEEDED)
        .map_err(|error| match error {
            CuptiCompatibilityError::InvalidLibrary(_) => invalid(),
            error => error,
        })?
        .iter()
        .find_map(|name| library_major(Path::new(name), "libcupti.so."))
        .filter(|major| *major < 100)
        .ok_or_else(invalid)
}

fn target_major_from_libraries(
    libraries: &[String],
    loaded_cupti: &[LoadedCupti],
) -> Result<Option<u32>, CuptiCompatibilityError> {
    // CUPTI traces through the driver, so a libcudart of another major that
    // something loaded beside it does not change which Agent to use.
    let cupti = loaded_cupti
        .iter()
        .map(|cupti| cupti.major)
        .collect::<BTreeSet<_>>();
    let (library, observed) = if cupti.is_empty() {
        ("libcudart", collect_majors(libraries, "libcudart.so."))
    } else {
        ("libcupti", cupti)
    };
    let observed = observed.into_iter().collect::<Vec<_>>();
    if observed.len() > 1 {
        let paths = if library == "libcupti" {
            loaded_cupti
                .iter()
                .map(|cupti| cupti.path.clone())
                .collect()
        } else {
            libraries
                .iter()
                .filter(|library| library_major(Path::new(library), "libcudart.so.").is_some())
                .map(PathBuf::from)
                .collect()
        };
        return Err(CuptiCompatibilityError::ConflictingTargetVersions {
            library,
            majors: observed,
            paths,
        });
    }
    let major = observed.first().copied();
    if let Some(major) = major {
        ensure_supported(major)?;
    }
    Ok(major)
}

/// libcudart majors the target maps besides the major of its loaded
/// libcupti. Empty when no CUPTI is loaded, since libcudart then decides.
///
/// # Errors
///
/// Returns an error when a mapped libcupti cannot be read.
pub fn other_runtime_majors(report: &ProcessReport) -> Result<Vec<u32>, CuptiCompatibilityError> {
    let cupti = loaded_cupti(report)?
        .into_iter()
        .map(|cupti| cupti.major)
        .collect::<BTreeSet<_>>();
    if cupti.is_empty() {
        return Ok(Vec::new());
    }
    Ok(collect_majors(&report.loaded_libraries, "libcudart.so.")
        .difference(&cupti)
        .copied()
        .collect())
}

/// Every libcupti the target maps, with its major. A file named by its CUDA
/// major (`libcupti.so.13`) gives it directly; a toolkit's calendar-versioned
/// file (`libcupti.so.2025.3.0`) gives it through its SONAME, read through
/// the target's root.
fn loaded_cupti(report: &ProcessReport) -> Result<Vec<LoadedCupti>, CuptiCompatibilityError> {
    let mut loaded = Vec::new();
    for library in &report.loaded_libraries {
        let (name, deleted) = match library.strip_suffix(" (deleted)") {
            Some(name) => (name, true),
            None => (library.as_str(), false),
        };
        let path = Path::new(name);
        let Some(named) = library_major(path, "libcupti.so.") else {
            continue;
        };
        let major = if named < 100 {
            named
        } else if deleted {
            return Err(CuptiCompatibilityError::DeletedLibrary(path.to_owned()));
        } else {
            let root = PathBuf::from(format!("/proc/{}/root", report.target.pid));
            soname_major(&root.join(path.strip_prefix("/").unwrap_or(path)))?
        };
        loaded.push(LoadedCupti {
            path: path.to_owned(),
            major,
            deleted,
        });
    }
    Ok(loaded)
}

/// A libcupti the target maps.
struct LoadedCupti {
    path: PathBuf,
    major: u32,
    /// The file was deleted after the target loaded it.
    deleted: bool,
}

fn soname_major(path: &Path) -> Result<u32, CuptiCompatibilityError> {
    dynamic_strings(path, object::elf::DT_SONAME)?
        .first()
        .and_then(|name| library_major(Path::new(name), "libcupti.so."))
        .filter(|major| *major < 100)
        .ok_or_else(|| CuptiCompatibilityError::InvalidLibrary(path.to_owned()))
}

/// The strings of every dynamic entry with `tag` in a 64-bit ELF.
fn dynamic_strings(path: &Path, tag: u32) -> Result<Vec<String>, CuptiCompatibilityError> {
    use object::read::elf::{Dyn, ElfFile64};
    let file = fs::File::open(path).map_err(|source| CuptiCompatibilityError::Io {
        path: path.to_owned(),
        source,
    })?;
    let cache = object::ReadCache::new(file);
    let invalid = || CuptiCompatibilityError::InvalidLibrary(path.to_owned());
    let elf = ElfFile64::<object::Endianness, _>::parse(&cache).map_err(|_| invalid())?;
    let endian = elf.endian();
    let sections = elf.elf_section_table();
    let (dynamic, link) = sections
        .dynamic(endian, elf.data())
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let strings = sections
        .strings(endian, elf.data(), link)
        .map_err(|_| invalid())?;
    dynamic
        .iter()
        .filter(|entry| entry.tag32(endian) == Some(tag))
        .map(|entry| {
            let offset = u32::try_from(entry.d_val(endian)).map_err(|_| invalid())?;
            let name = strings.get(offset).map_err(|()| invalid())?;
            std::str::from_utf8(name)
                .map(str::to_owned)
                .map_err(|_| invalid())
        })
        .collect()
}

/// The CUPTI 12 the target uses, when it is one whose `cuptiSubscribe` can
/// crash the process.
///
/// CUPTI 12.1 to 12.3 mark themselves subscribed before allocating their
/// callback tables, so a CUDA call on another thread in between reads through
/// a null pointer. CUPTI 12.0 and 12.4 onward do not. A library that cannot
/// be read is not reported.
#[must_use]
pub fn cupti_with_subscribe_race(report: &ProcessReport) -> Option<PathBuf> {
    let library = resolve_library(report).ok()?;
    let file = if library.already_loaded {
        PathBuf::from(format!("/proc/{}/root", report.target.pid))
            .join(library.path.strip_prefix("/").unwrap_or(&library.path))
    } else {
        library.path.clone()
    };
    (library.major == 12 && has_subscribe_race(&file)?).then_some(library.path)
}

fn has_subscribe_race(path: &Path) -> Option<bool> {
    use object::{Object, ObjectSegment, ObjectSymbol};
    let cache = object::ReadCache::new(fs::File::open(path).ok()?);
    let file = object::File::parse(&cache).ok()?;
    let symbol = |name: &str| {
        file.dynamic_symbols()
            .find(|symbol| symbol.is_definition() && symbol.name() == Ok(name))
    };
    let address = symbol("cuptiGetVersion")?.address();
    let code = file
        .segments()
        .find_map(|segment| segment.data_range(address, 32).ok().flatten())?;
    let version = match file.architecture() {
        object::Architecture::X86_64 => stored_constant_x86_64(code),
        object::Architecture::Aarch64 => stored_constant_aarch64(code),
        _ => None,
    }?;
    Some(match version {
        // 12.0 and 12.1 share a version; 12.1 added this function.
        18 => symbol("cuptiGetGlobalCallbackState").is_some(),
        20 | 21 => true,
        _ => false,
    })
}

/// The constant `cuptiGetVersion` stores through its argument:
/// `movl $imm32, (%rdi)`.
fn stored_constant_x86_64(code: &[u8]) -> Option<u32> {
    let at = code.windows(2).position(|bytes| bytes == [0xc7, 0x07])?;
    let bytes = code.get(at + 2..at + 6)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// The same on aarch64: `mov wN, #imm16`, then `str wN, [xM]`.
fn stored_constant_aarch64(code: &[u8]) -> Option<u32> {
    let words = code
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().expect("four bytes")))
        .collect::<Vec<_>>();
    let store = words
        .iter()
        .position(|word| word & 0xffff_fc00 == 0xb900_0000)?;
    let register = words[store] & 0x1f;
    words[..store]
        .iter()
        .rev()
        .find(|word| **word & 0xffe0_001f == 0x5280_0000 | register)
        .map(|word| (word >> 5) & 0xffff)
}

/// Locate the CUPTI library matching the target process.
///
/// # Errors
///
/// Returns an error when the target version is unsupported, installed versions
/// are ambiguous, or the matching library cannot be located.
pub fn resolve_library(report: &ProcessReport) -> Result<CuptiLibrary, CuptiCompatibilityError> {
    let cupti = loaded_cupti(report)?;
    let target_major = target_major_from_libraries(&report.loaded_libraries, &cupti)?;
    if let Some(major) = target_major {
        if let Some(path) = cupti
            .iter()
            .find(|cupti| cupti.major == major && !cupti.deleted)
            .map(|cupti| cupti.path.clone())
        {
            return Ok(CuptiLibrary {
                major,
                path,
                already_loaded: true,
            });
        }
    }

    let installed = installed_libraries()?;
    let major = match target_major {
        Some(major) => major,
        None if installed.len() > 1 => {
            return Err(CuptiCompatibilityError::AmbiguousInstalledVersions(
                installed.keys().copied().collect(),
            ));
        }
        None => installed
            .keys()
            .next()
            .copied()
            .ok_or(CuptiCompatibilityError::LibraryNotFound(None))?,
    };
    let path = installed
        .get(&major)
        .cloned()
        .ok_or(CuptiCompatibilityError::LibraryNotFound(Some(major)))?;
    Ok(CuptiLibrary {
        major,
        path,
        already_loaded: false,
    })
}

fn ensure_supported(major: u32) -> Result<(), CuptiCompatibilityError> {
    if SUPPORTED_MAJORS.contains(&major) {
        Ok(())
    } else {
        Err(CuptiCompatibilityError::UnsupportedMajor(major))
    }
}

fn collect_majors(libraries: &[String], prefix: &str) -> BTreeSet<u32> {
    libraries
        .iter()
        .filter_map(|library| library_major(Path::new(library), prefix))
        .collect()
}

fn library_major(path: &Path, prefix: &str) -> Option<u32> {
    let file_name = path.file_name()?.to_str()?;
    let suffix = file_name.strip_prefix(prefix)?;
    suffix.split('.').next()?.parse().ok()
}

/// Return supported CUPTI majors visible to the local dynamic loader.
///
/// # Errors
///
/// Returns an error when the linker cache or known CUDA installation roots
/// cannot be inspected.
pub fn installed_libraries() -> Result<BTreeMap<u32, PathBuf>, CuptiCompatibilityError> {
    let mut libraries = linker_cache_libraries()?;
    for major in SUPPORTED_MAJORS {
        for path in known_cuda_paths(major)? {
            if path.is_file() {
                libraries.insert(major, path);
                break;
            }
        }
    }
    Ok(libraries)
}

fn linker_cache_libraries() -> Result<BTreeMap<u32, PathBuf>, CuptiCompatibilityError> {
    let output = match Command::new("ldconfig").arg("-p").output() {
        Ok(output) => output,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => {
            return Err(CuptiCompatibilityError::Io {
                path: PathBuf::from("ldconfig"),
                source,
            });
        }
    };
    if !output.status.success() {
        return Err(CuptiCompatibilityError::LinkerCache {
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    Ok(parse_linker_cache(&String::from_utf8_lossy(&output.stdout)))
}

fn parse_linker_cache(output: &str) -> BTreeMap<u32, PathBuf> {
    let mut libraries = BTreeMap::new();
    for line in output.lines() {
        let Some((name, path)) = line.trim().split_once(" => ") else {
            continue;
        };
        let Some(major) = library_major(
            Path::new(name.split_whitespace().next().unwrap_or("")),
            "libcupti.so.",
        ) else {
            continue;
        };
        if SUPPORTED_MAJORS.contains(&major) {
            libraries
                .entry(major)
                .or_insert_with(|| PathBuf::from(path));
        }
    }
    libraries
}

fn known_cuda_paths(major: u32) -> Result<Vec<PathBuf>, CuptiCompatibilityError> {
    let mut roots = vec![PathBuf::from("/usr/local/cuda")];
    let local = Path::new("/usr/local");
    match fs::read_dir(local) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|source| CuptiCompatibilityError::Io {
                    path: local.to_owned(),
                    source,
                })?;
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with(&format!("cuda-{major}")))
                {
                    roots.push(entry.path());
                }
            }
        }
        Err(source) if source.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(CuptiCompatibilityError::Io {
                path: local.to_owned(),
                source,
            });
        }
    }
    let mut paths = Vec::new();
    for root in roots {
        paths.push(root.join(format!("extras/CUPTI/lib64/libcupti.so.{major}")));
        paths.push(root.join(format!(
            "targets/{CUDA_TARGET_DIRECTORY}/lib/libcupti.so.{major}"
        )));
        paths.push(root.join(format!("lib64/libcupti.so.{major}")));
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use super::{
        CuptiCompatibilityError, LoadedCupti, has_subscribe_race, library_major,
        other_runtime_majors, parse_linker_cache, soname_major, stored_constant_aarch64,
        stored_constant_x86_64, target_major, target_major_from_libraries, target_major_with_agent,
    };

    #[test]
    fn parses_cuda_library_majors() {
        assert_eq!(
            library_major(Path::new("/usr/lib/libcudart.so.12.9.79"), "libcudart.so."),
            Some(12)
        );
        assert_eq!(
            library_major(Path::new("/usr/lib/libcupti.so.13"), "libcupti.so."),
            Some(13)
        );
        assert_eq!(
            library_major(Path::new("/usr/lib/libcuda.so.1"), "libcudart.so."),
            None
        );
    }

    #[test]
    fn parses_supported_cupti_entries_from_linker_cache() {
        let libraries = parse_linker_cache(
            "libcupti.so.13 (libc6,x86-64) => /opt/cuda13/libcupti.so.13\n\
             libcupti.so.12 (libc6,x86-64) => /opt/cuda12/libcupti.so.12\n\
             libcuda.so.1 (libc6,x86-64) => /usr/lib/libcuda.so.1\n",
        );
        assert_eq!(libraries[&12], Path::new("/opt/cuda12/libcupti.so.12"));
        assert_eq!(libraries[&13], Path::new("/opt/cuda13/libcupti.so.13"));
        assert_eq!(libraries.len(), 2);
    }

    /// CUPTI files named by their major, as `loaded_cupti` reads them.
    fn named(libraries: &[String]) -> Vec<LoadedCupti> {
        libraries
            .iter()
            .filter_map(|library| {
                library_major(Path::new(library), "libcupti.so.")
                    .filter(|major| *major < 100)
                    .map(|major| LoadedCupti {
                        path: PathBuf::from(library),
                        major,
                        deleted: false,
                    })
            })
            .collect()
    }

    #[test]
    fn reads_the_version_cupti_returns() {
        // cuptiGetVersion of CUPTI 12.1 on x86_64, and of 12.3 on aarch64.
        let x86_64 = [
            0x48, 0x85, 0xff, 0x74, 0x0b, 0xc7, 0x07, 0x12, 0, 0, 0, 0x31, 0xc0, 0xc3,
        ];
        assert_eq!(stored_constant_x86_64(&x86_64), Some(18));
        let aarch64 = [
            0xaa00_03e1_u32,
            0xb400_00a0,
            0x5280_02a2,
            0x5280_0000,
            0xb900_0022,
            0xd65f_03c0,
        ]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>();
        assert_eq!(stored_constant_aarch64(&aarch64), Some(21));
        assert_eq!(stored_constant_x86_64(&[0x90; 32]), None);
        assert_eq!(stored_constant_aarch64(&[0; 32]), None);
    }

    /// Real CUPTI libraries, as `VERSION=PATH` separated by commas.
    #[test]
    #[ignore = "needs XPROBE_TEST_CUPTI_LIBRARIES"]
    fn finds_the_cupti_versions_with_the_subscribe_race() {
        let libraries = std::env::var("XPROBE_TEST_CUPTI_LIBRARIES").unwrap();
        for entry in libraries.split(',') {
            let (version, path) = entry.split_once('=').unwrap();
            assert_eq!(
                has_subscribe_race(Path::new(path)),
                Some(matches!(version, "12.1" | "12.2" | "12.3")),
                "{entry}"
            );
        }
    }

    /// A shared library at `directory/file` with the given SONAME.
    fn shared_library(directory: &Path, file: &str, soname: &str) -> PathBuf {
        let source = directory.join("empty.c");
        fs::write(&source, "int xprobe_empty;\n").unwrap();
        let path = directory.join(file);
        let status = std::process::Command::new("cc")
            .args(["-shared", "-fPIC", &format!("-Wl,-soname,{soname}"), "-o"])
            .arg(&path)
            .arg(&source)
            .status()
            .unwrap();
        assert!(status.success());
        path
    }

    #[test]
    fn reads_the_major_of_a_calendar_versioned_cupti_from_its_soname() {
        let directory = std::env::temp_dir().join(format!("xprobe-soname-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let cupti = shared_library(&directory, "libcupti.so.2025.3.0", "libcupti.so.13");
        let other = shared_library(&directory, "libcupti.so.2025.1.0", "libother.so.1");

        let mut report = crate::inspect::run(std::process::id()).unwrap();
        report.loaded_libraries = vec![
            "/venv/nvidia/cuda_runtime/lib/libcudart.so.12".to_owned(),
            "/usr/local/cuda-13.0/lib64/libcudart.so.13".to_owned(),
            cupti.to_string_lossy().into_owned(),
        ];
        assert_eq!(target_major(&report).unwrap(), Some(13));
        assert_eq!(other_runtime_majors(&report).unwrap(), vec![12]);

        // A deleted CUPTI still decides: by name, or as an error when only
        // its SONAME would tell.
        report.loaded_libraries = vec![
            "/venv/nvidia/cuda_runtime/lib/libcudart.so.12".to_owned(),
            "/venv/nvidia/cu13/lib/libcupti.so.13 (deleted)".to_owned(),
        ];
        assert_eq!(target_major(&report).unwrap(), Some(13));
        report.loaded_libraries[1] = format!("{} (deleted)", cupti.display());
        assert!(matches!(
            target_major(&report),
            Err(CuptiCompatibilityError::DeletedLibrary(_))
        ));

        assert!(matches!(
            soname_major(&other),
            Err(CuptiCompatibilityError::InvalidLibrary(_))
        ));
        fs::remove_dir_all(&directory).unwrap();
    }

    /// A shared library at `directory/file` that links `needed`, which must
    /// be a library in `directory` with that SONAME.
    fn linking_library(directory: &Path, file: &str, needed: Option<&str>) -> PathBuf {
        let source = directory.join("agent.c");
        fs::write(&source, "int xprobe_agent;\n").unwrap();
        let path = directory.join(file);
        let mut command = std::process::Command::new("cc");
        command
            .args(["-shared", "-fPIC", "-Wl,--no-as-needed", "-o"])
            .arg(&path)
            .arg(&source);
        if let Some(needed) = needed {
            command.arg("-L").arg(directory).arg(format!("-l:{needed}"));
        }
        assert!(command.status().unwrap().success());
        path
    }

    #[test]
    fn an_agent_settles_two_mapped_cupti_majors() {
        let directory = std::env::temp_dir().join(format!("xprobe-agent-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        for major in [11, 12, 13] {
            shared_library(
                &directory,
                &format!("libcupti.so.{major}"),
                &format!("libcupti.so.{major}"),
            );
        }
        let agent13 = linking_library(&directory, "agent13.so", Some("libcupti.so.13"));
        let agent12 = linking_library(&directory, "agent12.so", Some("libcupti.so.12"));
        let agent11 = linking_library(&directory, "agent11.so", Some("libcupti.so.11"));
        let no_cupti = linking_library(&directory, "plain.so", None);

        let mut report = crate::inspect::run(std::process::id()).unwrap();
        report.loaded_libraries = vec![
            "/venv/nvidia/cu13/lib/libcupti.so.13".to_owned(),
            "/venv/nvidia/cuda_cupti/lib/libcupti.so.12".to_owned(),
        ];

        let conflict = target_major_with_agent(&report, None).unwrap_err();
        let details = conflict.details();
        assert_eq!(details["library"], "libcupti");
        assert_eq!(details["majors"], serde_json::json!([12, 13]));
        assert_eq!(
            details["paths"],
            serde_json::json!([
                "/venv/nvidia/cu13/lib/libcupti.so.13",
                "/venv/nvidia/cuda_cupti/lib/libcupti.so.12"
            ])
        );
        assert_eq!(conflict.hints().len(), 2);

        let settled = target_major_with_agent(&report, Some(&agent13)).unwrap();
        assert_eq!(settled.major, Some(13));
        let by = settled.settled_by.unwrap();
        assert_eq!((by.agent, by.majors), (agent13.clone(), vec![12, 13]));

        assert!(matches!(
            target_major_with_agent(&report, Some(&agent11)),
            Err(CuptiCompatibilityError::AgentMajorNotMapped { major: 11, .. })
        ));
        assert!(matches!(
            target_major_with_agent(&report, Some(&no_cupti)),
            Err(CuptiCompatibilityError::InvalidAgent(_))
        ));
        assert!(matches!(
            target_major_with_agent(&report, Some(&directory.join("missing.so"))),
            Err(CuptiCompatibilityError::Io { .. })
        ));

        // The Agent the target already maps is the one measure reuses, so it
        // decides over an explicit one; a deleted one does not.
        let mapped = directory.join("libxprobe-cupti.so");
        fs::copy(&agent12, &mapped).unwrap();
        report
            .loaded_libraries
            .push(mapped.to_string_lossy().into_owned());
        let reused = target_major_with_agent(&report, Some(&agent13)).unwrap();
        assert_eq!(reused.major, Some(12));
        *report.loaded_libraries.last_mut().unwrap() = format!("{} (deleted)", mapped.display());
        assert_eq!(
            target_major_with_agent(&report, Some(&agent13))
                .unwrap()
                .major,
            Some(13)
        );

        // One mapped major needs no Agent and records nothing.
        report.loaded_libraries = vec!["/usr/lib/libcupti.so.13".to_owned()];
        let single = target_major_with_agent(&report, Some(&agent12)).unwrap();
        assert_eq!((single.major, single.settled_by), (Some(13), None));
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn resolves_and_rejects_target_cuda_majors() {
        let cuda12 = vec![
            "/usr/lib/libcudart.so.12.9".to_owned(),
            "/usr/lib/libcupti.so.2025.1.1".to_owned(),
        ];
        assert_eq!(
            target_major_from_libraries(&cuda12, &named(&cuda12)).unwrap(),
            Some(12)
        );

        // A libcudart.so.12 loaded beside CUDA 13's CUPTI does not decide.
        let extra_runtime = vec![
            "/usr/local/cuda-13.0/lib64/libcudart.so.13".to_owned(),
            "/venv/nvidia/cu13/lib/libcudart.so.13".to_owned(),
            "/venv/nvidia/cuda_runtime/lib/libcudart.so.12".to_owned(),
            "/venv/nvidia/cu13/lib/libcupti.so.13".to_owned(),
        ];
        assert_eq!(
            target_major_from_libraries(&extra_runtime, &named(&extra_runtime)).unwrap(),
            Some(13)
        );

        let two_cupti = vec![
            "/usr/lib/libcupti.so.12".to_owned(),
            "/usr/lib/libcupti.so.13".to_owned(),
        ];
        assert!(matches!(
            target_major_from_libraries(&two_cupti, &named(&two_cupti)),
            Err(CuptiCompatibilityError::ConflictingTargetVersions {
                library: "libcupti",
                ..
            })
        ));

        // Without CUPTI, two libcudart majors leave the major unknown.
        let two_runtimes = vec![
            "/usr/lib/libcudart.so.12".to_owned(),
            "/usr/lib/libcudart.so.13".to_owned(),
        ];
        assert!(matches!(
            target_major_from_libraries(&two_runtimes, &named(&two_runtimes)),
            Err(CuptiCompatibilityError::ConflictingTargetVersions {
                library: "libcudart",
                ..
            })
        ));

        let unsupported = vec!["/usr/lib/libcudart.so.11".to_owned()];
        assert!(matches!(
            target_major_from_libraries(&unsupported, &named(&unsupported)),
            Err(CuptiCompatibilityError::UnsupportedMajor(11))
        ));
    }
}
