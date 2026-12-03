use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

use xprobe_protocol::{ErrorCode, ProcessReport};

const SUPPORTED_MAJORS: [u32; 2] = [12, 13];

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
    },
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
            | Self::AmbiguousInstalledVersions(_) => ErrorCode::UnsupportedCudaVersion,
            Self::LibraryNotFound(_)
            | Self::LinkerCache { .. }
            | Self::InvalidLibrary(_)
            | Self::DeletedLibrary(_)
            | Self::Io { .. } => ErrorCode::CuptiNotAvailable,
        }
    }
}

impl fmt::Display for CuptiCompatibilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingTargetVersions {
                library: "libcupti",
                majors,
            } => write!(formatter, "target maps libcupti majors {majors:?}"),
            Self::ConflictingTargetVersions { library, majors } => write!(
                formatter,
                "target maps {library} majors {majors:?} and no libcupti, so the CUDA major to trace is unknown"
            ),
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
        return Err(CuptiCompatibilityError::ConflictingTargetVersions {
            library,
            majors: observed,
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
    let entry = dynamic
        .iter()
        .find(|entry| entry.tag32(endian) == Some(object::elf::DT_SONAME))
        .ok_or_else(invalid)?;
    let offset = u32::try_from(entry.d_val(endian)).map_err(|_| invalid())?;
    let soname = strings.get(offset).map_err(|()| invalid())?;
    std::str::from_utf8(soname)
        .ok()
        .and_then(|name| library_major(Path::new(name), "libcupti.so."))
        .filter(|major| *major < 100)
        .ok_or_else(invalid)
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
        paths.push(root.join(format!("targets/x86_64-linux/lib/libcupti.so.{major}")));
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
        CuptiCompatibilityError, LoadedCupti, library_major, other_runtime_majors,
        parse_linker_cache, soname_major, target_major, target_major_from_libraries,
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
