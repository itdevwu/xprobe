use std::{
    error::Error,
    fmt, fs,
    io::{IoSlice, IoSliceMut},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use nix::{
    errno::Errno,
    sys::{
        ptrace,
        signal::{self, Signal},
        uio::{RemoteIoVec, process_vm_readv, process_vm_writev},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    },
    unistd::Pid,
};
use xprobe_protocol::{ErrorCode, ProcessReport};

use crate::{
    inspect::{self, InspectError},
    resolve::{self, ResolveError},
    syscalls,
};

const RTLD_NOW: u64 = 2;
const RTLD_LOCAL: u64 = 0;
/// Return a library that is already loaded instead of loading it.
const RTLD_NOLOAD: u64 = 4;
/// Which Agent to load or start in the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentKind {
    Cupti,
    Rocm,
}

impl AgentKind {
    const fn library(self) -> &'static str {
        match self {
            Self::Cupti => "libxprobe-cupti.so",
            Self::Rocm => crate::rocm::AGENT_LIBRARY,
        }
    }

    const fn start_symbol(self) -> &'static str {
        match self {
            Self::Cupti => "xprobe_cupti_agent_start",
            Self::Rocm => crate::rocm::AGENT_START_SYMBOL,
        }
    }
}

/// The name the Agent gives its snapshot thread; remote calls never run on
/// it, since restarting the Agent joins that thread.
const AGENT_THREAD_NAME: &str = "xprobe-agent";
/// `XPROBE_CUPTI_AGENT_BUSY` from `xprobe_cupti_agent_start`.
const AGENT_BUSY: u64 = 4;
/// How long to wait for a thread blocked in the C library before borrowing
/// one that makes system calls itself, at most a tenth of the timeout.
const C_LIBRARY_THREAD_WAIT: Duration = Duration::from_millis(200);
/// Bytes left untouched below the interrupted stack pointer, past the
/// `x86_64` red zone.
const STACK_GAP: u64 = 256;
/// Stack a borrowed thread must have below its stack pointer for the
/// loader, the Agent start, and the strings they read. The main thread's
/// `[stack]` grows on demand and is exempt.
const STACK_HEADROOM: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionResult {
    pub socket_path: PathBuf,
    pub injected: bool,
    pub borrowed_thread: BorrowedThread,
}

/// Where the thread that ran the remote calls was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BorrowedThread {
    /// In the C library, or on a platform where every register a system call
    /// preserves is restored.
    Safe,
    /// In a system call made outside the C library: AVX state the thread
    /// keeps across that call may have been overwritten.
    VectorsAtRisk,
}

#[derive(Debug)]
pub enum InjectError {
    Inspect(InspectError),
    Resolve(ResolveError),
    UnsupportedPlatform,
    DifferentMountNamespace,
    InvalidAgent(PathBuf),
    MissingRuntimeSymbol(&'static str),
    Operation {
        operation: &'static str,
        source: Errno,
    },
    UnexpectedStop(WaitStatus),
    TimedOut,
    /// No thread of the target stopped inside a system call before the
    /// timeout, so no thread could run the loader without clobbering live
    /// vector registers.
    NoThreadInSystemCall,
    /// The target is in a group-stop (`SIGSTOP` or a terminal stop).
    TargetStopped,
    /// The stopped thread no longer belongs to the target.
    ThreadChanged(u32),
    RemoteCallTrap {
        instruction_pointer: u64,
    },
    ShortMemoryTransfer {
        expected: usize,
        actual: usize,
    },
    RemoteCallFailed {
        function: &'static str,
        result: u64,
    },
    /// The Agent is already loaded and another xprobe session owns its
    /// capture.
    AgentBusy,
    /// The target's dynamic loader no longer finds the Agent it loaded.
    LoadedAgentUnreachable(PathBuf),
    /// A remote call ran past the timeout and was interrupted, possibly
    /// inside the dynamic loader with its lock held.
    CallAbandoned {
        function: &'static str,
    },
    /// Restoring the target failed: its stack, registers, or the ptrace
    /// attachment. `earlier` is the error that came before, if any.
    Cleanup {
        cleanup: Box<InjectError>,
        earlier: Option<Box<InjectError>>,
    },
}

impl InjectError {
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::Inspect(error) => error.code(),
            Self::Resolve(error) => error.code(),
            Self::DifferentMountNamespace
            | Self::Operation { .. }
            | Self::UnexpectedStop(_)
            | Self::TimedOut => ErrorCode::PermissionDenied,
            Self::ThreadChanged(_) => ErrorCode::TargetReused,
            Self::UnsupportedPlatform => ErrorCode::UnsupportedCudaVersion,
            Self::AgentBusy => ErrorCode::CuptiAgentBusy,
            Self::CallAbandoned { .. } | Self::Cleanup { .. } | Self::RemoteCallTrap { .. } => {
                ErrorCode::CleanupFailed
            }
            Self::InvalidAgent(_)
            | Self::NoThreadInSystemCall
            | Self::TargetStopped
            | Self::LoadedAgentUnreachable(_)
            | Self::MissingRuntimeSymbol(_)
            | Self::ShortMemoryTransfer { .. }
            | Self::RemoteCallFailed { .. } => ErrorCode::CuptiNotAvailable,
        }
    }

    #[must_use]
    pub const fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::ShortMemoryTransfer { .. }
                | Self::CallAbandoned { .. }
                | Self::Cleanup { .. }
                | Self::RemoteCallTrap { .. }
        )
    }
}

impl fmt::Display for InjectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inspect(error) => error.fmt(formatter),
            Self::Resolve(error) => error.fmt(formatter),
            Self::UnsupportedPlatform => {
                formatter.write_str("online injection requires Linux x86_64 or aarch64")
            }
            Self::DifferentMountNamespace => formatter.write_str(
                "target uses a different mount namespace; the agent path is not safely addressable",
            ),
            Self::InvalidAgent(path) => {
                write!(
                    formatter,
                    "the Agent is not a regular file: {}",
                    path.display()
                )
            }
            Self::MissingRuntimeSymbol(symbol) => {
                write!(formatter, "target runtime symbol {symbol:?} was not found")
            }
            Self::Operation { operation, source } => {
                write!(formatter, "{operation} failed: {source}")
            }
            Self::UnexpectedStop(status) => {
                write!(
                    formatter,
                    "target stopped unexpectedly during injection: {status:?}"
                )
            }
            Self::TimedOut => formatter.write_str("remote function call timed out"),
            Self::TargetStopped => formatter.write_str(
                "the target is stopped (SIGSTOP or a terminal stop); continue it before injecting",
            ),
            Self::ThreadChanged(thread) => write!(
                formatter,
                "thread {thread} no longer belongs to the target"
            ),
            Self::NoThreadInSystemCall => formatter.write_str(
                "no thread of the target stopped inside a system call, outside the dynamic loader, and with 256 KiB of stack below it before the timeout; xprobe loads the Agent from such a thread so that no live vector registers are overwritten and the loader is not entered twice, and a target whose threads all run without system calls cannot be injected",
            ),
            Self::AgentBusy => formatter
                .write_str("the Agent in the target is serving another xprobe session"),
            Self::LoadedAgentUnreachable(path) => write!(
                formatter,
                "the target maps the Agent from {} but its loader no longer finds it by that name; restart the target to profile it again",
                path.display()
            ),
            Self::RemoteCallTrap {
                instruction_pointer,
            } => write!(
                formatter,
                "remote function trapped at {instruction_pointer:#x} before returning; it may have stopped holding a lock in the target, so restart the target before profiling it again"
            ),
            Self::ShortMemoryTransfer { expected, actual } => write!(
                formatter,
                "remote memory transfer copied {actual} bytes, expected {expected}"
            ),
            Self::RemoteCallFailed { function, result } => {
                write!(formatter, "remote {function} returned {result:#x}")
            }
            Self::CallAbandoned { function } => write!(
                formatter,
                "remote {function} did not return before the timeout and was interrupted; it may have stopped inside the target's dynamic loader with its lock held, so the target can hang the next time it loads a library: restart the target before profiling it again"
            ),
            Self::Cleanup { cleanup, earlier } => {
                write!(
                    formatter,
                    "restoring the target after injection failed: {cleanup}; the target may be left in an unknown state, so restart it before profiling it again"
                )?;
                if let Some(earlier) = earlier {
                    write!(formatter, " (after: {earlier})")?;
                }
                Ok(())
            }
        }
    }
}

impl Error for InjectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inspect(error) => Some(error),
            Self::Resolve(error) => Some(error),
            Self::Cleanup { cleanup, .. } => Some(cleanup.as_ref()),
            Self::UnsupportedPlatform
            | Self::DifferentMountNamespace
            | Self::InvalidAgent(_)
            | Self::MissingRuntimeSymbol(_)
            | Self::Operation { .. }
            | Self::UnexpectedStop(_)
            | Self::TimedOut
            | Self::NoThreadInSystemCall
            | Self::TargetStopped
            | Self::ThreadChanged(_)
            | Self::RemoteCallTrap { .. }
            | Self::ShortMemoryTransfer { .. }
            | Self::RemoteCallFailed { .. }
            | Self::AgentBusy
            | Self::LoadedAgentUnreachable(_)
            | Self::CallAbandoned { .. } => None,
        }
    }
}

impl From<InspectError> for InjectError {
    fn from(error: InspectError) -> Self {
        Self::Inspect(error)
    }
}

/// Load or reactivate an Agent in a running target process.
///
/// The target is stopped only while its own dynamic linker and agent entry
/// point execute. The shared object remains mapped after collection stops.
///
/// # Errors
///
/// Returns [`InjectError`] when process identity changes, ptrace is denied,
/// symbols cannot be resolved, or the remote agent fails to start.
pub fn activate(
    report: &ProcessReport,
    kind: AgentKind,
    agent_path: &Path,
    socket_path: &Path,
    record_capacity: u64,
    timeout: Duration,
) -> Result<InjectionResult, InjectError> {
    if !cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        return Err(InjectError::UnsupportedPlatform);
    }
    inspect::verify_target(&report.target)?;
    verify_mount_namespace(report)?;
    // The Agent to load, or the start function of one already mapped.
    let start_symbol = kind.start_symbol();
    let plan = match loaded_agent(report, kind)? {
        // The mapped file is still there: read the start function from it.
        Some((path, false)) => Plan::Start(
            resolve::run(
                report,
                &format!("uprobe:{}:{start_symbol}:entry", path.display()),
            )
            .map_err(InjectError::Resolve)?
            .runtime_address,
        ),
        // The file was deleted: ask the target's loader for the Agent by the
        // name it was loaded under.
        Some((path, true)) => Plan::Load { path, loaded: true },
        None => {
            let path = fs::canonicalize(agent_path)
                .map_err(|_| InjectError::InvalidAgent(agent_path.to_owned()))?;
            if !path.is_file() {
                return Err(InjectError::InvalidAgent(path));
            }
            Plan::Load {
                path,
                loaded: false,
            }
        }
    };
    let symbols = match plan {
        Plan::Start(_) => None,
        Plan::Load { .. } => Some((
            resolve_runtime_symbol(report, "dlopen")?,
            resolve_runtime_symbol(report, "dlsym")?,
        )),
    };
    let injected = matches!(plan, Plan::Load { loaded: false, .. });
    let mut remote = RemoteProcess::attach(report.target.pid, timeout)?;
    let outcome = start_agent(
        report,
        &mut remote,
        start_symbol,
        &plan,
        symbols,
        socket_path,
        record_capacity,
    );
    let borrowed_thread = remote.borrowed_thread;
    let status = remote.finish(outcome)?;
    inspect::verify_target(&report.target)?;
    if status == AGENT_BUSY {
        return Err(InjectError::AgentBusy);
    }
    if status != 0 {
        return Err(InjectError::RemoteCallFailed {
            function: start_symbol,
            result: status,
        });
    }
    Ok(InjectionResult {
        socket_path: socket_path.to_owned(),
        injected,
        borrowed_thread,
    })
}

/// What starting the Agent takes.
enum Plan {
    /// The Agent is mapped and its start function is at this address.
    Start(u64),
    /// Load the Agent at `path` with `dlopen`, or, when `loaded`, find the
    /// one already loaded under that name with `RTLD_NOLOAD`.
    Load { path: PathBuf, loaded: bool },
}

/// The remote calls of an injection, on a thread `attach` stopped. Every
/// string they read lives on that thread's stack until `finish`.
fn start_agent(
    report: &ProcessReport,
    remote: &mut RemoteProcess,
    start_symbol: &'static str,
    plan: &Plan,
    symbols: Option<(u64, u64)>,
    socket_path: &Path,
    record_capacity: u64,
) -> Result<u64, InjectError> {
    remote.verify_thread(report)?;
    let socket = socket_path.as_os_str().as_encoded_bytes();
    let start = match (plan, symbols) {
        (Plan::Start(start), _) => {
            let [socket_address] = remote.place_strings([socket])?;
            return remote.call(start_symbol, *start, &[socket_address, record_capacity]);
        }
        (Plan::Load { path, loaded }, Some((dlopen, dlsym))) => {
            let [socket_address, path_address, symbol_address] = remote.place_strings([
                socket,
                path.as_os_str().as_encoded_bytes(),
                start_symbol.as_bytes(),
            ])?;
            let flags = if *loaded {
                RTLD_NOW | RTLD_NOLOAD
            } else {
                RTLD_NOW | RTLD_LOCAL
            };
            let handle = remote.call("dlopen", dlopen, &[path_address, flags])?;
            if handle == 0 {
                return Err(if *loaded {
                    InjectError::LoadedAgentUnreachable(path.clone())
                } else {
                    InjectError::RemoteCallFailed {
                        function: "dlopen",
                        result: handle,
                    }
                });
            }
            let start = remote.call("dlsym", dlsym, &[handle, symbol_address])?;
            if start == 0 {
                return Err(InjectError::RemoteCallFailed {
                    function: "dlsym",
                    result: start,
                });
            }
            (start, socket_address)
        }
        (Plan::Load { .. }, None) => return Err(InjectError::MissingRuntimeSymbol("dlopen")),
    };
    remote.call(start_symbol, start.0, &[start.1, record_capacity])
}

fn verify_mount_namespace(report: &ProcessReport) -> Result<(), InjectError> {
    let local = fs::read_link("/proc/self/ns/mnt").map_err(|source| InjectError::Operation {
        operation: "read local mount namespace",
        source: Errno::from_raw(source.raw_os_error().unwrap_or(Errno::EIO as i32)),
    })?;
    if local.to_string_lossy() != report.mount_namespace {
        return Err(InjectError::DifferentMountNamespace);
    }
    Ok(())
}

fn resolve_runtime_symbol(
    report: &ProcessReport,
    symbol: &'static str,
) -> Result<u64, InjectError> {
    for path in &report.loaded_libraries {
        let name = Path::new(path)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("");
        if !is_runtime_library(name) {
            continue;
        }
        if let Ok(probe) = resolve::run(report, &format!("uprobe:{path}:{symbol}:entry")) {
            return Ok(probe.runtime_address);
        }
    }
    Err(InjectError::MissingRuntimeSymbol(symbol))
}

/// libc or libdl as the target maps it: `libc.so.6` since glibc 2.34,
/// `libc-2.28.so` before.
fn is_runtime_library(name: &str) -> bool {
    ["libc", "libdl"].iter().any(|library| {
        name.strip_prefix(library).is_some_and(|rest| {
            rest.starts_with(".so")
                || rest
                    .strip_prefix('-')
                    .and_then(|version| version.strip_suffix(".so"))
                    .is_some()
        })
    })
}

/// The C library's own files, whose system call wrappers are called as
/// functions.
fn is_c_library(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            ["libc", "libpthread"].iter().any(|library| {
                name.strip_prefix(library)
                    .is_some_and(|rest| rest.starts_with(".so") || rest.starts_with('-'))
            })
        })
}

/// The path the target loaded the Agent from, as its maps name it without a
/// ` (deleted)` suffix, and whether the file was deleted. `None` when the
/// target has not loaded the Agent.
fn loaded_agent(
    report: &ProcessReport,
    kind: AgentKind,
) -> Result<Option<(PathBuf, bool)>, InjectError> {
    if crate::rocm::mapped_library(report, kind.library()).is_none() {
        return Ok(None);
    }
    report
        .loaded_libraries
        .iter()
        .map(|path| match path.strip_suffix(" (deleted)") {
            Some(path) => (path, true),
            None => (path.as_str(), false),
        })
        .find(|(path, _)| {
            Path::new(path)
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|name| name.starts_with(kind.library()))
        })
        .map(|(path, deleted)| Some((PathBuf::from(path), deleted)))
        .ok_or(InjectError::MissingRuntimeSymbol(kind.start_symbol()))
}

struct RemoteProcess {
    /// The thread that runs the remote calls.
    pid: Pid,
    /// The target process, which receives signals held for it again.
    process: Pid,
    timeout: Duration,
    attached: bool,
    /// Signals that reached the thread while it was attached; delivered
    /// again on detach.
    pending: Vec<Signal>,
    /// Strings written below the thread's stack pointer, and the bytes they
    /// replaced.
    scratch: Option<Scratch>,
    /// The thread is running a remote call it could not be stopped from.
    in_call: bool,
    /// The thread is in a signal-delivery stop, where detach can deliver a
    /// signal; in a ptrace event stop the kernel ignores it.
    signal_stop: bool,
    borrowed_thread: BorrowedThread,
}

/// Bytes of a borrowed thread's stack that `place_strings` overwrote.
struct Scratch {
    bottom: u64,
    saved: Vec<u8>,
}

/// One line of `/proc/<pid>/maps`.
struct Mapping {
    start: u64,
    end: u64,
    /// No access at all (`---p`), as a stack guard is.
    guard: bool,
    path: String,
}

fn mappings(pid: u32) -> Result<Vec<Mapping>, InjectError> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps"))
        .map_err(|source| io_operation("read target mappings", &source))?;
    Ok(parse_mappings(&text))
}

fn parse_mappings(text: &str) -> Vec<Mapping> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (start, end) = fields.next()?.split_once('-')?;
            Some(Mapping {
                start: u64::from_str_radix(start, 16).ok()?,
                end: u64::from_str_radix(end, 16).ok()?,
                guard: fields.next()?.starts_with("---"),
                path: inspect::maps_path(line).unwrap_or("").to_owned(),
            })
        })
        .collect()
}

/// The dynamic loader: `ld-linux-x86-64.so.2`, `ld-linux-aarch64.so.1`, or
/// `ld-2.28.so` before glibc 2.34.
fn is_dynamic_loader(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("ld-") && name.contains(".so"))
}

/// Threads of `pid`, the main thread first.
fn thread_ids(pid: u32) -> Result<Vec<u32>, InjectError> {
    let directory = PathBuf::from(format!("/proc/{pid}/task"));
    let entries =
        fs::read_dir(&directory).map_err(|source| io_operation("list target threads", &source))?;
    let mut threads = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .collect::<Vec<_>>();
    threads.sort_by_key(|thread| (*thread != pid, *thread));
    Ok(threads)
}

fn io_operation(operation: &'static str, source: &std::io::Error) -> InjectError {
    InjectError::Operation {
        operation,
        source: Errno::from_raw(source.raw_os_error().unwrap_or(Errno::EIO as i32)),
    }
}

/// A procfs file of a thread; `None` once the thread exited.
fn thread_file(pid: u32, thread: u32, file: &str) -> Result<Option<String>, InjectError> {
    match fs::read_to_string(format!("/proc/{pid}/task/{thread}/{file}")) {
        Ok(text) => Ok(Some(text)),
        Err(source)
            if source.kind() == std::io::ErrorKind::NotFound
                || source.raw_os_error() == Some(Errno::ESRCH as i32) =>
        {
            Ok(None)
        }
        Err(source) => Err(io_operation("read target thread state", &source)),
    }
}

/// The system call a thread is blocked in, from procfs.
struct BlockedCall {
    number: i64,
    arguments: [u64; 6],
    /// Instruction pointer, or 0 when procfs did not report one.
    pc: u64,
}

/// `None` when the thread runs, is outside a call, or exited.
fn blocked_call(pid: u32, thread: u32) -> Result<Option<BlockedCall>, InjectError> {
    let Some(text) = thread_file(pid, thread, "syscall")? else {
        return Ok(None);
    };
    let mut fields = text.split_whitespace();
    let Some(number) = fields.next().and_then(|field| field.parse::<i64>().ok()) else {
        return Ok(None);
    };
    if number < 0 {
        return Ok(None);
    }
    // Six arguments, the stack pointer, and the instruction pointer.
    let mut values = [0_u64; 8];
    for value in &mut values {
        *value = fields
            .next()
            .and_then(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
    }
    let [arguments @ .., _, pc] = values;
    Ok(Some(BlockedCall {
        number,
        arguments,
        pc,
    }))
}

/// On aarch64 the kernel sets up `restart_syscall` only when the thread
/// resumes at the interrupted `svc`, which a remote call moves away from. A
/// call that restarts that way (nanosleep, or a futex, ppoll, or pselect6
/// wait with a timeout) then starts its full timeout again, so such threads
/// are tried last. `x86_64` decides the restart on resume and is unaffected.
fn restarts_with_full_timeout(number: i64, arguments: &[u64; 6]) -> bool {
    if !cfg!(target_arch = "aarch64") {
        return false;
    }
    let is = |name| syscalls::number(name).is_some_and(|known| i64::from(known) == number);
    is("nanosleep")
        || is("clock_nanosleep")
        || (is("futex") && arguments[3] != 0)
        || (is("ppoll") && arguments[2] != 0)
        || (is("pselect6") && arguments[4] != 0)
}

impl RemoteProcess {
    /// Stop a thread of `pid` that is inside a system call, so that the
    /// loader and the Agent run where the interrupted code expects no
    /// caller-saved register to survive; `call` also saves and restores the
    /// floating-point and SIMD registers a system call preserves. The Agent's
    /// own thread is never used.
    ///
    /// On `x86_64` that leaves out the upper halves of the AVX registers and
    /// all of `zmm16` to `zmm31`. A thread in the C library got there by a
    /// function call, which preserves none of them, so only such threads are
    /// used at first. After a short wait any thread is.
    fn attach(pid: u32, timeout: Duration) -> Result<Self, InjectError> {
        let started = Instant::now();
        let deadline = started.checked_add(timeout).ok_or(InjectError::TimedOut)?;
        let c_library_only_until = started + C_LIBRARY_THREAD_WAIT.min(timeout / 10);
        loop {
            let maps = mappings(pid)?;
            let any_thread = Instant::now() >= c_library_only_until;
            let mut candidates = Vec::new();
            for thread in thread_ids(pid)? {
                let name = thread_file(pid, thread, "comm")?;
                if name.as_deref().map(str::trim) == Some(AGENT_THREAD_NAME) {
                    continue;
                }
                if let Some(call) = blocked_call(pid, thread)? {
                    let vectors_at_risk = cfg!(target_arch = "x86_64")
                        && !maps.iter().any(|mapping| {
                            (mapping.start..mapping.end).contains(&call.pc)
                                && is_c_library(&mapping.path)
                        });
                    if vectors_at_risk && !any_thread {
                        continue;
                    }
                    candidates.push((
                        if vectors_at_risk {
                            BorrowedThread::VectorsAtRisk
                        } else {
                            BorrowedThread::Safe
                        },
                        restarts_with_full_timeout(call.number, &call.arguments),
                        thread != pid,
                        thread,
                    ));
                }
            }
            candidates.sort_unstable();
            for (borrowed_thread, _, _, thread) in candidates {
                let Some(mut process) = Self::stop_thread(pid, thread, timeout)? else {
                    continue;
                };
                if process.usable(&maps)? {
                    process.borrowed_thread = borrowed_thread;
                    return Ok(process);
                }
                // It returned to user code before the stop, sits in the
                // loader, or has too little stack.
                process.detach()?;
            }
            if Instant::now() >= deadline {
                return Err(InjectError::NoThreadInSystemCall);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Seize and stop one thread; `None` when it exited first.
    fn stop_thread(pid: u32, thread: u32, timeout: Duration) -> Result<Option<Self>, InjectError> {
        let raw = |value: u32| {
            i32::try_from(value)
                .map(Pid::from_raw)
                .map_err(|_| InjectError::UnsupportedPlatform)
        };
        let mut process = Self {
            pid: raw(thread)?,
            process: raw(pid)?,
            timeout,
            attached: false,
            pending: Vec::new(),
            scratch: None,
            in_call: false,
            signal_stop: false,
            borrowed_thread: BorrowedThread::Safe,
        };
        match ptrace::seize(process.pid, ptrace::Options::empty()) {
            Ok(()) => process.attached = true,
            Err(Errno::ESRCH) => return Ok(None),
            Err(source) => {
                return Err(InjectError::Operation {
                    operation: "ptrace seize",
                    source,
                });
            }
        }
        let stopped = ptrace::interrupt(process.pid)
            .map_err(|source| InjectError::Operation {
                operation: "ptrace interrupt",
                source,
            })
            .and_then(|()| process.wait_for_interrupt());
        match stopped {
            Ok(()) => Ok(Some(process)),
            // The thread exited before it stopped.
            Err(
                InjectError::Operation {
                    source: Errno::ESRCH | Errno::ECHILD,
                    ..
                }
                | InjectError::UnexpectedStop(WaitStatus::Exited(..) | WaitStatus::Signaled(..)),
            ) => {
                process.attached = false;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// The stopped thread still belongs to the target, which is the same
    /// process, and sees the mount namespace the Agent path was checked in.
    fn verify_thread(&self, report: &ProcessReport) -> Result<(), InjectError> {
        inspect::verify_target(&report.target)?;
        let thread =
            u32::try_from(self.pid.as_raw()).map_err(|_| InjectError::UnsupportedPlatform)?;
        let namespace = fs::read_link(format!("/proc/{}/task/{thread}/ns/mnt", report.target.pid))
            .map_err(|source| {
                if source.kind() == std::io::ErrorKind::NotFound {
                    InjectError::ThreadChanged(thread)
                } else {
                    io_operation("read target thread mount namespace", &source)
                }
            })?;
        if namespace.to_string_lossy() != report.mount_namespace {
            return Err(InjectError::DifferentMountNamespace);
        }
        Ok(())
    }

    /// The stopped thread can run the remote calls: it sits at a system
    /// call instruction (just after it on `x86_64`, at it or after it on
    /// aarch64, where the kernel rewinds an interrupted call before the
    /// stop), its instruction pointer is outside the dynamic loader, which a
    /// thread blocked inside `dlopen` would be entered again from, and it
    /// runs on the main stack or a guarded pthread stack with
    /// `STACK_HEADROOM` below its stack pointer. The loader check is a
    /// heuristic: a thread blocked in a library constructor or in the
    /// allocator can still hold their locks.
    fn usable(&self, maps: &[Mapping]) -> Result<bool, InjectError> {
        let registers = ptrace::getregs(self.pid).map_err(|source| InjectError::Operation {
            operation: "read target registers",
            source,
        })?;
        let pc = arch::instruction_pointer(&registers);
        let at_call = arch::SYSTEM_CALL_OFFSETS.iter().any(|offset| {
            let mut code = [0_u8; arch::SYSTEM_CALL.len()];
            pc.checked_add_signed(*offset).is_some_and(|address| {
                self.read_memory(address, &mut code).is_ok() && code == arch::SYSTEM_CALL
            })
        });
        let mapping = |address: u64| {
            maps.iter()
                .find(|mapping| mapping.start <= address && address < mapping.end)
        };
        if !at_call || mapping(pc).is_some_and(|mapping| is_dynamic_loader(&mapping.path)) {
            return Ok(false);
        }
        let sp = arch::stack_pointer(&registers);
        Ok(maps
            .iter()
            .position(|mapping| mapping.start <= sp && sp < mapping.end)
            .is_some_and(|index| {
                let stack = &maps[index];
                // A pthread stack: anonymous, with a guard mapping just below,
                // so its start is the stack's real bottom. A signal stack or
                // a stack carved out of a larger mapping has no such bound.
                let guarded = index > 0
                    && maps[index - 1].end == stack.start
                    && maps[index - 1].guard
                    && stack.path.is_empty();
                stack.path == "[stack]" || (guarded && sp - stack.start >= STACK_HEADROOM)
            }))
    }

    /// Write NUL-terminated strings below the thread's stack pointer, where
    /// the interrupted code keeps nothing, and return their addresses. Remote
    /// calls then build their frames below them; `finish` puts the original
    /// bytes back.
    fn place_strings<const N: usize>(
        &mut self,
        strings: [&[u8]; N],
    ) -> Result<[u64; N], InjectError> {
        if self.scratch.is_some() {
            return Err(InjectError::UnsupportedPlatform);
        }
        let registers = ptrace::getregs(self.pid).map_err(|source| InjectError::Operation {
            operation: "read target registers",
            source,
        })?;
        let top = arch::stack_pointer(&registers).saturating_sub(STACK_GAP);
        let length = strings.iter().map(|string| string.len() + 1).sum::<usize>();
        let bottom = top.saturating_sub(length as u64) & !0xf;
        let mut saved = vec![0_u8; usize::try_from(top - bottom).unwrap_or(usize::MAX)];
        self.read_memory(bottom, &mut saved)?;
        self.scratch = Some(Scratch { bottom, saved });
        let mut addresses = [0_u64; N];
        let mut address = bottom;
        for (slot, string) in addresses.iter_mut().zip(strings) {
            let mut terminated = Vec::with_capacity(string.len() + 1);
            terminated.extend_from_slice(string);
            terminated.push(0);
            self.write_memory(address, &terminated)?;
            *slot = address;
            address += terminated.len() as u64;
        }
        Ok(addresses)
    }

    /// Put back the stack `place_strings` overwrote and detach. A cleanup
    /// failure is returned with the error that came before it.
    fn finish<T>(mut self, outcome: Result<T, InjectError>) -> Result<T, InjectError> {
        // A thread still running a remote call is using that stack.
        let restored = match self.scratch.take() {
            Some(scratch) if !self.in_call => self.write_memory(scratch.bottom, &scratch.saved),
            _ => Ok(()),
        };
        let cleanup = restored.and_then(|()| self.detach());
        match (outcome, cleanup) {
            (outcome, Ok(())) => outcome,
            (Ok(_), Err(cleanup)) => Err(InjectError::Cleanup {
                cleanup: Box::new(cleanup),
                earlier: None,
            }),
            (Err(earlier), Err(cleanup)) => Err(InjectError::Cleanup {
                cleanup: Box::new(cleanup),
                earlier: Some(Box::new(earlier)),
            }),
        }
    }

    /// Run `function` at `address` on the stopped thread and return its
    /// result. A call that runs past the timeout is interrupted and reported
    /// as abandoned, since it may have stopped holding a lock.
    fn call(
        &mut self,
        function: &'static str,
        address: u64,
        arguments: &[u64],
    ) -> Result<u64, InjectError> {
        if arguments.len() > arch::MAX_ARGUMENTS {
            return Err(InjectError::RemoteCallFailed {
                function: "function with too many arguments",
                result: arguments.len() as u64,
            });
        }
        let saved = ptrace::getregs(self.pid).map_err(|source| InjectError::Operation {
            operation: "read target registers",
            source,
        })?;
        // A system call preserves these, so code that makes one inline may
        // keep values in them that the loader would overwrite.
        let saved_vectors =
            ptrace::getregset::<ptrace::regset::NT_PRFPREG>(self.pid).map_err(|source| {
                InjectError::Operation {
                    operation: "read target vector registers",
                    source,
                }
            })?;
        let saved = SavedState {
            registers: saved,
            vectors: saved_vectors,
        };
        let top = self.scratch.as_ref().map_or_else(
            || arch::stack_pointer(&saved.registers).saturating_sub(STACK_GAP),
            |scratch| scratch.bottom,
        );
        let frame = arch::call_frame(top);
        // A zero return address on the stack (x86_64) or in the link
        // register (aarch64) makes the function fault at address 0 on return.
        let mut saved_stack = [0_u8; 8];
        if let Some(address) = frame.return_slot {
            self.read_memory(address, &mut saved_stack)?;
            if let Err(error) = self.write_memory(address, &[0_u8; 8]) {
                return Err(self.undo_call(frame.return_slot, saved_stack, &saved, error));
            }
        }
        let registers =
            arch::call_registers(&saved.registers, address, arguments, frame.stack_pointer);
        if let Err(source) = ptrace::setregs(self.pid, registers) {
            let error = InjectError::Operation {
                operation: "write target registers",
                source,
            };
            return Err(self.undo_call(frame.return_slot, saved_stack, &saved, error));
        }
        if let Err(source) = ptrace::cont(self.pid, None) {
            let error = InjectError::Operation {
                operation: "continue target for remote call",
                source,
            };
            return Err(self.undo_call(frame.return_slot, saved_stack, &saved, error));
        }
        self.in_call = true;

        let execution = self.wait_for_call().and_then(|()| {
            let result = ptrace::getregs(self.pid).map_err(|source| InjectError::Operation {
                operation: "read remote call result",
                source,
            })?;
            let pc = arch::instruction_pointer(&result);
            if pc != 0 {
                return Err(InjectError::RemoteCallTrap {
                    instruction_pointer: pc,
                });
            }
            Ok(arch::return_value(&result))
        });
        let execution = match execution {
            Err(InjectError::TimedOut) => {
                let abandoned = InjectError::CallAbandoned { function };
                if let Err(stop) = self.ensure_stopped() {
                    return Err(InjectError::Cleanup {
                        cleanup: Box::new(stop),
                        earlier: Some(Box::new(abandoned)),
                    });
                }
                Err(abandoned)
            }
            execution => execution,
        };
        self.in_call = false;
        if let Err(restore) = self.restore_call_state(frame.return_slot, saved_stack, &saved) {
            return Err(InjectError::Cleanup {
                cleanup: Box::new(restore),
                earlier: execution.err().map(Box::new),
            });
        }
        execution
    }

    /// Restore the return slot, vector registers, and general registers,
    /// trying each even after one fails; the first failure is returned.
    fn restore_call_state(
        &self,
        return_slot: Option<u64>,
        saved_stack: [u8; 8],
        saved: &SavedState,
    ) -> Result<(), InjectError> {
        let stack = return_slot.map_or(Ok(()), |address| self.write_memory(address, &saved_stack));
        let vectors = ptrace::setregset::<ptrace::regset::NT_PRFPREG>(self.pid, saved.vectors)
            .map_err(|source| InjectError::Operation {
                operation: "restore target vector registers",
                source,
            });
        let registers =
            ptrace::setregs(self.pid, saved.registers).map_err(|source| InjectError::Operation {
                operation: "restore target registers",
                source,
            });
        stack.and(vectors).and(registers)
    }

    /// A failed step before the call ran, after its state was put back.
    fn undo_call(
        &self,
        return_slot: Option<u64>,
        saved_stack: [u8; 8],
        saved: &SavedState,
        error: InjectError,
    ) -> InjectError {
        match self.restore_call_state(return_slot, saved_stack, saved) {
            Ok(()) => error,
            Err(restore) => InjectError::Cleanup {
                cleanup: Box::new(restore),
                earlier: Some(Box::new(error)),
            },
        }
    }

    fn read_memory(&self, address: u64, buffer: &mut [u8]) -> Result<(), InjectError> {
        let expected = buffer.len();
        let address = usize::try_from(address).map_err(|_| InjectError::UnsupportedPlatform)?;
        let mut local = [IoSliceMut::new(buffer)];
        let remote = [RemoteIoVec {
            base: address,
            len: expected,
        }];
        let actual = process_vm_readv(self.pid, &mut local, &remote).map_err(|source| {
            InjectError::Operation {
                operation: "read target memory",
                source,
            }
        })?;
        if actual != expected {
            return Err(InjectError::ShortMemoryTransfer { expected, actual });
        }
        Ok(())
    }

    fn write_memory(&self, address: u64, buffer: &[u8]) -> Result<(), InjectError> {
        let expected = buffer.len();
        let address = usize::try_from(address).map_err(|_| InjectError::UnsupportedPlatform)?;
        let local = [IoSlice::new(buffer)];
        let remote = [RemoteIoVec {
            base: address,
            len: expected,
        }];
        let actual = process_vm_writev(self.pid, &local, &remote).map_err(|source| {
            InjectError::Operation {
                operation: "write target memory",
                source,
            }
        })?;
        if actual != expected {
            return Err(InjectError::ShortMemoryTransfer { expected, actual });
        }
        Ok(())
    }

    /// Wait for the stop `PTRACE_INTERRUPT` requested. A signal that arrives
    /// first is held and delivered again on detach; a group-stop means the
    /// whole target is stopped.
    fn wait_for_interrupt(&mut self) -> Result<(), InjectError> {
        let deadline = self.deadline()?;
        loop {
            match self.wait_status(deadline)? {
                WaitStatus::PtraceEvent(_, Signal::SIGTRAP, nix::libc::PTRACE_EVENT_STOP) => {
                    self.signal_stop = false;
                    return Ok(());
                }
                WaitStatus::PtraceEvent(_, _, nix::libc::PTRACE_EVENT_STOP) => {
                    return Err(InjectError::TargetStopped);
                }
                WaitStatus::Stopped(_, signal) => self.hold(signal)?,
                status => return Err(InjectError::UnexpectedStop(status)),
            }
        }
    }

    /// The call ended in a fault: at address 0 when it returned, elsewhere
    /// when it trapped. A jump to a misaligned address raises SIGBUS on
    /// aarch64 and an invalid instruction SIGILL. Other signals are held,
    /// and a group-stop another thread started lets the call finish first.
    fn wait_for_call(&mut self) -> Result<(), InjectError> {
        let deadline = self.deadline()?;
        loop {
            match self.wait_status(deadline)? {
                WaitStatus::Stopped(_, Signal::SIGSEGV | Signal::SIGBUS | Signal::SIGILL) => {
                    self.signal_stop = true;
                    return Ok(());
                }
                WaitStatus::Stopped(_, signal) => self.hold(signal)?,
                WaitStatus::PtraceEvent(_, _, nix::libc::PTRACE_EVENT_STOP) => {
                    ptrace::cont(self.pid, None).map_err(|source| InjectError::Operation {
                        operation: "continue target during remote call",
                        source,
                    })?;
                }
                status => return Err(InjectError::UnexpectedStop(status)),
            }
        }
    }

    /// Keep a signal for detach and resume the thread without it.
    fn hold(&mut self, signal: Signal) -> Result<(), InjectError> {
        self.pending.push(signal);
        ptrace::cont(self.pid, None).map_err(|source| InjectError::Operation {
            operation: "continue target past a held signal",
            source,
        })
    }

    fn deadline(&self) -> Result<Instant, InjectError> {
        Instant::now()
            .checked_add(self.timeout)
            .ok_or(InjectError::TimedOut)
    }

    fn wait_status(&mut self, deadline: Instant) -> Result<WaitStatus, InjectError> {
        loop {
            // __WALL waits for a thread other than the main one too.
            let status = waitpid(self.pid, Some(WaitPidFlag::WNOHANG | WaitPidFlag::__WALL))
                .map_err(|source| InjectError::Operation {
                    operation: "wait for target",
                    source,
                })?;
            if status != WaitStatus::StillAlive {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(InjectError::TimedOut);
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn ensure_stopped(&mut self) -> Result<(), InjectError> {
        ptrace::interrupt(self.pid).map_err(|source| InjectError::Operation {
            operation: "interrupt timed out target",
            source,
        })?;
        self.wait_for_interrupt()
    }

    /// Detach and deliver the held signals again: the first to the thread
    /// when it sits in a signal-delivery stop, the rest to the process. Their
    /// `siginfo` payloads are not kept.
    fn detach(&mut self) -> Result<(), InjectError> {
        let mut pending = std::mem::take(&mut self.pending).into_iter();
        let first = if self.signal_stop {
            pending.next()
        } else {
            None
        };
        ptrace::detach(self.pid, first).map_err(|source| InjectError::Operation {
            operation: "ptrace detach",
            source,
        })?;
        self.attached = false;
        for held in pending {
            signal::kill(self.process, held).map_err(|source| InjectError::Operation {
                operation: "deliver a held signal",
                source,
            })?;
        }
        Ok(())
    }
}

/// The registers a remote call restores.
struct SavedState {
    registers: arch::Registers,
    vectors: arch::VectorRegisters,
}

/// The frame of a remote call.
struct CallFrame {
    stack_pointer: u64,
    /// Where a zero return address is written, when the architecture keeps
    /// it on the stack.
    return_slot: Option<u64>,
}

#[cfg(target_arch = "x86_64")]
mod arch {
    use super::CallFrame;

    pub(super) type Registers = nix::libc::user_regs_struct;
    pub(super) type VectorRegisters = nix::libc::user_fpregs_struct;
    pub(super) const MAX_ARGUMENTS: usize = 6;
    /// `syscall`, which the stopped thread has just executed.
    pub(super) const SYSTEM_CALL: [u8; 2] = [0x0f, 0x05];
    pub(super) const SYSTEM_CALL_OFFSETS: [i64; 1] = [-2];

    pub(super) const fn instruction_pointer(registers: &Registers) -> u64 {
        registers.rip
    }

    pub(super) const fn return_value(registers: &Registers) -> u64 {
        registers.rax
    }

    pub(super) const fn stack_pointer(registers: &Registers) -> u64 {
        registers.rsp
    }

    /// Below `top`, which is past the 128-byte red zone, 16-byte aligned
    /// before the return address is pushed.
    pub(super) const fn call_frame(top: u64) -> CallFrame {
        let stack_pointer = (top & !0xf) - 8;
        CallFrame {
            stack_pointer,
            return_slot: Some(stack_pointer),
        }
    }

    pub(super) fn call_registers(
        saved: &Registers,
        function: u64,
        arguments: &[u64],
        stack_pointer: u64,
    ) -> Registers {
        let mut padded = [0_u64; MAX_ARGUMENTS];
        padded[..arguments.len()].copy_from_slice(arguments);
        let mut registers = *saved;
        registers.rip = function;
        registers.rsp = stack_pointer;
        registers.rax = 0;
        registers.rdi = padded[0];
        registers.rsi = padded[1];
        registers.rdx = padded[2];
        registers.rcx = padded[3];
        registers.r8 = padded[4];
        registers.r9 = padded[5];
        registers
    }
}

#[cfg(target_arch = "aarch64")]
mod arch {
    use super::CallFrame;

    pub(super) type Registers = nix::libc::user_regs_struct;
    pub(super) type VectorRegisters = nix::libc::user_fpsimd_struct;
    pub(super) const MAX_ARGUMENTS: usize = 8;
    /// `svc #0`. The kernel rewinds an interrupted, restartable call to it
    /// before the ptrace stop; a call that completed leaves pc after it.
    pub(super) const SYSTEM_CALL: [u8; 4] = 0xd400_0001_u32.to_le_bytes();
    pub(super) const SYSTEM_CALL_OFFSETS: [i64; 2] = [0, -4];
    /// PSTATE.BTYPE, which a pending indirect branch sets; cleared so the
    /// first instruction of the called function needs no landing pad.
    const BTYPE: u64 = 0b11 << 10;
    const LINK_REGISTER: usize = 30;

    pub(super) const fn instruction_pointer(registers: &Registers) -> u64 {
        registers.pc
    }

    pub(super) const fn return_value(registers: &Registers) -> u64 {
        registers.regs[0]
    }

    pub(super) const fn stack_pointer(registers: &Registers) -> u64 {
        registers.sp
    }

    /// Below `top`, keeping the 16-byte alignment the ABI requires. The
    /// return address goes in x30.
    pub(super) const fn call_frame(top: u64) -> CallFrame {
        CallFrame {
            stack_pointer: top & !0xf,
            return_slot: None,
        }
    }

    pub(super) fn call_registers(
        saved: &Registers,
        function: u64,
        arguments: &[u64],
        stack_pointer: u64,
    ) -> Registers {
        let mut registers = *saved;
        registers.regs[..MAX_ARGUMENTS].fill(0);
        registers.regs[..arguments.len()].copy_from_slice(arguments);
        registers.regs[LINK_REGISTER] = 0;
        registers.sp = stack_pointer;
        registers.pc = function;
        registers.pstate &= !BTYPE;
        registers
    }
}

impl Drop for RemoteProcess {
    fn drop(&mut self) {
        if self.attached {
            let _ = self.detach();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_libc_and_libdl_under_old_and_new_glibc_names() {
        for name in ["libc.so.6", "libdl.so.2", "libc-2.28.so", "libdl-2.28.so"] {
            assert!(super::is_runtime_library(name), "{name}");
        }
        for name in [
            "libcuda.so.1",
            "libcupti.so.13",
            "libc-client.so.2007",
            "libdl-x.txt",
        ] {
            assert!(!super::is_runtime_library(name), "{name}");
        }
    }

    use std::{process::Command, thread, time::Duration};

    use super::{BorrowedThread, InjectError, RemoteProcess, resolve_runtime_symbol};

    #[test]
    fn recognizes_the_dynamic_loader() {
        for path in [
            "/usr/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux-aarch64.so.1",
            "/lib64/ld-2.28.so",
        ] {
            assert!(super::is_dynamic_loader(path), "{path}");
        }
        for path in [
            "/usr/lib64/libc.so.6",
            "/usr/lib/libld-tools.so",
            "[stack]",
            "",
        ] {
            assert!(!super::is_dynamic_loader(path), "{path}");
        }
    }

    #[test]
    fn parses_mappings_with_and_without_a_path() {
        let maps = super::parse_mappings(
            "7f00-7f80 r-xp 00000000 08:01 42 /usr/lib/ld-linux-x86-64.so.2\n\
7ffc0000-7ffe0000 rw-p 00000000 00:00 0 [stack]\n\
1000-2000 rw-p 00000000 00:00 0\n\
3000-4000 ---p 00000000 00:00 0\n",
        );
        assert_eq!(maps.len(), 4);
        assert!(maps[3].guard && !maps[2].guard);
        assert_eq!((maps[0].start, maps[0].end), (0x7f00, 0x7f80));
        assert!(super::is_dynamic_loader(&maps[0].path));
        assert_eq!(maps[1].path, "[stack]");
        assert_eq!(maps[2].path, "");
    }
    use crate::inspect;

    /// A Python child whose main thread spins in user code, optionally
    /// beside a thread that sleeps in a system call.
    fn spinning_python(with_sleeper: bool) -> std::process::Child {
        let script = if with_sleeper {
            "import threading, time\nthreading.Thread(target=time.sleep, args=(60,), daemon=True).start()\nwhile True: pass\n"
        } else {
            "while True: pass\n"
        };
        let child = Command::new("python3")
            .args(["-c", script])
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        child
    }

    #[test]
    fn remote_calls_run_on_a_thread_inside_a_system_call() {
        let mut child = spinning_python(true);
        let report = inspect::run(child.id()).unwrap();
        let getpid = resolve_runtime_symbol(&report, "getpid").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_secs(5)).unwrap();
        // Not the spinning main thread.
        assert_ne!(u32::try_from(remote.pid.as_raw()).unwrap(), child.id());
        assert_eq!(
            remote.call("getpid", getpid, &[]).unwrap(),
            u64::from(child.id())
        );
        remote.detach().unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// A child that loads every vector register with a pattern, blocks in an
    /// inline `read(0)` system call, and exits 0 only if the registers still
    /// hold the pattern afterwards.
    const VECTOR_CHILD: &str = r#"
#include <stdint.h>
#include <string.h>
int main(void) {
    unsigned char in[32 * 16], out[32 * 16], byte;
    for (unsigned i = 0; i < sizeof(in); ++i) in[i] = (unsigned char)(i * 7 + 1);
    memset(out, 0, sizeof(out));
#if defined(__x86_64__)
    long ret;
    __asm__ volatile(
        "movdqu 0(%[in]), %%xmm0\n movdqu 16(%[in]), %%xmm1\n movdqu 32(%[in]), %%xmm2\n"
        "movdqu 48(%[in]), %%xmm3\n movdqu 64(%[in]), %%xmm4\n movdqu 80(%[in]), %%xmm5\n"
        "movdqu 96(%[in]), %%xmm6\n movdqu 112(%[in]), %%xmm7\n movdqu 128(%[in]), %%xmm8\n"
        "movdqu 144(%[in]), %%xmm9\n movdqu 160(%[in]), %%xmm10\n movdqu 176(%[in]), %%xmm11\n"
        "movdqu 192(%[in]), %%xmm12\n movdqu 208(%[in]), %%xmm13\n movdqu 224(%[in]), %%xmm14\n"
        "movdqu 240(%[in]), %%xmm15\n"
        "mov $0, %%eax\n xor %%edi, %%edi\n mov %[buf], %%rsi\n mov $1, %%edx\n syscall\n"
        "movdqu %%xmm0, 0(%[out])\n movdqu %%xmm1, 16(%[out])\n movdqu %%xmm2, 32(%[out])\n"
        "movdqu %%xmm3, 48(%[out])\n movdqu %%xmm4, 64(%[out])\n movdqu %%xmm5, 80(%[out])\n"
        "movdqu %%xmm6, 96(%[out])\n movdqu %%xmm7, 112(%[out])\n movdqu %%xmm8, 128(%[out])\n"
        "movdqu %%xmm9, 144(%[out])\n movdqu %%xmm10, 160(%[out])\n movdqu %%xmm11, 176(%[out])\n"
        "movdqu %%xmm12, 192(%[out])\n movdqu %%xmm13, 208(%[out])\n movdqu %%xmm14, 224(%[out])\n"
        "movdqu %%xmm15, 240(%[out])\n"
        : "=a"(ret)
        : [in] "r"(in), [out] "r"(out), [buf] "r"(&byte)
        : "rcx", "r11", "rdi", "rsi", "rdx", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4",
          "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14",
          "xmm15");
    unsigned checked = 16 * 16;
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = 0;
    register long x1 __asm__("x1") = (long)&byte;
    register long x2 __asm__("x2") = 1;
    register long x8 __asm__("x8") = 63;
    __asm__ volatile(
        "ldp q0, q1, [%[in], #0]\n ldp q2, q3, [%[in], #32]\n ldp q4, q5, [%[in], #64]\n"
        "ldp q6, q7, [%[in], #96]\n ldp q8, q9, [%[in], #128]\n ldp q10, q11, [%[in], #160]\n"
        "ldp q12, q13, [%[in], #192]\n ldp q14, q15, [%[in], #224]\n ldp q16, q17, [%[in], #256]\n"
        "ldp q18, q19, [%[in], #288]\n ldp q20, q21, [%[in], #320]\n ldp q22, q23, [%[in], #352]\n"
        "ldp q24, q25, [%[in], #384]\n ldp q26, q27, [%[in], #416]\n ldp q28, q29, [%[in], #448]\n"
        "ldp q30, q31, [%[in], #480]\n"
        "svc #0\n"
        "stp q0, q1, [%[out], #0]\n stp q2, q3, [%[out], #32]\n stp q4, q5, [%[out], #64]\n"
        "stp q6, q7, [%[out], #96]\n stp q8, q9, [%[out], #128]\n stp q10, q11, [%[out], #160]\n"
        "stp q12, q13, [%[out], #192]\n stp q14, q15, [%[out], #224]\n stp q16, q17, [%[out], #256]\n"
        "stp q18, q19, [%[out], #288]\n stp q20, q21, [%[out], #320]\n stp q22, q23, [%[out], #352]\n"
        "stp q24, q25, [%[out], #384]\n stp q26, q27, [%[out], #416]\n stp q28, q29, [%[out], #448]\n"
        "stp q30, q31, [%[out], #480]\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x8), [in] "r"(in), [out] "r"(out)
        : "memory", "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11",
          "v12", "v13", "v14", "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
          "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31");
    unsigned checked = 32 * 16;
#endif
    return memcmp(in, out, checked) == 0 ? 0 : 3;
}
"#;

    #[test]
    fn remote_calls_keep_the_vector_registers_a_system_call_preserves() {
        use std::{io::Write, process::Stdio};

        let binary = compile("vectors", VECTOR_CHILD);
        let mut child = Command::new(&binary).stdin(Stdio::piped()).spawn().unwrap();
        thread::sleep(Duration::from_millis(100));
        let report = inspect::run(child.id()).unwrap();
        let strtod = resolve_runtime_symbol(&report, "strtod").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_secs(2)).unwrap();
        // Its only thread makes the call itself.
        assert_eq!(
            remote.borrowed_thread == BorrowedThread::VectorsAtRisk,
            cfg!(target_arch = "x86_64")
        );
        // strtod returns its double in xmm0 or v0 and computes in others.
        let [text] = remote.place_strings([b"31415.9265e-3"]).unwrap();
        remote.call("strtod", strtod, &[text, 0]).unwrap();
        remote.finish(Ok(())).unwrap();
        child.stdin.take().unwrap().write_all(b"x").unwrap();
        let status = child.wait().unwrap();
        std::fs::remove_dir_all(binary.parent().unwrap()).unwrap();
        assert!(status.success(), "vector registers changed: {status:?}");
    }

    /// A child whose main thread blocks in an inline `read(0)` and whose
    /// other thread blocks in the C library's `read`.
    #[cfg(target_arch = "x86_64")]
    const MIXED_CHILD: &str = r#"
#include <pthread.h>
#include <unistd.h>
static void *helper(void *pipe) { char byte; (void)!read(*(int *)pipe, &byte, 1); return 0; }
int main(void) {
    int fds[2];
    pthread_t thread;
    char byte;
    if (pipe(fds) != 0 || pthread_create(&thread, 0, helper, fds) != 0) return 1;
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(0L), "D"(0L), "S"(&byte), "d"(1L)
                     : "rcx", "r11", "memory");
    return 0;
}
"#;

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn prefers_a_thread_blocked_in_the_c_library() {
        use std::process::Stdio;

        let binary = compile("mixed", MIXED_CHILD);
        let mut child = Command::new(&binary).stdin(Stdio::piped()).spawn().unwrap();
        thread::sleep(Duration::from_millis(100));
        let remote = RemoteProcess::attach(child.id(), Duration::from_secs(2)).unwrap();
        let borrowed = u32::try_from(remote.pid.as_raw()).unwrap();
        let borrowed_thread = remote.borrowed_thread;
        remote.finish(Ok(())).unwrap();
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        std::fs::remove_dir_all(binary.parent().unwrap()).unwrap();
        assert_ne!(borrowed, child.id(), "the main thread calls inline");
        assert_eq!(borrowed_thread, BorrowedThread::Safe);
        assert!(status.success(), "{status:?}");
    }

    #[test]
    fn recognizes_the_c_library() {
        for path in [
            "/lib/libc.so.6",
            "/lib64/libc-2.28.so",
            "/lib64/libpthread-2.28.so",
        ] {
            assert!(super::is_c_library(path), "{path}");
        }
        for path in ["/lib/libcrypto.so.3", "/lib/libcuda.so.1", "[vdso]", ""] {
            assert!(!super::is_c_library(path), "{path}");
        }
    }

    /// Compile a C child into a fresh directory and return its path.
    fn compile(name: &str, source: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!("xprobe-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join(format!("{name}.c"));
        let binary = directory.join(name);
        std::fs::write(&file, source).unwrap();
        assert!(
            Command::new("cc")
                .args(["-O2", "-pthread", "-o"])
                .arg(&binary)
                .arg(&file)
                .status()
                .unwrap()
                .success()
        );
        binary
    }

    /// A child whose only thread in a system call has a stack of `argv[1]`
    /// bytes; the main thread spins in user code.
    const SMALL_STACK_CHILD: &str = r"
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>
static int fds[2];
static void *block(void *unused) { char byte; (void)unused; (void)read(fds[0], &byte, 1); return NULL; }
int main(int argc, char **argv) {
    pthread_attr_t attr;
    pthread_t thread;
    (void)argc;
    if (pipe(fds) != 0) return 2;
    pthread_attr_init(&attr);
    /* glibc refuses sizes below PTHREAD_STACK_MIN (128 KiB on aarch64). */
    if (pthread_attr_setstacksize(&attr, (size_t)atol(argv[1])) != 0) return 4;
    if (pthread_create(&thread, &attr, block, NULL) != 0) return 3;
    for (volatile unsigned long spin = 0;; ++spin) {}
}
";

    #[test]
    fn a_thread_with_little_stack_is_not_chosen() {
        let binary = compile("small-stack", SMALL_STACK_CHILD);
        // Below the 256 KiB the remote calls need, above every architecture's
        // minimum thread stack.
        for (stack, usable) in [(192 * 1024, false), (1024 * 1024, true)] {
            let mut child = Command::new(&binary)
                .arg(stack.to_string())
                .spawn()
                .unwrap();
            thread::sleep(Duration::from_millis(100));
            assert!(
                child.try_wait().unwrap().is_none(),
                "the child could not start a thread with a {stack}-byte stack"
            );
            let attached = RemoteProcess::attach(child.id(), Duration::from_millis(300));
            if usable {
                attached.unwrap().finish(Ok(())).unwrap();
            } else {
                assert!(
                    matches!(attached, Err(InjectError::NoThreadInSystemCall)),
                    "a {stack}-byte stack was used"
                );
            }
            assert!(child.try_wait().unwrap().is_none());
            child.kill().unwrap();
            child.wait().unwrap();
        }
        std::fs::remove_dir_all(binary.parent().unwrap()).unwrap();
    }

    #[test]
    fn strings_on_the_stack_are_restored() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        thread::sleep(Duration::from_millis(20));
        let report = inspect::run(child.id()).unwrap();
        // atol is a plain function; strlen is an IFUNC the resolver skips.
        let atol = resolve_runtime_symbol(&report, "atol").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_secs(2)).unwrap();
        let [first, second] = remote.place_strings([b"6".as_slice(), b"4096"]).unwrap();
        assert_eq!(remote.call("atol", atol, &[first]).unwrap(), 6);
        assert_eq!(remote.call("atol", atol, &[second]).unwrap(), 4096);
        let (bottom, before) = {
            let scratch = remote.scratch.as_ref().unwrap();
            (scratch.bottom, scratch.saved.clone())
        };
        remote.finish(Ok(())).unwrap();
        let mut after = vec![0_u8; before.len()];
        let mut local = [std::io::IoSliceMut::new(&mut after)];
        let remote_range = [nix::sys::uio::RemoteIoVec {
            base: usize::try_from(bottom).unwrap(),
            len: before.len(),
        }];
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        nix::sys::uio::process_vm_readv(pid, &mut local, &remote_range).unwrap();
        assert_eq!(after, before);
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_call_past_the_timeout_is_reported_as_abandoned() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        thread::sleep(Duration::from_millis(20));
        let report = inspect::run(child.id()).unwrap();
        let sleep = resolve_runtime_symbol(&report, "sleep").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_millis(300)).unwrap();
        let abandoned = remote.call("sleep", sleep, &[60]);
        assert!(
            matches!(
                abandoned,
                Err(InjectError::CallAbandoned { function: "sleep" })
            ),
            "{abandoned:?}"
        );
        assert_eq!(
            abandoned.unwrap_err().code(),
            xprobe_protocol::ErrorCode::CleanupFailed
        );
        remote.finish(Ok(())).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_signal_held_through_an_abandoned_call_is_delivered() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        thread::sleep(Duration::from_millis(20));
        let report = inspect::run(child.id()).unwrap();
        let sleep = resolve_runtime_symbol(&report, "sleep").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_millis(300)).unwrap();
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        });
        // The interrupt after the timeout leaves the thread in an event
        // stop, where detach cannot deliver the held SIGTERM itself.
        assert!(matches!(
            remote.call("sleep", sleep, &[60]),
            Err(InjectError::CallAbandoned { .. })
        ));
        sender.join().unwrap();
        remote.finish(Ok(())).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(15),
            "{status:?}"
        );
    }

    #[test]
    fn a_signal_sent_during_injection_is_delivered_after_detach() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        thread::sleep(Duration::from_millis(20));
        let report = inspect::run(child.id()).unwrap();
        let getpid = resolve_runtime_symbol(&report, "getpid").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_secs(2)).unwrap();
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        // The call sees the signal first, holds it, and still returns.
        assert_eq!(
            remote.call("getpid", getpid, &[]).unwrap(),
            u64::from(child.id())
        );
        remote.detach().unwrap();
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(15),
            "{status:?}"
        );
    }

    #[test]
    fn a_stopped_target_is_not_injected() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        thread::sleep(Duration::from_millis(20));
        let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGSTOP).unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(matches!(
            RemoteProcess::attach(child.id(), Duration::from_millis(500)),
            Err(InjectError::TargetStopped | InjectError::NoThreadInSystemCall)
        ));
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGCONT).unwrap();
        thread::sleep(Duration::from_millis(50));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn the_agent_thread_is_never_chosen() {
        // The only blocked thread carries the Agent's thread name.
        let script = "import ctypes, threading, time\n\
def agent():\n    ctypes.CDLL(None).prctl(15, b'xprobe-agent')\n    time.sleep(60)\n\
threading.Thread(target=agent, daemon=True).start()\nwhile True: pass\n";
        let mut child = Command::new("python3")
            .args(["-c", script])
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(300));
        assert!(matches!(
            RemoteProcess::attach(child.id(), Duration::from_millis(300)),
            Err(InjectError::NoThreadInSystemCall)
        ));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_target_with_no_thread_in_a_system_call_is_left_alone() {
        let mut child = spinning_python(false);
        assert!(matches!(
            RemoteProcess::attach(child.id(), Duration::from_millis(300)),
            Err(InjectError::NoThreadInSystemCall)
        ));
        thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn remote_call_restores_a_child_process() {
        let mut child = Command::new("sleep").arg("10").spawn().unwrap();
        thread::sleep(Duration::from_millis(20));
        let report = inspect::run(child.id()).unwrap();
        let getpid = resolve_runtime_symbol(&report, "getpid").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_secs(2)).unwrap();
        assert_eq!(
            remote.call("getpid", getpid, &[]).unwrap(),
            u64::from(child.id())
        );
        let trap = remote.call("address 1", 1, &[]).unwrap_err();
        assert!(
            matches!(
                trap,
                InjectError::RemoteCallTrap {
                    instruction_pointer: 1
                }
            ),
            "{trap:?}"
        );
        // A trap may leave a lock held, like a timed-out call.
        assert_eq!(trap.code(), xprobe_protocol::ErrorCode::CleanupFailed);
        assert!(!trap.recoverable());
        assert_eq!(
            remote.call("getpid", getpid, &[]).unwrap(),
            u64::from(child.id())
        );
        remote.detach().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
