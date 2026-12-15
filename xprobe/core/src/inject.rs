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
const AGENT_START_SYMBOL: &str = "xprobe_cupti_agent_start";
/// The name the Agent gives its snapshot thread; remote calls never run on
/// it, since restarting the Agent joins that thread.
const AGENT_THREAD_NAME: &str = "xprobe-agent";
/// `XPROBE_CUPTI_AGENT_BUSY` from `xprobe_cupti_agent_start`.
const AGENT_BUSY: u64 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionResult {
    pub socket_path: PathBuf,
    pub injected: bool,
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
            Self::InvalidAgent(_)
            | Self::NoThreadInSystemCall
            | Self::TargetStopped
            | Self::LoadedAgentUnreachable(_)
            | Self::MissingRuntimeSymbol(_)
            | Self::ShortMemoryTransfer { .. }
            | Self::RemoteCallFailed { .. }
            | Self::RemoteCallTrap { .. } => ErrorCode::CuptiNotAvailable,
        }
    }

    #[must_use]
    pub const fn recoverable(&self) -> bool {
        !matches!(self, Self::ShortMemoryTransfer { .. })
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
                    "CUPTI agent is not a regular file: {}",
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
                "no thread of the target stopped inside a system call before the timeout; xprobe loads the Agent from such a thread so that no live vector registers are overwritten, and a target whose threads all run without system calls cannot be injected",
            ),
            Self::AgentBusy => formatter
                .write_str("the CUPTI Agent in the target is serving another xprobe session"),
            Self::LoadedAgentUnreachable(path) => write!(
                formatter,
                "the target maps the CUPTI Agent from {} but its loader no longer finds it by that name; restart the target to profile it again",
                path.display()
            ),
            Self::RemoteCallTrap {
                instruction_pointer,
            } => write!(
                formatter,
                "remote function trapped at {instruction_pointer:#x} before returning"
            ),
            Self::ShortMemoryTransfer { expected, actual } => write!(
                formatter,
                "remote memory transfer copied {actual} bytes, expected {expected}"
            ),
            Self::RemoteCallFailed { function, result } => {
                write!(formatter, "remote {function} returned {result:#x}")
            }
        }
    }
}

impl Error for InjectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inspect(error) => Some(error),
            Self::Resolve(error) => Some(error),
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
            | Self::LoadedAgentUnreachable(_) => None,
        }
    }
}

impl From<InspectError> for InjectError {
    fn from(error: InspectError) -> Self {
        Self::Inspect(error)
    }
}

/// Load or reactivate the CUPTI agent in a running target process.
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
    let malloc = resolve_runtime_symbol(report, "malloc")?;
    let free = resolve_runtime_symbol(report, "free")?;
    let mut remote = RemoteProcess::attach(report.target.pid, timeout)?;
    remote.verify_thread(report)?;
    let socket_address =
        remote.copy_c_string(malloc, socket_path.as_os_str().as_encoded_bytes())?;
    let mut allocations = vec![socket_address];

    let (start_address, injected) = match loaded_agent(report)? {
        // The mapped file is still there: read the start function from it.
        Some((path, false)) => (
            resolve::run(
                report,
                &format!("uprobe:{}:{AGENT_START_SYMBOL}:entry", path.display()),
            )
            .map_err(InjectError::Resolve)?
            .runtime_address,
            false,
        ),
        // The file was deleted: ask the target's loader for the Agent by the
        // name it was loaded under.
        Some((path, true)) => (
            remote_start_address(report, &mut remote, malloc, &mut allocations, &path, true)?,
            false,
        ),
        None => {
            let agent_path = fs::canonicalize(agent_path)
                .map_err(|_| InjectError::InvalidAgent(agent_path.to_owned()))?;
            if !agent_path.is_file() {
                return Err(InjectError::InvalidAgent(agent_path));
            }
            (
                remote_start_address(
                    report,
                    &mut remote,
                    malloc,
                    &mut allocations,
                    &agent_path,
                    false,
                )?,
                true,
            )
        }
    };

    let status = remote.call(start_address, &[socket_address, record_capacity])?;
    for address in allocations {
        let _ = remote.call(free, &[address])?;
    }
    remote.detach()?;
    inspect::verify_target(&report.target)?;
    if status == AGENT_BUSY {
        return Err(InjectError::AgentBusy);
    }
    if status != 0 {
        return Err(InjectError::RemoteCallFailed {
            function: AGENT_START_SYMBOL,
            result: status,
        });
    }
    Ok(InjectionResult {
        socket_path: socket_path.to_owned(),
        injected,
    })
}

/// Load the Agent at `path` in the target with `dlopen` (or, when `loaded`,
/// find the already loaded one with `RTLD_NOLOAD`) and return its start
/// function from `dlsym`.
fn remote_start_address(
    report: &ProcessReport,
    remote: &mut RemoteProcess,
    malloc: u64,
    allocations: &mut Vec<u64>,
    path: &Path,
    loaded: bool,
) -> Result<u64, InjectError> {
    let dlopen = resolve_runtime_symbol(report, "dlopen")?;
    let dlsym = resolve_runtime_symbol(report, "dlsym")?;
    let path_address = remote.copy_c_string(malloc, path.as_os_str().as_encoded_bytes())?;
    allocations.push(path_address);
    let flags = if loaded {
        RTLD_NOW | RTLD_NOLOAD
    } else {
        RTLD_NOW | RTLD_LOCAL
    };
    let handle = remote.call(dlopen, &[path_address, flags])?;
    if handle == 0 {
        return Err(if loaded {
            InjectError::LoadedAgentUnreachable(path.to_owned())
        } else {
            InjectError::RemoteCallFailed {
                function: "dlopen",
                result: handle,
            }
        });
    }
    let symbol_address = remote.copy_c_string(malloc, AGENT_START_SYMBOL.as_bytes())?;
    allocations.push(symbol_address);
    let start_address = remote.call(dlsym, &[handle, symbol_address])?;
    if start_address == 0 {
        return Err(InjectError::RemoteCallFailed {
            function: "dlsym",
            result: start_address,
        });
    }
    Ok(start_address)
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

/// The path the target loaded the Agent from, as its maps name it without a
/// ` (deleted)` suffix, and whether the file was deleted. `None` when the
/// target has not loaded the Agent.
fn loaded_agent(report: &ProcessReport) -> Result<Option<(PathBuf, bool)>, InjectError> {
    if !report.cuda.xprobe_cupti_loaded {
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
                .is_some_and(|name| name.starts_with("libxprobe-cupti.so"))
        })
        .map(|(path, deleted)| Some((PathBuf::from(path), deleted)))
        .ok_or(InjectError::MissingRuntimeSymbol(AGENT_START_SYMBOL))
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

/// The system call a thread is blocked in, from procfs: its number and six
/// arguments. `None` when the thread runs, is outside a call, or exited.
fn blocked_call(pid: u32, thread: u32) -> Result<Option<(i64, [u64; 6])>, InjectError> {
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
    let mut arguments = [0_u64; 6];
    for argument in &mut arguments {
        *argument = fields
            .next()
            .and_then(|field| u64::from_str_radix(field.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
    }
    Ok(Some((number, arguments)))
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
    fn attach(pid: u32, timeout: Duration) -> Result<Self, InjectError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(InjectError::TimedOut)?;
        loop {
            let mut candidates = Vec::new();
            for thread in thread_ids(pid)? {
                let name = thread_file(pid, thread, "comm")?;
                if name.as_deref().map(str::trim) == Some(AGENT_THREAD_NAME) {
                    continue;
                }
                if let Some((number, arguments)) = blocked_call(pid, thread)? {
                    candidates.push((
                        restarts_with_full_timeout(number, &arguments),
                        thread != pid,
                        thread,
                    ));
                }
            }
            candidates.sort_unstable();
            for (_, _, thread) in candidates {
                let Some(mut process) = Self::stop_thread(pid, thread, timeout)? else {
                    continue;
                };
                if process.at_system_call()? {
                    return Ok(process);
                }
                // It returned to user code before the stop.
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

    /// The stopped thread sits at a system call instruction: just after it on
    /// `x86_64`, at it (or after it) on aarch64, where the kernel rewinds an
    /// interrupted call before the stop.
    fn at_system_call(&self) -> Result<bool, InjectError> {
        let registers = ptrace::getregs(self.pid).map_err(|source| InjectError::Operation {
            operation: "read target registers",
            source,
        })?;
        let pc = arch::instruction_pointer(&registers);
        for offset in arch::SYSTEM_CALL_OFFSETS {
            let Some(address) = pc.checked_add_signed(offset) else {
                continue;
            };
            let mut code = [0_u8; arch::SYSTEM_CALL.len()];
            if self.read_memory(address, &mut code).is_ok() && code == arch::SYSTEM_CALL {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn copy_c_string(&mut self, malloc: u64, bytes: &[u8]) -> Result<u64, InjectError> {
        let length = bytes
            .len()
            .checked_add(1)
            .ok_or(InjectError::ShortMemoryTransfer {
                expected: usize::MAX,
                actual: bytes.len(),
            })?;
        let address = self.call(malloc, &[length as u64])?;
        if address == 0 {
            return Err(InjectError::RemoteCallFailed {
                function: "malloc",
                result: 0,
            });
        }
        let mut terminated = Vec::with_capacity(length);
        terminated.extend_from_slice(bytes);
        terminated.push(0);
        self.write_memory(address, &terminated)?;
        Ok(address)
    }

    fn call(&mut self, function: u64, arguments: &[u64]) -> Result<u64, InjectError> {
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
        let frame = arch::call_frame(&saved.registers);
        // A zero return address on the stack (x86_64) or in the link
        // register (aarch64) makes the function fault at address 0 on return.
        let mut saved_stack = [0_u8; 8];
        if let Some(address) = frame.return_slot {
            self.read_memory(address, &mut saved_stack)?;
            self.write_memory(address, &[0_u8; 8])?;
        }
        let registers =
            arch::call_registers(&saved.registers, function, arguments, frame.stack_pointer);
        if let Err(source) = ptrace::setregs(self.pid, registers) {
            self.restore_call_state(frame.return_slot, saved_stack, &saved)?;
            return Err(InjectError::Operation {
                operation: "write target registers",
                source,
            });
        }
        if let Err(source) = ptrace::cont(self.pid, None) {
            self.restore_call_state(frame.return_slot, saved_stack, &saved)?;
            return Err(InjectError::Operation {
                operation: "continue target for remote call",
                source,
            });
        }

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
        if matches!(&execution, Err(InjectError::TimedOut)) {
            self.ensure_stopped()?;
        }
        self.restore_call_state(frame.return_slot, saved_stack, &saved)?;
        execution
    }

    fn restore_call_state(
        &self,
        return_slot: Option<u64>,
        saved_stack: [u8; 8],
        saved: &SavedState,
    ) -> Result<(), InjectError> {
        if let Some(address) = return_slot {
            self.write_memory(address, &saved_stack)?;
        }
        ptrace::setregset::<ptrace::regset::NT_PRFPREG>(self.pid, saved.vectors).map_err(
            |source| InjectError::Operation {
                operation: "restore target vector registers",
                source,
            },
        )?;
        ptrace::setregs(self.pid, saved.registers).map_err(|source| InjectError::Operation {
            operation: "restore target registers",
            source,
        })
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

    /// Detach, delivering the first held signal to the thread and sending the
    /// others to the process again.
    fn detach(&mut self) -> Result<(), InjectError> {
        let mut pending = std::mem::take(&mut self.pending).into_iter();
        ptrace::detach(self.pid, pending.next()).map_err(|source| InjectError::Operation {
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

    /// Below the 128-byte red zone, 16-byte aligned before the return
    /// address is pushed.
    pub(super) const fn call_frame(saved: &Registers) -> CallFrame {
        let stack_pointer = ((saved.rsp - 256) & !0xf) - 8;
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

    /// aarch64 has no red zone; skip 256 bytes anyway and keep the 16-byte
    /// alignment the ABI requires. The return address goes in x30.
    pub(super) const fn call_frame(saved: &Registers) -> CallFrame {
        CallFrame {
            stack_pointer: (saved.sp - 256) & !0xf,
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

    use super::{InjectError, RemoteProcess, resolve_runtime_symbol};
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
        assert_eq!(remote.call(getpid, &[]).unwrap(), u64::from(child.id()));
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

        let directory = std::env::temp_dir().join(format!("xprobe-vectors-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let source = directory.join("vectors.c");
        let binary = directory.join("vectors");
        std::fs::write(&source, VECTOR_CHILD).unwrap();
        assert!(
            Command::new("cc")
                .args(["-O2", "-o"])
                .arg(&binary)
                .arg(&source)
                .status()
                .unwrap()
                .success()
        );
        let mut child = Command::new(&binary).stdin(Stdio::piped()).spawn().unwrap();
        thread::sleep(Duration::from_millis(100));
        let report = inspect::run(child.id()).unwrap();
        let malloc = resolve_runtime_symbol(&report, "malloc").unwrap();
        let strtod = resolve_runtime_symbol(&report, "strtod").unwrap();
        let mut remote = RemoteProcess::attach(child.id(), Duration::from_secs(2)).unwrap();
        // strtod returns its double in xmm0 or v0 and computes in others.
        let text = remote.copy_c_string(malloc, b"31415.9265e-3").unwrap();
        remote.call(strtod, &[text, 0]).unwrap();
        remote.detach().unwrap();
        child.stdin.take().unwrap().write_all(b"x").unwrap();
        let status = child.wait().unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(status.success(), "vector registers changed: {status:?}");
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
        assert_eq!(remote.call(getpid, &[]).unwrap(), u64::from(child.id()));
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
        assert_eq!(remote.call(getpid, &[]).unwrap(), u64::from(child.id()));
        assert!(matches!(
            remote.call(1, &[]),
            Err(InjectError::RemoteCallTrap {
                instruction_pointer: 1
            })
        ));
        assert_eq!(remote.call(getpid, &[]).unwrap(), u64::from(child.id()));
        remote.detach().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }
}
