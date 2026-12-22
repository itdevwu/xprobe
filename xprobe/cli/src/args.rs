use clap::Args;
use clap::Parser;
use clap::Subcommand;
use clap::ValueEnum;
use std::path::PathBuf;

const TOP_HELP: &str = "Common measurements:
  xprobe doctor                                    what this host and container allow
  xprobe discover --pid ROOT                       CUDA processes under a process tree
  xprobe measure --pid PID --python-sample --duration-ms 2000
                                                   CPython stacks and the GIL holder
  xprobe measure --pid PID --cpu-sample --duration-ms 2000
                                                   on-CPU native callchains
  xprobe measure --pid PID --syscall-aggregate --duration-ms 2000
                                                   syscall counts and durations
  xprobe measure --pid PID --from cuda:kernel_start --to cuda:kernel_end \\
      --match exact --aggregate --duration-ms 2000 GPU kernel totals
  xprobe measure --pid PID --from cuda:kernel_end --to cuda:kernel_start \\
      --match stream-order --duration-ms 2000      every GPU activity, gaps, idle
  xprobe measure --pid PID --from cuda:graph_start --to cuda:graph_end \\
      --match exact --duration-ms 2000             CUDA Graph replay times (needs
                                                   XPROBE_CUPTI_GRAPH_TRACE=1 at start)
  xprobe measure --pid PID --trigger-idle-ms 10 --events-out DIR
                                                   wait for a rare GPU idle span
  xprobe measure --pid PID --triage --duration-ms 2000
                                                   one window of every source

`xprobe measure --help` lists selectors, policies, and every option.";

const MEASURE_HELP: &str = "Selectors (--from / --to):
  uprobe:<binary>:<symbol>:entry|return     native function (symbol=<C++ signature>, +0x<offset>)
  syscall:<name>:entry|exit                 system call
  tracepoint:<category>:<name>              kernel tracepoint
  python:gc_start | python:gc_end           CPython garbage collection
  cuda:launch_api:entry|exit                any kernel launch API
  cuda:runtime_api:<name>:entry|exit        CUDA Runtime API (also driver_api)
  cuda:kernel_start|kernel_end[:name~REGEX] kernel activity, every CUDA Graph node included
  cuda:memcpy_start|memcpy_end[:kind=HtoD|DtoH|DtoD|HtoH|PtoP]
  cuda:memset_start|memset_end
  cuda:graph_start|graph_end                whole CUDA Graph replay (target started with
                                            XPROBE_CUPTI_GRAPH_TRACE=1; see docs)
  cuda:nvtx_range_start|nvtx_range_end:[domain=NAME:]name~REGEX

CUDA Graphs:
  CUPTI can time a replay as a whole or time each node in it. Timing each node
  adds host and GPU work per node, in any tool built on CUPTI, so replays of
  large graphs run noticeably slower while kernel_*, stream-order, or a kernel
  --aggregate is capturing. A name~ filter does not change that. graph_* times
  whole replays at close to their normal speed.

Policies (--match):
  exact          same CUPTI correlation ID, API entry/exit, activity start/end,
                 NVTX range, or syscall/GC lifecycle on one thread
  stack-nested   entry and return of one host function per thread
  stream-order   an activity end and the next activity on its stream
  first-after    the first end after each start (heuristic)
  nearest        the closest end to each start (heuristic)

Examples:
  xprobe measure --pid 4242 --from cuda:launch_api:exit --to cuda:kernel_start \\
      --match exact --samples 200
  xprobe measure --pid 4242 --from cuda:runtime_api:cudaMemcpyAsync:entry \\
      --to cuda:memcpy_start --match exact --duration-ms 2000 --events-out copy.jsonl
  xprobe measure --input trace.jsonl --from A --to B --match exact
  xprobe measure --input rank0.jsonl --input rank1.jsonl --format chrome \\
      --events-out ranks.json            (merge processes on one host into one trace)
  xprobe measure --spec graph.json

Live captures print the defaults they used on stderr.";

#[derive(Debug, Parser)]
#[command(
    name = "xprobe",
    version,
    about = "Live Linux CPU, Python, syscall, and CUDA profiler",
    after_help = TOP_HELP
)]
pub(crate) struct Cli {
    /// Print human-readable output even when stdout is not a terminal.
    #[arg(long, global = true)]
    pub(crate) human: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

impl Cli {
    /// Choose the output form. JSON is the default whenever stdout is not a
    /// terminal, so agents and pipelines need no flags; `--human` keeps text.
    ///
    /// # Errors
    ///
    /// Returns a message when `--human` and `--json` are both set.
    pub(crate) fn resolve_output(&mut self, stdout_is_terminal: bool) -> Result<(), &'static str> {
        let human = self.human;
        let Some(json) = self.command.json_flag() else {
            return Ok(());
        };
        if human && *json {
            return Err("--human cannot be used with --json");
        }
        if !human && !stdout_is_terminal {
            *json = true;
        }
        Ok(())
    }
}

impl Command {
    fn json_flag(&mut self) -> Option<&mut bool> {
        match self {
            Self::Doctor(args) => Some(&mut args.json),
            Self::Discover(args) => Some(&mut args.json),
            Self::Inspect(args) => Some(&mut args.json),
            Self::Resolve(args) => Some(&mut args.json),
            Self::Validate(args) => Some(&mut args.output.json),
            Self::Measure(args) => Some(&mut args.output.json),
            Self::Trace(args) => Some(&mut args.json),
            Self::Export(args) => Some(&mut args.json),
            Self::Capture(args) | Self::Dev(args) => match &mut args.command {
                DevCommand::Uprobe(args) if args.output.jsonl => None,
                DevCommand::Uprobe(args) => Some(&mut args.output.json),
                DevCommand::Cupti(args) => Some(&mut args.json),
            },
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Inspect local tracing and GPU capabilities.
    Doctor(DoctorArgs),
    /// List NVML-confirmed CUDA context holders under a process-tree root.
    Discover(DiscoverArgs),
    /// Inspect a target process without attaching probes.
    #[command(hide = true)]
    Inspect(InspectArgs),
    /// Resolve a userspace event selector against a target process.
    #[command(hide = true)]
    Resolve(ResolveArgs),
    /// Check selectors and a policy, or a sampling mode, without attaching.
    Validate(ValidateArgs),
    /// Profile a running process or saved captures: event latency, GPU
    /// activity, CPU and Python samples, syscalls, triggers, and triage.
    #[command(after_help = MEASURE_HELP)]
    Measure(Box<MeasureArgs>),
    /// Run a live measurement from a versioned specification.
    #[command(hide = true)]
    Trace(TraceArgs),
    /// Export completed captures to a stable trace format.
    #[command(hide = true)]
    Export(ExportArgs),
    /// Run bounded event collectors.
    #[command(hide = true)]
    Capture(DevArgs),
    /// Run low-level development probes.
    #[command(hide = true)]
    Dev(DevArgs),
}

#[derive(Debug, Args)]
pub(crate) struct DevArgs {
    #[command(subcommand)]
    pub(crate) command: DevCommand,
}

#[derive(Debug, Args)]
pub(crate) struct TraceArgs {
    /// Versioned `MeasurementSpec` JSON file.
    #[arg(long)]
    pub(crate) spec: PathBuf,

    /// Unix socket exposed by the target's xprobe CUPTI agent.
    #[arg(long, hide = true)]
    pub(crate) cupti_socket: Option<PathBuf>,

    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum ExportFormatArg {
    Jsonl,
    Chrome,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum EvidenceArg {
    Summary,
    Full,
}

impl EvidenceArg {
    pub(crate) const fn mode(self) -> xprobe_protocol::EvidenceMode {
        match self {
            Self::Summary => xprobe_protocol::EvidenceMode::Summary,
            Self::Full => xprobe_protocol::EvidenceMode::Full,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    /// Completed CUPTI binary, host capture JSON, or Event JSONL; repeat to merge.
    #[arg(long, required = true)]
    pub(crate) input: Vec<PathBuf>,

    /// Artifact format.
    #[arg(long, value_enum)]
    pub(crate) format: ExportFormatArg,

    /// Destination artifact path.
    #[arg(long)]
    pub(crate) output: PathBuf,

    /// Emit only the versioned export result on stdout.
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Subcommand)]
pub(crate) enum DevCommand {
    /// Capture entries to one userspace function.
    Uprobe(UprobeArgs),
    /// Decode an xprobe CUPTI capture as Event JSONL.
    Cupti(CuptiArgs),
}

#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct DoctorArgs {
    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct DiscoverArgs {
    /// Target process ID.
    #[arg(long)]
    pub(crate) pid: u32,

    /// Maximum number of CUDA worker candidates to return.
    #[arg(long, default_value_t = 200)]
    pub(crate) limit: usize,

    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct InspectArgs {
    /// Target process ID.
    #[arg(long)]
    pub(crate) pid: u32,

    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ResolveArgs {
    /// Target process ID.
    #[arg(long)]
    pub(crate) pid: u32,

    /// Event selector for a mapped ELF symbol, C++ signature, or file offset.
    #[arg(long, alias = "event")]
    pub(crate) selector: String,

    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ValidateArgs {
    /// Target process ID.
    #[arg(long, required_unless_present = "spec")]
    pub(crate) pid: Option<u32>,

    /// Validate a versioned measurement graph spec; its target selects the
    /// process.
    #[arg(
        long,
        conflicts_with_all = ["pid", "from", "to", "match_policy", "cpu_sample", "syscall_aggregate"]
    )]
    pub(crate) spec: Option<PathBuf>,

    /// Start event selector, e.g. `cuda:launch_api:exit`; `xprobe measure
    /// --help` lists them.
    #[arg(long)]
    pub(crate) from: Option<String>,

    /// End event selector, e.g. `cuda:kernel_start:name~gemm`.
    #[arg(long)]
    pub(crate) to: Option<String>,

    /// Correlation policy: exact, stack-nested, stream-order, first-after,
    /// or nearest.
    #[arg(long = "match")]
    pub(crate) match_policy: Option<String>,

    /// Check CPU sampling of the target instead of an event pair.
    #[arg(long, conflicts_with_all = ["from", "to", "match_policy", "syscall_aggregate"])]
    pub(crate) cpu_sample: bool,

    /// Check syscall totals of the target instead of an event pair.
    #[arg(long, conflicts_with_all = ["from", "to", "match_policy", "cpu_sample"])]
    pub(crate) syscall_aggregate: bool,

    #[command(flatten)]
    pub(crate) output: CommonOutputArgs,
}

#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mutually exclusive clap mode flags with declared conflicts"
)]
pub(crate) struct MeasureArgs {
    /// Versioned measurement or graph JSON for a live target.
    #[arg(help_heading = "Target and input", long, conflicts_with_all = ["input", "pid", "from", "to", "match_policy", "cpu_sample", "syscall_aggregate", "samples", "duration_ms", "timeout_ms", "max_events", "frequency_hz", "stack_depth", "max_threads", "max_inflight", "aggregate", "max_groups", "name"])]
    pub(crate) spec: Option<PathBuf>,

    /// Completed CUPTI binary, host capture JSON, or Event JSONL; repeat to merge.
    #[arg(help_heading = "Target and input", long)]
    pub(crate) input: Vec<PathBuf>,

    /// Collect from a running target process instead of completed capture files.
    #[arg(help_heading = "Target and input", long)]
    pub(crate) pid: Option<u32>,

    /// Unix socket exposed by the target's xprobe CUPTI agent.
    #[arg(long, hide = true)]
    pub(crate) cupti_socket: Option<PathBuf>,

    /// CUPTI Agent to inject; by default the one installed with xprobe.
    #[arg(help_heading = "Target and input", long)]
    pub(crate) agent: Option<PathBuf>,

    /// Where to write the capture: Event JSONL, the samples of --cpu-sample
    /// and --python-sample, or a directory of trigger windows. Defaults to a
    /// private temporary file.
    #[arg(help_heading = "Output", long)]
    pub(crate) events_out: Option<PathBuf>,

    /// One window of thread time, cgroup throttling, CPU and Python
    /// samples, syscall totals, GPU health, and kernel totals, with
    /// rule-based leads to check. Requires --pid and --duration-ms.
    #[arg(
        help_heading = "Triage",
        long,
        requires_all = ["pid", "duration_ms"],
        conflicts_with_all = [
            "spec", "input", "from", "to", "match_policy", "samples", "cpu_sample",
            "syscall_aggregate", "aggregate", "events_out", "format"
        ]
    )]
    pub(crate) triage: bool,

    /// Inline matched pairs: `summary` keeps rank exemplars and the artifact
    /// path; `full` also inlines every pair.
    #[arg(
        help_heading = "Output",
        long,
        value_enum,
        default_value_t = EvidenceArg::Summary,
        conflicts_with_all = ["cpu_sample", "syscall_aggregate", "aggregate", "triage"]
    )]
    pub(crate) evidence: EvidenceArg,

    /// Evidence event format; defaults to jsonl when --events-out is set.
    #[arg(help_heading = "Output", long, value_enum)]
    pub(crate) format: Option<ExportFormatArg>,

    /// Give up and clean up after this many milliseconds.
    #[arg(help_heading = "Limits", long, default_value_t = 30_000)]
    pub(crate) timeout_ms: u64,

    /// Start event selector; see Selectors below.
    #[arg(help_heading = "Event pairs", long)]
    pub(crate) from: Option<String>,

    /// End event selector; see Selectors below.
    #[arg(help_heading = "Event pairs", long)]
    pub(crate) to: Option<String>,

    /// Correlation policy; see Policies below.
    #[arg(help_heading = "Event pairs", long = "match")]
    pub(crate) match_policy: Option<String>,

    /// Sample the target's on-CPU callchains with perf; writes every sample
    /// with its time to --events-out and lists the heaviest stacks.
    #[arg(help_heading = "CPU sampling", long, conflicts_with_all = ["input", "from", "to", "match_policy", "samples", "aggregate", "format", "cupti_socket", "agent"])]
    pub(crate) cpu_sample: bool,

    /// Samples per second of each thread's on-CPU time [default: 999].
    #[arg(
        help_heading = "CPU sampling",
        long,
        requires = "cpu_sample",
        default_value_if("cpu_sample", "true", "999")
    )]
    pub(crate) frequency_hz: Option<u64>,

    /// Deepest callchain kept [default: 64].
    #[arg(
        help_heading = "CPU sampling",
        long,
        requires = "cpu_sample",
        default_value_if("cpu_sample", "true", "64")
    )]
    pub(crate) stack_depth: Option<u32>,

    /// Most target threads sampled [default: 1024].
    #[arg(
        help_heading = "CPU sampling",
        long,
        requires = "cpu_sample",
        default_value_if("cpu_sample", "true", "1024")
    )]
    pub(crate) max_threads: Option<u32>,

    /// Sample CPython stacks from outside the process without perf events,
    /// eBPF, or injection: the GIL holder at --python-hz and every thread at
    /// --python-threads-hz. Needs ptrace access to the target; requires
    /// --pid and --duration-ms.
    #[arg(
        help_heading = "Python sampling",
        long,
        requires_all = ["pid", "duration_ms"],
        conflicts_with_all = [
            "spec", "input", "from", "to", "match_policy", "samples", "cpu_sample",
            "syscall_aggregate", "aggregate", "triage", "format", "cupti_socket", "agent"
        ]
    )]
    pub(crate) python_sample: bool,

    /// Samples per second of the thread holding the GIL; 0 samples only the
    /// all-thread sweeps.
    #[arg(
        help_heading = "Python sampling",
        long,
        requires = "python_sample",
        default_value_t = 999
    )]
    pub(crate) python_hz: u32,

    /// Sweeps per second over every Python thread; 0 turns them off. By
    /// default sweeps run up to 100 times a second and slow down when the
    /// threads would take more than 6,400 stack reads a second.
    #[arg(help_heading = "Python sampling", long, requires = "python_sample")]
    pub(crate) python_threads_hz: Option<u32>,

    /// Count each system call and its duration in BPF maps; needs eBPF.
    #[arg(help_heading = "Syscall totals", long, conflicts_with_all = ["input", "from", "to", "match_policy", "samples", "cpu_sample", "aggregate", "events_out", "format", "cupti_socket", "agent"])]
    pub(crate) syscall_aggregate: bool,

    /// System calls in progress at once that BPF tracks [default: 1024].
    #[arg(
        help_heading = "Syscall totals",
        long,
        requires = "syscall_aggregate",
        default_value_if("syscall_aggregate", "true", "1024")
    )]
    pub(crate) max_inflight: Option<u64>,

    /// Stop after this many matched pairs.
    #[arg(help_heading = "Limits", long)]
    pub(crate) samples: Option<usize>,

    /// Collect for this many milliseconds; offline, keep this long after the
    /// first selected event.
    #[arg(help_heading = "Limits", long)]
    pub(crate) duration_ms: Option<u64>,

    /// Records a live capture holds; a duration capture that fills it fails
    /// with `EVENT_RATE_TOO_HIGH`, and a trigger keeps the newest this many.
    #[arg(help_heading = "Limits", long, default_value_t = 100_000)]
    pub(crate) max_events: usize,

    /// Count matching kernels, copies, or memsets in the Agent instead of
    /// recording each one.
    #[arg(help_heading = "Event pairs", long, conflicts_with_all = ["input", "samples", "events_out", "format"])]
    pub(crate) aggregate: bool,

    /// Groups kept by --aggregate (4096) and --syscall-aggregate (256), or
    /// listed by --cpu-sample (256).
    #[arg(
        help_heading = "Limits",
        long,
        default_value_if("aggregate", "true", "4096"),
        default_value_if("cpu_sample", "true", "256"),
        default_value_if("syscall_aggregate", "true", "256")
    )]
    pub(crate) max_groups: Option<usize>,

    /// Optional measurement name.
    #[arg(help_heading = "Output", long)]
    pub(crate) name: Option<String>,

    #[command(flatten, next_help_heading = "Triggers")]
    pub(crate) trigger: TriggerArgs,

    #[command(flatten, next_help_heading = "Triggers")]
    pub(crate) trigger_window: TriggerWindowArgs,

    #[command(flatten, next_help_heading = "Output")]
    pub(crate) output: CommonOutputArgs,
}

/// Wait for one rare slow span and write the GPU activity around it. CUPTI
/// keeps the newest --max-events records in a ring until a span crosses the
/// threshold or --timeout-ms passes; --events-out names a directory for the
/// window artifacts.
#[derive(Debug, Clone, Args)]
#[group(
    id = "trigger",
    multiple = false,
    requires = "pid",
    conflicts_with_all = [
        "spec", "input", "samples", "duration_ms", "triage", "cpu_sample",
        "syscall_aggregate", "aggregate", "format"
    ]
)]
#[expect(
    clippy::struct_field_names,
    reason = "field names are the --trigger-* flags and avoid clashing with --duration-ms"
)]
pub(crate) struct TriggerArgs {
    /// Fire on a gap of at least this many milliseconds between one
    /// activity's end and the next kernel, copy, or memset on the same
    /// stream, even while other streams keep the device busy.
    #[arg(long)]
    pub(crate) trigger_gap_ms: Option<f64>,

    /// Fire when a device runs no kernel, copy, or memset of the target on
    /// any stream for at least this many milliseconds.
    #[arg(long)]
    pub(crate) trigger_idle_ms: Option<f64>,

    /// Fire on a kernel, copy, or memset lasting at least this many
    /// milliseconds.
    #[arg(long)]
    pub(crate) trigger_duration_ms: Option<f64>,

    /// Fire on a --from/--to pair under --match lasting at least this many
    /// milliseconds; CUDA endpoints only.
    #[arg(long, requires_all = ["from", "to", "match_policy"])]
    pub(crate) trigger_latency_ms: Option<f64>,
}

/// The window a trigger writes; outside the trigger group so they combine
/// with any one trigger.
#[derive(Debug, Clone, Args)]
pub(crate) struct TriggerWindowArgs {
    /// Context written before the firing span starts.
    #[arg(long, requires = "trigger", default_value_t = 50.0)]
    pub(crate) pre_ms: f64,

    /// Context written after the firing span ends.
    #[arg(long, requires = "trigger", default_value_t = 50.0)]
    pub(crate) post_ms: f64,

    /// Windows to write before stopping; each starts after the previous ends.
    #[arg(long, requires = "trigger", default_value_t = 1)]
    pub(crate) windows: u32,
}

#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct CommonOutputArgs {
    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UprobeArgs {
    /// Target process ID.
    #[arg(long)]
    pub(crate) pid: u32,

    /// Executable or mapped shared library containing the symbol.
    #[arg(long)]
    pub(crate) binary: PathBuf,

    /// ELF function symbol to attach to.
    #[arg(long)]
    pub(crate) symbol: String,

    /// Attach at function return instead of function entry.
    #[arg(long = "return")]
    pub(crate) return_probe: bool,

    /// Probe identifier stored in each event.
    #[arg(long, default_value_t = 1)]
    pub(crate) probe_id: u32,

    /// Stop after this many events.
    #[arg(long, default_value_t = 1)]
    pub(crate) samples: usize,

    /// Stop waiting after this many milliseconds.
    #[arg(long, default_value_t = 5_000)]
    pub(crate) timeout_ms: u64,

    #[command(flatten)]
    pub(crate) output: EventOutputArgs,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[derive(Debug, Clone, Copy, Args)]
pub(crate) struct EventOutputArgs {
    /// Emit only the versioned JSON result on stdout (default when stdout is
    /// not a terminal).
    #[arg(long)]
    pub(crate) json: bool,

    /// Emit one versioned Event JSON object per line.
    #[arg(long, conflicts_with = "json")]
    pub(crate) jsonl: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CuptiArgs {
    /// Raw binary capture written by the xprobe CUPTI agent.
    #[arg(long, required_unless_present = "socket", conflicts_with = "socket")]
    pub(crate) input: Option<PathBuf>,

    /// Unix socket exposed by a running xprobe CUPTI agent.
    #[arg(long, required_unless_present = "input", conflicts_with = "input")]
    pub(crate) socket: Option<PathBuf>,

    /// Stop waiting for an online snapshot after this many milliseconds.
    #[arg(long, default_value_t = 10_000)]
    pub(crate) timeout_ms: u64,

    /// Session identifier written into every Event.
    #[arg(long)]
    pub(crate) session_id: String,

    /// Emit one versioned Event JSON object per line.
    #[arg(long)]
    pub(crate) json: bool,

    /// Disable colored output.
    #[arg(long)]
    pub(crate) no_color: bool,

    /// Never wait for user input.
    #[arg(long)]
    pub(crate) non_interactive: bool,
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Cli, Command};

    fn json(arguments: &[&str], terminal: bool) -> Result<bool, &'static str> {
        let mut cli = Cli::try_parse_from(arguments).expect("arguments must parse");
        cli.resolve_output(terminal)?;
        Ok(match cli.command {
            Command::Doctor(args) => args.json,
            Command::Measure(args) => args.output.json,
            _ => unreachable!("test covers doctor and measure"),
        })
    }

    #[test]
    fn defaults_to_json_only_when_stdout_is_not_a_terminal() {
        assert_eq!(json(&["xprobe", "doctor"], false), Ok(true));
        assert_eq!(json(&["xprobe", "doctor"], true), Ok(false));
        assert_eq!(json(&["xprobe", "doctor", "--json"], true), Ok(true));
        assert_eq!(
            json(&["xprobe", "measure", "--input", "a.jsonl"], false),
            Ok(true)
        );
    }

    #[test]
    fn human_keeps_text_output_and_conflicts_with_json() {
        assert_eq!(json(&["xprobe", "doctor", "--human"], false), Ok(false));
        assert_eq!(json(&["xprobe", "--human", "doctor"], false), Ok(false));
        assert!(json(&["xprobe", "doctor", "--human", "--json"], true).is_err());
    }

    #[test]
    fn leaves_jsonl_event_streams_alone() {
        let mut cli = Cli::try_parse_from([
            "xprobe",
            "dev",
            "uprobe",
            "--pid",
            "1",
            "--binary",
            "/bin/true",
            "--symbol",
            "main",
            "--jsonl",
        ])
        .expect("uprobe arguments must parse");
        cli.resolve_output(false).expect("jsonl output is valid");
        let Command::Dev(args) = cli.command else {
            unreachable!("dev command parsed")
        };
        let super::DevCommand::Uprobe(args) = args.command else {
            unreachable!("uprobe parsed")
        };
        assert!(args.output.jsonl);
        assert!(!args.output.json);
    }
}
