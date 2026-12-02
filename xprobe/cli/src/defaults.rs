//! The defaults a live `measure` falls back on, printed to stderr so a
//! caller sees which limits and rates shaped the result.

use clap::ArgMatches;
use clap::parser::ValueSource;

/// Options each live mode uses, in the order they are printed.
fn mode_options(matches: &ArgMatches) -> &'static [&'static str] {
    let set = |id: &str| matches.get_flag(id);
    let trigger = [
        "trigger_gap_ms",
        "trigger_idle_ms",
        "trigger_duration_ms",
        "trigger_latency_ms",
    ]
    .iter()
    .any(|id| matches.value_source(id).is_some());
    if set("triage") {
        &["timeout_ms"]
    } else if set("python_sample") {
        &["python_hz"]
    } else if set("cpu_sample") {
        &[
            "frequency_hz",
            "max_groups",
            "stack_depth",
            "max_threads",
            "timeout_ms",
        ]
    } else if set("syscall_aggregate") {
        &["max_groups", "max_inflight", "timeout_ms"]
    } else if set("aggregate") {
        &["max_groups", "timeout_ms"]
    } else if trigger {
        &["pre_ms", "post_ms", "windows", "max_events", "timeout_ms"]
    } else {
        &["evidence", "max_events", "timeout_ms"]
    }
}

/// `xprobe: defaults: ...` for the options of a live `measure` that the
/// caller left unset, or `None` when it set them all or reads saved files.
pub(crate) fn line(matches: &ArgMatches) -> Option<String> {
    let live = matches.value_source("pid").is_some() && matches.value_source("spec").is_none();
    if !live {
        return None;
    }
    let mut parts = mode_options(matches)
        .iter()
        .filter(|id| matches.value_source(id) == Some(ValueSource::DefaultValue))
        .filter_map(|id| {
            let value = matches.get_raw(id)?.next()?.to_string_lossy().into_owned();
            Some(format!("--{} {value}", id.replace('_', "-")))
        })
        .collect::<Vec<_>>();
    if matches.get_flag("python_sample") && matches.value_source("python_threads_hz").is_none() {
        parts.push(
            "--python-threads-hz auto (up to 100 sweeps/s within 6,400 stack reads/s)".to_owned(),
        );
    }
    (!parts.is_empty()).then(|| format!("xprobe: defaults: {}", parts.join(" ")))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use crate::args::Cli;

    fn line(arguments: &[&str]) -> Option<String> {
        let matches = Cli::command().try_get_matches_from(arguments).unwrap();
        super::line(matches.subcommand_matches("measure").unwrap())
    }

    #[test]
    fn lists_only_the_defaults_a_live_mode_uses() {
        assert_eq!(
            line(&["xprobe", "measure", "--pid", "1", "--cpu-sample", "--duration-ms", "500", "--max-groups", "64"]),
            Some(
                "xprobe: defaults: --frequency-hz 999 --stack-depth 64 --max-threads 1024 --timeout-ms 30000"
                    .to_owned()
            )
        );
        assert_eq!(
            line(&["xprobe", "measure", "--pid", "1", "--python-sample", "--duration-ms", "500"]),
            Some(
                "xprobe: defaults: --python-hz 999 --python-threads-hz auto (up to 100 sweeps/s within 6,400 stack reads/s)"
                    .to_owned()
            )
        );
        assert_eq!(
            line(&[
                "xprobe",
                "measure",
                "--pid",
                "1",
                "--trigger-idle-ms",
                "5",
                "--windows",
                "2"
            ]),
            Some(
                "xprobe: defaults: --pre-ms 50 --post-ms 50 --max-events 100000 --timeout-ms 30000"
                    .to_owned()
            )
        );
    }

    #[test]
    fn stays_quiet_offline_and_when_every_option_is_set() {
        assert_eq!(
            line(&[
                "xprobe", "measure", "--input", "a.jsonl", "--from", "a", "--to", "b", "--match",
                "exact"
            ]),
            None
        );
        assert_eq!(
            line(&[
                "xprobe",
                "measure",
                "--pid",
                "1",
                "--from",
                "a",
                "--to",
                "b",
                "--match",
                "exact",
                "--samples",
                "5",
                "--evidence",
                "full",
                "--max-events",
                "10",
                "--timeout-ms",
                "100",
            ]),
            None
        );
    }
}
