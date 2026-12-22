//! The validate, doctor, and discover commands.

use std::{fs, process::ExitCode};

use xprobe_core::{cpu_sampling, discover, doctor, inspect, syscall_aggregate, validate};
use xprobe_protocol::{CpuSamplingValidationResult, ErrorCode, SyscallAggregateValidationResult};

use crate::{
    args::{CommonOutputArgs, DiscoverArgs, DoctorArgs, ValidateArgs},
    failure::{emit_command_failure, emit_error},
    graph, live,
    render::{print_check, print_discovery_result, print_human_report, print_validation_result},
};

pub(super) fn run_validate(args: ValidateArgs) -> ExitCode {
    let ValidateArgs {
        pid,
        spec,
        from,
        to,
        match_policy,
        cpu_sample,
        syscall_aggregate,
        output:
            CommonOutputArgs {
                json,
                no_color: _,
                non_interactive: _,
            },
    } = args;
    if let Some(path) = spec {
        let value = match fs::read(&path)
            .map_err(|error| format!("failed to read {}: {error}", path.display()))
            .and_then(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|error| format!("invalid graph spec {}: {error}", path.display()))
            }) {
            Ok(value) => value,
            Err(message) => {
                return emit_error(ErrorCode::InvalidEventSelector, message, true, json);
            }
        };
        return match graph::parse_spec(value, &path) {
            Ok(spec) => graph::run_validate_graph(&spec, json),
            Err(error) => emit_command_failure(error, json),
        };
    }
    let pid = pid.expect("clap requires --pid without --spec");
    let report = match inspect::run(pid) {
        Ok(report) => report,
        Err(error) => {
            return emit_error(error.code(), error.to_string(), error.recoverable(), json);
        }
    };

    if cpu_sample {
        return match cpu_sampling::validate(&report) {
            Ok(result) => emit_cpu_sampling_validation(&result, json),
            Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
        };
    }
    if syscall_aggregate {
        return match syscall_aggregate::validate(&report) {
            Ok(result) => emit_syscall_aggregate_validation(&result, json),
            Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
        };
    }
    let (Some(from), Some(to), Some(match_policy)) = (from, to, match_policy) else {
        return emit_error(
            ErrorCode::InvalidEventSelector,
            "validate requires an event pair, --cpu-sample, or --syscall-aggregate".to_owned(),
            true,
            json,
        );
    };

    match validate::run(
        &report,
        &from,
        &to,
        &match_policy,
        live::configured_agent(None).as_deref(),
    ) {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result)
                        .expect("validation result must serialize")
                );
            } else {
                print_validation_result(&result);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
    }
}

fn emit_cpu_sampling_validation(result: &CpuSamplingValidationResult, json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(result)
                .expect("CPU sampling validation result must serialize")
        );
    } else {
        println!(
            "CPU sampling validation: {}",
            if result.valid { "valid" } else { "invalid" }
        );
        println!("Target: PID {}", result.target.pid);
        println!("Threads: {}", result.target_threads);
        println!("Python symbols: {:?}", result.python_status);
        print_check("perf event", &result.perf_event);
        for issue in &result.issues {
            println!("Issue: {}: {}", issue.code, issue.message);
        }
        for warning in &result.warnings {
            println!("Warning: {}: {}", warning.code, warning.message);
        }
    }
    ExitCode::SUCCESS
}

fn emit_syscall_aggregate_validation(
    result: &SyscallAggregateValidationResult,
    json: bool,
) -> ExitCode {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(result)
                .expect("syscall aggregate validation result must serialize")
        );
    } else {
        println!(
            "Syscall aggregate validation: {}",
            if result.valid { "valid" } else { "invalid" }
        );
        println!("Target: PID {}", result.target.pid);
        print_check("eBPF", &result.ebpf);
        for issue in &result.issues {
            println!("Issue: {}: {}", issue.code, issue.message);
        }
    }
    ExitCode::SUCCESS
}

pub(super) fn run_doctor(args: DoctorArgs) -> ExitCode {
    let DoctorArgs {
        json,
        no_color: _,
        non_interactive: _,
    } = args;

    match doctor::run_with_bpf_check(|| {
        xprobe_collector::uprobe::check_load().map_err(|error| error.to_string())
    }) {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .expect("capability report must serialize")
                );
            } else {
                print_human_report(&report);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_error(ErrorCode::Internal, error.to_string(), false, json),
    }
}

pub(super) fn run_discover(args: DiscoverArgs) -> ExitCode {
    let DiscoverArgs {
        pid,
        limit,
        json,
        no_color: _,
        non_interactive: _,
    } = args;
    let report = match inspect::run(pid) {
        Ok(report) => report,
        Err(error) => {
            return emit_error(error.code(), error.to_string(), error.recoverable(), json);
        }
    };
    match discover::run(&report, limit) {
        Ok(result) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).expect("discovery result must serialize")
                );
            } else {
                print_discovery_result(&result);
            }
            ExitCode::SUCCESS
        }
        Err(error) => emit_error(error.code(), error.to_string(), error.recoverable(), json),
    }
}
