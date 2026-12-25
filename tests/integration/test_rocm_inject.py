#!/usr/bin/env python3
"""Inject the ROCm Agent into a running HIP process, without a GPU."""

import json
import pathlib
import subprocess
import sys
import tempfile


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_rocm_inject.py <rocm-image>")
    workspace = pathlib.Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="xprobe-rocm-") as directory:
        output = pathlib.Path(directory)
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--cap-add", "SYS_PTRACE",
                "--security-opt", "seccomp=unconfined",
                "--volume", f"{workspace}:/workspace:ro",
                "--volume", f"{output}:/output",
                sys.argv[1],
                "/workspace/tests/integration/run-rocm-inject-live.sh", "/output",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            for path in sorted(path for path in output.glob("*") if path.is_file()):
                sys.stderr.write(f"--- {path.name}\n{path.read_text(errors='replace')[:4000]}\n")
            raise SystemExit(completed.returncode)

        def read(name: str) -> dict:
            return json.loads((output / name).read_text())

        validation = read("validate.json")
        assert validation["valid"] is True, validation
        assert validation["requirements"]["agent_activation"] == "injection_required"
        first, second, startup = read("late-1.json"), read("late-2.json"), read("startup.json")
        kernels = read("kernels.json")
        after_streams, streams = read("after-streams.json"), read("streams.json")
        misspelled, trigger = read("misspelled.json"), read("trigger.json")
        shared, both = read("shared.json"), read("both.json")
        shared_warnings = codes(read("shared-validate.json"))
        attached, attached_kernels = read("attach.json"), read("attach-kernels.json")
        attach_warnings = codes(read("attach-validate.json"))
        attach_library = (output / "attach-library.txt").read_text().strip()
        name = (output / "sdk.txt").read_text().strip()
        sdk = tuple(int(part) for part in name.rsplit(".so.", 1)[1].split("."))
        events = [
            json.loads(line) for line in (output / "late.jsonl").read_text().splitlines()
        ]

    completed_results = [first, second, startup, both, attached, after_streams]
    if sdk >= (1, 4, 1):
        completed_results.append(shared)
        assert "ROCM_SDK_IN_USE" not in shared_warnings, shared_warnings
    else:
        assert shared["ok"] is False, shared
        assert shared["error"]["code"] == "ROCM_NOT_AVAILABLE", shared
        assert "already initialized" in shared["error"]["message"], shared
        assert "ROCM_SDK_IN_USE" in shared_warnings, shared_warnings
    for result in completed_results:
        assert result["status"] == "completed", result
        samples = result["measurement"]["samples"]
        assert samples["matched"] == 50 and samples["dropped"] == 0, samples
        assert result["correlation"]["confidence"] == "exact", result["correlation"]
        assert result["measurement"]["latency_ns"]["min"] > 0
    assert "ROCM_AGENT_INJECTED" in codes(first), codes(first)
    # The second capture reuses the Agent, and at startup nothing is injected.
    assert "ROCM_AGENT_INJECTED" not in codes(second) | codes(startup) | codes(both)
    assert all(event["source"] == "rocprofiler_callback" for event in events)
    assert {event["attributes"]["cuda_api_name"] for event in events} == {"hipGetDeviceCount"}
    assert streams["error"]["code"] == "NO_MATCHED_SAMPLES", streams
    assert misspelled["error"]["code"] == "INVALID_EVENT_SELECTOR", misspelled
    assert trigger["error"]["code"] == "TRIGGER_NOT_OBSERVED", trigger
    queues_missed = "ROCM_EXISTING_QUEUES_MISSED"
    assert attached_kernels["ok"] is True, attached_kernels
    if attach_library:
        assert queues_missed not in attach_warnings | codes(attached_kernels), attached_kernels
    elif sdk < (1, 5, 2):
        assert queues_missed in attach_warnings, attach_warnings
    # Without a GPU, HSA never comes up and has no queues to miss.
    assert queues_missed not in codes(kernels), kernels
    assert "ROCM_SUPPORT_EXPERIMENTAL" in codes(first) & codes(kernels), kernels
    # No GPU, so no kernels, but the SDK took the kernel context.
    assert kernels["ok"] is True and kernels["inventory"]["groups"] == [], kernels
    print(json.dumps({"ok": True, "sdk": sdk, "attach_library": attach_library, "p50_ns": first["measurement"]["latency_ns"]["p50"]}))


def codes(result: dict) -> set[str]:
    return {warning["code"] for warning in result["warnings"]}


if __name__ == "__main__":
    main()
