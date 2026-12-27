#!/usr/bin/env python3
"""Captures that end quickly, or poll, while the target keeps the GPU busy."""

import json
import pathlib
import statistics
import subprocess
import sys
import tempfile


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_short_capture.py <cuda-image>")
    workspace = pathlib.Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="xprobe-short-") as directory:
        output = pathlib.Path(directory)
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--gpus", "all",
                "--volume", f"{workspace}:/workspace:ro",
                "--volume", f"{output}:/output",
                sys.argv[1],
                "bash", "/workspace/tests/integration/run-short-capture-live.sh", "/output",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            for path in sorted(output.glob("*.json")) + sorted(output.glob("*.stderr")):
                sys.stderr.write(f"--- {path.name}\n{path.read_text()[:3000]}\n")
            raise SystemExit(completed.returncode)

        def read(name: str) -> dict:
            return json.loads((output / f"{name}.json").read_text())

        polling, brief, after = read("polling"), read("brief"), read("after-brief")
        queued = [read(f"queued-{round_}") for round_ in (1, 2, 3)]
        # Rates the target printed, by CLOCK_MONOTONIC milliseconds.
        rates = [
            (int(line.split()[0]), float(line.split()[1]))
            for line in (output / "short.rates").read_text().splitlines()[1:]
        ]
        start = int((output / "polling.start").read_text())

    # The timeout bounds the measurement, not the Agent's cleanup.
    assert polling["error"]["code"] == "NO_MATCHED_SAMPLES", polling
    assert brief["error"]["code"] == "NO_MATCHED_SAMPLES", brief
    assert after["measurement"]["samples"]["matched"] == 50, after

    before = statistics.median(rate for at, rate in rates if start - 1000 <= at < start)
    during = statistics.median(rate for at, rate in rates if start + 300 <= at < start + 1400)
    # Polling back to back left 3 to 10 % of the speed; the margin is wide
    # because the rate varies between runs.
    assert during > 0.4 * before, (before, during)

    # Records arrive although the GPU is never idle.
    for result in queued:
        assert result["status"] == "completed", result
        assert result["measurement"]["samples"]["matched"] == 20, result
    print(json.dumps({"ok": True, "rate_before": before, "rate_polled": during}))


if __name__ == "__main__":
    main()
