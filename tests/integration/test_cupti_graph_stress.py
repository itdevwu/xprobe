#!/usr/bin/env python3
"""Repeated captures against a tight CUDA Graph replay loop neither hang nor
crash the target, and every STOP turns kernel activity off. CUPTI before
13.0.1 deadlocked here when the Agent turned it off while a graph launch was
inside the driver. The target forks a child that exits before the first
capture; the Agent's control socket must survive it."""

import json
import pathlib
import subprocess
import sys
import tempfile


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: test_cupti_graph_stress.py <container-image> <rounds> <nodes>")
    rounds = int(sys.argv[2])
    workspace = pathlib.Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="xprobe-graph-stress-") as directory:
        output = pathlib.Path(directory)
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--gpus", "all",
                "--volume", f"{workspace}:/workspace:ro",
                "--volume", f"{output}:/output",
                "--workdir", "/workspace",
                sys.argv[1],
                "/workspace/tests/integration/run-cupti-graph-stress-live.sh",
                "/output", sys.argv[2], sys.argv[3],
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(completed.returncode)
        failure = output / "graph-stress-failure"
        if failure.exists():
            failed_round = output / "graph-stress-failed-round.json"
            raise AssertionError(
                failure.read_text()
                + (failed_round.read_text() if failed_round.exists() else "")
                + (output / "graph-stress-target.stderr").read_text()[-2000:]
            )
        done = int((output / "graph-stress-completed").read_text())
        assert done == rounds, (done, rounds)
        last = json.loads((output / "graph-stress-round.json").read_text())
        assert last["ok"] is True, last
        observed = last["collection"]["observed_activities"]
        assert observed > 0, last["collection"]
        # Every STOP turned kernel activity off between graph launches.
        target_stderr = (output / "graph-stress-target.stderr").read_text()
        assert "kernel activity stays on" not in target_stderr, target_stderr
        assert "snapshot accept failed" not in target_stderr, target_stderr[:2000]
        assert all(
            warning["code"] != "CUPTI_KERNEL_ACTIVITY_LEFT_ON" for warning in last["warnings"]
        ), last["warnings"]
        stalls_file = output / "graph-stress-stalls"
        stalls = stalls_file.read_text().splitlines() if stalls_file.exists() else []
    print(
        json.dumps(
            {
                "ok": True,
                "rounds": done,
                "last_observed_activities": observed,
                "heartbeat_stalls": stalls,
            }
        )
    )


if __name__ == "__main__":
    main()
