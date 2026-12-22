#!/usr/bin/env python3
"""CUDA Graph launches measured as a whole (cuda:graph_start/end).

The target starts with XPROBE_CUPTI_GRAPH_TRACE=1 and instantiates a fresh
executable graph every 2000 replays, so graphs appear while graph tracing is
off. Graph captures with snapshots must pair every graph exactly, a launch
must pair with its graph, a kernel capture must still see each graph node,
repeated captures must not crash or hang the target (CUDA 12 crashes a
graph launch if tracing is enabled while an untraced graph exists), and a
target without graph tracing must be refused.
"""

import json
import pathlib
import subprocess
import sys
import tempfile


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: test_cupti_graph_trace.py <container-image> <rounds>")
    rounds = int(sys.argv[2])
    workspace = pathlib.Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix="xprobe-graph-trace-") as directory:
        output = pathlib.Path(directory)
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--gpus", "all",
                "--volume", f"{workspace}:/workspace:ro",
                "--volume", f"{output}:/output",
                "--workdir", "/workspace",
                sys.argv[1],
                "/workspace/tests/integration/run-cupti-graph-trace-live.sh",
                "/output", sys.argv[2],
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(completed.returncode)

        def read(name: str) -> str:
            path = output / name
            return path.read_text() if path.exists() else ""

        failure = read("graph-trace-failure")
        assert not failure, failure + read("graph-trace-traced.stderr")[-2000:]
        cuda_major = int(read("graph-trace-cuda-major"))
        clock_rounds = int(read("graph-trace-clock-rounds") or 0)

        def clock_reported(result: dict) -> bool:
            """CUPTI's clock error reported explicitly (CUDA 12 only): activity
            left out before ARM, or cross-clock pairs inverted."""
            if result["ok"]:
                return any(
                    warning["code"] in {"CUPTI_RECORDS_BEFORE_ARM", "CLOCK_INVERTED_PAIRS", "CUPTI_CLOCK_UNALIGNED"}
                    for warning in result["warnings"]
                )
            details = result["error"]["details"]
            return result["error"]["code"] == "CLOCK_ALIGNMENT_FAILED" and (
                "records_before_arm" in details
                or "inverted_pairs" in details
                # The wall clock was set during the capture.
                or details.get("end_clock") == "cupti"
            )

        # The only Agent messages expected are CUDA 12 refusing a snapshot,
        # and, when CUPTI's clock is off, unaligned activity timestamps.
        allowed = ["snapshots are not supported"]
        if cuda_major < 13:
            allowed.append("activity timestamps are not aligned")
        unexpected = [
            line
            for line in read("graph-trace-traced.stderr").splitlines()
            if "xprobe CUPTI" in line and not any(text in line for text in allowed)
        ]
        assert not unexpected, unexpected[-20:]
        # CUDA 13 counts --samples 2000; CUDA 12 measures a 300 ms window.
        expected_pairs = 2000 if cuda_major >= 13 else None

        reported_captures = []

        def check_pairs(result: dict, name: str) -> None:
            if cuda_major < 13 and clock_reported(result):
                reported_captures.append(name)
                if not result["ok"]:
                    return
                # Records were left out, so only the count may fall short.
                assert result["correlation"]["confidence"] == "exact", result["correlation"]
                assert result["measurement"]["samples"]["matched"] > 0, result["measurement"]
                return
            assert result["ok"] is True, result
            assert result["correlation"]["confidence"] == "exact", result["correlation"]
            matched = result["measurement"]["samples"]["matched"]
            if expected_pairs is None:
                assert matched > 100, result["measurement"]
            else:
                assert matched == expected_pairs, result["measurement"]

        if cuda_major < 13:
            refused = json.loads(read("graph-trace-samples-refused.json"))
            assert refused["ok"] is False, refused
            assert refused["error"]["code"] == "CUPTI_NOT_AVAILABLE", refused["error"]
            assert "CUDA 12" in refused["error"]["message"], refused["error"]

        duration = json.loads(read("graph-trace-duration.json"))
        check_pairs(duration, "duration")
        graph_ids = {
            pair["start"]["attributes"]["graph_id"]
            for pair in (duration.get("evidence") or {}).get("pairs", [])
        }

        # Every launch pairs with its graph, or is reported as inverted when
        # the GPU clock drifted behind the host clock; only the launches in
        # flight at ARM or STOP stay unmatched.
        launch = json.loads(read("graph-trace-launch.json"))
        samples = {"matched": 0}
        inverted = 0
        if cuda_major < 13 and clock_reported(launch):
            reported_captures.append("launch")
            if launch["ok"]:
                assert launch["correlation"]["confidence"] == "exact", launch["correlation"]
                assert launch["measurement"]["samples"]["matched"] > 0, launch["measurement"]
        else:
            assert launch["ok"] is True, launch
            assert launch["correlation"]["confidence"] == "exact", launch["correlation"]
            samples = launch["measurement"]["samples"]
            inverted = next(
                (
                    warning["details"]["inverted_pairs"]
                    for warning in launch["warnings"]
                    if warning["code"] == "CLOCK_INVERTED_PAIRS"
                ),
                0,
            )
            assert samples["matched"] > 100, samples
            # Launches in flight at STOP stay unmatched. CUPTI before 13.0
            # converts GPU timestamps with an error of up to ~100 ms on some
            # hosts, which moves more graph starts past STOP; they are
            # counted, not hidden.
            in_flight = 5 if cuda_major >= 13 else max(5, samples["matched"] // 10)
            assert 0 <= samples["unmatched_end"] - inverted <= in_flight, (samples, inverted)
            assert samples["unmatched_start"] - inverted <= in_flight, (samples, inverted)

        kernels = json.loads(read("graph-trace-kernels.json"))
        assert kernels["ok"] is True, kernels
        assert kernels["collection"]["observed_activities"] > 0, kernels["collection"]
        # After graph captures turned graph tracing off, a kernel capture
        # records every node: each launch inside the window (not one cut by
        # its edges) has all 24 node kernels under its correlation ID.
        node_kernels = json.loads(read("graph-trace-node-kernels.json"))
        timed = [
            warning["details"]
            for warning in node_kernels["warnings"]
            if warning["code"] == "CUDA_GRAPH_NODES_TIMED"
        ]
        assert [details["max_kernels_per_launch"] for details in timed] == [24], timed
        assert node_kernels["ok"] is True, node_kernels
        launches: dict[int, list[int]] = {}
        for line in read("graph-trace-node-kernels.jsonl").splitlines():
            event = json.loads(line)
            cuda = event.get("cuda") or {}
            if event["event_type"] == "gpu_kernel_start" and "xprobe_graph_node_kernel" in (
                cuda.get("kernel_name") or ""
            ):
                launches.setdefault(cuda["correlation_id"], []).append(event["timestamp_ns"])
        ordered = sorted(launches, key=lambda launch: min(launches[launch]))
        inner = ordered[1:-1]
        assert len(inner) >= 3, f"{len(ordered)} graph launches in the kernel capture"
        partial = {launch: len(launches[launch]) for launch in inner if len(launches[launch]) != 24}
        assert not partial, f"launches missing graph nodes: {partial}"

        done = int(read("graph-trace-completed"))
        assert done == rounds, (done, rounds)
        last = json.loads(read("graph-trace-round.json"))
        assert last["ok"] is True or clock_reported(last), last
        # A clock step costs a few rounds, not most of them.
        assert clock_rounds <= rounds // 4, (clock_rounds, rounds)
        replays = int(read("graph-trace-replays") or 0)
        # Fresh graphs were instantiated between captures.
        assert replays > 4000, replays

        untraced_exit = int(read("graph-trace-untraced-exit"))
        untraced = json.loads(read("graph-trace-untraced.json"))
        assert untraced_exit != 0 and untraced["ok"] is False, untraced
        assert untraced["error"]["code"] == "CUPTI_NOT_AVAILABLE", untraced["error"]
    print(
        json.dumps(
            {
                "ok": True,
                "cuda_major": cuda_major,
                "rounds": done,
                "clock_rounds": clock_rounds,
                "clock_reported_captures": reported_captures,
                "duration_pairs": (duration.get("measurement") or {})
                .get("samples", {})
                .get("matched"),
                "launch_pairs": samples["matched"],
                "launch_inverted": inverted,
                "replays": replays,
                "graph_ids_in_duration_capture": len(graph_ids),
                "kernel_activities": kernels["collection"]["observed_activities"],
                "complete_graph_launches": len(inner),
            }
        )
    )


if __name__ == "__main__":
    main()
