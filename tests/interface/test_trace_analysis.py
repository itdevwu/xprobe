#!/usr/bin/env python3
import hashlib
import json
import pathlib
import subprocess
import tempfile


def event(
    sequence: int,
    event_type: str,
    timestamp_ns: int,
    stream_id: int,
    correlation_id: int,
    *,
    kernel_name: str | None = None,
    grid: tuple[int, int, int] | None = None,
    block: tuple[int, int, int] | None = None,
    memcpy_kind: str | None = None,
    bytes_count: int | None = None,
) -> dict:
    def dim(value: tuple[int, int, int] | None) -> dict | None:
        if value is None:
            return None
        return {"x": value[0], "y": value[1], "z": value[2]}

    return {
        "schema_version": "2.0",
        "event_id": f"event-{sequence}",
        "sequence": sequence,
        "event_type": event_type,
        "pid": 1234,
        "timestamp_ns": timestamp_ns,
        "clock_domain": "cupti",
        "cuda": {
            "device_id": 0,
            "context_id": 1,
            "stream_id": stream_id,
            "correlation_id": correlation_id,
            "kernel_name": kernel_name,
            "grid": dim(grid),
            "block": dim(block),
            "memcpy_kind": memcpy_kind,
            "bytes": bytes_count,
        },
    }


def pair(sequence: int, kind: str, start: int, end: int, **kwargs: object) -> list[dict]:
    return [
        event(sequence, f"gpu_{kind}_start", start, **kwargs),
        event(sequence + 1, f"gpu_{kind}_end", end, **kwargs),
    ]


def main() -> None:
    workspace = pathlib.Path(__file__).resolve().parents[2]
    script = workspace / "skills/xprobe-perf-profiling/scripts/analyze_trace.py"
    events = [
        *pair(
            1,
            "kernel",
            0,
            100,
            stream_id=7,
            correlation_id=1,
            kernel_name="vector_add",
            grid=(1, 1, 1),
            block=(32, 1, 1),
        ),
        *pair(
            3,
            "kernel",
            120,
            220,
            stream_id=7,
            correlation_id=2,
            kernel_name="vector_add",
            grid=(2, 1, 1),
            block=(64, 1, 1),
        ),
        *pair(
            5,
            "kernel",
            50,
            150,
            stream_id=9,
            correlation_id=3,
            kernel_name="reduce",
            grid=(1, 1, 1),
            block=(128, 1, 1),
        ),
        *pair(
            7,
            "memcpy",
            220,
            270,
            stream_id=7,
            correlation_id=4,
            memcpy_kind="HtoD",
            bytes_count=4096,
        ),
    ]
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-analysis-") as directory:
        trace = pathlib.Path(directory) / "events.jsonl"
        trace.write_text("".join(json.dumps(item) + "\n" for item in events))
        completed = subprocess.run(
            [script, trace], check=True, capture_output=True, text=True
        )
        unpaired_trace = pathlib.Path(directory) / "unpaired.jsonl"
        unpaired_trace.write_text(json.dumps(events[0]) + "\n")
        unpaired = json.loads(
            subprocess.run(
                [script, unpaired_trace], check=True, capture_output=True, text=True
            ).stdout
        )
        invalid_trace = pathlib.Path(directory) / "invalid.jsonl"
        invalid = dict(events[0], schema_version="1.0")
        invalid_trace.write_text(json.dumps(invalid) + "\n")
        rejected = subprocess.run(
            [script, invalid_trace], check=False, capture_output=True, text=True
        )
    report = json.loads(completed.stdout)
    assert report["events"]["total"] == 8
    assert report["events"]["paired_activities"] == 4
    device = report["devices"][0]
    assert (device["busy_ns"], device["idle_ns"], device["summed_activity_ns"]) == (270, 0, 350)
    assert (device["compute_ns"], device["transfer_ns"]) == (220, 50)
    assert report["gpu"]["summed_activity_ns"] == 350
    assert report["kernels"]["busy_union_ns"] == 220
    assert report["kernels"]["overlap_factor"] == 1.363636
    vector_add = report["kernels"]["by_name"][0]
    assert vector_add["name"] == "vector_add"
    assert vector_add["duration"]["count"] == 2
    assert vector_add["duration"]["total_ns"] == 200
    assert len(vector_add["launch_variants"]) == 2
    assert vector_add["selector_hint"]["scope"] == "exact_name"
    assert report["memcpy"]["total_bytes"] == 4096
    assert report["memset"]["duration"]["count"] == 0
    stream = next(item for item in report["streams"] if item["stream_id"] == 7)
    assert stream["gaps"]["count"] == 1
    assert stream["gaps"]["p50_ns"] == 20
    # Without a manifest nothing says every activity was captured.
    assert [item["code"] for item in report["warnings"]] == ["GPU_ACTIVITY_COVERAGE_UNKNOWN"]
    assert unpaired["events"]["unmatched_activity_starts"] == 1
    assert "UNPAIRED_ACTIVITY_BOUNDARIES" in {item["code"] for item in unpaired["warnings"]}
    assert rejected.returncode != 0
    assert "expected schema_version 2.0" in rejected.stderr
    check_gaps_outliers_and_slices(script)
    check_rank_comparison(script)
    check_capture_edges(script)
    check_running_marker(script)
    check_theoretical_occupancy(script)
    check_graph_replays(script)
    check_busy_metrics_and_cross_stream_gaps(script)
    check_nvtx_summary(script)
    check_two_trace_diff(script)


def graph_replay(sequence: int, start: int, end: int, correlation_id: int, graph_id: int) -> list[dict]:
    replay = pair(sequence, "graph", start, end, stream_id=7, correlation_id=correlation_id)
    for item in replay:
        item["attributes"] = {"graph_id": graph_id}
    return replay


def check_graph_replays(script: pathlib.Path) -> None:
    """Whole CUDA Graph replays keep the device busy, count apart from
    copies and kernels, and summarize per graph_id."""
    events = [
        *graph_replay(1, 1000, 1100, 1, graph_id=2),
        *graph_replay(3, 1200, 1260, 2, graph_id=5),
        *graph_replay(5, 1300, 1400, 3, graph_id=2),
        *pair(7, "memcpy", 1400, 1450, stream_id=9, correlation_id=4, memcpy_kind="DtoH", bytes_count=4),
    ]
    with tempfile.TemporaryDirectory() as directory:
        trace = pathlib.Path(directory) / "graphs.jsonl"
        trace.write_text("".join(json.dumps(item) + "\n" for item in events))
        completed = subprocess.run([script, trace], check=True, capture_output=True, text=True)
    report = json.loads(completed.stdout)
    assert report["events"]["paired_activities"] == 4, report["events"]
    device = report["devices"][0]
    assert (device["busy_ns"], device["idle_ns"]) == (310, 140), device
    assert (device["graph_ns"], device["transfer_ns"], device["compute_ns"]) == (260, 50, 0), device
    graphs = report["graphs"]
    assert graphs["duration"]["count"] == 3, graphs
    assert [(item["graph_id"], item["count"], item["total_ns"]) for item in graphs["by_graph"]] == [
        (2, 2, 200),
        (5, 1, 60),
    ], graphs
    assert report["kernels"]["duration"]["count"] == 0
    assert report["memcpy"]["total_bytes"] == 4


EPOCH_2023 = 1_700_000_000_000_000_000


def write_with_manifest(path: pathlib.Path, events: list[dict], manifest: dict) -> None:
    data = "".join(json.dumps(item) + "\n" for item in events).encode()
    path.write_bytes(data)
    manifest = {
        **manifest,
        "artifact": {
            "format": "jsonl",
            "events": len(events),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
    }
    path.with_name(path.name + ".manifest.json").write_text(json.dumps(manifest))


def check_theoretical_occupancy(script: pathlib.Path) -> None:
    """Occupancy comes from kernel_resources and the manifest's device
    limits; a kernel without resources is counted as unavailable."""
    limits = {
        "compute_capability_major": 8,
        "compute_capability_minor": 6,
        "multiprocessor_count": 30,
        "warp_size": 32,
        "max_threads_per_multiprocessor": 1536,
        "max_blocks_per_multiprocessor": 16,
        "max_registers_per_multiprocessor": 65536,
        "max_registers_per_block": 65536,
        "max_shared_memory_per_multiprocessor": 102400,
        "max_shared_memory_per_block_optin": 101376,
        "reserved_shared_memory_per_block": 1024,
    }

    def kernel(sequence, start, end, name, resources):
        events = pair(
            sequence, "kernel", start, end, stream_id=7, correlation_id=sequence,
            kernel_name=name, grid=(64, 1, 1), block=(128, 1, 1),
        )
        if resources is not None:
            for item in events:
                item["cuda"]["kernel_resources"] = resources
        return events

    def resources(registers, dynamic, local=0, executed=None):
        value = {
            "registers_per_thread": registers,
            "static_shared_memory_bytes": 0,
            "dynamic_shared_memory_bytes": dynamic,
            "local_memory_per_thread_bytes": local,
        }
        if executed is not None:
            value["shared_memory_executed_bytes"] = executed
        return value

    events = [
        *kernel(1, 0, 300, "register_bound", resources(255, 0, local=64)),
        *kernel(3, 300, 400, "shared_bound", resources(40, 90 * 1024, executed=100 * 1024)),
        *kernel(5, 400, 500, "unknown", None),
        *kernel(7, 500, 510, "no_registers", resources(0, 0)),
    ]
    manifest = {
        "target": {"pid": 1234, "process_start_time": 1},
        "window": {"start_ns": 0, "end_ns": 500},
        "all_gpu_activity": True,
        "dropped_records": 0,
        "unknown_records": 0,
        "record_limit_reached": None,
        "capture_failed": False,
        "cuda_devices": [{"device_id": 0, "uuid": "GPU-1", "limits": limits}],
    }
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-occupancy-") as directory:
        path = pathlib.Path(directory) / "occupancy.jsonl"
        write_with_manifest(path, events, manifest)
        report = json.loads(
            subprocess.run([script, path], check=True, capture_output=True, text=True).stdout
        )
    kernels = report["kernels"]
    by_name = {item["name"]: item["launch_variants"][0] for item in kernels["by_name"]}
    register_bound = by_name["register_bound"]["theoretical_occupancy"]
    assert (register_bound["blocks_per_sm"], register_bound["occupancy"]) == (2, 0.166667)
    assert register_bound["limited_by"] == ["registers"], register_bound
    shared_bound = by_name["shared_bound"]["theoretical_occupancy"]
    assert (shared_bound["blocks_per_sm"], shared_bound["limited_by"]) == (1, ["shared_memory"])
    assert shared_bound["shared_memory_per_sm_source"] == "executed"
    assert by_name["unknown"]["theoretical_occupancy"] is None
    assert by_name["unknown"]["occupancy_unavailable"] == "no kernel_resources on the kernel events"
    summary = kernels["theoretical_occupancy"]
    # A resource the launch does not use limits nothing.
    no_registers = by_name["no_registers"]["theoretical_occupancy"]
    assert no_registers["block_limits"]["registers"] is None, no_registers
    assert no_registers["limited_by"] == ["warps"], no_registers
    summary = kernels["theoretical_occupancy"]
    assert summary["estimated_count"] == 3, summary
    assert summary["time_share_by_limiter"]["registers"] == round(300 / 410, 6), summary
    assert summary["local_memory"]["count"] == 1, summary
    # The manifest's SM count stands in for --sm-count.
    assert kernels["under_sm_grid"]["sm_count"] == 30
    assert kernels["under_sm_grid"]["sm_count_source"] == "manifest"

    # A second device without limits leaves the SM count unknown rather
    # than borrowing device 0's.
    manifest["cuda_devices"].append({"device_id": 1, "uuid": "GPU-2"})
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-occupancy-") as directory:
        path = pathlib.Path(directory) / "occupancy.jsonl"
        write_with_manifest(path, events, manifest)
        report = json.loads(
            subprocess.run([script, path], check=True, capture_output=True, text=True).stdout
        )
    assert report["kernels"]["under_sm_grid"] is None, report["kernels"]["under_sm_grid"]


def check_running_marker(script: pathlib.Path) -> None:
    """A start known only as running at STOP never pairs with an earlier end
    of the same key; it keeps its stream busy to the window's end."""
    host = {"clock_domain": "cupti_normalized_to_host_monotonic"}
    events = [
        {**event(1, "gpu_kernel_end", 10, stream_id=7, correlation_id=5, kernel_name="k"), **host},
        {
            **event(2, "gpu_kernel_start", 10, stream_id=7, correlation_id=5, kernel_name="k"),
            **host,
            "attributes": {"start_unknown": True},
        },
    ]
    manifest = {
        "target": {"pid": 1234, "process_start_time": 1},
        "window": {"start_ns": 0, "end_ns": 100},
        "all_gpu_activity": True,
        "dropped_records": 0,
        "unknown_records": 0,
        "record_limit_reached": None,
        "capture_failed": False,
    }
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-marker-") as directory:
        path = pathlib.Path(directory) / "marker.jsonl"
        write_with_manifest(path, events, manifest)
        report = json.loads(
            subprocess.run([script, path], check=True, capture_output=True, text=True).stdout
        )
    device = report["devices"][0]
    assert (device["busy_ns"], device["idle_ns"]) == (100, 0), device
    assert report["events"]["paired_activities"] == 0, report["events"]


def check_capture_edges(script: pathlib.Path) -> None:
    """Activity cut by the capture edges is busy up to the manifest window,
    pairs keep their identity, and recorded losses are reported."""
    host = {"clock_domain": "cupti_normalized_to_host_monotonic"}
    events = [
        {**item, **host}
        for item in [
            # gemm 20-50 and an NCCL kernel from 20 that runs past the end.
            *pair(1, "kernel", 20, 50, stream_id=7, correlation_id=1, kernel_name="gemm"),
            event(3, "gpu_kernel_start", 20, stream_id=8, correlation_id=2,
                  kernel_name="ncclDevKernel_AllReduce"),
            # A kernel that started before the capture ends at 10.
            event(4, "gpu_kernel_end", 10, stream_id=9, correlation_id=3, kernel_name="early"),
        ]
    ]
    manifest = {
        "target": {"pid": 1234, "process_start_time": 1},
        "window": {"start_ns": 0, "end_ns": 100},
        "all_gpu_activity": True,
        "dropped_records": 2,
        "unknown_records": 0,
        "record_limit_reached": None,
        "capture_failed": False,
    }
    reports = []
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-edges-") as directory:
        for order in (events, list(reversed(events))):
            path = pathlib.Path(directory) / "edges.jsonl"
            write_with_manifest(path, order, manifest)
            reports.append(json.loads(
                subprocess.run([script, path], check=True, capture_output=True, text=True).stdout
            ))
    for report in reports:
        device = report["devices"][0]
        # Busy 0-10 (early) and 20-100 (NCCL to the window's end); idle 10-20.
        assert (device["busy_ns"], device["idle_ns"]) == (90, 10), device
        # Compute: early 0-10 and gemm 20-50.
        assert (device["compute_ns"], device["communication_ns"]) == (40, 80), device
        assert device["span"] == {**device["span"], "start_ns": 0, "end_ns": 100}, device
        assert "CAPTURE_INCOMPLETE" in {item["code"] for item in report["warnings"]}


def check_rank_comparison(script: pathlib.Path) -> None:
    """Two tensor-parallel ranks over 0-100 ns: rank A computes 80 ns before
    its all-reduce, rank B computes 40 ns and waits in NCCL for the rest."""
    def rank(pid: int, compute_end: int, uuid: str, drift: int = 0) -> tuple[list[dict], dict]:
        events = [
            {**item, "pid": pid, "clock_domain": "cupti_normalized_to_host_monotonic"}
            for item in [
                *pair(1, "kernel", 0, compute_end, stream_id=7, correlation_id=1, kernel_name="gemm"),
                *pair(3, "kernel", compute_end, 100, stream_id=8, correlation_id=2,
                      kernel_name="_Z40ncclDevKernel_AllReduce_Sum_bf16_RING_LLP24ncclDevKernelArgsStorage"),
            ]
        ]
        manifest = {
            "target": {"pid": pid, "process_start_time": 1},
            "window": {"start_ns": 0, "end_ns": 100},
            "all_gpu_activity": True,
            "cuda_devices": [{"device_id": 0, "uuid": uuid}],
            # CLOCK_MONOTONIC 0 was 2023-11-14T22:13:20Z.
            "wall_clock": {
                "start": {"monotonic_ns": 0, "realtime_ns": EPOCH_2023, "uncertainty_ns": 5},
                "end": {"monotonic_ns": 100, "realtime_ns": EPOCH_2023 + 100 + drift, "uncertainty_ns": 5},
            },
        }
        return events, manifest

    with tempfile.TemporaryDirectory(prefix="xprobe-trace-ranks-") as directory:
        paths = []
        for pid, compute_end, uuid, drift in [(11, 80, "GPU-a", 0), (12, 40, "GPU-b", 2_000_000)]:
            events, manifest = rank(pid, compute_end, uuid, drift)
            path = pathlib.Path(directory) / f"rank-{pid}.jsonl"
            write_with_manifest(path, events, manifest)
            paths.append(path)
        single = json.loads(
            subprocess.run([script, paths[1]], check=True, capture_output=True, text=True).stdout
        )
        compared = json.loads(
            subprocess.run([script, *paths], check=True, capture_output=True, text=True).stdout
        )
        sliced = subprocess.run(
            [script, *paths, "--slice-gap", "1"], check=False, capture_output=True, text=True
        )
        # An edited artifact no longer matches its manifest.
        with paths[0].open("a") as artifact:
            artifact.write("\n")
        stale = subprocess.run([script, paths[0]], check=False, capture_output=True, text=True)

    device = single["devices"][0]
    assert device["uuid"] == "GPU-b"
    assert (device["compute_ns"], device["communication_ns"], device["communication_only_ns"]) == (40, 60, 60)
    # Host-clock spans carry UTC wall times; rank B's wall clock moved 2 ms.
    assert device["span"]["start_wall"] == "2023-11-14T22:13:20.000000000Z", device["span"]
    assert [item["code"] for item in single["warnings"]] == ["WALL_CLOCK_DRIFT"], single["warnings"]
    assert stale.returncode != 0 and "different artifact" in stale.stderr
    assert single["capture"]["wall_clock_drift_ns"] == 2_000_000

    assert compared["window"] == {"start_ns": 0, "end_ns": 100}
    assert [item["code"] for item in compared["warnings"]] == ["WALL_CLOCK_DRIFT"], compared["warnings"]
    assert all(row["span"]["start_wall"].startswith("2023-11-14T22:13:20") for row in compared["devices"])
    shares = {row["uuid"]: row["shares"] for row in compared["devices"]}
    assert shares["GPU-a"]["compute"] == 0.8 and shares["GPU-b"]["compute"] == 0.4
    spread = compared["spread"]
    assert spread["compute_share"] == 0.4
    assert spread["most_compute"]["uuid"] == "GPU-a"
    assert spread["most_communication_only"]["uuid"] == "GPU-b"
    assert sliced.returncode != 0 and "take one trace" in sliced.stderr


def api_event(sequence: int, timestamp_ns: int, name: str, correlation_id: int) -> dict:
    return {
        "schema_version": "2.0",
        "event_id": f"event-{sequence}",
        "sequence": sequence,
        "event_type": "cuda_api_exit",
        "pid": 1234,
        "tid": 55,
        "timestamp_ns": timestamp_ns,
        "clock_domain": "cupti",
        "cuda": {"stream_id": None, "correlation_id": correlation_id},
        "attributes": {"cuda_api_name": name},
    }


def check_gaps_outliers_and_slices(script: pathlib.Path) -> None:
    # Stream 7: k(0-100) gap 400 k(500-600) gap 50 k(650-700); a 2 KB HtoD copy
    # on stream 9 at 200-300 partly fills the first stream gap on the device.
    events = [
        *pair(1, "kernel", 0, 100, stream_id=7, correlation_id=1, kernel_name="a"),
        *pair(3, "kernel", 500, 600, stream_id=7, correlation_id=2, kernel_name="b"),
        *pair(5, "kernel", 650, 700, stream_id=7, correlation_id=3, kernel_name="c"),
        *pair(7, "memcpy", 200, 300, stream_id=9, correlation_id=4,
              memcpy_kind="HtoD", bytes_count=2000),
        api_event(9, 450, "cudaStreamSynchronize", 5),
        # Another process in the same trace has a smaller gap of its own.
        *[{**item, "pid": 999} for item in pair(11, "kernel", 0, 10, stream_id=7,
                                                 correlation_id=6, kernel_name="z")],
        *[{**item, "pid": 999} for item in pair(13, "kernel", 60, 70, stream_id=7,
                                                 correlation_id=7, kernel_name="z")],
        # ... and a call inside 1234's gap, which that gap's slice leaves out.
        {**api_event(15, 400, "cudaMemcpy", 8), "pid": 999},
    ]
    measurement = {
        "schema_version": "3.0",
        "ok": True,
        "evidence": {
            "mode": "full",
            "exemplars": [],
            "pairs": [
                {"start": events[0], "end": events[1], "latency_ns": 100},
                {"start": events[2], "end": events[3], "latency_ns": 100},
                {"start": events[4], "end": events[5], "latency_ns": 50},
            ],
            "artifact": None,
        },
    }
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-slices-") as directory:
        trace = pathlib.Path(directory) / "events.jsonl"
        trace.write_text("".join(json.dumps(item) + "\n" for item in events))
        result = pathlib.Path(directory) / "measure.json"
        result.write_text(json.dumps(measurement))
        python = pathlib.Path(directory) / "python-samples.jsonl"
        frame = lambda function: {"function": function, "file": "app.py", "first_line": 1}
        python.write_text(
            "".join(
                json.dumps(
                    {
                        "timestamp_ns": timestamp,
                        "pid": pid,
                        "tid": tid,
                        "gil": gil,
                        "truncated": False,
                        "frames": [frame(leaf), frame("main")],
                        "native": native,
                    }
                )
                + "\n"
                for pid, timestamp, tid, gil, leaf, native in [
                    (1234, 260, 1, True, "step", None),
                    (1234, 400, 1, True, "step", None),
                    (1234, 420, 1, True, "load", None),
                    (1234, 450, 2, False, "wait", {"syscall": "futex", "module": "libc.so.6", "symbol": None}),
                    (1234, 600, 1, True, "late", None),
                    # Another process in the trace is not the gap's.
                    (999, 300, 9, True, "elsewhere", None),
                ]
            )
        )

        cpu = pathlib.Path(directory) / "cpu-samples.jsonl"
        native = lambda address, symbol: {
            "address": address, "module_path": "/srv/app", "build_id": None, "file_offset": 16,
            "symbol": symbol, "symbol_offset": 0, "language": "native", "source_path": None, "line": None,
        }
        cpu.write_text(
            "".join(
                json.dumps(record) + "\n"
                for record in [
                    native(4096, "spin"),
                    native(8192, "main"),
                    {"stack": 0, "addresses": [4096, 8192]},
                    {"timestamp_ns": 260, "pid": 1234, "tid": 1, "cpu_ns": 1000, "stack": 0},
                    native(12288, "copy"),
                    {"stack": 1, "addresses": [12288]},
                    {"timestamp_ns": 400, "pid": 1234, "tid": 2, "cpu_ns": 3000, "stack": 1},
                    {"timestamp_ns": 410, "pid": 1234, "tid": 1, "cpu_ns": 1000, "stack": 0},
                    {"timestamp_ns": 600, "pid": 1234, "tid": 1, "cpu_ns": 1000, "stack": 0},
                    {"timestamp_ns": 300, "pid": 999, "tid": 9, "cpu_ns": 1000, "stack": 0},
                ]
            )
        )

        def run(*arguments: str) -> dict:
            return json.loads(
                subprocess.run(
                    [script, trace, *arguments], check=True, capture_output=True, text=True
                ).stdout
            )

        report = run("--top-gaps", "2")
        by_gap = run("--slice-gap", "1", "--window-ms", "0.00005")
        by_outlier = run("--measurement", str(result), "--slice-outlier", "2")
        by_time = run("--around", "440:460", "--max-slice-events", "1")
        with_python = run("--slice-gap", "1", "--window-ms", "0.00005", "--python-samples", str(python))
        # The same trace on the host clock, as a normalized CUPTI capture is.
        trace.write_text(
            "".join(
                json.dumps({**item, "clock_domain": "cupti_normalized_to_host_monotonic"}) + "\n"
                for item in events
            )
        )
        aligned = run(
            "--slice-gap", "1", "--window-ms", "0.00005",
            "--python-samples", str(python), "--cpu-samples", str(cpu),
        )
        unsliced_python = subprocess.run(
            [script, trace, "--python-samples", str(python)], check=False, capture_output=True, text=True
        )
        missing = subprocess.run(
            [script, trace, "--slice-outlier", "1"], check=False, capture_output=True, text=True
        )

    copy = report["memcpy"]["by_kind"][0]
    assert copy["bandwidth_gbps"] == 20.0, copy
    assert copy["avg_bytes"] == 2000.0, copy
    idle = report["gpu"]["top_idle_gaps"]
    assert [(gap["start_ns"], gap["end_ns"]) for gap in idle] == [(300, 500), (100, 200)], idle
    assert {(gap["pid"], gap["clock_domain"]) for gap in idle} == {(1234, "cupti")}
    stream = next(
        item for item in report["streams"] if item["stream_id"] == 7 and item["pid"] == 1234
    )
    assert [gap["gap_ns"] for gap in stream["top_gaps"]] == [400, 50]
    assert stream["top_gaps"][0]["after"] == "a" and stream["top_gaps"][0]["before"] == "b"
    assert report["outliers"] is None and report["slice"] is None

    sliced = by_gap["slice"]
    assert sliced["around"] == {"kind": "gap", "start_ns": 300, "end_ns": 500}
    assert (sliced["start_ns"], sliced["end_ns"]) == (250, 550)
    assert [row["name"] for row in sliced["events"]] == ["HtoD", "cudaStreamSynchronize", "b"]
    assert {row["pid"] for row in sliced["events"]} == {1234}
    assert sliced["events"][1]["tid"] == 55

    outliers = by_outlier["outliers"]
    assert outliers["source"] == ["full_evidence"]
    assert [item["latency_ns"] for item in outliers["slowest"]] == [100, 100, 50]
    assert by_outlier["slice"]["around"]["start_ns"] == 500

    assert by_time["slice"]["total_events"] == 1 and not by_time["slice"]["truncated"]
    assert by_time["slice"]["events"][0]["name"] == "cudaStreamSynchronize"
    assert missing.returncode != 0 and "requires --measurement" in missing.stderr

    # Raw CUPTI timestamps do not line up with Python samples: no stacks are
    # placed in the slice, and the result says why.
    assert with_python["slice"]["python"] is None
    assert "PYTHON_CLOCK_UNALIGNED" in {item["code"] for item in with_python["warnings"]}

    # Python stacks sampled inside the 250-550 window, beside the GPU events.
    stacks = aligned["slice"]["python"]
    assert (stacks["samples"], stacks["gil_samples"]) == (4, 3), stacks
    assert stacks["gil_stacks"][0]["frames"][0] == "step (app.py:1)"
    assert stacks["gil_stacks"][0]["samples"] == 2
    assert stacks["native_waits"] == [
        {"syscall": "futex", "module": "libc.so.6", "symbol": None, "samples": 1}
    ]
    # On-CPU stacks in the same window, heaviest CPU time first.
    on_cpu = aligned["slice"]["cpu"]
    assert (on_cpu["samples"], on_cpu["cpu_ns"]) == (3, 5000), on_cpu
    assert [(stack["frames"][0], stack["cpu_ns"]) for stack in on_cpu["stacks"]] == [
        ("copy (app)", 3000),
        ("spin (app)", 2000),
    ], on_cpu
    assert on_cpu["threads"] == {"1": 2000, "2": 3000}
    codes = {item["code"] for item in aligned["warnings"]}
    assert "PYTHON_CLOCK_UNALIGNED" not in codes
    assert {"PYTHON_SAMPLES_OTHER_PROCESS", "CPU_SAMPLES_OTHER_PROCESS"} <= codes
    assert unsliced_python.returncode != 0 and "requires --slice-gap" in unsliced_python.stderr


def nvtx_event(
    sequence: int,
    event_type: str,
    timestamp_ns: int,
    *,
    name: str,
    range_kind: str,
    range_id: int,
    tid: int,
    start_tid: int | None = None,
    domain: str | None = None,
) -> dict:
    payload = {
        "name": name,
        "name_complete": True,
        "range_kind": range_kind,
        "range_id": range_id,
        "start_tid": tid if start_tid is None else start_tid,
    }
    if domain is not None:
        payload["domain"] = domain
    return {
        "schema_version": "2.0",
        "event_id": f"nvtx-{sequence}",
        "sequence": sequence,
        "event_type": event_type,
        "pid": 1234,
        "tid": tid,
        "timestamp_ns": timestamp_ns,
        "clock_domain": "host_monotonic",
        "cuda": None,
        "nvtx": payload,
    }


def check_busy_metrics_and_cross_stream_gaps(script: pathlib.Path) -> None:
    """Short kernels, under-SM grids, small/pageable copies, and stream gaps
    that overlap a competing kernel on another stream."""
    pageable_copy = pair(
        7,
        "memcpy",
        300_000,
        320_000,
        stream_id=7,
        correlation_id=4,
        memcpy_kind="HtoD",
        bytes_count=64,
    )
    for item in pageable_copy:
        item["attributes"] = {"src_memory": "pageable", "dst_memory": "device"}
    pinned_copy = pair(
        9,
        "memcpy",
        330_000,
        350_000,
        stream_id=7,
        correlation_id=5,
        memcpy_kind="HtoD",
        bytes_count=65_536,
    )
    for item in pinned_copy:
        item["attributes"] = {"src_memory": "pinned", "dst_memory": "device"}
    events = [
        # Stream 7 runs a short small-grid kernel, stalls 200 us while stream 9
        # runs a large-grid kernel, then resumes with a full-SM kernel.
        *pair(
            1,
            "kernel",
            0,
            4_000,
            stream_id=7,
            correlation_id=1,
            kernel_name="tiny_prep",
            grid=(4, 1, 1),
            block=(128, 1, 1),
        ),
        *pair(
            3,
            "kernel",
            204_000,
            254_000,
            stream_id=7,
            correlation_id=2,
            kernel_name="main_gemm",
            grid=(256, 1, 1),
            block=(128, 1, 1),
        ),
        *pair(
            5,
            "kernel",
            2_000,
            200_000,
            stream_id=9,
            correlation_id=3,
            kernel_name="aux_work",
            grid=(1024, 1, 1),
            block=(128, 1, 1),
        ),
        *pageable_copy,
        *pinned_copy,
    ]
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-busy-") as directory:
        trace = pathlib.Path(directory) / "busy.jsonl"
        trace.write_text("".join(json.dumps(item) + "\n" for item in events))
        without_sm = json.loads(
            subprocess.run([script, trace], check=True, capture_output=True, text=True).stdout
        )
        with_sm = json.loads(
            subprocess.run(
                [script, trace, "--sm-count", "80", "--tiny-kernel-us", "10", "--small-memcpy-bytes", "1024"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
    assert without_sm["kernels"]["under_sm_grid"] is None
    short = with_sm["kernels"]["short_kernels"]
    assert (short["count"], short["total_ns"], short["threshold_ns"]) == (1, 4_000, 10_000), short
    under_sm = with_sm["kernels"]["under_sm_grid"]
    assert (under_sm["sm_count"], under_sm["count"], under_sm["total_ns"], under_sm["with_grid_count"]) == (
        80,
        1,
        4_000,
        3,
    ), under_sm
    tiny = next(item for item in with_sm["kernels"]["by_name"] if item["name"] == "tiny_prep")
    assert tiny["launch_variants"][0]["grid_blocks"] == 4
    assert tiny["launch_variants"][0]["threads_per_block"] == 128

    small_copies = with_sm["memcpy"]["small_copies"]
    assert (small_copies["count"], small_copies["total_bytes"], small_copies["total_ns"]) == (
        1,
        64,
        20_000,
    ), small_copies
    by_memory = {(item["kind"], item["src_memory"], item["dst_memory"]): item for item in with_sm["memcpy"]["by_memory"]}
    assert by_memory[("HtoD", "pageable", "device")]["total_bytes"] == 64
    assert by_memory[("HtoD", "pinned", "device")]["total_bytes"] == 65_536

    stream7 = next(item for item in with_sm["streams"] if item["stream_id"] == 7)
    biggest_gap = stream7["top_gaps"][0]
    assert biggest_gap["gap_ns"] == 200_000
    assert biggest_gap["other_streams_busy_ns"] == 196_000, biggest_gap
    assert biggest_gap["concurrent_other_streams"][0] == {
        "stream_id": 9,
        "kind": "kernel",
        "name": "aux_work",
        "grid_blocks": 1024,
        "overlap_ns": 196_000,
    }, biggest_gap


def check_nvtx_summary(script: pathlib.Path) -> None:
    """NVTX thread and process ranges pair in order and group by (domain, name, kind)."""
    events = [
        nvtx_event(1, "nvtx_range_start", 100, name="step", range_kind="thread", range_id=1, tid=10),
        nvtx_event(2, "nvtx_range_end", 180, name="step", range_kind="thread", range_id=1, tid=10),
        # Reused thread range_id for a second step, plus a trailing open range.
        nvtx_event(3, "nvtx_range_start", 200, name="step", range_kind="thread", range_id=1, tid=10),
        nvtx_event(4, "nvtx_range_end", 250, name="step", range_kind="thread", range_id=1, tid=10),
        nvtx_event(5, "nvtx_range_start", 300, name="step", range_kind="thread", range_id=1, tid=10),
        # Process range in a named domain ending on a different thread.
        nvtx_event(6, "nvtx_range_start", 110, name="req", range_kind="process", range_id=7, tid=20, domain="serving"),
        nvtx_event(7, "nvtx_range_end", 310, name="req", range_kind="process", range_id=7, tid=30, start_tid=20, domain="serving"),
    ]
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-nvtx-") as directory:
        trace = pathlib.Path(directory) / "nvtx.jsonl"
        trace.write_text("".join(json.dumps(item) + "\n" for item in events))
        report = json.loads(
            subprocess.run([script, trace], check=True, capture_output=True, text=True).stdout
        )
    nvtx = report["nvtx"]
    assert (nvtx["paired_ranges"], nvtx["unmatched_starts"], nvtx["unmatched_ends"]) == (3, 1, 0), nvtx
    assert nvtx["duration"]["total_ns"] == 330
    assert [(item["domain"], item["name"], item["range_kind"], item["duration"]["total_ns"]) for item in nvtx["by_name"]] == [
        ("serving", "req", "process", 200),
        (None, "step", "thread", 130),
    ], nvtx["by_name"]


def check_two_trace_diff(script: pathlib.Path) -> None:
    """--diff compares two separate captures across added, removed, and changed kernels,
    copies, and NVTX ranges without requiring overlapping clocks."""
    base_events = [
        *pair(1, "kernel", 0, 1000, stream_id=7, correlation_id=1, kernel_name="gemm", grid=(64, 1, 1), block=(128, 1, 1)),
        *pair(3, "kernel", 1000, 1500, stream_id=7, correlation_id=2, kernel_name="old_only", grid=(8, 1, 1), block=(64, 1, 1)),
        nvtx_event(5, "nvtx_range_start", 0, name="step", range_kind="thread", range_id=1, tid=10),
        nvtx_event(6, "nvtx_range_end", 1500, name="step", range_kind="thread", range_id=1, tid=10),
    ]
    cand_copy = pair(5, "memcpy", 10_002_600, 10_003_000, stream_id=7, correlation_id=3, memcpy_kind="DtoD", bytes_count=512)
    for item in cand_copy:
        item["attributes"] = {"src_memory": "device", "dst_memory": "device"}
    cand_events = [
        *pair(1, "kernel", 10_000_000, 10_002_000, stream_id=7, correlation_id=1, kernel_name="gemm", grid=(128, 1, 1), block=(128, 1, 1)),
        *pair(3, "kernel", 10_002_000, 10_002_600, stream_id=7, correlation_id=2, kernel_name="new_kernel", grid=(32, 1, 1), block=(128, 1, 1)),
        *cand_copy,
        nvtx_event(7, "nvtx_range_start", 10_000_000, name="step", range_kind="thread", range_id=1, tid=10),
        nvtx_event(8, "nvtx_range_end", 10_003_000, name="step", range_kind="thread", range_id=1, tid=10),
        nvtx_event(9, "nvtx_range_start", 10_002_000, name="extra_phase", range_kind="thread", range_id=2, tid=10, domain="serving"),
        nvtx_event(10, "nvtx_range_end", 10_002_600, name="extra_phase", range_kind="thread", range_id=2, tid=10, domain="serving"),
    ]
    with tempfile.TemporaryDirectory(prefix="xprobe-trace-diff-") as directory:
        base_path = pathlib.Path(directory) / "base.jsonl"
        cand_path = pathlib.Path(directory) / "cand.jsonl"
        base_path.write_text("".join(json.dumps(item) + "\n" for item in base_events))
        cand_path.write_text("".join(json.dumps(item) + "\n" for item in cand_events))
        diff = json.loads(
            subprocess.run(
                [script, "--diff", base_path, cand_path, "--sm-count", "80"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        bad_arity = subprocess.run([script, "--diff", base_path], check=False, capture_output=True, text=True)
        bad_combo = subprocess.run(
            [script, "--diff", base_path, cand_path, "--slice-gap", "1"],
            check=False,
            capture_output=True,
            text=True,
        )
    assert [item["name"] for item in diff["kernels"]["added"]] == ["new_kernel"], diff["kernels"]
    assert [item["name"] for item in diff["kernels"]["removed"]] == ["old_only"], diff["kernels"]
    assert diff["kernels"]["changed"][0]["name"] == "gemm"
    assert diff["kernels"]["changed"][0]["delta_ns"] == 1000
    assert diff["kernels"]["changed"][0]["ratio"] == 2.0
    assert diff["summary"]["small_memcpy_count"]["delta"] == 1
    assert diff["summary"]["under_sm_grid_time_share"]["base"] == 1.0
    assert diff["memcpy"]["by_memory"][0]["delta_bytes"] == 512
    assert [item["name"] for item in diff["nvtx"]["added"]] == ["extra_phase"]
    assert diff["nvtx"]["changed"][0]["delta_ns"] == 1500
    assert bad_arity.returncode != 0 and "exactly two traces" in bad_arity.stderr
    assert bad_combo.returncode != 0 and "cannot be combined" in bad_combo.stderr


if __name__ == "__main__":
    main()
