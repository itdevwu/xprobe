#!/usr/bin/env python3
"""Capture the PyTorch fixtures behind skills/xprobe-perf-profiling/references/pytorch.md.

Runs a small model in eager mode, under torch.compile, as a CUDA Graph replay,
and under emit_nvtx, and captures each with xprobe: launch APIs, kernels, and
NVTX ranges as Event JSONL, plus --python-sample stacks. The outputs are cut to
a short window and written to tests/agent-contract/fixtures/pytorch/, where the
Skill's fixture tests read them.

    just capture-pytorch-fixtures      # needs a GPU and the pinned PyTorch image
"""

import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_pytorch_cuda import (  # noqa: E402
    build_agent,
    require_compile_support,
    run_xprobe,
    set_mode,
    workload_environment,
)

MODES = ("eager", "compiled", "graph", "nvtx")
# Kept per fixture: the first WINDOW_NS of each capture.
WINDOW_NS = 10_000_000
FIXTURES = pathlib.Path("tests/agent-contract/fixtures/pytorch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image")
    parser.add_argument("--pytorch-env")
    parser.add_argument("--inner", action="store_true")
    parser.add_argument("--xprobe", default="/workspace/target/debug/xprobe")
    args = parser.parse_args()
    if args.inner:
        run_inner(pathlib.Path(args.xprobe), pathlib.Path("/output"))
    else:
        run_container(args)


def run_container(args: argparse.Namespace) -> None:
    if not args.image:
        raise SystemExit("--image is required")
    workspace = pathlib.Path(__file__).resolve().parents[2]
    python = "python3"
    environment_arguments = []
    if args.pytorch_env:
        python = "/opt/xprobe-pytorch/bin/python"
        environment_arguments = [
            "--volume", f"{pathlib.Path(args.pytorch_env).resolve()}:/opt/xprobe-pytorch:ro",
        ]
    with tempfile.TemporaryDirectory(prefix="xprobe-pytorch-fixtures-") as output:
        completed = subprocess.run(
            [
                "docker", "run", "--rm", "--gpus", "all",
                "--cap-add", "SYS_PTRACE", "--security-opt", "seccomp=unconfined",
                "--volume", f"{workspace}:/workspace:ro",
                *environment_arguments,
                "--volume", f"{output}:/output",
                "--workdir", "/workspace",
                args.image,
                python,
                "/workspace/tests/integration/capture_pytorch_fixtures.py",
                "--inner",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(completed.returncode)
        target = workspace / FIXTURES
        shutil.rmtree(target, ignore_errors=True)
        target.mkdir(parents=True)
        for mode in MODES:
            write_fixture(pathlib.Path(output), target, mode)
        shutil.copy(pathlib.Path(output) / "versions.json", target / "versions.json")
    print(f"wrote {target}")


def write_fixture(output: pathlib.Path, target: pathlib.Path, mode: str) -> None:
    """Keep the first WINDOW_NS of events, every GIL sample (the target holds
    the GIL a small part of the time), and sweep samples over the event
    capture."""
    events = [json.loads(line) for line in (output / f"{mode}.events.jsonl").open()]
    start = min(event["timestamp_ns"] for event in events)
    end = max(event["timestamp_ns"] for event in events)
    kept = [event for event in events if event["timestamp_ns"] < start + WINDOW_NS]
    with (target / f"{mode}.events.jsonl").open("w") as stream:
        for event in kept:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
    with (target / f"{mode}.python.jsonl").open("w") as stream:
        for line in (output / f"{mode}.python.jsonl").open():
            sample = json.loads(line)
            if sample["gil"] or start <= sample["timestamp_ns"] <= end:
                stream.write(json.dumps(sample, sort_keys=True) + "\n")


def run_inner(xprobe: pathlib.Path, output: pathlib.Path) -> None:
    workspace = pathlib.Path("/workspace")
    with tempfile.TemporaryDirectory(prefix="xprobe-pytorch-fixtures-") as temp_dir:
        temp = pathlib.Path(temp_dir)
        agent = temp / "libxprobe-cupti.so"
        mode = temp / "mode"
        require_compile_support()
        build_agent(workspace, agent)
        set_mode(mode, "eager")
        workload = subprocess.Popen(
            [sys.executable, "-u", "-c", WORKLOAD, str(mode)],
            env=workload_environment(agent),
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert workload.stdout is not None
            ready = workload.stdout.readline()
            if not ready:
                raise AssertionError("PyTorch workload exited before readiness")
            (output / "versions.json").write_text(ready)
            for name in MODES:
                set_mode(mode, name)
                time.sleep(0.5)
                capture(xprobe, agent, workload.pid, name, temp, output)
        finally:
            workload.terminate()
            workload.wait(timeout=10)
    # xprobe writes artifacts 0600 as root; the host copies them next.
    for path in output.iterdir():
        path.chmod(0o644)


def capture(
    xprobe: pathlib.Path,
    agent: pathlib.Path,
    pid: int,
    mode: str,
    temp: pathlib.Path,
    output: pathlib.Path,
) -> None:
    endpoints = {
        "kernel_start": "cuda:kernel_start",
        "kernel_end": "cuda:kernel_end",
    }
    edges = [
        {"name": "kernel", "from": "kernel_start", "to": "kernel_end", "match_policy": "exact"},
    ]
    if mode == "graph":
        endpoints["graph_launch"] = "cuda:runtime_api:cudaGraphLaunch:entry"
        edges.append({"name": "graph_launch_to_kernel", "from": "graph_launch",
                      "to": "kernel_start", "match_policy": "exact"})
    else:
        endpoints["launch"] = "cuda:launch_api:entry"
        edges.append({"name": "launch_to_kernel", "from": "launch",
                      "to": "kernel_start", "match_policy": "exact"})
    if mode == "nvtx":
        endpoints["range_start"] = "cuda:nvtx_range_start:name~^aten::"
        endpoints["range_end"] = "cuda:nvtx_range_end:name~^aten::"
        edges.append({"name": "range", "from": "range_start", "to": "range_end",
                      "match_policy": "exact"})
    spec = temp / f"{mode}.spec.json"
    spec.write_text(json.dumps({
        "schema_version": "3.0",
        "name": f"pytorch_{mode}",
        "target": {"pid": pid},
        "endpoints": endpoints,
        "edges": edges,
        "duration_ms": 100,
        "timeout_ms": 30000,
        "max_events": 2000000,
    }))
    events = output / f"{mode}.events.jsonl"
    python = output / f"{mode}.python.jsonl"
    sampled: dict = {}
    sampler = threading.Thread(
        target=lambda: sampled.update(run_xprobe(xprobe, [
            "measure", "--pid", str(pid), "--python-sample", "--duration-ms", "400",
            "--events-out", str(python),
        ])),
    )
    sampler.start()
    try:
        result = run_xprobe(xprobe, [
            "measure", "--spec", str(spec), "--agent", str(agent), "--events-out", str(events),
        ])
    finally:
        sampler.join()
    assert result["ok"] is True, result
    assert sampled.get("ok") is True, sampled


WORKLOAD = r"""
import json
import pathlib
import sys
import time

import torch
import triton

mode_path = pathlib.Path(sys.argv[1])
torch.cuda.init()
device = torch.device("cuda")
stream = torch.cuda.current_stream()


class Block(torch.nn.Module):
    def __init__(self):
        super().__init__()
        self.linear = torch.nn.Linear(512, 512)
        self.norm = torch.nn.LayerNorm(512)

    def forward(self, x):
        return torch.relu(self.norm(self.linear(x)))


model = torch.nn.Sequential(*(Block() for _ in range(6))).to(device)
x = torch.randn(64, 512, device=device)
compiled = torch.compile(model)
compiled(x)

static_x = torch.randn(64, 512, device=device)
side = torch.cuda.Stream()
side.wait_stream(stream)
with torch.cuda.stream(side):
    for _ in range(3):
        model(static_x)
stream.wait_stream(side)
graph = torch.cuda.CUDAGraph()
with torch.cuda.graph(graph):
    static_y = model(static_x)
stream.synchronize()
print(json.dumps({
    "cuda": torch.version.cuda,
    "pytorch": torch.__version__,
    "triton": triton.__version__,
}, sort_keys=True), flush=True)

with torch.no_grad():
    while True:
        mode = mode_path.read_text().strip()
        if mode == "eager":
            model(x)
        elif mode == "compiled":
            compiled(x)
        elif mode == "graph":
            graph.replay()
        elif mode == "nvtx":
            with torch.autograd.profiler.emit_nvtx():
                model(x)
        else:
            raise RuntimeError(f"unknown workload mode: {mode}")
        stream.synchronize()
        time.sleep(0.002)
"""


if __name__ == "__main__":
    main()
