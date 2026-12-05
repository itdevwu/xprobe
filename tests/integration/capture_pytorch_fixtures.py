#!/usr/bin/env python3
"""Capture the PyTorch fixtures behind skills/xprobe-perf-profiling/references/pytorch.md.

Runs a small model in eager mode, under torch.compile, as a CUDA Graph replay,
and under emit_nvtx, and captures each with xprobe: launch APIs, kernels, and
NVTX ranges as Event JSONL, plus --python-sample stacks. A training step, a
two-process server, and a decode loop replaying two CUDA Graphs under
whole-graph tracing (XPROBE_CUPTI_GRAPH_TRACE=1) run as their own targets. The outputs are cut to
a short window and written to tests/agent-contract/fixtures/pytorch/, where the
Skill's fixture tests read them.

    just capture-pytorch-fixtures      # needs a GPU and the pinned PyTorch image

`--only MODE ...` recaptures just those fixtures and keeps the others.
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
ALL_MODES = (*MODES, "train", "serve", "graphtrace")
# Kept per fixture: a short window of each capture.
WINDOW_NS = {
    "eager": 10_000_000,
    "compiled": 10_000_000,
    "graph": 10_000_000,
    "nvtx": 10_000_000,
    "train": 12_000_000,
    "serve": 25_000_000,
    "graphtrace": 20_000_000,
}
FIXTURES = pathlib.Path("tests/agent-contract/fixtures/pytorch")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image")
    parser.add_argument("--pytorch-env")
    parser.add_argument("--inner", action="store_true")
    parser.add_argument("--xprobe", default="/workspace/target/debug/xprobe")
    parser.add_argument("--only", nargs="+", choices=ALL_MODES)
    args = parser.parse_args()
    if args.inner:
        run_inner(pathlib.Path(args.xprobe), pathlib.Path("/output"), args.only or ALL_MODES)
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
                *(["--only", *args.only] if args.only else []),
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
        if not args.only:
            shutil.rmtree(target, ignore_errors=True)
        target.mkdir(parents=True, exist_ok=True)
        for mode in args.only or ALL_MODES:
            write_fixture(pathlib.Path(output), target, mode)
        versions = pathlib.Path(output) / "versions.json"
        if versions.exists():
            shutil.copy(versions, target / "versions.json")
    print(f"wrote {target}")


def write_fixture(output: pathlib.Path, target: pathlib.Path, mode: str) -> None:
    """Keep a short window of events that overlaps Python sampling, every GIL
    sample (the target holds the GIL a small part of the time), and sweep
    samples over the event capture."""
    events = [json.loads(line) for line in (output / f"{mode}.events.jsonl").open()]
    py_samples = [json.loads(line) for line in (output / f"{mode}.python.jsonl").open()]
    start = min(event["timestamp_ns"] for event in events)
    end = max(event["timestamp_ns"] for event in events)
    if py_samples:
        py_start = min(sample["timestamp_ns"] for sample in py_samples)
        if start < py_start < end - WINDOW_NS[mode]:
            start = py_start
    kept = [event for event in events if start <= event["timestamp_ns"] < start + WINDOW_NS[mode]]
    with (target / f"{mode}.events.jsonl").open("w") as stream:
        for event in kept:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
    for suffix in ("python.jsonl", "api.python.jsonl"):
        source = output / f"{mode}.{suffix}"
        if not source.exists():
            continue
        with (target / f"{mode}.{suffix}").open("w") as stream:
            for line in source.open():
                sample = json.loads(line)
                if sample["gil"] or start <= sample["timestamp_ns"] <= end:
                    stream.write(json.dumps(sample, sort_keys=True) + "\n")


def run_inner(xprobe: pathlib.Path, output: pathlib.Path, only) -> None:
    workspace = pathlib.Path("/workspace")
    with tempfile.TemporaryDirectory(prefix="xprobe-pytorch-fixtures-") as temp_dir:
        temp = pathlib.Path(temp_dir)
        agent = temp / "libxprobe-cupti.so"
        mode = temp / "mode"
        require_compile_support()
        build_agent(workspace, agent)
        if any(name in only for name in MODES):
            capture_shared(xprobe, agent, mode, temp, output, only)
        if "train" in only:
            capture_train(xprobe, agent, temp, output)
        if "serve" in only:
            capture_serve(xprobe, agent, temp, output)
        if "graphtrace" in only:
            capture_graphtrace(xprobe, agent, temp, output)
    # xprobe writes artifacts 0600 as root; the host copies them next.
    for path in output.iterdir():
        path.chmod(0o644)


def capture_shared(
    xprobe: pathlib.Path,
    agent: pathlib.Path,
    mode: pathlib.Path,
    temp: pathlib.Path,
    output: pathlib.Path,
    only,
) -> None:
    """The eager, compiled, graph, and nvtx modes share one target."""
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
            if name not in only:
                continue
            set_mode(mode, name)
            time.sleep(0.5)
            capture(xprobe, agent, workload.pid, name, temp, output)
    finally:
        workload.terminate()
        workload.wait(timeout=10)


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


def capture_graphtrace(
    xprobe: pathlib.Path,
    agent: pathlib.Path,
    temp: pathlib.Path,
    output: pathlib.Path,
) -> None:
    """A decode loop replaying two CUDA Graphs, started with whole-graph
    tracing. CUDA 12 delivers graph records only at STOP, so the capture
    runs for a duration."""
    environment = workload_environment(agent)
    environment["CUDA_INJECTION64_PATH"] = str(agent)
    environment["XPROBE_CUPTI_GRAPH_TRACE"] = "1"
    workload = subprocess.Popen(
        [sys.executable, "-u", "-c", GRAPHTRACE_WORKLOAD],
        env=environment,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert workload.stdout is not None
        if not workload.stdout.readline():
            raise AssertionError("PyTorch graph-trace workload exited before readiness")
        spec = temp / "graphtrace.spec.json"
        spec.write_text(json.dumps({
            "schema_version": "3.0",
            "name": "pytorch_graphtrace",
            "target": {"pid": workload.pid},
            "endpoints": {
                "graph_launch": "cuda:runtime_api:cudaGraphLaunch:entry",
                "graph_start": "cuda:graph_start",
                "graph_end": "cuda:graph_end",
            },
            "edges": [
                {"name": "replay", "from": "graph_start", "to": "graph_end",
                 "match_policy": "exact"},
                {"name": "launch_to_replay", "from": "graph_launch", "to": "graph_start",
                 "match_policy": "exact"},
            ],
            "duration_ms": 200,
            "timeout_ms": 30000,
            "max_events": 2000000,
        }))
        events = output / "graphtrace.events.jsonl"
        python = output / "graphtrace.python.jsonl"
        sampled: dict = {}
        sampler = threading.Thread(
            target=lambda: sampled.update(run_xprobe(xprobe, [
                "measure", "--pid", str(workload.pid), "--python-sample",
                "--duration-ms", "400", "--events-out", str(python),
            ])),
        )
        sampler.start()
        try:
            result = run_xprobe(xprobe, [
                "measure", "--spec", str(spec), "--events-out", str(events),
            ])
        finally:
            sampler.join()
        assert result["ok"] is True, result
        assert sampled.get("ok") is True, sampled
    finally:
        workload.terminate()
        workload.wait(timeout=10)


def capture_train(
    xprobe: pathlib.Path,
    agent: pathlib.Path,
    temp: pathlib.Path,
    output: pathlib.Path,
) -> None:
    workload = subprocess.Popen(
        [sys.executable, "-u", "-c", TRAIN_WORKLOAD],
        env=workload_environment(agent),
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert workload.stdout is not None
        ready = workload.stdout.readline().strip()
        if not ready:
            raise AssertionError("PyTorch training workload exited before readiness")
        time.sleep(0.3)
        spec = temp / "train.spec.json"
        spec.write_text(json.dumps({
            "schema_version": "3.0",
            "name": "pytorch_train",
            "target": {"pid": workload.pid},
            "endpoints": {
                "launch": "cuda:launch_api:entry",
                "kernel_start": "cuda:kernel_start",
                "kernel_end": "cuda:kernel_end",
                "memcpy_start": "cuda:memcpy_start",
                "memcpy_end": "cuda:memcpy_end",
                "sync_entry": "cuda:runtime_api:cudaStreamSynchronize:entry",
                "sync_exit": "cuda:runtime_api:cudaStreamSynchronize:exit",
            },
            "edges": [
                {"name": "kernel", "from": "kernel_start", "to": "kernel_end", "match_policy": "exact"},
                {"name": "launch_to_kernel", "from": "launch", "to": "kernel_start", "match_policy": "exact"},
                {"name": "memcpy", "from": "memcpy_start", "to": "memcpy_end", "match_policy": "exact"},
                {"name": "sync", "from": "sync_entry", "to": "sync_exit", "match_policy": "exact"},
            ],
            "duration_ms": 200,
            "timeout_ms": 30000,
            "max_events": 500000,
        }))
        events = output / "train.events.jsonl"
        python = output / "train.python.jsonl"
        sampled: dict = {}
        sampler = threading.Thread(
            target=lambda: sampled.update(run_xprobe(xprobe, [
                "measure", "--pid", str(workload.pid), "--python-sample", "--duration-ms", "400",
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
    finally:
        workload.terminate()
        workload.wait(timeout=10)


def capture_serve(
    xprobe: pathlib.Path,
    agent: pathlib.Path,
    temp: pathlib.Path,
    output: pathlib.Path,
) -> None:
    script = temp / "serve_workload.py"
    script.write_text(SERVE_WORKLOAD)
    workload = subprocess.Popen(
        [sys.executable, "-u", str(script)],
        env=workload_environment(agent),
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert workload.stdout is not None
        ready = workload.stdout.readline().strip()
        if not ready:
            raise AssertionError("PyTorch serving workload exited before readiness")
        meta = json.loads(ready)
        api_pid = meta["api_pid"]
        worker_pid = meta["worker_pid"]
        time.sleep(0.3)
        events = output / "serve.events.jsonl"
        worker_py = output / "serve.python.jsonl"
        api_py = output / "serve.api.python.jsonl"
        worker_sampled: dict = {}
        api_sampled: dict = {}
        t_worker = threading.Thread(
            target=lambda: worker_sampled.update(run_xprobe(xprobe, [
                "measure", "--pid", str(worker_pid), "--python-sample", "--duration-ms", "500",
                "--events-out", str(worker_py),
            ])),
        )
        t_api = threading.Thread(
            target=lambda: api_sampled.update(run_xprobe(xprobe, [
                "measure", "--pid", str(api_pid), "--python-sample", "--duration-ms", "500",
                "--events-out", str(api_py),
            ])),
        )
        t_worker.start()
        t_api.start()
        try:
            result = run_xprobe(xprobe, [
                "measure", "--pid", str(worker_pid),
                "--from", "cuda:kernel_end", "--to", "cuda:kernel_start",
                "--match", "stream-order", "--duration-ms", "250",
                "--max-events", "500000", "--agent", str(agent),
                "--events-out", str(events),
            ])
        finally:
            t_worker.join()
            t_api.join()
        assert result["ok"] is True, result
        assert worker_sampled.get("ok") is True, worker_sampled
        assert api_sampled.get("ok") is True, api_sampled
    finally:
        workload.terminate()
        workload.wait(timeout=10)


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

GRAPHTRACE_WORKLOAD = r"""
import json, time
import torch

torch.cuda.init()
device = torch.device("cuda")
model = torch.nn.Sequential(*(
    torch.nn.Sequential(torch.nn.Linear(512, 512), torch.nn.LayerNorm(512), torch.nn.ReLU())
    for _ in range(6)
)).to(device)
stream = torch.cuda.current_stream()
graphs = []
for batch in (8, 32):
    static_x = torch.randn(batch, 512, device=device)
    side = torch.cuda.Stream()
    side.wait_stream(stream)
    with torch.cuda.stream(side), torch.no_grad():
        for _ in range(3):
            model(static_x)
    stream.wait_stream(side)
    graph = torch.cuda.CUDAGraph()
    with torch.cuda.graph(graph), torch.no_grad():
        static_y = model(static_x)
    graphs.append((graph, static_y))
stream.synchronize()
print(json.dumps({"graphs": len(graphs)}), flush=True)

while True:
    for graph, static_y in graphs:
        graph.replay()
        static_y[0, 0].item()
    time.sleep(0.001)
"""

TRAIN_WORKLOAD = r"""
import json, os, threading, time
import torch

torch.cuda.init()
device = torch.device("cuda")
model = torch.nn.Sequential(
    torch.nn.Linear(512, 512),
    torch.nn.LayerNorm(512),
    torch.nn.GELU(),
    torch.nn.Linear(512, 512),
    torch.nn.LayerNorm(512),
    torch.nn.GELU(),
    torch.nn.Linear(512, 512),
).to(device)
opt = torch.optim.AdamW(model.parameters(), lr=1e-3)
cpu_x = torch.randn(128, 512)
cpu_y = torch.randn(128, 512)

for _ in range(3):
    opt.zero_grad(set_to_none=True)
    loss = torch.nn.functional.mse_loss(model(cpu_x.to(device)), cpu_y.to(device))
    loss.backward()
    opt.step()
    _ = loss.detach().item()

print(json.dumps({"pid": os.getpid(), "main_tid": threading.get_native_id()}), flush=True)

while True:
    opt.zero_grad(set_to_none=True)
    xb = cpu_x.to(device)
    yb = cpu_y.to(device)
    loss = torch.nn.functional.mse_loss(model(xb), yb)
    loss.backward()
    opt.step()
    _ = loss.detach().item()
    time.sleep(0.002)
"""

SERVE_WORKLOAD = r"""
import json, multiprocessing as mp, os, threading

def gpu_worker(req_q, resp_q, ready_q):
    import torch
    import torch.nn.functional as F
    torch.cuda.init()
    device = torch.device("cuda")
    stream = torch.cuda.current_stream()

    w1 = torch.randn(1024, 1024, device=device, dtype=torch.float16)
    w2 = torch.randn(1024, 1024, device=device, dtype=torch.float16)

    dec_x = torch.randn(16, 1024, device=device, dtype=torch.float16)
    side = torch.cuda.Stream()
    side.wait_stream(stream)
    with torch.cuda.stream(side):
        for _ in range(3):
            _ = torch.relu(dec_x @ w1) @ w2
    stream.wait_stream(side)
    graph = torch.cuda.CUDAGraph()
    with torch.cuda.graph(graph):
        dec_y = torch.relu(dec_x @ w1) @ w2
    stream.synchronize()

    q = torch.randn(4, 8, 256, 64, device=device, dtype=torch.float16)
    k = torch.randn(4, 8, 256, 64, device=device, dtype=torch.float16)
    v = torch.randn(4, 8, 256, 64, device=device, dtype=torch.float16)
    _ = F.scaled_dot_product_attention(q, k, v)
    stream.synchronize()

    ready_q.put({"worker_pid": os.getpid(), "worker_main_tid": threading.get_native_id()})

    while True:
        _ = req_q.get()
        attn = F.scaled_dot_product_attention(q, k, v)
        _ = attn.reshape(-1, 1024) @ w1
        for _ in range(8):
            graph.replay()
        stream.synchronize()
        resp_q.put(int(dec_y[0, 0].item() * 0))

def tokenize_and_schedule(n=45000):
    acc = 0
    for i in range(n):
        acc += (i * 31) ^ (i >> 3)
    return acc

if __name__ == "__main__":
    mp.set_start_method("spawn")
    req_q, resp_q, ready_q = mp.Queue(), mp.Queue(), mp.Queue()
    worker = mp.Process(target=gpu_worker, args=(req_q, resp_q, ready_q), daemon=True)
    worker.start()
    info = ready_q.get()
    info["api_pid"] = os.getpid()
    info["api_main_tid"] = threading.get_native_id()
    print(json.dumps(info), flush=True)
    while True:
        req_q.put(tokenize_and_schedule())
        _ = resp_q.get()
"""


if __name__ == "__main__":
    main()
