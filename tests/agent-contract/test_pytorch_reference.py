#!/usr/bin/env python3
"""Run every recipe in references/pytorch.md against the captured PyTorch
fixtures, and check the facts the page states about them. A PyTorch, Triton,
or xprobe change to these patterns fails here; recapture with
`just capture-pytorch-fixtures`.

    test_pytorch_reference.py [xprobe-binary]
"""

import collections
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PAGE = ROOT / "skills/xprobe-perf-profiling/references/pytorch.md"
FIXTURES = ROOT / "tests/agent-contract/fixtures/pytorch"
MODES = ("eager", "compiled", "graph", "nvtx", "train", "serve", "graphtrace")


def recipes() -> list[str]:
    blocks = re.findall(r"```python\n(.*?)```", PAGE.read_text(), re.S)
    assert len(blocks) == 9, len(blocks)
    return blocks


def run(mode: str) -> list:
    """Each recipe's `result`, with the helpers block run first."""
    namespace = {
        "EVENTS": str(FIXTURES / f"{mode}.events.jsonl"),
        "SAMPLES": str(FIXTURES / f"{mode}.python.jsonl"),
    }
    api_samples = FIXTURES / f"{mode}.api.python.jsonl"
    if api_samples.exists():
        namespace["API_SAMPLES"] = str(api_samples)
    results = []
    for block in recipes():
        namespace.pop("result", None)
        exec(block, namespace)
        results.append(namespace["result"])
    return results


def load(path: pathlib.Path) -> list[dict]:
    return [json.loads(line) for line in path.open()]


def python_functions(mode: str) -> set[str]:
    return {
        frame["function"]
        for sample in load(FIXTURES / f"{mode}.python.jsonl")
        for frame in sample["frames"]
    }


def main() -> None:
    results = {mode: run(mode) for mode in MODES}

    families, gpu_time, triton, replays, _, aten_ops, python, *_ = results["eager"]
    assert families == ["aten", "cublas"], families
    names = dict(gpu_time)
    for name in (
        "at::native::vectorized_elementwise_kernel",
        "cutlass::Kernel2",
        "cublasLt::splitKreduce_kernel",
    ):
        assert names.get(name, 0) > 0, (name, names)
    assert any(name.endswith("::vectorized_layer_norm_kernel") for name in names), names
    assert not triton and not replays and not aten_ops, results["eager"]
    eager = load(FIXTURES / "eager.events.jsonl")
    kernels = [event for event in eager if event["event_type"] == "gpu_kernel_start"]
    assert any(event["attributes"].get("name_complete") is False for event in kernels)
    apis = {event["attributes"]["cuda_api_name"] for event in eager if event["event_type"] == "cuda_api_entry"}
    assert {"cudaLaunchKernel", "cuLaunchKernel"} <= apis, apis
    assert {"Linear.forward", "Module._call_impl"} <= python_functions("eager")

    families, gpu_time, triton, replays, _, aten_ops, python, *_ = results["compiled"]
    assert "triton" in families and "cublas" in families, families
    assert triton == collections.Counter({("per", "native_layer_norm_relu"): triton[("per", "native_layer_norm_relu")]}), triton
    assert any(name.startswith("triton_per_fused_") for name, _ in gpu_time), gpu_time
    assert "CompiledFxGraph.__call__" in python_functions("compiled")
    assert sum(python.values()) > 0, python

    families, gpu_time, triton, graph_replays, whole, aten_ops, python, *_ = results["graph"]
    assert set(graph_replays) == {24}, graph_replays
    assert whole == {}, whole
    graph = load(FIXTURES / "graph.events.jsonl")
    assert {event["attributes"]["cuda_api_name"] for event in graph if event["event_type"] == "cuda_api_entry"} == {"cudaGraphLaunch"}
    assert "CUDAGraph.replay" in python_functions("graph")

    families, gpu_time, triton, replays, _, aten_ops, python, *_ = results["nvtx"]
    for pair in (("aten::addmm", "cublas"), ("aten::native_layer_norm", "aten"), ("aten::clamp_min", "aten")):
        assert aten_ops[pair] > 0, (pair, aten_ops)
    nvtx = load(FIXTURES / "nvtx.events.jsonl")
    names = {event["nvtx"]["name"] for event in nvtx if event["event_type"] == "nvtx_range_start"}
    assert names and all(re.fullmatch(r"aten::\w+, (op_id|seq) = \d+", name) for name in names), names

    *_, train_info, _ = results["train"]
    train = load(FIXTURES / "train.events.jsonl")
    main_tid = train[0]["pid"]
    assert main_tid in train_info["launch_tids"], train_info["launch_tids"]
    assert any(tid != main_tid for tid in train_info["launch_tids"]), train_info["launch_tids"]
    assert any(kind == "HtoD" and src == "pageable" for kind, src, _ in train_info["copies"]), train_info["copies"]
    assert any(kind == "DtoH" and size == 4 for kind, _, size in train_info["copies"]), train_info["copies"]
    assert train_info["syncs"] >= sum(train_info["copies"].values()), train_info

    _, serve_gpu_time, *_, serve_gap = results["serve"]
    serve_names = dict(serve_gpu_time)
    assert serve_names.get("pytorch_flash::flash_fwd_kernel", 0) > 0, serve_names
    assert serve_gap["gap_ns"] > 1_000_000, serve_gap
    assert serve_gap["functions"]["tokenize_and_schedule"] > 0, serve_gap

    # Two CUDAGraphs, each replay one start/end pair and no kernels.
    families, gpu_time, triton, replays, whole, *_ = results["graphtrace"]
    assert not families and not gpu_time and not replays, results["graphtrace"]
    assert len(whole) == 2 and all(stats["replays"] > 0 and stats["p50_ns"] > 0 for stats in whole.values()), whole
    graphtrace = load(FIXTURES / "graphtrace.events.jsonl")
    launches = {
        event["cuda"]["correlation_id"]
        for event in graphtrace
        if event["event_type"] == "cuda_api_entry" and event["attributes"]["cuda_api_name"] == "cudaGraphLaunch"
    }
    assert {event["cuda"]["correlation_id"] for event in graphtrace if event["event_type"] == "gpu_graph_start"} <= launches

    if len(sys.argv) == 2:
        # xprobe pairs a graph launch with every kernel it replays.
        measured = subprocess.run(
            [
                sys.argv[1], "measure", "--input", str(FIXTURES / "graph.events.jsonl"),
                "--from", "cuda:runtime_api:cudaGraphLaunch:entry", "--to", "cuda:kernel_start",
                "--match", "exact", "--json",
            ],
            check=True, capture_output=True, text=True,
        )
        samples = json.loads(measured.stdout)["measurement"]["samples"]
        assert samples["matched"] == 24 * graph_replays[24] and samples["ambiguous"] == 0, samples
        # xprobe pairs each whole-graph replay with its launch.
        measured = subprocess.run(
            [
                sys.argv[1], "measure", "--input", str(FIXTURES / "graphtrace.events.jsonl"),
                "--from", "cuda:runtime_api:cudaGraphLaunch:entry", "--to", "cuda:graph_end",
                "--match", "exact", "--json",
            ],
            check=True, capture_output=True, text=True,
        )
        samples = json.loads(measured.stdout)["measurement"]["samples"]
        assert samples["matched"] == sum(stats["replays"] for stats in whole.values()), samples
    print("pytorch reference ok:", ", ".join(MODES))


if __name__ == "__main__":
    main()
