#!/usr/bin/env python3
"""xprobe and torch.profiler take turns on one target.

The target runs with the Agent from CUDA_INJECTION64_PATH and no NVTX
injection, so the Agent releases CUPTI after each capture. torch.profiler then
profiles once inside the target:

- with TEARDOWN_CUPTI=1 it releases CUPTI afterwards, and the next xprobe
  capture must receive kernel records again (the Agent registers its buffer
  callbacks and activity kinds on every ARM);
- without it, torch.profiler keeps the CUPTI subscriber, and the next capture
  must fail with CUPTI_NOT_AVAILABLE instead of returning no records.
"""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

WORKLOAD = r"""
import os, sys, time, torch
control = sys.argv[1]
matrix = torch.randn(512, 512, device="cuda")
torch.cuda.synchronize()
print("ready", flush=True)
while True:
    if os.path.exists(control + ".profile"):
        os.remove(control + ".profile")
        from torch.profiler import profile, ProfilerActivity
        with profile(activities=[ProfilerActivity.CPU, ProfilerActivity.CUDA]) as prof:
            for _ in range(20):
                (matrix @ matrix).sum().item()
        events = sum(1 for event in prof.events() if event.device_type.name == "CUDA")
        with open(control + ".profiled", "w") as done:
            done.write(str(events))
    (matrix @ matrix).sum().item()
    time.sleep(0.001)
"""


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--inner":
        run_inner(pathlib.Path(sys.argv[2]))
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_pytorch_profiler_handoff.py <pytorch-image>")
    workspace = pathlib.Path(__file__).resolve().parents[2]
    completed = subprocess.run(
        [
            "docker", "run", "--rm", "--gpus", "all",
            "--volume", f"{workspace}:/workspace:ro",
            "--workdir", "/workspace",
            sys.argv[1],
            "python3", "/workspace/tests/integration/test_pytorch_profiler_handoff.py",
            "--inner", "/workspace/target/debug/xprobe",
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise SystemExit(completed.returncode)
    sys.stdout.write(completed.stdout)


def run_inner(xprobe: pathlib.Path) -> None:
    with tempfile.TemporaryDirectory(prefix="xprobe-profiler-handoff-") as directory:
        temp = pathlib.Path(directory)
        agent = temp / "libxprobe-cupti.so"
        subprocess.run(
            [
                "gcc", "-std=c11", "-D_GNU_SOURCE", "-DXPROBE_HAS_CUPTI=1",
                "-fPIC", "-shared", "-pthread", "-O2",
                "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                "-I/workspace/cupti/include", "-isystem", "/usr/local/cuda/include",
                "/workspace/cupti/src/cupti_agent.c",
                "-L/usr/local/cuda/lib64", "-Wl,-rpath,/usr/local/cuda/lib64",
                "-lcupti", "-o", str(agent),
            ],
            check=True,
        )
        released = handoff(xprobe, agent, temp / "released", teardown=True)
        held = handoff(xprobe, agent, temp / "held", teardown=False)

    before, after = released
    assert before["ok"] is True, before
    assert before["collection"]["observed_activities"] > 0, before["collection"]
    assert after["ok"] is True, after
    assert after["collection"]["observed_activities"] > 0, after["collection"]
    before_held, conflict = held
    assert before_held["ok"] is True, before_held
    assert conflict["ok"] is False, conflict
    assert conflict["error"]["code"] == "CUPTI_NOT_AVAILABLE", conflict["error"]
    print(
        json.dumps(
            {
                "ok": True,
                "after_release_observed": after["collection"]["observed_activities"],
                "held_error": conflict["error"]["code"],
            }
        )
    )


def handoff(
    xprobe: pathlib.Path, agent: pathlib.Path, base: pathlib.Path, teardown: bool
) -> tuple[dict, dict]:
    base.mkdir()
    socket = base / "cupti.sock"
    control = base / "control"
    environment = os.environ.copy()
    environment["CUDA_INJECTION64_PATH"] = str(agent)
    environment["XPROBE_CUPTI_SOCKET"] = str(socket)
    environment.pop("NVTX_INJECTION64_PATH", None)
    if teardown:
        environment["TEARDOWN_CUPTI"] = "1"
    else:
        environment.pop("TEARDOWN_CUPTI", None)
    workload = subprocess.Popen(
        [sys.executable, "-u", "-c", WORKLOAD, str(control)],
        env=environment,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert workload.stdout is not None
        if workload.stdout.readline().strip() != "ready":
            raise AssertionError("PyTorch workload exited before readiness")
        before = measure(xprobe, workload.pid, socket)
        pathlib.Path(f"{control}.profile").touch()
        profiled = pathlib.Path(f"{control}.profiled")
        deadline = time.monotonic() + 60
        while not profiled.exists():
            if time.monotonic() > deadline or workload.poll() is not None:
                raise AssertionError("torch.profiler did not finish in the target")
            time.sleep(0.1)
        assert int(profiled.read_text()) > 0, "torch.profiler recorded no CUDA events"
        after = measure(xprobe, workload.pid, socket)
    finally:
        workload.terminate()
        workload.wait(timeout=10)
    return before, after


def measure(xprobe: pathlib.Path, pid: int, socket: pathlib.Path) -> dict:
    completed = subprocess.run(
        [
            str(xprobe), "measure", "--pid", str(pid), "--cupti-socket", str(socket),
            "--from", "cuda:kernel_start", "--to", "cuda:kernel_end",
            "--match", "exact", "--aggregate", "--duration-ms", "300",
            "--timeout-ms", "20000",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise AssertionError(
            f"measure exited {completed.returncode}: {completed.stderr}"
        ) from error


if __name__ == "__main__":
    main()
