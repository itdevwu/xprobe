#!/usr/bin/env python3
import argparse
import json
import pathlib
import subprocess
import sys
import tempfile


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    workspace = pathlib.Path(__file__).resolve().parents[2]

    with tempfile.TemporaryDirectory(prefix="xprobe-nvtx-") as output_dir:
        completed = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--gpus",
                "all",
                "--cap-add",
                "SYS_PTRACE",
                "--security-opt",
                "seccomp=unconfined",
                "--volume",
                f"{workspace}:/workspace:ro",
                "--volume",
                f"{output_dir}:/output",
                "--workdir",
                "/workspace",
                args.image,
                "/workspace/tests/integration/run-nvtx-live.sh",
                "/output",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stdout.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            for path in sorted(pathlib.Path(output_dir).glob("*")):
                if path.suffix in {".json", ".jsonl", ".log", ".stderr"}:
                    sys.stderr.write(
                        f"\n--- {path.name} ---\n"
                        f"{path.read_text(errors='replace')}\n"
                    )
            raise SystemExit(completed.returncode)

        output = pathlib.Path(output_dir)
        results = {
            path.stem: json.loads(path.read_text())
            for path in output.glob("*.json")
            if not path.name.endswith(".manifest.json")
        }

    for name, kind in [
        ("nested", "thread"),
        ("extended", "thread"),
        ("registered", "thread"),
        ("cross", "process"),
        ("long", "thread"),
        ("domain", "thread"),
        ("domain_registered", "thread"),
        ("domain_process", "process"),
        ("online_nested", "thread"),
        ("online_domain", "thread"),
        ("online_domain_registered", "thread"),
        ("online_domain_process", "process"),
        ("late", "thread"),
        ("online_late", "thread"),
        ("online_relative", "thread"),
    ]:
        assert_measurement(results[name], kind)
    limit = results["limit"]
    assert limit["ok"] is False
    assert limit["error"]["code"] == "EVENT_RATE_TOO_HIGH"
    assert all(
        pair["start"]["tid"] != pair["end"]["tid"]
        and pair["start"]["nvtx"]["start_tid"] == pair["start"]["tid"]
        and pair["end"]["nvtx"]["start_tid"] == pair["start"]["tid"]
        for pair in results["cross"]["evidence"]["pairs"]
    )
    assert all(
        pair["start"]["nvtx"]["name_complete"] is False
        and pair["end"]["nvtx"]["name_complete"] is False
        for pair in results["long"]["evidence"]["pairs"]
    )
    for prefix in ["", "online_"]:
        assert_domain(results[f"{prefix}domain"], "xprobe_domain")
        assert_domain(results[f"{prefix}domain_registered"], "xprobe_domain")
        assert_domain(results[f"{prefix}domain_process"], "xprobe_c_domain")
        for name in ["domain", "domain_registered", "domain_process"]:
            assert "NVTX_DOMAIN_UNKNOWN" not in warning_codes(results[prefix + name])
    assert_domain(results["nested"], None)

    # Startup injection sees every registration; online attach cannot name
    # xprobe_registered, which the fixture registered before the attach.
    assert "NVTX_RANGES_UNNAMED" not in warning_codes(results["registered"])
    for name in ["nested", "registered", "domain"]:
        assert "NVTX_ATTACHED_AFTER_START" not in warning_codes(results[name])
    online = warning_codes(results["online_nested"])
    assert {"CUPTI_AGENT_INJECTED", "NVTX_ATTACHED_AFTER_START", "NVTX_RANGES_UNNAMED"} <= online, online
    print(
        json.dumps(
            {
                name: results[name]["measurement"]["samples"]["matched"]
                for name in sorted(results)
                if name != "limit"
            }
            | {"ok": True},
            sort_keys=True,
        )
    )


def warning_codes(result: dict) -> set:
    return {warning["code"] for warning in result.get("warnings", [])}


def assert_domain(result: dict, domain) -> None:
    assert all(
        pair[side]["nvtx"].get("domain") == domain
        for pair in result["evidence"]["pairs"]
        for side in ["start", "end"]
    ), result["evidence"]["pairs"][0]


def assert_measurement(result: dict, range_kind: str) -> None:
    assert result["ok"] is True
    assert result["measurement"]["samples"]["matched"] == 8
    assert result["measurement"]["samples"]["dropped"] == 0
    assert result["correlation"]["method"] == "exact_nvtx_range_id"
    assert all(
        pair["start"]["nvtx"]["range_kind"] == range_kind
        and pair["end"]["nvtx"]["range_kind"] == range_kind
        and pair["start"]["nvtx"]["range_id"] == pair["end"]["nvtx"]["range_id"]
        for pair in result["evidence"]["pairs"]
    )


if __name__ == "__main__":
    main()
