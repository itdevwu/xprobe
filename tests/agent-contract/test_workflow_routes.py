#!/usr/bin/env python3
import json
import pathlib
import re


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("`", "")).lower()


def main() -> None:
    workspace = pathlib.Path(__file__).resolve().parents[2]
    skill_root = workspace / "skills/xprobe-perf-profiling"
    sources = {
        "skill": normalize((skill_root / "SKILL.md").read_text()),
        "data_format": normalize((skill_root / "references/data-format.md").read_text()),
        "selectors": normalize((skill_root / "references/selectors.md").read_text()),
    }
    fixture = json.loads(
        (workspace / "tests/agent-contract/fixtures/workflow-routes.json").read_text()
    )
    covered = set()
    for scenario in fixture["scenarios"]:
        document = " ".join(sources[name] for name in scenario["sources"])
        for phrase in scenario["required"]:
            assert normalize(phrase) in document, (scenario["name"], phrase)
        covered.add(scenario["name"])
    assert covered == {
        "offline_recorrelate",
        "scripting_and_rsi",
        "measurement_graph",
        "gpu_idle_and_trigger",
        "python_sampling",
        "cross_process_and_clocks",
        "container_and_nvtx",
    }
    print(json.dumps({"schema_version": "2.0", "ok": True, "routes": sorted(covered)}))


if __name__ == "__main__":
    main()
