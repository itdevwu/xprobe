#!/usr/bin/env python3
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


COMMON_FLAGS = ["--json", "--non-interactive", "--no-color"]
STABLE_COMMANDS = {
    "doctor",
    "discover",
    "validate",
    "measure",
}
SKILL_PATH = "skills/xprobe-measure-latency/SKILL.md"
SKILL_WORD_BUDGET = 800
SKILL_TOTAL_WORD_BUDGET = 4000


def run_json(
    binary: pathlib.Path, arguments: list[str], schema_version: str = "2.0"
) -> dict:
    completed = subprocess.run(
        [binary, *arguments, *COMMON_FLAGS],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        raise AssertionError(
            f"{' '.join(arguments)} exited with {completed.returncode}"
        )
    assert completed.stderr == "", completed.stderr
    result = json.loads(completed.stdout)
    assert result["schema_version"] == schema_version
    assert result["ok"] is True
    return result


def development_version(workspace: pathlib.Path) -> str:
    cargo = (workspace / "Cargo.toml").read_text()
    version_match = re.search(r'^version = "([^"]+)"$', cargo, re.MULTILINE)
    assert version_match is not None
    return version_match.group(1)


def version_key(version: str) -> tuple[int, int, int, float]:
    """X.Y.Z or X.Y.Z-dev.N; a dev release sorts before its X.Y.Z."""
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:-dev\.(\d+))?", version)
    assert match is not None, version
    major, minor, patch, dev = match.groups()
    return int(major), int(minor), int(patch), float(dev) if dev else float("inf")


def release_version(workspace: pathlib.Path) -> str:
    installer = (workspace / "install.sh").read_text()
    release_match = re.search(r"^version=\$\{XPROBE_VERSION:-([^}]+)\}$", installer, re.MULTILINE)
    assert release_match is not None
    return release_match.group(1)


def check_documented_flags(binary: pathlib.Path, documents: list[pathlib.Path]) -> set[str]:
    """Require every flag in a documented `xprobe` command to exist in --help."""
    help_flags: dict[str, set[str]] = {}
    for document in documents:
        for block in re.findall(r"```bash\n(.*?)```", document.read_text(), re.DOTALL):
            command = re.sub(r"\\\n\s*", " ", block)
            for line in command.splitlines():
                words = line.split()
                if len(words) < 2 or words[0] != "xprobe" or words[1].startswith("-"):
                    continue
                subcommand = words[1]
                if subcommand not in help_flags:
                    help_text = subprocess.run(
                        [binary, subcommand, "--help"],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout
                    help_flags[subcommand] = set(re.findall(r"--[a-z][a-z0-9-]*", help_text))
                for flag in re.findall(r"(?<!\S)--[a-z][a-z0-9-]*", line):
                    assert flag in help_flags[subcommand], (document.name, subcommand, flag)
    return set(help_flags)


# Backticked words in the artifact reference that are values or flags, not
# field names.
ARTIFACT_VALUES = {
    "host_monotonic", "cupti_normalized_to_host_monotonic", "cupti", "pageable",
    "inactive", "unsupported", "unavailable", "null", "timed_out", "idle", "gap",
    "duration", "latency", "caution", "longest_ns",
}

# Keys of an event's free-form `attributes` map, defined by the protocol
# crate rather than the schema.
EVENT_ATTRIBUTES = {"start_unknown"}

# The schemas each section of the artifact reference describes; the
# analyzer section is checked against the analyzer's output keys.
ARTIFACT_SECTIONS = {
    "Measurement result and graph result": [
        "measurement-result", "measurement-graph-result",
    ],
    "Event JSONL and its manifest": ["event", "capture-manifest"],
    "Inventories": [
        "cpu-sample-inventory-result", "syscall-aggregate-result",
        "aggregate-inventory-result", "python-sample-result", "python-sample-record",
    ],
    "Triggered capture result": ["trigger-result"],
    "Triage result": ["triage-result"],
    "Analyzer output": [],
    "Perturbation": [],
}


def schema_fields(schema: dict) -> tuple[set, dict]:
    """Every property name in a schema, and its root object."""
    names = set()

    def walk(node: object) -> None:
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                names.update(properties)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(schema)
    return names, schema


def resolve_path(schema: dict, root: dict, parts: list[str]) -> bool:
    """Whether `parts` is a property path from the schema's root object."""
    definitions = root.get("$defs", {})

    def objects(node: dict) -> list[dict]:
        if "$ref" in node:
            return objects(definitions[node["$ref"].rsplit("/", 1)[1]])
        found = [node] if "properties" in node else []
        for key in ("anyOf", "oneOf", "allOf"):
            for option in node.get(key, []):
                found += objects(option)
        if "items" in node:
            found += objects(node["items"])
        return found

    nodes = [schema]
    for part in parts:
        nodes = [
            child
            for node in nodes
            for candidate in objects(node)
            for name, child in candidate["properties"].items()
            if name == part
        ]
        if not nodes:
            return False
    return True


def check_artifact_fields(workspace: pathlib.Path, reference: pathlib.Path, analyzer: pathlib.Path) -> None:
    """Every field the artifact reference names exists in the artifact its
    section describes; a dotted path resolves from that artifact's root."""
    analyzer_text = analyzer.read_text()
    event_source = (workspace / "xprobe/protocol/src/event.rs").read_text()
    for attribute in EVENT_ATTRIBUTES:
        assert f'"{attribute}"' in event_source, attribute
    # The path check tells a field's own artifact level from a near miss.
    python = json.loads((workspace / "schemas/python-sample-result.schema.json").read_text())
    assert resolve_path(python, python, ["inventory", "gil_stack_groups"])
    assert not resolve_path(python, python, ["collection", "gil_stack_groups"])
    sections = re.split(r"^## (.+)$", reference.read_text(), flags=re.MULTILINE)
    assert set(sections[1::2]) == set(ARTIFACT_SECTIONS), sections[1::2]
    for title, body in zip(sections[1::2], sections[2::2]):
        schemas = [
            json.loads((workspace / f"schemas/{name}.schema.json").read_text())
            for name in ARTIFACT_SECTIONS[title]
        ]
        names = set().union(*(schema_fields(schema)[0] for schema in schemas)) if schemas else set()
        for cited in re.findall(r"`([a-z_][a-z0-9_.\[\]]*)`", body):
            parts = [part for part in re.split(r"[.\[\]]", cited) if part]
            if all(part in ARTIFACT_VALUES or part in EVENT_ATTRIBUTES for part in parts):
                continue
            if not schemas:
                assert all(f'"{part}"' in analyzer_text for part in parts), (title, cited)
            elif len(parts) > 1 and "." in cited:
                assert any(resolve_path(schema, schema, parts) for schema in schemas), (title, cited)
            else:
                assert all(part in names for part in parts), (title, cited)


def check_skill(workspace: pathlib.Path, binary: pathlib.Path) -> None:
    skill_path = workspace / SKILL_PATH
    skill_root = skill_path.parent.resolve()
    skill = skill_path.read_text()
    frontmatter = re.match(r"^---\n(.*?)\n---", skill, re.DOTALL)
    assert frontmatter is not None
    assert re.search(r"^name: xprobe-measure-latency$", frontmatter.group(1), re.MULTILINE)
    assert re.search(r"^description: .+", frontmatter.group(1), re.MULTILINE)

    # The entry point stays short; details live in linked references.
    references = sorted((skill_root / "references").glob("*.md"))
    assert len(skill.split()) <= SKILL_WORD_BUDGET, len(skill.split())
    total = len(skill.split()) + sum(len(path.read_text().split()) for path in references)
    assert total <= SKILL_TOTAL_WORD_BUDGET, total

    # Every link resolves inside the Skill, and every reference is reachable.
    linked = set()
    for document in [skill_path, *references]:
        for relative_link in re.findall(r"\]\(([^)]+)\)", document.read_text()):
            target = (document.parent / relative_link).resolve()
            assert target.is_relative_to(skill_root), (document, relative_link)
            assert target.is_file(), (document, relative_link)
            linked.add(target)
    skill_links = {
        (skill_root / link).resolve() for link in re.findall(r"\]\(([^)]+)\)", skill)
    }
    assert {path.resolve() for path in references} <= skill_links, "orphaned reference"

    # The entry point covers the evidence it offers and its safety invariants.
    normalized_skill = re.sub(r"\s+", " ", skill)
    for required in (
        "--triage",
        "measure --spec",
        "measure --input",
        "validate",
        "quality.verdict",
        "not_covered",
        "measurement graph",
        "references/artifacts.md",
        "PID plus procfs start time",
        "Bound every capture",
        "leave the CUPTI shared object mapped",
        "temporal correlation is not exact causality",
        "scripts/analyze_trace.py",
        "NCU or PC sampling",
    ):
        assert required in normalized_skill, required

    # Every documented xprobe command uses flags its subcommand accepts.
    checked = check_documented_flags(binary, [skill_path, *references])
    assert {"measure", "validate"} <= checked, sorted(checked)

    analyzer = skill_root / "scripts/analyze_trace.py"
    check_artifact_fields(workspace, skill_root / "references/artifacts.md", analyzer)
    assert analyzer.is_file()
    assert os.access(analyzer, os.X_OK)
    assert not list(skill_root.rglob("__pycache__"))
    assert not list(skill_root.rglob("*.pyc"))

    # Examples are valid templates for each spec shape.
    modes = set()
    policies = set()
    for example in sorted((skill_root / "examples").glob("*.json")):
        specification = json.loads(example.read_text())
        if "edges" in specification:
            assert specification["schema_version"] == "3.0", example
            modes.add("graph")
            names = set(specification["endpoints"])
            for edge in specification["edges"]:
                assert {edge["from"], edge["to"]} <= names, example
                policies.add(edge["match_policy"])
            continue
        assert specification["schema_version"] == "2.0", example
        if "sample_event" in specification:
            modes.add("cpu_sample")
            assert specification["frequency_hz"] > 0, example
            assert specification["max_samples"] > 0, example
            continue
        if "max_inflight" in specification and "start_selector" not in specification:
            modes.add("syscall_aggregate")
            assert specification["max_groups"] > 0, example
            continue
        mode = specification.get("measurement_mode", "exact")
        modes.add(mode)
        if mode == "aggregate":
            assert specification["max_events"] is None, example
            assert specification["max_groups"] > 0, example
        else:
            assert specification["max_events"] > 0, example
        policies.add(specification["match_policy"])
    assert modes == {"exact", "aggregate", "cpu_sample", "syscall_aggregate", "graph"}
    assert {"exact", "first_after", "stack_nested", "stream_order"} <= policies

    openai_yaml = (skill_root / "agents/openai.yaml").read_text()
    assert 'display_name: "Xprobe Workload Profiling"' in openai_yaml
    assert "$xprobe-measure-latency" in openai_yaml

    setup = re.sub(r"\s+", " ", (skill_root / "references/setup.md").read_text())
    major, minor, *_ = version_key(development_version(workspace))
    release = release_version(workspace)
    for required in (
        f"xprobe `{major}.{minor}.x`",
        f"v{release}/install.sh",
        "npx skills@1 add",
        "xprobe --version",
        "xprobe doctor",
        "PID and mount namespaces",
        "namespace-local PID",
        "does not add capabilities",
        "CUDA/CUPTI majors other than 12 or 13 are not supported",
    ):
        assert required in setup, required


def check_readme_art(workspace: pathlib.Path) -> None:
    """README art is generated; committed SVGs must match the renderer."""
    with tempfile.TemporaryDirectory(prefix="xprobe-art-") as directory:
        subprocess.run(
            [sys.executable, "-I", workspace / "scripts/render-readme-art.py", directory],
            check=True,
        )
        rendered = sorted(pathlib.Path(directory).glob("*.svg"))
        assert rendered
        for path in rendered:
            committed = workspace / "docs/assets" / path.name
            assert committed.read_text() == path.read_text(), (
                f"{committed} is stale; run scripts/render-readme-art.py docs/assets"
            )
    readme = (workspace / "README.md").read_text()
    for asset in ("docs/assets/xprobe-flow-light.svg", "docs/assets/xprobe-flow-dark.svg"):
        assert asset in readme, asset


def check_schemas(workspace: pathlib.Path) -> None:
    schema_paths = sorted((workspace / "schemas").glob("*.schema.json"))
    assert schema_paths
    for path in schema_paths:
        schema = json.loads(path.read_text())
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False


def check_installation_docs(workspace: pathlib.Path) -> None:
    development = development_version(workspace)
    release = release_version(workspace)
    installer = (workspace / "install.sh").read_text()
    assert version_key(development) >= version_key(release)
    assert f"default: {release}" in installer

    for relative_path in (
        "README.md",
        "docs/installation.md",
        "docs/agent-integration.md",
    ):
        document = (workspace / relative_path).read_text()
        assert "npx skills@1 add" in document, relative_path
        assert f"/v{release}/" in document, relative_path


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_contract.py <xprobe-binary>")

    workspace = pathlib.Path(__file__).resolve().parents[2]
    binary = (workspace / sys.argv[1]).resolve()
    help_result = subprocess.run(
        [binary, "--help"], check=True, capture_output=True, text=True
    )
    commands = {
        line.split()[0]
        for line in help_result.stdout.splitlines()
        if line.startswith("  ") and line.strip() and not line.lstrip().startswith("-")
    }
    commands.discard("help")
    assert STABLE_COMMANDS == commands, {"commands": sorted(commands)}

    doctor = run_json(binary, ["doctor"])
    assert "capabilities" in doctor and "checks" in doctor
    with tempfile.TemporaryDirectory(prefix="xprobe-contract-") as directory:
        nvidia_smi = pathlib.Path(directory) / "nvidia-smi"
        nvidia_smi.write_text(f"#!/bin/sh\nprintf '%s\\n' '{os.getpid()}, GPU-test'\n")
        nvidia_smi.chmod(0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = f"{directory}:{old_path}"
        try:
            discovered = run_json(
                binary,
                ["discover", "--pid", str(os.getpid()), "--limit", "10"],
                schema_version="2.0",
            )
        finally:
            os.environ["PATH"] = old_path
    assert discovered["root"]["pid"] == os.getpid()
    assert discovered["candidates"][0]["target"]["pid"] == os.getpid()
    validated = run_json(
        binary,
        [
            "validate",
            "--pid",
            str(os.getpid()),
            "--from",
            "cuda:runtime_api:cudaLaunchKernel:entry",
            "--to",
            "cuda:kernel_start:name~xprobe_contract_kernel.*",
            "--match",
            "exact",
        ],
    )
    assert validated["requirements"]["needs_cupti"] is True
    assert validated["requirements"]["agent_activation"] == "injection_required"
    assert validated["requirements"]["target_mutation"] is True
    assert validated["valid"] is True
    assert validated["policy_recommendation"]["policy"] == "exact"
    assert (
        validated["policy_recommendation"]["reason"]
        == "deterministic_correlation_key"
    )
    assert "first_after" in validated["policy_recommendation"]["compatible_policies"]
    assert any(
        warning["code"] == "TARGET_PROCESS_WILL_BE_MODIFIED"
        for warning in validated["warnings"]
    )

    check_skill(workspace, binary)
    check_schemas(workspace)
    check_installation_docs(workspace)
    check_readme_art(workspace)
    documented = check_documented_flags(
        binary, [workspace / "README.md", *sorted((workspace / "docs").glob("*.md"))]
    )
    assert {"doctor", "discover", "validate", "measure"} <= documented, sorted(documented)
    print(
        json.dumps(
            {
                "schema_version": "2.0",
                "ok": True,
                "agents": ["claude", "codex", "cursor"],
                "commands": sorted(STABLE_COMMANDS),
                "schemas": len(list((workspace / "schemas").glob("*.schema.json"))),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
