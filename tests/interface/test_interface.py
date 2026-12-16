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
SKILL_NAME = "xprobe-perf-profiling"
SKILL_PATH = f"skills/{SKILL_NAME}/SKILL.md"
SKILL_WORD_BUDGET = 2000
SKILL_TOTAL_WORD_BUDGET = 12000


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
    release_match = re.search(
        r"^version=\$\{XPROBE_VERSION:-([^}]+)\}$", installer, re.MULTILINE
    )
    assert release_match is not None
    return release_match.group(1)


def check_documented_flags(
    binary: pathlib.Path, documents: list[pathlib.Path]
) -> set[str]:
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
                    help_flags[subcommand] = set(
                        re.findall(r"--[a-z][a-z0-9-]*", help_text)
                    )
                for flag in re.findall(r"(?<!\S)--[a-z][a-z0-9-]*", line):
                    assert flag in help_flags[subcommand], (
                        document.name,
                        subcommand,
                        flag,
                    )
    return set(help_flags)


# Backticked tokens in data-format.md that are values, tools, or flags rather
# than schema property names.
DATA_FORMAT_VALUES = {
    "inverted_pairs",
    "max_inversion_ns",
    "unnamed_ranges",
    "unknown_domain_ranges",
    "jq",
    "xprobe",
    "measure",
    "good",
    "caution",
    "info",
    "completed",
    "timed_out",
    "exact",
    "entry",
    "exit",
    "host_monotonic",
    "pinned",
    "device",
    "managed",
    "cupti_normalized_to_host_monotonic",
    "cupti",
    "pageable",
    "inactive",
    "unsupported",
    "kernel",
    "memcpy",
    "memset",
    "tracepoint",
    "marker",
    "gpu_kernel_start",
    "gpu_kernel_end",
    "gpu_memcpy_start",
    "gpu_memcpy_end",
    "gpu_memset_start",
    "gpu_memset_end",
    "cuda_api_entry",
    "cuda_api_exit",
    "nvtx_range_start",
    "nvtx_range_end",
    "host_function_entry",
    "host_function_exit",
    "kernel_function_entry",
    "kernel_function_exit",
    "syscall_entry",
    "syscall_exit",
    "python_gc_start",
    "python_gc_end",
    "longest_ns",
    "idle_ns",
    "span_ns",
    "compute_ns",
    "communication_only_ns",
    "by_name",
    "p50",
    "p95",
}

EVENT_ATTRIBUTES = {
    "start_unknown",
    "cuda_api_name",
    "cuda_api_domain",
    "src_memory",
    "dst_memory",
    "name_complete",
    "graph_id",
}

ALL_RESULT_SCHEMAS = [
    "measurement-result",
    "measurement-graph-result",
    "python-sample-result",
    "trigger-result",
    "aggregate-inventory-result",
    "cpu-sample-inventory-result",
    "syscall-aggregate-result",
    "triage-result",
    "error",
]

DATA_FORMAT_SECTIONS = {
    "Stdout & artifact paths by mode": ALL_RESULT_SCHEMAS,
    "Event JSONL (`*.jsonl`)": ["event"],
    "Capture manifest (`<artifact>.manifest.json`)": ["capture-manifest"],
    "CPU sample JSONL (`--cpu-sample`)": [
        "cpu-sample-record",
        "cpu-sample-inventory-result",
    ],
    "Python sample JSONL (`--python-sample`)": [
        "python-sample-record",
        "python-sample-result",
    ],
    "Inventory, measurement, triage, and quality fields": ALL_RESULT_SCHEMAS,
    "Bundled analyzer (`scripts/analyze_trace.py`)": [],
    "One-off script recipes & RSI loops": ALL_RESULT_SCHEMAS
    + ["capture-manifest", "event"],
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


def check_json_blocks(documents: list[pathlib.Path]) -> None:
    """Every ```json block in the Skill parses as valid JSON or JSONL."""
    for document in documents:
        for block in re.findall(r"```json\n(.*?)```", document.read_text(), re.DOTALL):
            text = block.strip()
            try:
                json.loads(text)
            except json.JSONDecodeError:
                for line in text.splitlines():
                    if line.strip():
                        json.loads(line)


def check_artifact_fields(
    workspace: pathlib.Path, reference: pathlib.Path, analyzer: pathlib.Path
) -> None:
    """Every field cited in data-format.md prose exists in the schemas or analyzer."""
    analyzer_text = analyzer.read_text()
    event_source = (workspace / "xprobe/protocol/src/event.rs").read_text()
    assert '"start_unknown"' in event_source
    python = json.loads(
        (workspace / "schemas/python-sample-result.schema.json").read_text()
    )
    assert resolve_path(python, python, ["inventory", "gil_stack_groups"])
    assert not resolve_path(python, python, ["collection", "gil_stack_groups"])

    sections = re.split(r"^## (.+)$", reference.read_text(), flags=re.MULTILINE)
    assert set(sections[1::2]) == set(DATA_FORMAT_SECTIONS), sections[1::2]
    for title, body in zip(sections[1::2], sections[2::2]):
        prose = re.sub(r"```.*?```", "", body, flags=re.DOTALL)
        schemas = [
            json.loads((workspace / f"schemas/{name}.schema.json").read_text())
            for name in DATA_FORMAT_SECTIONS[title]
        ]
        names = (
            set().union(*(schema_fields(schema)[0] for schema in schemas))
            if schemas
            else set()
        )
        for cited in re.findall(r"`([a-z_][a-z0-9_.\[\]]*)`", prose):
            if cited.endswith((".py", ".jsonl")):
                continue
            parts = [
                part
                for part in re.split(r"[.\[\]]", cited)
                if part and not part.isdigit()
            ]
            if all(
                part in DATA_FORMAT_VALUES or part in EVENT_ATTRIBUTES for part in parts
            ):
                continue
            if not schemas:
                assert all(f'"{part}"' in analyzer_text for part in parts), (
                    title,
                    cited,
                )
            elif len(parts) > 1 and "." in cited:
                if parts[0] == "attributes" and parts[1] in EVENT_ATTRIBUTES:
                    continue
                if parts[0] == "details" and parts[1] in DATA_FORMAT_VALUES:
                    continue
                assert any(resolve_path(schema, schema, parts) for schema in schemas), (
                    title,
                    cited,
                )
            else:
                assert all(part in names for part in parts), (title, cited)


def check_skill(workspace: pathlib.Path, binary: pathlib.Path) -> None:
    skill_path = workspace / SKILL_PATH
    skill_root = skill_path.parent.resolve()
    skill = skill_path.read_text()
    frontmatter = re.match(r"^---\n(.*?)\n---", skill, re.DOTALL)
    assert frontmatter is not None
    assert re.search(
        rf"^name: {re.escape(SKILL_NAME)}$", frontmatter.group(1), re.MULTILINE
    )
    assert re.search(r"^description: .+", frontmatter.group(1), re.MULTILINE)

    # The entry point stays short; details live in linked references.
    references = sorted((skill_root / "references").glob("*.md"))
    assert len(skill.split()) <= SKILL_WORD_BUDGET, len(skill.split())
    total = len(skill.split()) + sum(len(path.read_text().split()) for path in references)
    assert total <= SKILL_TOTAL_WORD_BUDGET, total

    # Every link resolves inside the Skill, and every reference is reachable.
    for document in [skill_path, *references]:
        for relative_link in re.findall(r"\]\(([^)]+)\)", document.read_text()):
            target = (document.parent / relative_link).resolve()
            assert target.is_relative_to(skill_root), (document, relative_link)
            assert target.is_file(), (document, relative_link)
    skill_links = {
        (skill_root / link).resolve() for link in re.findall(r"\]\(([^)]+)\)", skill)
    }
    assert {path.resolve() for path in references} <= skill_links, "orphaned reference"

    # Entry point links to references, analyzer, and core entry modes.
    normalized_skill = re.sub(r"\s+", " ", skill)
    for required in (
        "measure --spec",
        "measure --input",
        "validate",
        "quality.verdict",
        "references/data-format.md",
        "references/selectors.md",
        "scripts/analyze_trace.py",
    ):
        assert required in normalized_skill, required

    # Every documented xprobe command uses flags its subcommand accepts.
    check_documented_flags(binary, [skill_path, *references])
    check_json_blocks([skill_path, *references])

    analyzer = skill_root / "scripts/analyze_trace.py"
    check_artifact_fields(workspace, skill_root / "references/data-format.md", analyzer)
    assert analyzer.is_file()
    assert os.access(analyzer, os.X_OK)
    assert not list(skill_root.rglob("__pycache__"))
    assert not list(skill_root.rglob("*.pyc"))

    # Examples are valid templates for spec-based modes.
    modes = set()
    for example in sorted((skill_root / "examples").glob("*.json")):
        specification = json.loads(example.read_text())
        if "edges" in specification:
            assert specification["schema_version"] == "3.0", example
            modes.add("graph")
            names = set(specification["endpoints"])
            for edge in specification["edges"]:
                assert {edge["from"], edge["to"]} <= names, example
            continue
        assert specification["schema_version"] == "2.0", example
        mode = specification.get("measurement_mode", "exact")
        modes.add(mode)
        assert specification["max_events"] > 0, example
    assert {"exact", "graph"} <= modes, sorted(modes)

    openai_yaml = (skill_root / "agents/openai.yaml").read_text()
    assert 'display_name: "Xprobe Performance Profiling"' in openai_yaml
    assert f"${SKILL_NAME}" in openai_yaml


def check_readme_art(workspace: pathlib.Path) -> None:
    """README art is generated; committed SVGs must match the renderer."""
    with tempfile.TemporaryDirectory(prefix="xprobe-art-") as directory:
        subprocess.run(
            [
                sys.executable,
                "-I",
                workspace / "scripts/render-readme-art.py",
                directory,
            ],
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
    for asset in (
        "docs/assets/xprobe-flow-light.svg",
        "docs/assets/xprobe-flow-dark.svg",
    ):
        assert asset in readme, asset


def check_schemas(workspace: pathlib.Path) -> None:
    schema_paths = sorted((workspace / "schemas").glob("*.schema.json"))
    assert schema_paths
    for path in schema_paths:
        schema = json.loads(path.read_text())
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        # A JSONL record with several line shapes lists them in anyOf; each
        # shape is a closed object like any other document.
        shapes = [
            schema["$defs"][variant["$ref"].removeprefix("#/$defs/")]
            for variant in schema.get("anyOf", [])
        ] or [schema]
        for shape in shapes:
            assert shape["type"] == "object", path
            assert shape["additionalProperties"] is False, path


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
        assert "npx skills add itdevwu/xprobe" in document, relative_path
    installation = (workspace / "docs/installation.md").read_text()
    assert "npx skills@1 add" in installation
    assert f"/v{release}/" in installation
    assert f"/skills/{SKILL_NAME}" in installation


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_interface.py <xprobe-binary>")

    workspace = pathlib.Path(__file__).resolve().parents[2]
    binary = (workspace / sys.argv[1]).resolve()
    help_result = subprocess.run(
        [binary, "--help"], check=True, capture_output=True, text=True
    )
    # Subcommands are the "Commands:" section, up to the next blank line.
    lines = help_result.stdout.splitlines()
    start = lines.index("Commands:") + 1
    end = next((index for index in range(start, len(lines)) if not lines[index].strip()), len(lines))
    commands = {line.split()[0] for line in lines[start:end]}
    commands.discard("help")
    assert STABLE_COMMANDS == commands, {"commands": sorted(commands)}

    doctor = run_json(binary, ["doctor"])
    assert "capabilities" in doctor and "checks" in doctor
    with tempfile.TemporaryDirectory(prefix="xprobe-interface-") as directory:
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
            "cuda:kernel_start:name~xprobe_interface_kernel.*",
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
    assert {"doctor", "discover", "validate", "measure"} <= documented, sorted(
        documented
    )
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
