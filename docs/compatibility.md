# Compatibility

What stays stable between xprobe releases, starting with 0.7.7, and what may change. Versions are `0.MINOR.PATCH`: a patch release (0.7.6 → 0.7.7) keeps everything below that is marked stable, and a minor release (0.7 → 0.8) may change it, with the change listed in its release notes.

## CLI

Stable within a minor release:

- The four commands, `doctor`, `discover`, `validate`, and `measure`, and their documented options. A patch release adds options and selectors; it does not remove or rename one, or change what an existing one means.
- Error codes (`error.code`) and exit codes. A patch release may add an error code for a new failure.
- Defaults that change a result's meaning, such as sampling rates and pairing policies.

Not stable: human-readable output (stdout on a terminal, stderr lines), warning and error message text, option order in `--help`, the Chrome trace layout (`--format chrome`, a viewing format), and undocumented environment variables.

## JSON results and artifacts

Every result, artifact line, and manifest carries `schema_version`; [CLI reference](cli-reference.md#output) lists them, and `schemas/` holds the JSON Schemas.

- Within a schema major version, a release keeps every field, its type, and its meaning. It may add fields, enum values for status and quality fields, and warning or quality issue codes.
- A change to an existing field raises the schema major version, and only in a minor release.
- The schemas reject unknown fields. Validate output against the `schemas/` of the release that produced it, or ignore fields your code does not use.
- `measure --input` reads artifacts from the same or an earlier release with the same schema major version. An earlier xprobe rejects an artifact carrying fields it does not know.

## CUPTI Agent

The CLI talks to the Agent over a control protocol and reads captures in a binary format, each with its own version; both are unchanged across 0.7.x. Features added since then are flagged in the capture header.

- A target keeps an Agent once it is loaded, so a newer CLI may find one from an earlier release. With the same protocol and format versions, features both support work; data that Agent does not collect is absent from the result (for example, `cuda.kernel_resources` before 0.7.5), and a capture asking for an event kind it does not know (for example, `cuda:graph_*` before 0.7.3) fails when it arms. Restart the target to load the current Agent.
- An earlier CLI fails when the Agent in the target uses a feature it does not know. Upgrade xprobe.
- A change to the protocol or format version happens only in a minor release. A CLI then refuses an Agent with a different version; restart the target so it loads the new Agent.

## Agent Skill

- `SKILL.md` and `references/` may change in any release. They describe the CLI of the same release; to match an older CLI, [pin the Skill](installation.md#ai-agent-skill) to its release.
- `scripts/analyze_trace.py` reports `analysis_version` and may change in any release. Within a major `analysis_version` (currently `1.x`), it keeps every output field and its meaning and only adds fields; a change to an existing field raises the major version.

## Platforms

Linux x86_64 and aarch64 with glibc 2.28 or newer, CUDA/CUPTI 12.x and 13.x, and CPython 3.9–3.15 for `--python-sample` (free-threaded builds are refused). Dropping a platform or version happens only in a minor release.

## Security fixes

Security fixes go into a patch release of the latest minor version; see [SECURITY.md](../SECURITY.md).
