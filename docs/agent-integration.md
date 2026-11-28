# Agent integration

xprobe exposes four CLI commands, strict versioned JSON/JSONL, JSON Schemas, and
one canonical Agent Skill. It does not call model APIs or run a daemon.

The canonical Skill lives at `skills/xprobe-perf-profiling/SKILL.md`.
`AGENTS.md`, `CLAUDE.md`, and `.cursor/rules/xprobe.mdc` point to it without
duplicating command lists or schema rules.

## Install the Skill

The Skill follows the open Agent Skills format and works with Codex, Claude
Code, Cursor, and compatible clients:

```bash
npx skills@1 add \
  https://github.com/itdevwu/xprobe/tree/v0.7.0-dev.2/skills/xprobe-perf-profiling \
  --global
```

For automation, add `--agent codex|claude-code|cursor --copy --yes`. Omit
`--global` for repository-scoped installation. Install the complete directory so
`references/`, `examples/`, and `scripts/analyze_trace.py` remain available.

The Skill focuses on what agents need to get right on the first try: exact
stdout and JSONL artifact shapes (`references/data-format.md`), selector/graph
syntax (`references/selectors.md`), composable one-off Python scripting recipes
(cross-source, cross-process `CLOCK_MONOTONIC` alignment, `wall_clock` log
joining, and RSI before/after diffs), and hard runtime limits.

## Contract test

```bash
just test-agent-contract
just test-skill-install
```

The suite verifies that the public CLI is exactly `doctor`, `discover`,
`validate`, and `measure`, invokes them in strict JSON mode, validates all
checked-in JSON schemas, runs the bundled `analyze_trace.py` fixture tests,
and checks the Skill: word budget, link resolution, no orphaned references,
every documented `xprobe` flag against `--help`, every cited artifact field
against `schemas/`, and example spec validity. `test-skill-install` runs the
real third-party `skills` CLI in isolated home directories and verifies
byte-for-byte copies for Codex, Claude Code, and Cursor.
