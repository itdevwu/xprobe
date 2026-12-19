# xprobe engineering rules

## Sources of truth

- Code, tests, and `schemas/` define implemented behavior.
- `README.md` and `docs/` describe current behavior. Rewrite stale sections in
  place instead of appending historical version notes, and keep version strings
  matched across manifests and docs.
- Write docs, Skills, and comments in plain, direct engineering prose — skip
  defensive disclaimers, walls of text, and jargon filler (e.g. "contracts",
  "gates", repeating "bounded"). When documenting upstream driver/CUPTI quirks
  or observation overhead, state the exact condition and workaround neutrally.
- Keep external user feedback private: never commit unapproved customer
  hardware specs, internal model/operator names, or proprietary workloads into
  docs, Skills, examples, or tests (public benchmark hardware and workloads
  live in `benchmarks/` and `docs/benchmarks.md`).
- Verify bug reports and review claims against code and tests before changing
  or documenting anything.

## Architecture & boundaries

- The public CLI is strictly `doctor`, `discover`, `validate`, and `measure`.
  Do not add a daemon or persistent service unless a concrete workflow cannot
  be expressed with these four commands.
- Crate layout: public types and JSON schemas in `xprobe/protocol`,
  deterministic Linux logic in `xprobe/core`, collection in `xprobe/collector`,
  matching in `xprobe/correlator`, export in `xprobe/exporter`, and CLI
  orchestration in `xprobe/cli`.
- Keep eBPF and CUPTI callback hot paths bounded and free of blocking I/O.
- Resolve arch-specific syscall names in `core`. In BPF, filter PID and syscall
  number before reading scalar registers or reserving a record. Arm multi-link
  collectors only after every link attaches.
- Resolve runtime probes from mapped binary capabilities, not process names.
  libbpf USDT attachment needs its support maps even when marker arguments are
  not read.

## Safety & error handling

- Return malformed data, unexpected I/O, command failures, and cleanup failures
  explicitly; never substitute defaults or partial success.
- Prefer warnings and actionable failure clues over hard blocks when a check is
  heuristic (e.g. selector naming traps): explain what may go wrong and emit
  deterministic hints rather than locking out unexpected valid workloads.
- Identify processes by PID plus procfs start time and re-verify around attach.
- Every attach and injection path must restore target state on failure and have
  deterministic cleanup tests.
- `validate` is read-only. `measure` injects CUPTI only after validation
  reports `injection_required`, logs the mutation, and emits a JSON warning.
- Stop CUPTI logically after collection; never `dlclose` the injected agent.
- Once NVTX dispatch is routed (at startup via `NVTX_INJECTION64_PATH` or
  online when capture starts), keep the CUPTI subscriber mapped and registered;
  logical stop disables callback domains instead of unsubscribing.
- Correlate NVTX IDs in order: thread range keys reuse push levels, and a
  capture may end with one range open — keep earlier closed pairs and report
  only the trailing start as unmatched.
- Never read pointer-referenced payloads, environment variables, or GPU buffer
  data by default. Named tracepoints record identity and timestamps only unless
  a versioned scalar payload is explicitly added. Never label temporal
  correlation as exact causality.
- Treat sampled hotspot shares as estimates, and preserve sample loss, stack
  truncation, thread/symbol coverage, and native fallback when Python symbols
  are unavailable.

## Agent Skill

- Use `skills/xprobe-perf-profiling/SKILL.md` for profiling tasks.
- Keep `SKILL.md` scannable with progressive disclosure into `references/*.md`,
  covering idle/stalls, busy-GPU efficiency, and cross-regime/before-after
  diffs. Explain cause-and-effect risks instead of hard "must/never" rules or
  fixed investigation playbooks.
- Keep reusable analysis in `analyze_trace.py` deterministic and
  framework-agnostic (measurable timeline, launch-geometry, memory, NVTX, and
  diff facts — never hardcoded model/kernel heuristics, guessed rooflines
  without tensor shapes, or "bug" verdicts); leave domain interpretation and
  orchestration to the caller.
- Skill tests check links, CLI flags, and cited schema fields instead of
  pinning prose.
- User docs point to skills.sh (`npx skills add itdevwu/xprobe`), which
  installs from `master`. To develop or test the Skill, install from the local
  checkout or a GitHub tag URL.

## Releases & git

- Prefer native git operations (local `rebase`, fast-forward pushes, plain
  `tag`) over GitHub web actions, which can rewrite commits.
- Start post-release work on a dedicated branch and open a pull request for
  it, so changes stay reviewable and reach the release notes. Land it by
  rebasing locally (`git rebase origin/master`) and fast-forwarding `master`
  (`git push origin <branch>:master`), so `master` keeps the branch's exact
  commits; the PR then shows as merged. Never use GitHub's "Rebase and
  merge" or "Squash and merge": they rewrite every commit, changing its SHA.
  Tags always point at commits on `master`.
- Use emoji conventional commits, e.g. `🐛 fix: restore target registers`, and
  pass `just lint-commits` (subject ≤ 72 chars, body wrapped ≤ 80 chars).
- Build Linux release artifacts with `scripts/build-release.sh`: the CUPTI
  Agents in NVIDIA's Rocky Linux 8 CUDA images and the CLI in
  manylinux_2_28, with a `GLIBC_2.28` ceiling for the CLI and every shipped
  Agent `.so`. Follow `docs/releasing.md` to verify the public archive,
  digest, installation, and ELF compatibility before marking a release
  complete.
- Change the Rust version in `rust-toolchain.toml` only in a dedicated commit,
  then rerun lint and tests.

## Verification

- Run `just` inside the `xprobe-dev` Mamba environment from `environment.yml`
  (e.g. `mamba run -n xprobe-dev just test`); a bare shell may lack Clang,
  Ninja, or autotools. Set `PYTORCH_ENV` (from `environment-pytorch.yml`) for
  PyTorch live tests and `just test-release-live`.
- Rust changes: `just fmt-check`, `just lint`, `just test`.
- CLI, schema, docs, or Skill changes: `just test-interface` (includes
  deterministic fixture tests for bundled Skill scripts).
- Subsystem live tests (run matching recipe for touched code): `test-bpf-live`,
  `test-cupti-live`, `test-cupti-graph-stress-live` and
  `test-cupti-graph-trace-live` (each with a `-cuda12` variant),
  `test-nvtx-live`, `test-injection-live`, `test-inject-agent-live` (no GPU;
  also on aarch64), `test-multisource-live`, `test-trigger-live`,
  `test-python-sample-live` (when adding a CPython minor version, regenerate
  `tests/integration/python-layout/expected.json` from its headers).
- Benchmarks (run matching recipe when touching hot paths or orchestration):
  `benchmark-gpu`, `benchmark-aggregate`, `benchmark-multiprocess`,
  `benchmark-python-sampling`, `benchmark-pytorch`.
