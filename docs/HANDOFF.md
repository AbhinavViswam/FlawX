# Handoff log

**Append-only.** Newest entry at the bottom. Every session ends with an entry, even if it was interrupted.

Template:
```
## YYYY-MM-DD · <agent name/model> · Task(s): FX-xxx
**Done:** what was completed (files touched)
**In progress / unfinished:** exact state, what is stubbed, what's not wired
**Checks:** ruff ✅/❌ · mypy ✅/❌ · pytest ✅/❌ (N passed)
**New deps / pinned tool versions:** ...
**Gotchas:** surprises, tool quirks, Windows issues
**Next:** the single most useful next task and why
```

---

## 2026-12-04 · Claude (Opus 5.5) · Task(s): project setup
**Done:** Created the folder structure, stub modules (docstrings only, no logic), pyproject.toml,
LICENSE (Apache-2.0), NOTICE, THIRD_PARTY_NOTICES.md, flawx.example.yml, AGENTS.md, CLAUDE.md,
README.md, docs/PLAN.md, CHECKS.md, ARCHITECTURE.md, FINDING_SCHEMA.md, TASKS.md, DECISIONS.md (ADR-001..008).
**In progress / unfinished:** No functional code yet. `cli.py` has no `app` object, so the
`flawx` console script won't work until FX-001.
**Checks:** n/a (no code). No git repo; the human owns git.
**New deps / pinned tool versions:** Declared in pyproject only; not installed yet.
**Gotchas:** The project currently lives inside a OneDrive folder. Sync can lock files and slow
down Docker mounts; the human may move it (e.g. to `C:\dev\flawx`). All paths in the docs are relative.
**Next:** FX-001 (bootstrap), then FX-002. FX-019 (demo app) has no dependencies and can run in parallel.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-001, FX-002, FX-003, FX-004, FX-005 (M0 complete)
**Done:** The human asked for the whole M0 phase; the tasks were done one at a time, in order.
- FX-001: `cli.py` (Typer `app`, global `-v/--verbose`, `version`, placeholder `scan [PATH] [--url]`
  → FX-020, `ui` → FX-030, both exit 1 with the task ID), `log.py` (`setup_logging`), `__main__.py`,
  NullHandler in `__init__.py`.
- FX-002: `models.py` (enums, flat `Location` with per-kind required-field validation and `/` path
  normalization, `Finding`, `CoverageEntry`, `Scan`, `truncate_evidence` to 2 KB, `Severity.rank`),
  `core/fingerprint.py` (`compute_fingerprint`, `normalize_url`). ADR-009 added.
- FX-003: `config.py` (`Config` + sections mirroring `flawx.example.yml`, `extra="forbid"`,
  `load_config(project_root, config_path, overrides, env)`, `${VAR}` expansion, dotted overrides,
  readable `ConfigError`). A test asserts the example file == the defaults.
- FX-004: `runners/base.py` (`ToolSpec` + `TOOLS` registry for 7 tools, `ToolResolver`, `docker_argv`,
  `run_docker` with named container + `docker rm -f` on timeout, `rewrite_localhost_for_docker`,
  `run_command` → `ProcessResult`, `UnitResult`), `flawx doctor` (rich table).
- FX-005: `core/safety.py` (`classify_host`, `check_target` → `SafetyDecision`, `is_owned`,
  `RequestBudget` + `RequestCapExceeded`, `LOCAL_LIMITS`/`PUBLIC_LIMITS`).
- Docs: README "Development" section, ARCHITECTURE (fingerprint and safety details), TASKS (new FX-006, FX-007).
**In progress / unfinished:** Nothing is wired into `flawx scan` yet (that's FX-020).
`Config` is not used by the CLI yet. No Docker image tags are pinned: `TOOLS[*].image_tag` is `None`,
so each adapter task must pin its own tag. The opengrep Docker image is still unknown (FX-012).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ (src only, strict) · pytest ✅ (113 passed)
**New deps / pinned tool versions:** none added. Installed on Python 3.14.6: typer 0.29.3,
pydantic 2.14.4, rich 15.0.0, ruff 0.17.6, mypy 2.4.1, pytest 9.2.0.
**Gotchas:**
- The project has moved out of OneDrive to `C:\DILSHA\ABHI\flawx`, so the earlier OneDrive warning
  no longer applies. The human has set up git and a GitHub remote.
- `Grade` enum has A, B, C, D, E, F (superset of "A–F"); FX-015 decides which ones are used.
- Linux Docker uses `--network host`; Windows/macOS rewrite localhost to `host.docker.internal`.
- On Windows a timeout kills only the direct child process (see FX-007).
- `mypy` config checks `src/flawx` only, not `tests/`.
**Next:** M0 is done. Several tasks are unblocked now and can run in parallel with separate files:
FX-010/011/012 (Gitleaks/Trivy/Opengrep adapters), FX-015, FX-016, FX-017, and FX-019 (demo app).
FX-012 is the most valuable one next, because it unblocks the rule pack (FX-013).
