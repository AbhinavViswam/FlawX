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

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-017
**Done:**
- `report/json_out.py`: `scan_to_json`, `write_json`, `load_json`. The JSON report is the `Scan`
  model as-is, with every field present.
- `report/sarif.py`: `scan_to_sarif`, `scan_to_sarif_json`, `write_sarif`. The full FlawX→SARIF
  mapping is documented in the module docstring:
  - levels, and `security-severity` for GitHub;
  - tags (security, category, CWE-n, OWASP-…);
  - `partialFingerprints["flawx/v1"]`;
  - `baselineState`, with suppressions for ignored findings;
  - physical locations (relative to `%SRCROOT%`) for files and manifests, logical locations for
    url, domain, image and package;
  - optional `originalUriBaseIds`.
- Tests: `tests/unit/test_report_json_sarif.py` (20 tests).
**In progress / unfinished:** Not wired into `flawx scan` yet (FX-020). The SARIF output is
structurally tested but **not validated against the official schema**; that's new task FX-023.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (133 passed)
**New deps / pinned tool versions:** none.
**Gotchas:**
- The human chose FX-017 before FX-012 because Opengrep isn't installed and has no official Docker
  image. FX-012 needs real recorded Opengrep output, so ask the human before downloading the
  Opengrep binary.
- GitHub code scanning may want a physical location for every result; FX-052 should check how it
  handles results that only have logical locations (URL and domain findings).
**Next:** Two tasks need no external tools: FX-015 (dedupe + scoring + grade) and FX-016 (SQLite).
FX-012 can start once Opengrep is available.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-012
**Done:**
- `parsers/opengrep.py`: `parse(output, root) -> OpengrepParseResult(findings, errors, version,
  files_scanned)`. It never raises: bad records are skipped with a warning and garbage input returns
  an error. The rule-metadata mapping table is in the module docstring:
  - `flawx-check-id` becomes `rule_id`;
  - `cwe` and `owasp` are parsed from strings or lists;
  - optional `flawx-category` and `flawx-severity`;
  - results without a mapping are still reported, with a warning;
  - `is_ignored` (nosemgrep) results are dropped.
- `runners/opengrep.py`: `run(target, exclude, rules_dir, timeout, resolver) -> UnitResult`.
  - Runs `opengrep scan --config <local dir> --json --quiet --exclude … .` with cwd = the target.
  - `--config` is always a local directory, never `auto`, a registry name or a URL, because those
    would contact the Semgrep Registry.
  - It's skipped when Opengrep or the rules are missing.
  - It's marked failed when the exit code isn't 0 or 1 and there are no findings.
  - `default_rules_dir()` = `$FLAWX_OPENGREP_RULES` or `<repo>/rules/opengrep`.
- `runners/base.py`: `UnitResult.status: CoverageStatus` (additive, default `ran`); the opengrep
  `ToolSpec` comment now says there's no official image.
- Fixtures: `tests/fixtures/opengrep/`. These are real Opengrep 2.1.0 outputs (findings, empty,
  partial parse error, invalid rule) plus the sample projects and test-only rules used to record
  them. Its README has the exact recording command.
- Tests: `tests/unit/test_parser_opengrep.py`.
  - 21 unit tests use the recorded fixtures and a fake `opengrep` that prints them.
  - 1 `integration` test runs the real binary and checks its fingerprints equal the fixture's.
- Docs: AGENTS.md rule 10 (the `tools/` folder, added this session at the human's request),
  the AGENTS.md rule-metadata line, the ARCHITECTURE tool table, and TASKS (new FX-024).
**In progress / unfinished:**
- `rules/opengrep/` is still empty, so a real scan is skipped with "no Opengrep rules (FX-013)".
- Not wired into `flawx scan` yet (FX-020).
- The rules aren't packaged into the wheel yet (FX-024).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (154 passed, 1 skipped = integration
without opengrep on PATH) · `pytest -m integration` with opengrep on PATH ✅
**New deps / pinned tool versions:** Opengrep **2.1.0** (Windows build) in
`tools/opengrep_windows_x86/`, downloaded by the human. No Python deps added.
**Gotchas:**
- Opengrep prefixes `check_id` with the config folder name (`rules.flawx-js-001-…`); the parser
  uses the last segment as `tool_rule_id`.
- On Windows, result paths use `\`; `Location` normalizes them to `/`.
- A file that fails to parse still exits 0, with a `PartialParsing` error in the JSON.
- A rule parse error exits 2.
- Opengrep isn't on the human's PATH yet. Prepend it for your session (see AGENTS.md rule 10).
- The default `pytest` run also collects `integration` tests; they skip when the tool is missing.
**Next:** FX-013 (the FlawX JS/TS rule pack, Q-profile rules from CHECKS.md, each with a
`rules/opengrep/tests/` file). It's now unblocked and Opengrep is available to test the rules
(`opengrep test` / `--test`). FX-015, FX-016 and FX-019 also need no external tools.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-013
**Done:**
- The first FlawX rule pack: 11 Opengrep rules in `rules/opengrep/javascript/`, one rule per file,
  each file named after its rule id. They cover every Q-profile FX-JS/FX-NX check except FX-NX-003,
  which is a native check (FX-021):
  - FX-JS-001 SQLi (concat/template literal in query/execute/raw/$queryRawUnsafe, including via a variable);
  - FX-JS-003 command injection (child_process exec/execSync, spawn with shell:true; require,
    import and destructured forms);
  - FX-JS-004 eval/new Function/vm/string setTimeout;
  - FX-JS-020 dangerouslySetInnerHTML;
  - FX-JS-021 DOM sinks;
  - FX-JS-030 jwt.decode without verify in the same function;
  - FX-JS-032 hardcoded JWT/session/cookie secrets;
  - FX-JS-036 cookie without httpOnly/secure;
  - FX-JS-040 CORS credentials + any/reflected origin;
  - FX-JS-046 TLS verification off;
  - FX-NX-006 productionBrowserSourceMaps.
- Test files in `rules/opengrep/tests/`, with `// ruleid:` and `// ok:` cases, including false-positive
  guards such as `regex.exec`, Prisma tagged `$queryRaw`, sanitized HTML and env-based secrets.
- `tests/unit/test_rules_opengrep.py`. Its unit tests read only the YAML and check:
  - one rule per file, with the file named after the rule;
  - the required metadata is present and valid;
  - each rule matches its CHECKS.md row (severity and CWE);
  - each rule has an annotated test file;
  - every Q-profile check is covered.
  Its integration test runs `opengrep test`.
- CHECKS.md: the 11 checks are now `done`. AGENTS.md section 4: the rule-test command, plus a
  warning never to use `--validate` or `--config auto`.
**In progress / unfinished:** Not wired into `flawx scan` yet (FX-020). The rules are pattern-based
(no taint tracking), so confidence is mostly MEDIUM. FX-022 can add taint mode for the S-profile rules.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (200 passed, 2 skipped = integration) ·
`pytest -m integration` with opengrep on PATH ✅ · `opengrep test` 11/11 ✅
**New deps / pinned tool versions:** none. Opengrep 2.1.0 is from `tools/`.
**Gotchas:**
- `opengrep --validate` runs `p/semgrep-rule-lints` from the Semgrep Registry, which is a network
  call. Use `opengrep test` only.
- In YAML, quote any pattern containing `{...: ...}` or JSX, or it fails to parse.
- In `patterns`, a branch that has only `metavariable-pattern` or only `pattern-inside` is invalid
  ("needs a positive term"); repeat the `pattern-either` of calls inside each branch.
- `function $F(...)` doesn't match anonymous `function (...)`; add both forms.
- Running `runners/opengrep.run()` on `tests/fixtures/opengrep/project` with the real pack finds
  FX-JS-001 ×2, FX-JS-003 and FX-JS-004.
**Next:** FX-015 (dedupe + scoring + grade), FX-016 (SQLite) or FX-019 (demo app). None of them
needs a download. FX-019 is the most useful next one: it's the target for the M1 end-to-end test,
and these rules can be checked against it straight away.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-019
**Done:**
- `demo/vulnerable-express/`: a deliberately vulnerable Express app. It binds to 127.0.0.1:3000
  only and uses a fake in-memory DB, so there's no real database. It has a `web/` Next.js part.
- `expected-findings.json` (format `flawx-demo-expected/1`):
  - 30 planted expectations: 22 code-mode (14 opengrep, plus trivy/gitleaks/native) and 8 url-mode.
  - `not_demonstrable` with reasons: FX-DEP-003 (we won't plant a real malicious package), and
    FX-WEB-002/006/007 (they need HTTPS; the demo is plain HTTP).
- The demo README lists every fake secret and the human-only setup steps.
- `.gitignore` now un-ignores `demo/vulnerable-express/.env` and `web/.env.production`. These are
  committed on purpose for FX-SEC-003 and FX-NX-003.
- `tests/unit/test_demo_app.py` checks that:
  - every Q check is planted or explained;
  - each planted snippet really exists;
  - the app binds to localhost;
  - `web/` has no lockfile;
  - the secrets are obviously fake;
  - (integration) Opengrep finds **exactly** the 14 expected code findings, with no extras.
**In progress / unfinished:**
- **Waiting on the human:** `package-lock.json` for the demo. They need to run
  `npm install --package-lock-only --ignore-scripts` in `demo/vulnerable-express/`. Until then the
  FX-DEP-001 entry (marked `requires`) can't be verified, and the root has no lockfile either.
- The Gitleaks, Trivy and native expectations are written but not verified, because those
  adapters don't exist yet. FX-010, FX-011 and FX-021 must check them against real tool output
  and fix `expected-findings.json` if a tool disagrees. One risk: Gitleaks' AWS rule (entropy or
  allowlist) might not match `AKIAFLAWXDEMOK3Y7Q2Z`.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (226 passed, 3 skipped = integration) ·
`pytest -m integration` with opengrep on PATH ✅ (3 passed)
**New deps / pinned tool versions:** none in Python. The demo pins old npm versions on purpose
(lodash 4.17.15, express 4.17.1, jsonwebtoken 8.5.1, …); they're never installed by agents.
**Gotchas:**
- The demo's fake secrets may trigger GitHub push protection. They're test data and can be allowed.
- `express.static` hides dotfiles by default, so the demo passes `dotfiles: "allow"` to expose `/.env`.
- To keep `expected-findings.json` stable, entries use `snippet` instead of line numbers.
**Next:** M1's remaining no-download tasks are FX-015 (dedupe/scoring/grade) and FX-016 (SQLite).
FX-010 (Gitleaks) and FX-011 (Trivy) need the human to provide the tools first (Docker pull or binary).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-015
**Done:**
- `src/flawx/core/dedupe.py`: `dedupe(findings)` makes two order-independent passes:
  1. merge findings with the same fingerprint;
  2. merge findings with the same category and location whose CWE sets overlap (transitively).
  Conservative rules: findings with no CWE need the same rule, and package findings need the same
  advisory (`tool_rule_id`). The kept finding is the worst one (severity, then confidence, then
  smallest fingerprint). `extra["merged"]` records what it absorbed, across both passes. Public
  helpers: `location_key`, `group_key` and `merge_group`.
- `src/flawx/core/scoring.py`: `risk_score` (severity weight × confidence weight),
  `effective_severity`, `summarize` (active findings, every severity, worst first), `grade` and
  `sort_findings` (risk, then severity, then a stable tie-break).
- `tests/unit/test_dedupe_scoring.py`: 35 tests.
- ADR-010 (CWE overlap instead of exact match, and the grade formula). The ARCHITECTURE.md
  "Fingerprints and dedupe" and "Scoring" sections are updated.
**In progress / unfinished:** Not wired into anything yet. FX-020 must run, after all units:
`dedupe` → (FX-050 baseline sets status) → `grade`/`summarize` → `Scan(grade=..., summary=...)`,
and reports should use `sort_findings`. CVE/GHSA alias matching (Trivy vs osv-scanner) isn't
done: the same vulnerability under two different advisory IDs still shows up twice. Do it in the
osv-scanner adapter task, for example with an `extra["aliases"]` convention.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (261 passed, 3 skipped) ·
`pytest -m integration` with opengrep ✅ (3 passed)
**New deps / pinned tool versions:** none. Opengrep 2.1.0 was used for the integration run.
**Gotchas:**
- Our own rules and other tools give different CWE lists for the same issue. Exact CWE equality
  would never merge across tools, hence the overlap rule (ADR-010).
- Sanity run: the 14 real demo Opengrep findings stay 14 after dedupe (all distinct), and the demo
  grades **F** (2 critical, 10 high, 2 medium).
- Grade thresholds are now effectively a contract for badges and CI gates. Changing them needs a
  new ADR.
**Next:** FX-016 (SQLite storage) is the last M1 task that needs no downloads. After that comes
FX-010 (Gitleaks) and FX-011 (Trivy), which need the human to provide the tools first.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-016
**Done:**
- `src/flawx/storage/db.py`: `Store(path=None)` is a context manager; the default path is
  `$FLAWX_HOME/flawx.db` or `~/.flawx/flawx.db`. Methods:
  - `save_scan` / `get_scan` (exact round-trip) / `list_scans(target, limit)` → `ScanSummary`
    (newest first) / `latest_scan` / `delete_scan` (cascade);
  - triage: `set_triage` (upsert), `get_triage`, `active_triage(now)` (leaves out expired),
    `clear_triage`.
  - helpers: `flawx_home`, `default_db_path`, `load_migrations`, `StorageError`.
- `src/flawx/storage/migrations/0001_initial.sql` is schema v1 (scans, scan_targets, findings,
  triage), plus the package `__init__.py`. Loaded with `importlib.resources`, and hatch ships the
  `.sql` in the wheel.
- `tests/unit/test_storage.py`: 13 tests (migrate, reopen, FLAWX_HOME, round-trip of every
  location kind, UTC conversion, history filter/order/limit, cascade delete, duplicate fingerprint
  writes nothing, duplicate scan id refused, DB from a newer FlawX refused untouched, triage).
- ADR-011, the ARCHITECTURE.md "Storage" section, and TASKS (FX-016 done).
**In progress / unfinished:** Not wired in. FX-020 should `save_scan` after dedupe/grade. FX-030
(dashboard) reads `list_scans`/`get_scan`. FX-050 applies `active_triage()` to set
`status=ignored`.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (274 passed, 3 skipped)
**New deps / pinned tool versions:** none (stdlib `sqlite3`).
**Gotchas:**
- The connection uses `isolation_level=None` and explicit `BEGIN IMMEDIATE`/`COMMIT`. Don't mix
  in implicit transactions.
- `save_scan` expects deduped findings. A duplicate fingerprint raises `StorageError`, which
  rolls back the whole scan.
- Times are stored as fixed-width UTC text (`%Y-%m-%dT%H:%M:%S.%fZ`). Use `format_time` and
  `parse_time`.
**Next:** M1 now needs external tools. FX-010 (Gitleaks) and FX-011 (Trivy) need the human to
provide them first (Docker image pull or binary in `tools/`). FX-014 (orchestrator) and FX-018
(HTML report) need no downloads and can go first.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-014
**Done:**
- `src/flawx/core/orchestrator.py`:
  - `Unit`, `UnitContext`, `TargetKind`, `Job`, `ScanPlan`, `OrchestratorResult`;
  - `plan()` covers profiles, the `code.scanners` switch, the `url.active` opt-in for gated
    units, and the safety guard for gated units (never bypassed). Every skip becomes a coverage
    entry with its reason.
  - `run()`: a thread pool with a deadline per unit (timeout + 5 s grace). Crashes and overruns
    become `failed` and don't block the others. Output is in plan order.
  - `scan_units()` plans and runs over `code.paths` and `url.targets`. `default_units()` registers
    Opengrep, the only adapter so far.
- `tests/unit/test_orchestrator.py`: 20 tests (profile filter, scanner switch, no target, labels
  with several targets, gated local/public/owned+confirmed, url.active never bypasses safety,
  plan order, real parallelism using a barrier, crash, timeout, unit errors, missing opengrep).
- ARCHITECTURE.md "Units" now describes the orchestrator rules. New task FX-025 (quick profile
  should run only high-confidence Opengrep rules; not done here).
**In progress / unfinished:** Not wired into the CLI (FX-020). Adapter tasks (FX-010 Gitleaks,
FX-011 Trivy, FX-021 hygiene, FX-040 web checks...) must add their `Unit` to `default_units()`.
That's the only shared edit point; keep it one line per unit to avoid conflicts.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (294 passed, 3 skipped). Manual:
`scan_units(Config(), demo, profile=quick)` with Opengrep 2.1.0 → ran, 14 findings, grade F.
**New deps / pinned tool versions:** none.
**Gotchas:**
- Threads can't be killed. A timed-out unit keeps running in the background until its own
  subprocess timeout ends it, so runners must always pass `timeout=ctx.timeout_s`.
- `plan()` resolves DNS for gated URL targets (through `check_target`). Tests inject `resolve`.
**Next:** FX-018 (HTML report) needs no downloads. Then FX-010/FX-011, which need Gitleaks and
Trivy from the human first.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-018
**Done:**
- `src/flawx/report/html.py`: `render_html(scan)`, `write_html(scan, path)`, `format_location`,
  `is_safe_link`, `CSP`, `NOT_COVERED_BY_DESIGN`. Jinja2 (already a dependency) with autoescape
  and StrictUndefined.
- `src/flawx/report/templates/report.html.j2`: one self-contained file with inline CSS, **no
  JavaScript**, no external assets, and a CSP meta tag of `default-src 'none'`. Sections:
  - header (grade badge, targets, profile, time, version, scan id);
  - per-severity summary;
  - findings, worst first (`sort_findings`) as `<details>` cards; the top 3 start open;
  - coverage table;
  - "Not covered": units that were skipped or failed, plus a fixed list of what automated
    scanning can't check.
- Untrusted text (evidence, paths, titles, notes) is always escaped. Only http(s) references
  become links (`rel="noopener noreferrer"`); others such as `javascript:` are shown as text.
- `tests/unit/test_report_html.py`: 18 tests (sections, order, XSS escaping, self-contained, empty
  scan, status, location formats, write).
**In progress / unfinished:** Not wired into the CLI; FX-020 calls `write_html` when `html` is in
`report.formats`. The hatch wheel includes `report/templates/*.j2` (`packages = ["src/flawx"]`).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (312 passed, 3 skipped). Manual: the
demo with Opengrep 2.1.0 went orchestrator → dedupe → grade → `write_html` and produced
`.flawx/demo-report.html` (25 KB, git-ignored).
**New deps / pinned tool versions:** none.
**Gotchas:** No JS on purpose (CSP). If filtering or sorting is wanted later, put it in the
dashboard (FX-030), not here.
**Next:** M1's remaining work needs tools: FX-010 (Gitleaks) and FX-011 (Trivy). The human must
provide them first. Then FX-020 wires `flawx scan` end to end.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-010
**Done:**
- `src/flawx/core/redact.py`: `mask` (`AKIA****`), `redact_private_keys`, `redact` and
  `secret_digest`.
- `src/flawx/parsers/gitleaks.py`:
  - rule mapping: `private-key` → FX-SEC-005 (CWE-321); other rules → FX-SEC-001 (working tree,
    critical for cloud/SCM/payment credentials, otherwise high) or FX-SEC-002 (history, high),
    CWE-798, A07:2021.
  - `generic-api-key` gets medium confidence.
  - Fingerprint key evidence is `rule:sha256(secret)`, and the evidence is redacted.
  - Author, email and message are dropped.
- `src/flawx/runners/gitleaks.py`:
  - `gitleaks dir .` and `gitleaks git .`, with `--exit-code 2` (2 = leaks, 1 = error) and
    `--report-path -`.
  - A temporary config extends the project's `.gitleaks.toml` (or the defaults) and allowlists
    `code.exclude`.
  - The Docker image is pinned to `zricethezav/gitleaks:v8.30.1`; Docker is used for the working
    tree only.
  - History runs only at a git repo root.
- Orchestrator units `gitleaks` (all profiles) and `gitleaks-history` (standard/deep, respects
  `code.git_history`).
- `demo/vulnerable-express/.gitleaks.toml` allowlists README.md and expected-findings.json, which
  quote the fake key.
- Fixtures in `tests/fixtures/gitleaks/`: `demo.json` (real, without the demo config, 6 records),
  `history.json` (real, author/email/message replaced) and `empty.json`.
- Tests: `test_parser_gitleaks.py` (parser, runner with a fake binary, config, exclude regex,
  integration) and `test_redact.py`. CHECKS: FX-SEC-001/002/005 done. AGENTS.md tool table now
  lists Gitleaks and Trivy.
**In progress / unfinished:** New task FX-026 covers a history scan of a subfolder target and a
history scan via Docker. The Docker working-tree path is unit-tested for argv/skip logic only
(the image was not pulled).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (342 passed, 4 skipped) ·
`pytest -m integration` with opengrep + gitleaks ✅ (4 passed). Demo via the orchestrator
(standard): gitleaks 3 + opengrep 14 = 17 findings, grade F.
**New deps / pinned tool versions:** Gitleaks 8.30.1 (binary in `tools/gitleaks_8.30.1_windows_x64/`),
image tag `v8.30.1`. No Python deps.
**Gotchas:**
- Gitleaks' AWS rule **does** match `AKIAFLAWXDEMOK3Y7Q2Z` (the earlier concern is resolved).
- The fixtures contain the fake demo secrets on purpose; tests assert that findings never do.
- Gitleaks has no `--exclude`, which is why the generated config uses an allowlist. `--config`
  overrides the project's `.gitleaks.toml`, so the generated config extends it explicitly.
**Next:** FX-011 (Trivy). The binary is in `tools/trivy_0.77.0_windows-64bit/` and the human
has downloaded its vulnerability DB. Then FX-020 wires `flawx scan`.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-011
**Done:**
- `src/flawx/parsers/trivy.py`:
  - vulnerabilities → FX-DEP-001 (package location, Trivy severity with UNKNOWN → info, the
    advisory ID as `tool_rule_id` and key evidence, an upgrade remediation);
  - failed misconfigurations → FX-CT-001/002/003 through `MISCONFIG_MAP` (catalogue severity);
    unmapped checks keep the Trivy ID (e.g. `DS-0026`);
  - `ENV`/`ARG` values are masked for FX-CT-003;
  - risky licenses (forbidden/restricted/unknown) → FX-DEP-008 (info).
- `src/flawx/runners/trivy.py`:
  - one `trivy fs` run with `--scanners vuln,misconfig[,license]`, `--format json`,
    `--exit-code 0`, and **always `--disable-telemetry --skip-version-check`**;
  - `code.exclude` → `--skip-dirs` (`x` and `**/x`);
  - Docker image `aquasec/trivy:0.77.0`, with a persistent cache in `$FLAWX_HOME/cache/trivy`.
- Orchestrator unit `trivy` (all profiles; licenses are skipped in quick).
- Fixtures `tests/fixtures/trivy/demo.json` (real, 27 vulns / 5 misconfigs / 75 MIT licenses) and
  `empty.json`. Tests in `tests/unit/test_parser_trivy.py`, including an integration test.
- `expected-findings.json`: removed the `requires` from FX-DEP-001 (the lockfile now exists).
  CHECKS: FX-DEP-001, FX-DEP-008 and FX-CT-001/002/003 are done.
**In progress / unfinished:** The Docker path is unit-tested for args/resolution only (the image
was not pulled). FX-CT-004..006 (compose, ADD URL) aren't mapped yet; Trivy has limited compose
support, so they're likely native checks later.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (368 passed, 5 skipped) ·
`pytest -m integration` with opengrep + gitleaks + trivy ✅ (5 passed). Full demo via the
orchestrator: gitleaks 3 + trivy 32 + opengrep 14 = 49 findings, grade F, ~1 s per tool.
**New deps / pinned tool versions:** Trivy 0.77.0 (binary in `tools/trivy_0.77.0_windows-64bit/`,
DB downloaded by the human 2026-12-04), image tag `0.77.0`. No Python deps.
**Gotchas:**
- Trivy sends anonymous usage data unless `--disable-telemetry` is passed. Never drop that flag
  (ADR-007).
- Trivy updates its DB itself when it's older than ~24 h, which needs network. Offline scans fail
  with a clear error until FX-0xx adds an offline/`--skip-db-update` option. Consider that for
  FX-020's flags.
- Trivy reports one finding per advisory, so lodash alone has 6 findings.
**Next:** FX-020: wire `flawx scan <path>` end to end (orchestrator → dedupe → grade → storage →
JSON/SARIF/HTML + rich summary + `fail_on` exit codes). That completes the M1 code scan.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-020
**Done:**
- `src/flawx/core/pipeline.py` (new) is the shared pipeline for the CLI and the future dashboard:
  - `run_scan`: orchestrator → dedupe → triage → sort → grade/summary → Scan → store.
  - `write_reports`, `failing_findings` and `apply_triage`.
- `src/flawx/cli.py` `scan`: flags and exit codes per **ADR-012**, a rich summary (grade,
  counts, top 10 findings, coverage table, report paths, history id). Long titles are shortened in
  the table only.
- The Gitleaks finding title is now short (`Hard-coded secret (aws-access-token)`); Gitleaks'
  long description moved to `extra.gitleaks_description`.
- Tests:
  - `test_pipeline.py`, plus `test_cli_scan.py` with the `scan_fakes.py` helpers (fake units, no
    tools);
  - `tests/integration/test_scan_demo.py` is the **M1 acceptance test**: the real
    `flawx scan demo` finds every opengrep/gitleaks/trivy entry in expected-findings.json and
    writes HTML+JSON+SARIF, with exit 1 and grade F.
- README "Scanning a project", ARCHITECTURE "Scan pipeline", ADR-012.
**In progress / unfinished:**
- **FX-027 (priority, new):** Opengrep FX-JS-032 evidence contains the hard-coded secret in clear
  text. It was found by the acceptance test, and the test documents the gap.
- Native checks (FX-021) aren't in the acceptance test yet. The markdown format is skipped until
  FX-051.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (386 passed, 6 skipped) ·
`pytest -m integration` with all 3 tools ✅ (6 passed). Manual: `flawx scan demo/vulnerable-express
-f html -f json -f sarif` gives 49 findings, grade F, exit 1, ~1 s per tool.
**New deps / pinned tool versions:** none.
**Gotchas:**
- Reports go to `<PATH>/.flawx/` by default, inside the scanned project (git-ignored in this
  repo; users may want to ignore it too).
- `flawx scan` exits 2 when no tool ran, e.g. on a fresh machine. `flawx doctor` explains why.
**Next:** FX-030, the dashboard (`flawx ui`). The human asked for the UI next. Reuse
`core/pipeline.run_scan` + `storage.db.Store` and do not duplicate the pipeline. FX-027 should
follow soon.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-027
**Done:**
- `parsers/opengrep.py`: findings in the `secrets` category get masked evidence:
  - The values of secret-like metavariables (`$SECRET`, `$TOKEN`, `$PASSWORD`, `$API_KEY`...)
    are masked with `core/redact.mask`.
  - With no such metavariable, every string literal of 8+ chars is masked.
  - Fingerprint key evidence = the masked line + `\x1f` + the sha256 digests of the secrets, so
    the raw secret is never stored, and two different secrets still differ.
- `expected-findings.json`: the FX-JS-032 snippets now stop before the secret value (they must
  match both the file and the masked evidence).
- Tests: 4 new tests in `test_parser_opengrep.py`. `tests/integration/test_scan_demo.py` now
  asserts that none of the demo's secrets (AWS key, npm token, jwt/session/cookie secrets) appear
  in the JSON results.
- AGENTS.md convention: `secrets` rules must capture the value as `$SECRET`. ARCHITECTURE
  "Redaction" is updated.
**In progress / unfinished:** none.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (390 passed, 6 skipped) ·
`pytest -m integration` with all 3 tools ✅ (6 passed).
**New deps / pinned tool versions:** none.
**Gotchas:** FX-JS-032 fingerprints changed (masked evidence). That's fine pre-release, since
there are no baselines yet. Shell heredocs mangle regex backslashes on Windows Git Bash; edit
regexes with the Edit/Write tools.
**Next:** FX-030, the dashboard (`flawx ui`), as the human asked. Reuse `core/pipeline.run_scan`
and `storage.db.Store`.

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-030
**Done:**
- `src/flawx/dashboard/app.py`: `create_app(db_path, port, token, allowed_hosts)`, the
  FastAPI dashboard:
  - a Host check (DNS rebinding), per-run CSRF token + Origin check on every non-GET, strict CSP
    and security headers;
  - no docs/OpenAPI routes; a per-request `Store`.
  - Pages: `/` (scan history, `?target=` filter, empty state), `/scans/{id}/report` (the stored
    scan rendered by `report/html`, with the report's own CSP) and `/healthz`.
- Templates `dashboard/templates/{base,index}.html.j2` and `dashboard/static/flawx.css`. No JS.
- `cli.py`: `flawx ui [--port 7878] [--no-browser]` binds 127.0.0.1 only and opens the browser.
  `serve()` is separate so tests can replace it.
- `tests/unit/test_dashboard.py`: 23 tests (pages, escaping, headers, Host, CSRF, Origin,
  token randomness, no docs routes, CLI). The old `ui` placeholder test was removed.
- README "Dashboard", ARCHITECTURE "Dashboard", ADR-013.
**In progress / unfinished:** FX-031 (native scan/finding pages + filters), FX-032 (triage
POSTs; the CSRF middleware is ready), FX-033 (trend) and FX-034 (start scans from the UI; it
needs HTMX vendored into `dashboard/static/`, which the **human downloads**).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ · live smoke test: real uvicorn on
127.0.0.1 served history + report (49 findings, no secrets); a foreign Host got 400 and a POST
without a token got 403.
**New deps / pinned tool versions:** none (FastAPI/uvicorn/Jinja2 were already declared).
`python-multipart` is **not** installed, so the CSRF form token is parsed with `urllib.parse`. A
form-handling task should either keep that approach or ask the human to install python-multipart.
**Gotchas:** Starlette warns that `TestClient` with `httpx` is deprecated (`httpx2`). It's harmless
for now.
**Next:** FX-031 (scan detail + finding detail + filters), then FX-034 (start a scan from the
UI, which needs HTMX from the human).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-031
**Done:**
- `dashboard/filters.py`: `FindingFilter` (severity/category/source/status/text; OR within a
  field, AND across fields; unknown values are ignored; the query is capped at 200 chars) and
  `options_for` (only values present in the scan).
- `dashboard/app.py`:
  - `/scans/{id}`: header, counts, a GET filter form (no JS), findings table (worst first, risk
    score, ignored/fixed rows dimmed), coverage.
  - `/scans/{id}/findings/{fingerprint}`: description, evidence, fix, metadata, CWE links (only
    http(s) references become links) and "Seen in N scans".
  - The history rows now link to the scan page; "Report" still opens the full HTML report.
- `storage/db.py`: a read-only `Store.finding_history(fingerprint)` → `FindingSighting` (no schema
  change).
- Templates `scan.html.j2` and `finding.html.j2`, plus CSS additions.
- Tests: `test_dashboard_filters.py` (5) and 6 more page tests in `test_dashboard.py`
  (filters, 404s, history order, escaping).
**In progress / unfinished:** FX-032 (triage POSTs; the CSRF middleware is ready), FX-033
(trend), FX-034 (start scans from the UI, which needs HTMX from the human).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (419 passed, 6 skipped). Live check on
a real demo scan: all 49; critical 4 of 49; "lodash" 6 of 49; the finding page renders and shows
no secrets.
**New deps / pinned tool versions:** none.
**Gotchas:** The TASKS M2 table has no Owner column, so the owner goes in the Status cell.
**Next:** FX-034 (Scan button + live progress). Before starting, ask the human to download
HTMX (htmx.min.js, a pinned version from the official release) into
`src/flawx/dashboard/static/`. Alternatively, FX-032 triage needs no download, but it depends on
FX-050 (baseline/.flawxignore).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-034
**Done:**
- **HTMX 2.0.11 vendored** at `src/flawx/dashboard/static/htmx.min.js` (committed, not in
  `tools/`). The human **explicitly asked the agent to download it this one time** (an exception to
  AGENTS.md rule 10). Source: npm `htmx.org@2.0.11` tarball; integrity sha512 was verified against
  the registry; 0BSD. It's recorded in THIRD_PARTY_NOTICES.md ("Bundled files"). File sha256:
  `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`.
- `core/orchestrator.py`: an optional `ProgressListener` (`planned(labels, skipped)`,
  `unit_done(entry)`) on `run()`/`scan_units()`. It's additive; listener errors are logged and
  never break a scan. `core/pipeline.run_scan(progress=...)` passes it through.
- `dashboard/jobs.py`: `ScanManager` (one scan at a time, background thread, saves to the
  history, no report files in the project; path/config validation gives readable errors) and
  `ScanJob` (thread-safe snapshot).
- `dashboard/app.py`:
  - `POST /scans/new` (form parsed with urllib; CSRF + Origin enforced by the middleware; 303 to
    the job page; 400 with the error, and the form keeps the typed input);
  - `/jobs/{id}` and `/jobs/{id}/status` (HTMX polling every 1 s; `HX-Redirect` to the scan
    when done).
  - `create_app(units=...)` lets tests inject fake units.
- Templates: base (htmx + the safe `htmx-config` meta), index ("Scan a folder" form, a running-scan
  notice), `job.html.j2` and `job_status.html.j2`. CSS additions.
- `tests/unit/test_dashboard_scans.py`: 13 tests (manager run/save/no project writes, bad path,
  bad config, one-at-a-time, crash; routes: form + token + htmx config, local htmx file, full flow
  with HX-Redirect, polling while running, busy error, CSRF/Origin, input errors, 404).
**In progress / unfinished:** FX-032 (triage; depends on FX-050) and FX-033 (trend chart).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (432 passed, 6 skipped). Live: a real
uvicorn plus a real POST with the token started a demo scan; the status went "1 of 4", then "3 of 4",
then HX-Redirect → 49 findings, grade F in about 1 s. The UI scan wrote nothing into the demo folder
(an older `demo/.flawx/` from a terminal scan at 19:20 belongs to the human and was left alone).
**New deps / pinned tool versions:** htmx 2.0.11 (bundled JS, see above). No Python deps.
**Gotchas:**
- The scanners must be on PATH in the terminal that runs `flawx ui`; otherwise UI scans show them
  as skipped.
- htmx can eval strings (`hx-on`, `js:`). Our CSP has no `unsafe-eval` and `allowEval` is false;
  keep it that way.
**Next:** FX-033 (trend chart, inline SVG, no download), or M1 leftovers: FX-021 (native hygiene
checks), FX-022 (more rules), FX-050 (baseline → unlocks FX-032 triage).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-033
**Done:**
- `dashboard/trend.py`: `build_trend(history)` → `Trend` (series per critical/high/medium/low,
  grade columns, y ticks 0/half/max with `nice_max`). Up to 30 newest scans, drawn oldest→newest;
  None for fewer than 2 scans.
- `templates/trend.html.j2`: inline SVG (gridlines, axis labels, a polyline + dots per severity,
  clickable grade badges that link to each scan, `<title>` tooltips), a legend and a "Show as table"
  fallback. It's shown on `/?target=<project>`; the all-projects view and single-scan projects
  show a hint instead.
- CSS classes for the line/dot/badge colours; no inline `style` attributes (CSP).
- `tests/unit/test_dashboard_trend.py`: 15 tests (nice_max, ordering/scaling, cap, page
  rendering for one project, hints, a no-inline-style assertion).
**In progress / unfinished:** none for FX-033. M2 has only FX-032 (triage) left, which depends on
FX-050 (baseline).
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅.
**New deps / pinned tool versions:** none.
**Gotchas:** The x axis is scan order, not time (several scans a day stay readable). Date labels
are only drawn for the first and last scan when there are more than 8.
**Next:** FX-050 (baseline file, new/existing/fixed, `.flawxignore` with expiry), which unlocks
FX-032 (triage in the UI). Other no-download options: FX-021 (native hygiene checks, which the
demo already expects) and FX-022 (more Opengrep rules).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-050
**Done:**
- `core/baseline.py`:
  - baseline: `load_baseline`/`write_baseline`/`apply_baseline` (new/existing; fixed only for
    tools that ran, via `units_that_ran`);
  - `.flawxignore`: `parse_ignore`/`load_ignore`/`apply_ignore` (fingerprint / rule id / tool rule
    id selectors, path glob, `reason`, `expires`; bad lines → warnings; `extra.ignored_by`).
- `core/pipeline.py`: dedupe → baseline → ignore → triage. `ScanOutcome` gains
  `baseline_found`, `expired_ignores`, `ignore_errors` and `status_counts()`.
  `failing_findings(..., new_only=)`. `baseline_path()`. Triage never hides `fixed`.
- `cli.py`: `--update-baseline` (writes the baseline, exit 0); the summary line "N new, N existing,
  N fixed, N ignored"; new findings are listed first and tagged "(new)"; warnings for expired/bad
  ignore rules; with a baseline, only new findings fail.
- ADR-014. README "Adopting FlawX" section; ARCHITECTURE "Baseline and ignore".
- `tests/unit/test_baseline.py`: 12 tests. The integration test now checks the demo's `.flawx`
  is unchanged, instead of requiring it to be absent (the human has their own report there).
**In progress / unfinished:** none. FX-032 (the dashboard "ignore" button writing `.flawxignore`)
is now unblocked.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (459 passed, 6 skipped) · integration
with all 3 tools ✅ (6 passed). Real flow on a temp copy of the demo: `--update-baseline` gives
exit 0 with 49 accepted; a rescan gives 49 existing and exit 0; after fixing 1 and adding a bad
line: 2 new, 48 existing, 1 fixed, exit 1; after an ignore rule: 1 new, 47 existing, 1 fixed,
2 ignored.
**New deps / pinned tool versions:** none.
**Gotchas:**
- `.flawxignore` is parsed with `shlex` (POSIX), so write path globs with `/`; a backslash is an
  escape.
- `·` printed as `�` when Windows output is redirected, so the CLI summary uses ASCII commas.
**Next:** FX-032: triage in the dashboard ("Ignore" with reason + expiry → append to the
project's `.flawxignore`, CSRF-protected POST). Or FX-021 (native hygiene checks).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-032
**Done:**
- `core/baseline.py`: `format_ignore_rule` (validated selector/glob, the reason is
  whitespace-collapsed, capped at 300 chars and quote-escaped; the result must parse back as
  exactly one rule) and `append_ignore_rule` (keeps the existing content, adds a missing final
  newline, a `# note` line, and returns the rule's line number).
- `dashboard/app.py`:
  - `POST /scans/{id}/findings/{fp}/ignore` (CSRF; scope `finding` / `rule-file` / `advisory`;
    kind accepted / false-positive → reason prefix "False positive:"; required reason; optional
    future expiry; readable 400 errors; 303 back with `?ignored=<line>`).
  - The finding page shows an "Ignore" card: the form, or "ignored by .flawxignore line N" when
    a live rule matches, or a note when the project folder is gone.
  - Helpers `project_root_of`, `ignore_scopes`, `scope_selector`.
- Template and CSS additions. `tests/unit/test_dashboard_triage.py`: 13 tests (round-trip,
  injection blocked, append, form + scopes, full flow incl. next scan → ignored, advisory scope,
  4 validation errors, CSRF, missing folder, 404).
**In progress / unfinished:** none. **M2 is complete.** Un-ignoring is manual (delete the line);
the page says so.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅.
**New deps / pinned tool versions:** none.
**Gotchas:** Shell heredocs in Git Bash dropped a backslash inside a regex character class again;
use the Edit/Write tools for regexes.
**Next:** M1 leftovers that need no download: FX-021 (native hygiene checks FX-DEP-004/005,
FX-SEC-003, FX-NX-003, which the demo already expects), FX-022 (more Opengrep rules), FX-025
(quick profile = high-confidence rules), FX-026 (history scan for subfolders) and FX-023 (SARIF
schema validation, which needs the human to download the schema + jsonschema).

## 2026-12-04 · Claude (Opus 5.5) · Task(s): FX-021
**Done:**
- `checks/code/project_hygiene.py`: unit `project-hygiene` (all profiles, no external tool).
  - FX-DEP-004: package.json with deps but no lockfile; a parent lockfile counts only for a
    workspace root.
  - FX-DEP-005: `hasInstallScript` packages from package-lock v2/v3 (standard/deep only).
  - FX-SEC-003: `.env*` files (templates excluded) that are committed or not ignored. It uses
    `git ls-files --error-unmatch` / `git check-ignore` through `run_command` when git is
    available, and a simple root `.gitignore` match otherwise.
  - FX-NX-003: `NEXT_PUBLIC_*` with a secret-looking name (publishable/anon/public/site keys and
    `_ID` allowed) or a known secret value prefix; the evidence is masked; fingerprint key =
    name + sha256.
- Registered in `orchestrator.default_units()`; `sources=["project-hygiene"]` equals the unit
  id, so baseline "fixed" logic works.
- Tests: `tests/unit/test_project_hygiene.py` (16, including a real `git init` test that's skipped
  without git, and a demo check). The orchestrator test now expects 5 units. The **integration
  acceptance test now also covers native code entries** (snippet checked) and asserts the Stripe
  secret is masked. CHECKS: FX-DEP-004/005, FX-SEC-003, FX-NX-003 are done.
**In progress / unfinished:** none.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ (490 passed, 6 skipped) · integration
with all 3 tools ✅ (6 passed). The demo now finds all code-mode expected entries (4 new native
findings: web/package.json lockfile, .env and web/.env.production committed, NEXT_PUBLIC_STRIPE_SECRET_KEY).
**New deps / pinned tool versions:** none.
**Gotchas:** In this repo `demo/vulnerable-express/.env` is committed on purpose, so FX-SEC-003
fires for it (expected). Only NEXT_PUBLIC_ is checked; VITE_/REACT_APP_ could be a later rule.
**Next:** FX-025 (quick profile = high-confidence Opengrep rules), FX-022 (more rules) or FX-026
(subfolder history scan). M3 (URL scanning) needs ZAP/Nuclei downloads by the human.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-025
**Done:** Profile-based Opengrep rule selection (**ADR-015**: by catalogue profile, not by
confidence, because confidence would drop SQLi/command injection/XSS from quick scans).
- All 11 rules are tagged `flawx-profile: Q`, and the catalogue test enforces that it matches
  CHECKS.md.
- `runners/opengrep.py`: `rule_profile`, `select_rule_files`, `PROFILE_RULE_LEVELS`;
  `build_argv` accepts a folder or a list of rule files; `run(profile=...)` notes "N of M rules
  (<profile> profile)" when filtering. The orchestrator passes `ctx.profile`.
- Tests: profile selection (including missing/broken tags → S), multi-config argv, the quick note.
  AGENTS.md rule-metadata convention updated.
**In progress / unfinished:** none. Today all rules are Q, so behaviour is unchanged until FX-022
adds S rules.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest ✅ · integration (incl. `opengrep test`) ✅.
**New deps / pinned tool versions:** none (PyYAML was already a dependency).
**Next:** FX-022 (second batch of rules, S profile), then FX-026 / FX-024 / FX-006 / FX-007.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-026
**Done:** `runners/gitleaks.py` history scans now work for **subfolders** of a repository and
via **Docker**:
- `find_repo(target)` walks up to the `.git` → (root, relative path). `gitleaks git .` runs from
  the root with `--log-opts "-- <rel>"`, and `rebase_history_paths` keeps only records under
  `<rel>/` and strips the prefix *before* parsing, so fingerprints match target-relative paths.
- Docker mounts the repo root read-only and passes `DOCKER_GIT_SAFE_ENV` (`GIT_CONFIG_COUNT=1`,
  `safe.directory=*`) so git trusts the mounted repo. The project `.gitleaks.toml` is referenced
  at `/src/<rel>/.gitleaks.toml`.
- Not in a repo → skipped "not in a git repository". A relative path containing whitespace →
  skipped (gitleaks splits `--log-opts` on spaces).
- Tests: subfolder rebasing, find_repo/log-opts, rebase filtering (prefix-boundary safe), Docker
  argv/mount/env (fake `run_docker`); the orchestrator and integration expectations were updated
  (the demo's gitleaks-history now **ran**).
**Checks:** ruff ✅ · mypy ✅ · unit tests ✅. Real run: history of `demo/vulnerable-express` in
the FlawX repo → 3 findings (keys/server.key, src/config.js, .env), the demo's allowlist was
respected, and secrets were masked. Docker history is unit-tested only (the image wasn't pulled).
**Next:** finish FX-022 (rule batch, done in parallel by 4 sub-agents), then FX-024 / FX-006 /
FX-007.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-024
**Done:** `pyproject.toml` `[tool.hatch.build.targets.wheel.force-include]` ships
`rules/opengrep` as `flawx/rules/opengrep`. `runners/opengrep.default_rules_dir()` order:
`$FLAWX_OPENGREP_RULES` → the packaged `flawx/rules/opengrep` (wheel) → the source tree
`rules/opengrep` (editable/dev). Tests: lookup order (monkeypatched paths) and the pyproject
force-include entry.
**In progress / unfinished:** A real wheel build wasn't run, because `hatchling` isn't installed
in the venv (installing is the human's job). To verify: `pip install build` then
`python -m build --wheel` and check that the wheel contains `flawx/rules/opengrep/javascript/*.yml`.
**Checks:** ruff ✅ · mypy ✅ · unit tests ✅.
**Next:** finish FX-022 integration (sub-agents), then FX-006 / FX-007.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-006
**Done:** Tool version checks in `runners/base.py`:
- `ToolSpec.version_args/min_version/max_version` (+ `version_range`); ranges for opengrep
  (>=2.0,<3), gitleaks (>=8.19,<9, because `gitleaks dir` needs 8.19) and trivy (>=0.70,<1;
  flags verified on 0.77).
- `parse_version` (first non-empty line: `2.1.0`, `v1.2`, `Version: 0.77.0`; anything else →
  None) and `probe_version` (cached by path + mtime).
- `ToolResolver(version_probe=...)`: out-of-range binaries are rejected → Docker (note explains)
  or MISSING with "found X, but FlawX supports …"; an unknown version is still used, with the note
  "version unknown". `ResolvedTool.version` was added.
- `flawx doctor` shows Version + Supported columns.
- Tests: 20 in `test_runner_base.py` (parsing, ranges, resolver outcomes, probe caching with a
  real fake binary).
**Checks:** ruff ✅ · mypy ✅ · tests ✅. `flawx doctor` live: opengrep 2.1.0, trivy 0.77.0,
gitleaks 8.30.1 are all in range.
**Gotchas:** Test fakes that print JSON give version None → still used (by design), so the
existing runner tests are unaffected.
**Next:** FX-007, then finish FX-022.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-007
**Done:** `runners/base.py`:
- `run_command` starts tools in their own process group (`CREATE_NEW_PROCESS_GROUP` on Windows,
  `start_new_session` on POSIX). On timeout, `kill_process_tree` runs `taskkill /F /T /PID` or
  `killpg(SIGKILL)`, falling back to `proc.kill()`. This fixes hangs where grandchildren kept
  the output pipes open.
- `run_docker(env=...)` writes values to a private temp `--env-file` (chmod 600, deleted after
  the run) instead of `-e KEY=value`, so secrets never appear in process listings. Entries with
  newlines or `=` in the key are refused. `docker_argv(env_file=...)` was added.
- Tests: a real grandchild-process tree killed on timeout (checked with tasklist / kill 0), env
  values never in argv and the env file deleted, newline injection refused, no env-file without
  env.
**Checks:** ruff ✅ · mypy ✅ · tests ✅.
**Next:** finish FX-022 (two of four rule agents are done).

## 2026-12-05 · Claude (Opus 5.5) + 4 sub-agents · Task(s): FX-022
**Done:** 29 new S-profile Opengrep rules (the pack is now **40 rules**), each with an annotated
test file; `opengrep test` gives 40/40.
- Injection: FX-JS-002 NoSQL, 005 path traversal, 006 SSRF, 007 open redirect, 008 SSTI,
  009 unsafe deserialization, 010 ReDoS, 011 XXE. Mostly taint rules with req/request/ctx sources
  and sanitizers.
- XSS/web: FX-JS-012 prototype pollution, 022 reflected XSS, 023 `javascript:` URLs, 024
  postMessage without origin check, 041 no helmet (LOW), 042 x-powered-by (LOW), 043 error details
  to client.
- Auth/crypto: FX-JS-031 jwt.verify without algorithms, 033 weak password hashing, 034
  Math.random tokens, 035 non-constant-time compare, 037 express-session insecure cookie, 047
  weak crypto, 048 sensitive data logged.
- Express/Next: FX-JS-044 mass assignment, 045 upload without limits, 049 missing CSRF (LOW),
  FX-NX-001 server action without auth, 002 route handler without auth (LOW), 004 full DB object
  in props (LOW; only the getServerSideProps half), 005 images wildcard host.
- **Skipped FX-NX-007** (middleware matcher): the obvious pattern is the matcher Next.js/Clerk
  recommend and is usually intentional; FX-NX-002 covers unprotected API handlers. Marked in
  CHECKS.md.
- **Parser safety net** (`parsers/opengrep.py: mask_sensitive_assignments`): in every non-secrets
  finding, string values assigned to secret-like keys (secret/password/token/apiKey/…) are masked,
  and the fingerprint uses masked text + digest. This was found because FX-JS-037 reported the
  whole `session({ secret: "..." })` line. Tests were added.
- Demo: 3 new genuine findings added to expected-findings.json (FX-JS-037/041/042 on server.js).
  CHECKS.md: 29 checks are done.
**In progress / unfinished:** none. Agent notes worth keeping:
- Opengrep `metavariable-regex` is anchored at the start (use a leading `.*`); YAML anchors aren't
  supported; a `\` inside a character class in metavariable-regex silently fails.
- FX-JS-037 and FX-JS-032 both report `secret: "keyboard cat"`-style literals (different
  categories, so dedupe keeps both). FX-JS-033/047 can both fire on a two-statement md5(password).
- FX-JS-007 and FX-JS-045 use category `other` (there's no redirect/upload category).
- FX-JS-041/042/049 work per file: they may fire when helmet/CSRF is configured in another module
  (LOW confidence).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (646 passed, 6 skipped) · integration ✅ (6 passed,
incl. the exact demo match and no secrets in results).
**Next:** M1/M2 are complete except FX-023 (SARIF schema validation, which needs the human to
download the schema + `jsonschema`). The next milestone is M3 (URL scanning: native passive web
checks first, which need no download, then Nuclei/ZAP, which do).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-040
**Done (M3 starts):**
- `checks/web/base.py`: `WebClient` (budget-limited, same-host redirects, body cap, auth from
  config, FlawX user agent), `Page`, `WebContext`, the `WEB_CHECKS` registry + `@register`,
  `url_finding` helper, and `run(target, config)` = the `web-passive` unit (fails cleanly on
  unresolvable hosts, non-http schemes and connection errors).
- `checks/web/headers.py`: FX-WEB-001 (missing/weak CSP via `parse_csp`/`csp_problems`:
  unsafe-inline without nonce/hash, unsafe-eval, wide sources unless strict-dynamic, object-src,
  base-uri; Report-Only isn't protection), FX-WEB-002 (HSTS on HTTPS, < 180 days), FX-WEB-003
  (clickjacking, HTML only), FX-WEB-004 (nosniff / Referrer-Policy / Permissions-Policy),
  FX-WEB-012 (Server with a version, X-Powered-By, ASP.NET, X-Generator).
- Orchestrator unit `web-passive` (TargetKind.URL); the orchestrator + integration unit sets are
  updated.
- `tests/unit/test_web_headers.py`: 20 tests (respx; good site, bare Express, HSTS, report-only,
  XFO/JSON, CSP quality table, same-host redirect only, auth/user-agent, budget + body cap, errors).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (666 passed, 6 skipped). Live: a real local HTTP server
(redirect / → /app, weak CSP, X-Powered-By) → 4 correct findings in 2 requests.
**Gotchas:** The demo Express app can't be started by agents yet (`node_modules` needs the
human's `npm install`). FX-039 (the `--url` end-to-end integration test) will need that.
**Next:** FX-041 (cookies), FX-043 (CORS), FX-044 (exposed files/source maps/dir listing/errors/
methods): each adds one module registered in `_load_checks()`. No downloads needed.

## 2026-12-05 · Claude (Opus 5.5) + 4 sub-agents · Task(s): FX-041, FX-042, FX-043, FX-044, FX-045, FX-048, FX-049
**Done:** All passive URL checks except the Nuclei/ZAP adapters, in `src/flawx/checks/web/`:
- `cookies.py` (FX-WEB-005; one finding per cookie, values masked, session-like name heuristic;
  Secure on HTTP only for session cookies with low confidence).
- `cors.py` (FX-WEB-008; ≤3 GETs with probe Origins: any, `null`, prefix trick; high with
  credentials).
- `exposed_files.py` (FX-WEB-009 18 paths with content validation + a soft-404 baseline; `.env` /
  `.git/config` show names only; FX-WEB-010 source maps (≤8 scripts); 011 dir listing; 013 verbose
  errors; 014 methods via one OPTIONS; never sends TRACE/PUT/DELETE).
- `tls.py` (FX-WEB-006 HTTP→HTTPS; FX-WEB-007 cert expiry/self-signed/mismatch for public hosts,
  TLS 1.0/1.1 for all; stdlib ssl, injectable `HANDSHAKE`).
- `dns_email.py` (FX-WEB-021 SPF/DMARC, 022 CAA, 024 security.txt; S only; dnspython, injectable
  `LOOKUP`; timeouts never become false "missing").
- `client_bundle.py` (FX-SEC-004 credential formats in served JS (critical), FX-WEB-019 internal
  URLs/__NEXT_DATA__, 018 outdated libs (conservative CVE table), 017 SRI, 020 mixed content).
- `api_exposure.py` (FX-WEB-015 GraphQL introspection via GET only; 016 Swagger/OpenAPI with
  soft-404 protection).
- `base.py`: all modules wired in `_load_checks()`; `run(..., checks=...)` +
  `module_checks(module)` so tests pick their checks (this fixed the global-registry leak between
  test files); per-check `OSError` is now caught too.
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (799 passed, 6 skipped) · integration ✅ (6). Live: the
`web-passive` unit against a local server serving demo/public with a reflecting-CORS and insecure
cookie → 22 checks, 44 requests, 8 correct findings, no cookie value leaked.
**Notes:**
- FX-WEB-005 severity is medium for session-like cookies, low for others (catalogue says
  medium).
- FX-WEB-024 uses CWE-1059 (a loose fit); FX-WEB-015 GET-only means a clean result doesn't prove
  introspection is off (documented in the module).
- Not done: a dangling-CNAME check (that's FX-WEB-023, the Nuclei task) and legacy
  `/security.txt`.
**Next:**
- FX-039 (`flawx scan --url` end-to-end against the running demo app) needs the human to run
  `npm install` in demo/vulnerable-express.
- FX-046/FX-047 (Nuclei/ZAP) need tool downloads by the human.
- FX-023 (SARIF schema) needs the schema + jsonschema.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-023
**Done:**
- The human **explicitly asked the agent to do this install/download** (an exception to AGENTS.md
  rule 10, for this item only): `jsonschema` 4.26.0 (MIT) installed in `.venv` and added to the dev
  extras in pyproject.toml.
- The official OASIS SARIF 2.1.0 schema was downloaded from json.schemastore.org into
  `tests/fixtures/sarif/sarif-2.1.0.json` (draft-07; sha256 `c96eb2d3…0f785`), and recorded in
  THIRD_PARTY_NOTICES.md ("Test fixtures (not shipped)").
- `tests/unit/test_report_json_sarif.py`: 4 schema tests (the full fixture scan with every
  location kind/status, with source_root, an empty scan, and a negative test proving the validator
  catches errors). They're skipped cleanly if jsonschema is missing.
- `tests/integration/test_scan_demo.py`: the real `flawx scan demo` SARIF must validate. This
  completes the **M1 acceptance criterion** ("the SARIF validates against the 2.1.0 schema").
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ · integration ✅. FlawX's SARIF was already valid; no
report changes needed.
**Next:** waiting on the human for: `npm ci` in the demo (FX-039), Nuclei (FX-046), and ZAP via
Docker (FX-047; Docker Desktop must be running).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-047
**Done:** ZAP baseline adapter (FX-WEB-026), Docker only.
- `runners/zap.py`:
  - `zap-baseline.py` (1-min spider + passive rules) with `-z -silent` (no update checks or
    call-home), `-I -s -J`.
  - Image pinned by digest (ZAP 2.17.1); report via a temp `/zap/wrk` mount (rw).
  - localhost → host.docker.internal.
  - Exit codes 0/1/2 OK, 3 error. A local zap.sh install → skipped with a note.
- `parsers/zap.py`: one finding per alert (per cookie for cookie alerts), located on the scanned
  page when possible, other URLs in the evidence; host.docker.internal is mapped back; HTML →
  text; cookie values masked; confidence 0 (ZAP false positive) dropped. `ZAP_TO_FLAWX` maps 12
  passive rules to FX-WEB-001/002/003/004/005/008/012 and adds `NATIVE_CWE`; others are
  FX-WEB-026.
- **Dedupe (ADR-016):** URL findings now also key on rule_id (+ tool rule for umbrella rules).
  This fixes a latent bug where native FX-WEB-001 and FX-WEB-004 (both CWE-693) on the same page
  merged.
- `runners/base.ToolSpec.image_ref` supports `sha256:` digests (`image@sha256:...`).
- Orchestrator unit `zap-baseline` (URL, standard/deep). Fixture `tests/fixtures/zap/baseline.json`
  is a real report (cookie value scrubbed, no personal data). Tests in `test_parser_zap.py` (19)
  plus 3 URL dedupe tests.
**Verified live:** Docker Desktop on Windows forwards host.docker.internal to the host's
**loopback**, so 127.0.0.1-bound apps are scannable (tested). A test server bound to 0.0.0.0 was
refused by the permission system, which is correct: don't expose servers. Native + ZAP via the
pipeline: 13 raw → 7 merged findings, with both sources listed (ZAP ~16-25 s).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (824 passed) · integration ✅ (6).
**Next:** FX-039 (`--url` end-to-end against the demo; needs `npm ci` in the demo), FX-046 (Nuclei;
needs the human's download).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-046
**Done:** Nuclei adapter with a curated, non-intrusive template selection.
- `runners/nuclei.py`:
  - `-tags exposure,misconfig,panel,cve,config,takeover` and **always**
    `-etags intrusive,dos,fuzz,fuzzing,bruteforce,brute-force,default-login,oast`;
  - `-pt http` (+dns for public targets → takeover); `-severity low..critical`;
  - `-ni` (no interactsh/OAST callbacks), `-duc`, `-or -ot` (no request/response or template in
    the output), `-jsonl -silent -nc`;
  - `-rl` 50/s local, 5/s public.
  - Binary only (Docker → skipped with a note, new task FX-038). Missing templates → skipped
    "run nuclei -update-templates".
- `parsers/nuclei.py`: tag `takeover` → FX-WEB-023, else FX-WEB-025 (umbrella;
  `tool_rule_id=nuclei:<template-id>`); severity/category/CWE/CVE from the template info;
  extracted results masked; duplicate lines collapsed; banners/bad lines skipped.
- `runners/base.py`: nuclei version range 3.x in the registry; `parse_version` strips ANSI colours,
  a `[INF]` log tag and "Engine " (Nuclei prints `[INF] Nuclei Engine Version: v3.11.1`).
- Orchestrator unit `nuclei` (URL, standard/deep); unit lists in tests updated.
- Fixture `tests/fixtures/nuclei/results.jsonl`: a real 3.11.1 run of a throwaway FlawX test
  template against a local server. **`template-path` was anonymised** (it contained the Windows
  user path); the extracted key is a fake demo key. Tests: `test_parser_nuclei.py` (12).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (835 passed) · integration ✅ (6).
**Not verified yet:** a real run with the **community templates**. The human hasn't run
`nuclei -update-templates` yet (`~/nuclei-templates` missing); the agent deliberately didn't
trigger it (Nuclei may auto-download on a first real run).
**Next:** FX-039 (`flawx scan --url` end-to-end against the running demo; needs the human's
`npm ci` in demo/vulnerable-express) and the live community-template check once the templates
exist.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-039
**Done:** `flawx scan --url` end-to-end against the demo app, and three bugs it exposed.
- `tests/integration/test_scan_url.py`: starts `node server.js` on a free **127.0.0.1** port
  (demo `server.js` now reads `PORT`; the host stays fixed, `test_demo_app.py` checks that),
  scans an empty project + `--url`, and asserts every `mode: url` entry in
  `expected-findings.json` is found, web-passive ran, ZAP/Nuclei either ran or were skipped
  **with a note** (never failed), and no `.env` value leaks into the report. Skips without node
  or `node_modules`.
- Bug: failed units had an **empty coverage note** (the reason only went to `errors`, which the
  CLI doesn't print). `orchestrator._entry` now falls back to the joined errors.
- Bug: Nuclei with no templates exits **1** with `[FTL] ... no templates provided`, so it was
  reported as failed. The templates check now runs before the exit-code check → skipped.
- Bug: ZAP with Docker Desktop stopped failed with a raw npipe error.
  `runners/base.docker_daemon_down()` + `DOCKER_DOWN_NOTE` → skipped "Docker isn't running".
  (Only ZAP uses it so far; Trivy/Gitleaks Docker modes could too.)
- New task FX-037: `flawx scan --url` without PATH code-scans `.` (ADR-012, intended), and in the
  FlawX repo Gitleaks dir mode flagged `__pycache__/*.pyc` files: ignored/build noise.
**Verified live:** demo on 127.0.0.1: web-passive 11 findings (44 requests, ~1 s) covering
FX-WEB-001/003/004/005/008/009/010/012. ZAP skipped (Docker Desktop off at the time), Nuclei
skipped (templates still not downloaded).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (844 passed) · integration ✅ (7).
**Next:** M3 is complete. Live check of Nuclei community templates + ZAP in the full URL scan
once the human runs `nuclei -update-templates` and starts Docker Desktop (re-run
`pytest -m integration tests/integration/test_scan_url.py`). Then M4: FX-051 (Markdown PR
summary).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-051, FX-037, FX-072, FX-054, FX-073, FX-077
**Done** (the human asked for everything that needs no downloads):
- **FX-051** `report/markdown.py`: `-f markdown` → `flawx-summary.md` (grade, new/existing/fixed/
  ignored counts, table of **new** findings capped at 50, fixed list, coverage gaps folded in
  `<details>`). Never includes evidence. Every cell is escaped: newlines flattened, `<`/`>`/`&` as
  entities, Markdown metacharacters backslash-escaped, `@` + zero-width space (no mentions),
  120-char cap, because titles/URLs can come from the scanned site.
- **FX-037**: default `code.exclude` now also has `.git .flawx __pycache__ .venv venv
  .pytest_cache .mypy_cache .ruff_cache` (`config.DEFAULT_EXCLUDE`, flawx.example.yml). The flawx.yml
  *format* is unchanged; only defaults grew. Gitleaks on the FlawX repo: 57 → 45 findings, no
  cache/venv paths left. `tools/` is repo-specific, so it isn't a default.
- **FX-072** `report/badge.py`: `-f badge` → `flawx-badge.svg` (local, no badge service; "grade F ·
  34 high+"). Colours have ≥4.5:1 contrast with white (tested). `ReportFormat` gained `badge`
  (additive; `--format` help updated).
- **FX-054** `.pre-commit-hooks.yaml`: hook `flawx-quick` = `flawx scan --profile quick --no-save
  --format json --fail-on high`, `pass_filenames: false`. A test checks every flag exists in
  `flawx scan --help`. README has a "CI and git hooks" section.
- **FX-073** `core/reachability.py`, applied in `run_scan` after dedupe: npm dependency findings of
  **direct** dependencies get `extra["reachability"]` = `imported` / `not-imported` (require/import/
  dynamic import/export-from search of JS/TS sources, node_modules + code.exclude skipped);
  `not-imported` lowers confidence one step (severity untouched). Transitive packages untouched.
  Documented under `extra` in FINDING_SCHEMA.md. Live on the demo: lodash (6 CVEs) not-imported
  → medium confidence; express/jsonwebtoken imported.
- **FX-077**: the HTML report and dashboard finding page show a "Reachability" row.
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (867 passed) · integration ✅ (7).
**Not done (needs the human):** FX-053 Docker image (needs image pulls/builds), FX-052 (needs FX-053
and a public repo), live Nuclei templates/ZAP in the URL scan.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-064
**Done:** static route map, `checks/code/routes.py`, plus the new command `flawx routes [PATH]
[-c] [-u/--unauthenticated] [--json]` (ADR-017, additive CLI contract).
- Express: `app|router.<method>(path, ...mw, handler)`, mounts `app.use("/p", [mw,] routerVar)`
  resolved through `require("./x")` / `import x from "./x"`, nested mounts, global `app.use(authMw)`
  / `router.use(...)` protects the routes *after* it in that file. The auth-name heuristic
  deliberately excludes `session` (session() never enforces a login).
- Next.js: `app/**/route.*` exported methods (groups/slots dropped, `[id]` → `:id`,
  `[...slug]` → `:slug*`), `pages/api/**` as ANY; auth = an auth-like call in the file (same
  vocabulary as FX-NX-002).
- Demo: 6 routes, only `GET /me` protected; `/users/:id` (IDOR) correctly shows "none found".
- Known gaps: `.route(path).get()` chains and routers passed through variables/arrays aren't
  followed.
- CHECKS FX-AC-006 → partial; new task FX-078 (runtime part).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (872 passed).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-078
**Done:** FX-AC-006 runtime part: `checks/web/routes.py` (web check `unauthenticated-routes`,
profile S, part of the `web-passive` unit).
- Orchestrator: `UnitContext.code_roots` = the scan's PATH targets, given to URL units too;
  `web_base.run(..., code_roots=)` → `WebContext.code_roots`.
- `WebClient.request/get(..., anonymous=True)`: a second lazily created client without the
  `url.auth` headers/cookies and with its cookie jar cleared before every request.
- Product decisions (made by the agent; the human said "go with the next"): local targets only;
  GET routes only, `:param` → `1`, wildcard/ANY routes skipped; `PUBLIC_PATHS` (`/`, login/logout/
  signup/register/password reset/oauth callback, health/ready/live/status/ping/version, robots,
  sitemap, favicon, manifest, .well-known) skipped; "open" = 2xx, not equal to the soft-404 probe,
  not redirected to a login page. One medium/medium-confidence finding per open route (CWE-306,
  A01). Evidence = status/type/size/definition site, never the body. Max 25 routes.
- Note: GET handlers can have side effects (the demo's `/tools/ping` runs `ping`), which is the
  same as a crawler. That's one more reason the check is local-only.
- Live on the demo: 3 open routes (/tools/ping, /users, /users/:id); /me (requireUser) protected,
  /login skipped. Tests: `test_web_routes.py` (19), orchestrator +1, integration +1.
- Seeding *other* URL checks with the route list is left to FX-065 (correlation).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (899 passed incl. 8 integration) · opengrep rule tests ✅ (40).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-063, FX-062, FX-065
**Done:**
- **FX-063** `access/jwt.py` (pure: parse, forge `alg:none`/stripped/altered variants, offline
  weak-HS secret wordlist, expired re-signed copy, find the JWT in `url.auth`) and
  `access/control.py`: the **gated** `access-control` unit (deep profile or `url.active`; ADR-006;
  ≤120 requests). JWT test needs a probe route that accepts the token and refuses anonymous
  requests (protected GET routes from the route map, then `/me`-style fallbacks). Login rate limit:
  ≤15 wrong-password JSON POSTs for a made-up user; 429/Retry-After/RateLimit-Remaining:0/"too
  many" text = limited. `WebClient.request(..., content=)` added for the POSTs.
- **FX-062** `access/idor.py` (ADR-018): user B = new `url.auth_b`, request list = new `url.har`
  (GET 2xx entries on the target host) or protected GET routes from code. Per request: as A (must
  be 2xx), anonymous (same data → FX-AC-002), as B (same data and anonymous refused → FX-AC-003 on
  admin paths, FX-AC-001 on object URLs with numeric/UUID/ObjectId segments or id-like query
  params). Same data = identical/JSON-equal or ≥0.9 leaf overlap ignoring volatile keys. **GET
  replay only.** Order in the unit: JWT → IDOR → rate limit (failed logins last, they could trigger
  an IP block). FX-079 (OpenAPI as a request source) added.
- **FX-065** `core/correlate.py`, in `run_scan` after reachability: URL findings matched to the most
  specific route (method + path regex) get `extra.handler/route`. A code finding in the handler file
  with an overlapping CWE raises the URL finding's confidence one step (`confirmed_by`) and gets
  `confirmed_at`. Shown in the HTML report and dashboard. Documented in FINDING_SCHEMA `extra`.
**Verified live on the demo:** access-control: FX-AC-004 critical (all 3 forged variants accepted on
/me; the demo uses jwt.decode) + FX-AC-005 (15×200 on POST /login), 20 requests, no token in output.
Full code+URL scan: FX-AC-006 findings linked to src/routes/tools.js:6, users.js:12, users.js:6.
The demo shows no IDOR via two sessions (every token has id 1 and /users/:id is fully public), so
FX-AC-001..003 are covered by respx tests with a fake API (both a correct and a broken twin).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (944 passed) · integration ✅ (9).
**Next:** FX-079 (OpenAPI source), FX-075 (`flawx watch`), FX-071 (`flawx fix --dry-run`). Needing the
human: FX-053/052 (Docker image, Action), FX-060/061/066 (ZAP active, sqlmap, intrusive Nuclei:
downloads/Docker), FX-038.

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-079, FX-075, FX-071 (+ FX-076, FX-070 blocked)
**Done:**
- **FX-079** `access/openapi.py` + `url.openapi` (ADR-019): GET operations of OpenAPI 3.x / Swagger 2
  (JSON/YAML) replayed by the IDOR test; params from example/default/enum, ints → 1, uuid → fixed
  UUID, unfillable path params skipped; FX-AC-002 only where the spec declares security.
- **FX-075** `core/watch.py` + `flawx watch` (ADR-020): stdlib mtime polling, debounce, code-only
  quick re-scan, prints appeared/resolved findings; nothing saved. Verified live (a planted JWT
  secret showed up ~1 s after the save).
- **FX-071** `core/fix.py` + `flawx fix` (ADR-021): patch file only (cookie flags, helmet + package.json,
  direct-dependency bumps from the JSON report). On a copy of the demo the patch passed
  `git apply --check` and applied cleanly. CRLF-safe regexes (bug found by the tests on Windows:
  `write_text` produces CRLF and `.*` swallowed the `
`).
- Lesson again: shell heredocs mangle regex backslashes and tabs. Fixed with a Write-tool script.
**Blocked:** FX-076 (`--image`: needs Docker Desktop running to record a real `trivy image`
fixture). FX-070 (AI: needs the `anthropic` SDK installed by the human plus a decision on which
providers to support; the config already lists ollama/anthropic/openai).
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (976 passed) · integration ✅ (9).

## 2026-12-05 · Claude (Opus 5.5) · Task(s): FX-076, FX-060 (Docker Desktop running)
**Done:**
- **FX-076** (ADR-022): `flawx scan --image NAME` / `image.targets`, new `TargetKind.IMAGE`, unit
  `trivy-image` = `trivy image --image-src docker,podman,containerd --scanners vuln`: local images
  only, never pulled. Parser: `ArtifactType == container_image` → FX-CT-007 on `image` locations
  (fingerprints differ from fs scans), plus new **FX-CT-008** (OS end of support, from
  `Metadata.OS.EOSL`). Fixture `tests/fixtures/trivy/image-alpine.json` = real run on the
  user's local alpine:3.20 (2 musl CVEs, EOSL). Integration test `test_scan_image.py`
  (skips without Docker/the image).
- **FX-060**: `runners/zap.py` refactored into `_execute()` shared by `run` (baseline) and new
  `run_active` (`zap-full-scan.py`, 30 min cap, `-z -silent`). Unit `zap-active` is **gated**
  (ADR-006) and deep-only. FX-ACT-005: the first `url.auth` header (or the cookies as a Cookie
  header) goes in via ZAP_AUTH_HEADER/_VALUE/_SITE env vars → run_docker's private env-file,
  never argv. Parser `umbrella=` parameter: unmapped active alerts → FX-ACT-001 (per parameter;
  added to dedupe UMBRELLA_RULES). ZAP 40034 (.env leak) → FX-WEB-009 so it merges with the native
  check. Fixture `tests/fixtures/zap/full-scan.json` = real full scan of the demo (162 s, 11
  findings incl. a **high DOM XSS**; no secrets or session ids inside).
**Verified live:** full scan above; the URL integration test now runs the ZAP **baseline** live too
(Docker up): passed (~78 s). Note: the default `pytest` run includes integration tests whose tools
are available, so it takes ~100 s while Docker is running.
**Not covered:** ZAP's spider didn't reach /tools/ping?host= or POST routes, so no SQLi/command
injection from ZAP on the demo. Seeding ZAP with the route map/OpenAPI is a possible follow-up.
**Checks:** ruff ✅ · mypy ✅ · pytest ✅ (987 passed, 7 skipped).
**Still needs the human:** Nuclei templates (`nuclei -update-templates`) for FX-066 and the live Nuclei
check; sqlmap download (FX-061); FX-053/052; FX-038.

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-080
**Done:**
- **FX-080**: Seeded ZAP's spider and active scanner (`zap-baseline.py` and `zap-full-scan.py`) from HAR, OpenAPI, and the static code route map:
  - `src/flawx/access/idor.py`: added `HarRequest` and `load_har_requests()` sharing `_read_har_entries()` with `load_har()` (safe methods for baseline; `POST`/`PUT`/`PATCH`/`DELETE` + `postData` when `include_unsafe=True`; HAR auth headers/cookies are never copied).
  - `src/flawx/access/openapi.py`: added `OpenApiRequest` and `openapi_requests()` sharing `_build_path()` with `openapi_replays()` (safe + optional unsafe methods, optional query params filled, OpenAPI 3.x `requestBody` and Swagger 2.0 `body`/`formData` payloads with recursive `$ref` cycle protection).
  - `src/flawx/runners/zap_seed.py`: `route_seeds()` (extracts `req.query.*`, `req.body.*`, destructuring, `searchParams.get(...)`, and same-file named Express handlers), `collect_seeds()` (HAR → OpenAPI → code map, deduplicated, capped at `MAX_SEEDS = 100`, never raises), and `write_zap_hook()` (writes `/zap/wrk/zap-seeds.json` and `/zap/wrk/zap-hooks.py` implementing `zap_started` via `zap.core.access_url` for GET and `zap.core.send_request` for other methods).
  - `src/flawx/runners/zap.py`: `baseline_args()`/`active_args()` accept `hook`; `_execute()`, `run()`, and `run_active()` accept `seeds`, write the hook + seeds into `/zap/wrk`, pass `--hook /zap/wrk/zap-hooks.py` when seeds exist, and include the seeded count in `coverage_note`.
  - `src/flawx/core/orchestrator.py`: `run_zap_baseline` passes safe seeds (`include_unsafe=False`) and `run_zap_active` passes safe + unsafe seeds (`include_unsafe=True`), prepending any seed-loading errors to `result.errors`.
  - `tests/unit/test_runner_zap_seed.py`: 9 unit tests covering demo routes, destructured/Next/named handlers, HAR safe/unsafe, OpenAPI v3/Swagger 2, deduplication/error handling/cap, generated hook script execution, Docker args/seeds, and orchestrator wiring.
**In progress / unfinished:** Live Docker verification against `demo/vulnerable-express` was not run (Docker Desktop was not running in this environment).
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (993 passed, 10 deselected) · opengrep rule tests ✅ (40/40).
**New deps / pinned tool versions:** None.
**Gotchas:**
- Destructuring regexes (`_QUERY_DESTRUCT`, `_BODY_DESTRUCT`) must forbid `{` inside the braces (`[^{}]{1,200}`) so an outer `=> {` isn't captured ahead of `const { ... } = req.query`.
- Running `tests/integration/test_scan_url.py` inside the sandbox hit `HTTP Error 400: Bad Request` in `demo_url` startup (`urllib.request.urlopen` through sandbox proxy) and Docker Desktop was stopped.
**Next:** Live-verify `zap-baseline` and `zap-active` seeding against `demo/vulnerable-express` with Docker Desktop running; otherwise pick the next unblocked `todo` task (`FX-053` Dockerfile, or `FX-038` / `FX-061` / `FX-066` / `FX-074` once their tools/templates are ready).

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-081, FX-053, FX-052, FX-082
**Done:**
- **FX-081**: `src/flawx/parsers/zap.py` (`parse(..., source=SOURCE)`) and `src/flawx/runners/zap.py` (`run_active` passes `source=ACTIVE_UNIT_ID`) now tag active ZAP findings with `sources: ["zap-active"]` instead of `"zap-baseline"`. Updated `tests/unit/test_runner_zap_active.py`.
- **FX-053**: Added `docker/Dockerfile` and `.dockerignore`. Uses pinned `python:3.12-slim-bookworm`, multi-stage copies from `zricethezav/gitleaks:v8.30.1` and `aquasec/trivy:0.77.0`, architecture-aware downloads for Opengrep `2.1.0` (`opengrep_linux_x86` / `aarch64`) and Nuclei `3.11.1` (SHA-256 verified against `nuclei_3.11.1_checksums.txt`), `git` + `safe.directory '*'`, `HEALTHCHECK NONE`, non-root `USER flawx` (`10001`), and `ENTRYPOINT ["flawx"]`. Verified `docker/Dockerfile` with `trivy config` (27/27 checks passed, 0 failures) and added `tests/unit/test_dockerfile.py`.
- **FX-052**: Added composite GitHub Action `action/action.yml` (runs FlawX via prebuilt `inputs.image` or builds `docker/Dockerfile`, runs as host UID, writes `$GITHUB_STEP_SUMMARY`, uploads `flawx-results.sarif` via `github/codeql-action/upload-sarif@v3`, posts/updates `flawx-summary.md` PR comment via `actions/github-script@v7`, enforces scan exit code, avoids shell interpolation of inputs) + `docs/CI.md` + link in `README.md` + `tests/unit/test_ci_action.py`.
- **FX-082** (split `FX-ACT-004` out of `FX-066`): Added `src/flawx/access/redirect.py` (`open_redirect_findings`) and wired it into `src/flawx/access/control.py` before `rate-limit`. Probes redirect-like GET params from HAR/OpenAPI/code map + auth/fallback paths (up to `MAX_PROBES = 12`) with `https://flawx-redirect-probe.invalid/flawx` (and scheme-relative `//...` on known redirect params); checks 3xx `Location` resolving to the probe host (`FX-ACT-004`, medium, CWE-601). Updated `docs/CHECKS.md` (`FX-ACT-004` → `done`) and added `tests/unit/test_access_redirect.py`.
- Verified FX-080 live against `demo/vulnerable-express`: `zap-baseline` (`4 seeded`) and `zap-active` (`6 seeded`) reached `/tools/ping?host=...` (flagging high OS Command Injection) and `POST /tools/calc` (flagging high SQL Injection and medium Buffer Overflow).
- Logged `FX-083` in `docs/TASKS.md`: `tests/unit/test_parser_gitleaks.py::test_demo_gitleaks_finds_exactly_the_expected_findings` excludes only `node_modules`, so after a manual `flawx scan demo/vulnerable-express` writes `demo/vulnerable-express/.flawx/`, Gitleaks flags `FX-SEC-005` on the report files.
**In progress / unfinished:** `docker build` of `docker/Dockerfile` was not run (Docker pulls base layers; `trivy config` and unit checks passed). `FX-066` remains `todo` for `FX-ACT-002` (Nuclei intrusive templates) pending `nuclei -update-templates`.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1001 passed, 10 deselected) · opengrep rule tests ✅ (40/40) · pytest (`-m integration`) 9/10 passed (`test_demo_gitleaks_finds_exactly_the_expected_findings` failed only due to local `demo/vulnerable-express/.flawx/` reports from the manual demo scan; all URL/image/demo scan integration tests passed).
**New deps / pinned tool versions:** None (Dockerfile pins Opengrep `2.1.0`, Gitleaks `8.30.1`, Trivy `0.77.0`, Nuclei `3.11.1`).
**Gotchas:**
- In `access/redirect.py`, `WebClient.request` follows same-host redirects, so a benign redirect to an unmocked path returns `status=404` with non-empty `page.redirects`; only treat `status == 404` as "endpoint missing" when `not page.redirects`.
**Next:** Fix `FX-083` (`exclude` in `test_parser_gitleaks.py`) or build/test `docker/Dockerfile`; for `FX-038`/`FX-066` (`FX-ACT-002`), human runs `nuclei -update-templates` (and pulls `projectdiscovery/nuclei`); for `FX-061`/`FX-074`, human installs `sqlmap`/`osv-scanner`.

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-083
**Done:**
- **FX-083**: Updated `tests/unit/test_parser_gitleaks.py::test_demo_gitleaks_finds_exactly_the_expected_findings` to pass `exclude=list(DEFAULT_EXCLUDE)` (from `flawx.config`) instead of `["node_modules"]`, so local `demo/vulnerable-express/.flawx/` reports do not cause Gitleaks to emit extra `FX-SEC-005` findings.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1001 passed, 10 deselected) · pytest (`-m integration`) ✅ (10 passed, 1001 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Remaining `todo` tasks all need human downloads/pulls/decisions: `FX-038` & `FX-066` (`nuclei -update-templates` + `projectdiscovery/nuclei` Docker image), `FX-061` (`sqlmap`), `FX-074` (`osv-scanner`), and `FX-070` (AI, deferred).

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-038
**Done:**
- **FX-038**: Enabled Nuclei via Docker (`projectdiscovery/nuclei:v3.11.1`) and optional FlawX custom templates in `rules/nuclei/`:
  - `src/flawx/runners/nuclei.py`: pinned `IMAGE_TAG = "v3.11.1"`; added `templates_cache_dir()` (`$FLAWX_HOME/cache/nuclei-templates`), `resolve_docker_templates_dir()` (prefers populated `$FLAWX_HOME/cache/nuclei-templates`, falls back to populated `~/nuclei-templates` read-only, else creates the cache dir), `default_rules_dir()` (`$FLAWX_NUCLEI_RULES` -> packaged -> `rules/nuclei/`), and `has_yaml_templates()`. When FlawX `.yaml`/`.yml` templates exist, passes `-t <community_dir> -t <custom_dir>` alongside `-tags SAFE_TAGS` (so custom templates don't suppress the community set). Rewrites localhost URLs to `host.docker.internal` in Docker mode and handles `docker_daemon_down`.
  - `src/flawx/parsers/nuclei.py`: added `scanned_url`/`original_url` mapping (`_map_back`) before `compute_fingerprint` so Docker findings match binary-mode fingerprints and URLs.
  - `pyproject.toml`: added `"rules/nuclei" = "flawx/rules/nuclei"` to wheel `force-include`.
  - `tests/unit/test_parser_nuclei.py`: added tests for Docker mode (templates mount, `host.docker.internal` mapping, custom FlawX rules `-t`, Docker daemon down) and binary mode with custom rules.
- Live-verified Nuclei via Docker (`projectdiscovery/nuclei:v3.11.1` with `~/nuclei-templates` + a temporary custom `.env` template) against `demo/vulnerable-express`: `1 findings`, `errors=[]`, `host.docker.internal` mapped back to `127.0.0.1`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1003 passed, 10 deselected) · opengrep rule tests ✅ (40/40) · pytest (`-m integration`) ✅ (10 passed, 1003 deselected, incl. live Nuclei + ZAP).
**New deps / pinned tool versions:** Docker image `projectdiscovery/nuclei:v3.11.1`; community templates installed by human (`nuclei -update-templates`, v10.5.4).
**Gotchas:**
- Passing `-t <custom_dir>` alone in Nuclei overrides the default templates directory (`~/nuclei-templates`), so both `<community_dir>` and `<custom_dir>` must be passed with `-t` when running both sets together.
- `rules/` was temporarily found moved into `docs/rules/` during the session and was restored to `rules/`.
**Next:** `FX-066` (`FX-ACT-002` intrusive Nuclei templates) is now unblocked (`nuclei-templates` is installed). Remaining tasks after `FX-066` need human installs/decisions (`FX-061` sqlmap, `FX-074` osv-scanner, `FX-070` AI deferred).

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-066
**Done:**
- **FX-066** (`FX-ACT-002` + `FX-ACT-005` for Nuclei):
  - `src/flawx/runners/nuclei.py`: refactored `run()` and added `run_intrusive()` sharing `_execute()`. Added `INTRUSIVE_UNIT_ID = "nuclei-intrusive"`, `INTRUSIVE_RULE = "FX-ACT-002"`, `INTRUSIVE_TAGS = ("intrusive", "fuzz", "fuzzing", "default-login")`, `INTRUSIVE_EXCLUDE_TAGS = ("dos", "oast", "bruteforce", "brute-force")`, and `auth_header_lines()` writing `url.auth` headers/cookies to a `0600` `-H` file (never in CLI argv).
  - `src/flawx/parsers/nuclei.py`: added `umbrella` and `source` parameters (`FX-ACT-002` and `nuclei-intrusive` for intrusive runs).
  - `src/flawx/core/dedupe.py`: added `"FX-ACT-002"` to `UMBRELLA_RULES` so distinct intrusive templates on the same URL stay separate.
  - `src/flawx/core/orchestrator.py`: registered `nuclei-intrusive` (`gated=True`, deep profile or `url.active: true`, ADR-006).
  - `docs/CHECKS.md`: marked `FX-ACT-002` `done` and updated `FX-ACT-005` note.
  - Updated `tests/unit/test_parser_nuclei.py`, `tests/unit/test_orchestrator.py`, and `tests/integration/test_scan_demo.py`.
- Live-verified `nuclei.run_intrusive()` via Docker (`projectdiscovery/nuclei:v3.11.1`) against `demo/vulnerable-express`: `status=ran`, `duration=69.2s`, `0 findings`, `errors=[]`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1006 passed, 10 deselected) · opengrep rule tests ✅ (40/40) · integration ✅ (`test_scan_demo.py` passed after updating coverage expectation; remaining 9 integration tests passed in the prior run with no changes to their targets).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Remaining `todo` tasks all need human downloads/decisions: `FX-061` (`sqlmap`), `FX-074` (`osv-scanner` / `ghcr.io/google/osv-scanner`), and `FX-070` (AI, deferred).

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-074
**Done:**
- **FX-074** (`FX-DEP-002`, `003`, `006`, `007`, `009`):
  - `src/flawx/runners/base.py`: added `version_args=("--version",)`, `min_version="2.0"`, `max_version="3"` to `TOOLS["osv"]`.
  - `src/flawx/runners/osv.py`: implemented `osv` unit (`osv-scanner scan source --format json -r --allow-no-lockfiles [--x-flag-deprecated-packages] [--x-exclude ...]`), binary or Docker (`ghcr.io/google/osv-scanner:v2.7.1`, read-only `/src` mount, exit codes `{0, 1}`). Quick profile keeps only `FX-DEP-003` (`MAL-` malicious packages).
  - `src/flawx/parsers/osv.py`: parses `osv-scanner` JSON into `FX-DEP-003` (critical, CWE-506, `MAL-` advisories), `FX-DEP-002` (CVEs/GHSAs, severity from `database_specific.severity` or CVSS `groups[].max_severity`, fixed versions), and `FX-DEP-007` (`deprecated: true`).
  - `src/flawx/checks/code/project_hygiene.py`: added native S/D-profile supply-chain checks `FX-DEP-006` (typosquat 1-edit/transposition/hyphen-less check against `TOP_NPM_PACKAGES`), `FX-DEP-007` (lockfile `"deprecated"` notices), and `FX-DEP-009` (non-registry `git+`/`git://`/`github:`/`https://`/`file:`/`.tgz` specifiers in `package.json`).
  - `src/flawx/core/orchestrator.py`: registered `osv` unit (`scanner="osv"`, all profiles).
  - `tests/fixtures/osv/demo.json`: real recorded `osv-scanner` 2.7.1 JSON output on `demo/vulnerable-express`.
  - Added `tests/unit/test_parser_osv.py`, extended `tests/unit/test_project_hygiene.py`, updated `tests/unit/test_orchestrator.py` and `tests/integration/test_scan_demo.py`, and marked `FX-DEP-002, 003, 006, 007, 009` `done` in `docs/CHECKS.md`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1013 passed, 10 deselected) · `tests/integration/test_scan_demo.py` ✅ (1 passed, running live `osv-scanner` via Docker).
**New deps / pinned tool versions:** Docker image `ghcr.io/google/osv-scanner:v2.7.1` (osv-scanner `2.7.1`).
**Gotchas:** None.
**Next:** Only `FX-061` (`sqlmap`, needs `sqlmap` installed by human) and `FX-070` (AI explain/fix, deferred by human) remain in `docs/TASKS.md`.

## 2026-12-06 · Gemini (Gemini 4 Hydrogen) · Task(s): FX-061
**Done:**
- **FX-061** (`FX-ACT-003` + `FX-ACT-005` for sqlmap):
  - `src/flawx/runners/base.py`: added `version_args=("--version",)`, `min_version="1.7"`, `max_version="2"` to `TOOLS["sqlmap"]` (updated `tests/unit/test_runner_base.py` to test `TOOLS["zap"]` as the tool without version check).
  - `src/flawx/runners/sqlmap.py`: runs `sqlmap -l <targets.har> --batch --disable-coloring --flush-session --answers=follow=N,exploit=N --level=1 --risk=1 --output-dir=... --results-file=...` against parameterized endpoints from `zap_seed.collect_seeds(..., include_unsafe=True)` (falling back to the target URL with `--forms` if none). `url.auth` headers and cookies go inside the `0600` temporary HAR file, never on CLI argv. Binary/pip only (skips cleanly in Docker-only mode).
  - `src/flawx/parsers/sqlmap.py`: parses sqlmap `--results-file` CSV (`Target URL,Place,Parameter,Technique(s),Note(s)`) into `FX-ACT-003` (critical, CWE-89, OWASP A03:2021, `sources: ["sqlmap"]`).
  - `src/flawx/core/orchestrator.py`: registered `sqlmap` (`gated=True`, `profiles={Profile.DEEP}`, ADR-006).
  - `tests/fixtures/sqlmap/results.csv`: real recorded `sqlmap 1.10.12` CSV output against a local SQLite server.
  - Added `tests/unit/test_parser_sqlmap.py` (including `@pytest.mark.integration` live test against a local SQLite server); updated `tests/unit/test_orchestrator.py` and `tests/integration/test_scan_demo.py`.
  - Updated `docs/CHECKS.md` (`FX-ACT-003` → `done`, `FX-ACT-005` → `done`).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1018 passed, 11 deselected) · `tests/unit/test_parser_sqlmap.py -m integration` + `tests/integration/test_scan_demo.py` ✅ (2 passed, live `sqlmap 1.10.12` + `osv-scanner 2.7.1`).
**New deps / pinned tool versions:** `sqlmap` `1.10.12` installed by human in `.venv` (not added to `pyproject.toml`, per GPL-2.0 separation in `THIRD_PARTY_NOTICES.md`).
**Gotchas:**
- `sqlmap --version` prints `1.10.12#pip` followed by `Press Enter to continue...`; `runners/base.py: run_command` passes `stdin=subprocess.DEVNULL` so it exits immediately, and `parse_version` extracts `1.10.12`.
- Partial INI files (`-c`) fail in sqlmap (`[CRITICAL] missing a mandatory section 'Target'`) while still exiting 0; `-l <har>` avoids `-c` and handles multiple GET/POST targets plus auth headers/cookies in one `0600` file, and `runners/sqlmap.py` checks for `[CRITICAL]` when no CSV was written.
**Next:** Only `FX-070` (AI explain/fix, deferred by human) remains `todo` in `docs/TASKS.md`.

## 2026-12-06 · Claude (Opus 5.5) · Task(s): M7 planning (docs only)
**Done:** Planned the "complete UI" milestone with the human: everything usable from `flawx ui`,
light on RAM/CPU. New `docs/UI_PLAN.md` (stack rules, resource budget, security rules, page map,
design system, per-task specs FX-084..FX-093, testing, agent notes). `docs/TASKS.md`: new M7
table (all `todo`). `docs/DECISIONS.md`: ADR-023 (HTMX + Alpine CSP build + CSS design system, no
JS build). `AGENTS.md` section 1: pointer to UI_PLAN.md. No source code changed.
**In progress / unfinished:** none. ADR-024 (managed tool folder `~/.flawx/tools/`, partly
superseding ADR-002) is deliberately left to FX-088.
**Checks:** docs only; tree was green at the start (the human ran the checks and pushed).
**New deps / pinned tool versions:** none yet. FX-084 needs the human to download the Alpine.js
CSP build (`@alpinejs/csp`, `dist/cdn.min.js`) into `src/flawx/dashboard/static/alpine-csp.min.js`.
**Gotchas:** The dashboard CSP forbids `unsafe-eval`, so only Alpine's CSP build works and
components must be registered with `Alpine.data` in `static/flawx.js` (no inline expressions
that need eval). GitHub push protection flagged the fake `sk_live_FLAWXDEMO...` in
`tests/unit/test_web_client_bundle.py`; the human allowed it. New fake keys of real shapes should
be split (`"sk_" + "live_..."`) to avoid that.
**Next:** FX-084 (design system + restyle), after the human provides the Alpine CSP file. The
human reviews the look before FX-085..FX-092 start.

## 2026-12-06 · Gemini · Task(s): FX-084
**Done:**
- Vendored `@alpinejs/csp` `3.17.6` (downloaded by human) at `src/flawx/dashboard/static/alpine-csp.min.js` (72,652 B; sha256 `4f1fac7f289fcd8ef4d00f8d0d99a002afe0bcc98c8807bc585b0992bf7fc892`) and recorded it in `AGENTS.md` rule 10 and `THIRD_PARTY_NOTICES.md`.
- Rewrote `src/flawx/dashboard/static/flawx.css` (19,699 B) with CSS custom-property design tokens, light + dark themes (`prefers-color-scheme: dark` and `[data-theme="dark"]` override), grade colours matching `report/badge.py` `GRADE_COLOURS`, responsive collapsible sidebar layout, header job strip, and >= 4.5:1 badge/button contrast.
- Created `src/flawx/dashboard/static/flawx.js` (3,735 B) registering `Alpine.data` components (`themeToggle`, `navDrawer`, `tabs`, `modal`, `copy`) with zero `eval` or inline event handlers.
- Created `src/flawx/dashboard/templates/_ui.html.j2` (shared macros: `button`, `card`, `severity_badge`, `grade_badge`, `status_pill`, `alert`, `empty_state`, `field`, `select`, `checkbox`, `tabs`, `tab_panel`, `modal`, `copy_button`, `table_wrap`, `scans_table`, `progress_list`).
- Updated `src/flawx/dashboard/templates/base.html.j2` (sidebar layout, About modal, `themeToggle` button, running-job header strip with `aria-live="polite"`, versioned `?v={{ version }}` static asset URLs) and restyled `index.html.j2`, `job.html.j2`, `job_status.html.j2`, `scan.html.j2`, `finding.html.j2`, and `trend.html.j2`.
- Added `src/flawx/dashboard/templates/scans.html.j2` and `GET /scans` in `src/flawx/dashboard/app.py`; converted `GET /` to a summary dashboard (KPI cards + `INDEX_LIMIT = 10` recent scans + link to `/scans`); added `PAGE_SIZE = 50` pagination (`?page=`) on `GET /scans/{scan_id}`; passed `active_job` and `active_nav` through `render()`.
- Updated `tests/unit/test_dashboard_scans.py` line 133 to match versioned static script URLs (`'<script src="/static/htmx.min.js?v='`, per `UI_PLAN.md` §2) and added `tests/unit/test_dashboard_design_system.py` (6 tests covering template CSP hygiene, <= 150 KB static budget [total 148,268 B], theme/grade CSS tokens, sidebar/About/theme/CSP on rendered pages, home summary vs `/scans`, 50-row pagination, and running-job strip across pages).
**In progress / unfinished:** **STOP POINT (UI_PLAN §7 FX-084):** Human visual review of the restyled dashboard (`flawx ui`) before `FX-085`..`FX-092` start. Sidebar items for `Projects`, `Tools`, and `Settings` are marked `Soon` (disabled) until their tasks land.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1024 passed, 11 deselected).
**New deps / pinned tool versions:** Browser asset `@alpinejs/csp` `3.17.6` (MIT, 72,652 B) in `src/flawx/dashboard/static/alpine-csp.min.js`.
**Gotchas:**
- Static assets currently total 148,268 B (budget is 150 KB = 153,600 B, leaving ~5.3 KB headroom for `FX-085`..`FX-092`).
- Jinja2 does not allow Python list comprehensions inside template macro calls (`index.html.j2`), so `profile_options` is passed from `app.py`.
**Next:** Human reviews the FX-084 dashboard look (`flawx ui`); once approved, `FX-085`, `FX-086`, `FX-087`, and `FX-089` can proceed in order or parallel.

## 2026-12-06 · Gemini · Task(s): FX-084 (visual polish & logo)
**Done:** Updated FX-084 after human visual feedback:
- Created `src/flawx/dashboard/static/logo.svg` (513 B, Shield + Crosshair X emblem) and wired it as browser favicon + CSS sidebar emblem (`span.brand-logo`).
- Updated `src/flawx/dashboard/static/flawx.css` (22,481 B) to the **Clean Security Lab** emerald-green palette with themed Light and Dark sidebars, subtle workspace dot-grid + scanline banner, monospace terminal styling, and emerald glow/focus/pulse accents while preserving >= 4.5:1 contrast.
- Updated `src/flawx/dashboard/static/flawx.js` (3,549 B) and `src/flawx/dashboard/templates/base.html.j2` with a 3-state **System / Dark / Light** theme switcher defaulting to System.
- Updated `tests/unit/test_dashboard_design_system.py` for `logo.svg`, dual-theme `--sidebar-bg`, and the 3-state switcher.
**In progress / unfinished:** **STOP POINT (UI_PLAN §7 FX-084):** Awaiting human review of `flawx ui` before starting `FX-085`..`FX-092`.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1024 passed, 11 deselected). Total static assets: 151,377 B (<= 153,600 B).
**New deps / pinned tool versions:** None (`logo.svg` is hand-written).
**Gotchas:** `test_dashboard_trend_hints_without_chart` asserts `"<svg" not in html` and `test_dashboard_finding_page_escapes_evidence` asserts `"<img" not in html`, so `base.html.j2` renders `logo.svg` via `<link rel="icon">` and CSS `background: url("/static/logo.svg")` on `.brand-logo`.
**Next:** Human reviews `flawx ui`; then `FX-085`, `FX-086`, `FX-087`, and `FX-089`.

## 2026-12-06 · Gemini · Task(s): FX-084 (triage layout & security lab polish)
**Done:** Implemented the requested FX-084 visual and UX upgrades:
- **Logo & sidebar:** Refined `src/flawx/dashboard/static/logo.svg` (646 B, beveled Shield + Crosshair X), grouped sidebar nav into `Console` / `Workspace` / `System`, added `>` active cursor marker and live `127.0.0.1:<port> · LOCAL` node indicator in `src/flawx/dashboard/templates/base.html.j2`.
- **Dashboard home (`index.html.j2` + `app.py`):** Added `$ flawx scan` command-prompt bar, richer KPI cards (grade status pill, delta vs prior scan, severity breakdown counts, tabular numerals), and clickable project filter chips (`_target_label`, up to 8 projects).
- **Scan page (`scan.html.j2` + `app.py`):** Added proportional SVG severity distribution bar (`_severity_bar`, zero inline `style=`), color-coded `.risk-pill` risk badges (`_risk_tier`), and compact table/filter density.
- **Finding triage (`finding.html.j2` + `_ui.html.j2`):** Upgraded to a sticky 2-column `.triage-grid` layout and wrapped Evidence in a `.term-block` terminal window with a working **Copy snippet** button (`target_id` support in `ui.copy_button`).
- **CSS & tests:** Updated `src/flawx/dashboard/static/flawx.css` (21,150 B) and `tests/unit/test_dashboard_design_system.py` (total static assets: 150,179 B <= 153,600 B).
**In progress / unfinished:** **STOP POINT (UI_PLAN §7 FX-084):** Awaiting human review of `flawx ui` before starting `FX-085`..`FX-092`.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1024 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** `_risk_tier` takes `float` because `risk_score(f)` returns `float`.
**Next:** Human reviews `flawx ui`; once approved, start `FX-085` (full New scan form + cancel), `FX-086`, `FX-087`, and `FX-089`.

## 2026-12-06 · Gemini · Task(s): FX-084 (sidebar scroll, category filter & risk pill fix)
**Done:** Fixed issues spotted in human review screenshots:
- Pinned desktop `.sidebar` (`position: sticky; top: 0; height: 100vh`) and added native `color-scheme` + `accent-color` in `src/flawx/dashboard/static/flawx.css` (21,340 B) so the sidebar stays fixed without dual scrolling and browser scrollbars/checkboxes match light/dark themes.
- Replaced the scrollable `<select name="category" multiple>` box in `src/flawx/dashboard/templates/scan.html.j2` with clean wrapping `ui.checkbox` toggles inside a responsive `.filters` grid.
- Fixed `_risk_tier` thresholds in `src/flawx/dashboard/app.py` to match `core/scoring.py`'s `0.0..10.0` scale (`>= 8.0` critical, `>= 5.0` high, `>= 2.5` medium).
- Updated `tests/unit/test_dashboard_design_system.py` to assert `risk-pill risk-high` and no `<select name="category"`.
**In progress / unfinished:** **STOP POINT (UI_PLAN §7 FX-084):** Awaiting human confirmation before starting `FX-085`..`FX-092`.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1024 passed, 11 deselected). Total static assets: 150,369 B (<= 153,600 B).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Human refreshes `flawx ui` to confirm; then `FX-085`..`FX-092`.

## 2026-12-06 · Gemini · Task(s): FX-085 (+ standalone HTML report logo)
**Done:**
- Embedded the Shield + Crosshair X inline SVG logo in `src/flawx/report/templates/report.html.j2` (works offline under `default-src 'none'`; verified in `tests/unit/test_report_html.py`).
- Factored `REPORT_FORMATS` and `build_scan_config()` into `src/flawx/config.py` so `src/flawx/cli.py` and `src/flawx/dashboard/jobs.py` share config loading/merging without duplication.
- Added cancellation and optional-root hooks to `src/flawx/core/orchestrator.py` (`cancel_event` on `run()` and `scan_units()`, stopping further queued units while running ones finish/time out) and `src/flawx/core/pipeline.py` (`cancel_event` and `include_root_target` on `run_scan()`; cancelled scans return `ScanOutcome(..., cancelled=True)` without saving to SQLite).
- Extended `src/flawx/dashboard/jobs.py` (`JobState.CANCELLED`, `ScanManager.start(path, profile, urls=..., images=..., i_own_this=..., formats=..., config_file=...)`, `ScanManager.cancel(job_id)`).
- Added `GET /scan`, upgraded `POST /scans/new`, added `POST /jobs/{id}/cancel` in `src/flawx/dashboard/app.py`, created `src/flawx/dashboard/templates/new_scan.html.j2` (Folder / URL / Image tabs, `scanForm` Alpine CSP component showing the ADR-006 "I own this target" confirmation box when a URL is entered, profile selector, output format checkboxes, Advanced config disclosure), updated `base.html.j2` (`New scan` link -> `/scan`), `job.html.j2`, and `job_status.html.j2` (Cancel button + cancelled state), and added `tests/unit/test_dashboard_new_scan.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1032 passed, 11 deselected). Total static assets: 151,098 B (<= 153,600 B).
**New deps / pinned tool versions:** None.
**Gotchas:** `scan_units` binds `DEFAULT_MAX_WORKERS` at definition time, so `test_new_scan_cancel_stops_queued_units_and_does_not_save` fills all 4 worker slots plus 1 queued unit rather than patching module globals.
**Next:** FX-086 (Report downloads from the scan page).

## 2026-12-06 · Gemini · Task(s): FX-086
**Done:**
- Added `GET /scans/{id}/download/{fmt}` (`html`, `json`, `sarif`, `markdown`, `badge`) in `src/flawx/dashboard/app.py` using `core.pipeline.write_reports` inside a `tempfile.TemporaryDirectory`, returning `Content-Disposition: attachment` and full `_secure()` headers (`REPORT_CSP` on HTML) with zero temp files left behind; unknown formats or scans return 404.
- Added the **Download** dropdown menu (`.menu-drop`) and **Copy badge Markdown** (`ui.copy_button`) button to `src/flawx/dashboard/templates/scan.html.j2` and `.menu-drop` styles to `src/flawx/dashboard/static/flawx.css`.
- Added `tests/unit/test_dashboard_downloads.py` (verifies all 5 format downloads including `jsonschema` validation against bundled SARIF 2.1.0 schema, temp directory cleanup, and 404 handling).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1035 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** FX-087 (Tools page sharing doctor data with `flawx doctor`).

## 2026-12-06 · Gemini · Task(s): FX-087
**Done:**
- Created `src/flawx/core/tools_status.py` (`check_tools_status`, `check_docker`, `ToolsStatus`, `DockerStatus`, `ToolRow`) to share tool/Docker/cache detection between `flawx doctor` (`src/flawx/cli.py`) and the dashboard.
- Added `GET /tools` and `POST /tools/recheck` (cached in `app.state.tools_status`, lazily importing `tools_status` so `GET /` spawns zero subprocesses), added `tools_resolver` injection hook on `create_app()` for tests, created `src/flawx/dashboard/templates/tools.html.j2` (Docker status + Get Docker Desktop 3-step guide + daemon-down alert + Nuclei templates & Trivy DB cache status + tools table), and enabled the `Tools` sidebar link in `base.html.j2`.
- Added `tests/unit/test_dashboard_tools.py` (parity with `flawx doctor`, zero detection on `GET /`, caching until `POST /tools/recheck`, CSRF + Origin checks, Docker daemon-down notice).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1038 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** Defaulting `run_fn: ... | None = None` inside `check_docker` rather than `= run_command` keeps monkeypatching `tools_status.run_command` effective in tests.
**Next:** FX-089 (Settings page: `flawx.yml` form + raw YAML + `${ENV}` secret checks).

## 2026-12-06 · Gemini · Task(s): FX-089
**Done:**
- Added `dump_config()` and `validate_yaml_config()` to `src/flawx/config.py` (validates raw YAML via `load_config` in a temporary directory with placeholders for `${ENV_VAR}` tokens).
- Created `src/flawx/core/settings_editor.py` (`require_project_dir`, `load_settings`, `check_no_raw_secrets`, `build_yaml_from_form`, `preview_settings`, `save_settings`, `parse_header_lines`, `parse_list_lines`, `format_header_lines`): enforces `${ENV}`-only values for `url.auth`/`url.auth_b` headers/cookies, blocks raw secret patterns and PEM private keys, computes unified diffs, warns when Form mode drops existing `#` comments, and creates `flawx.yml.bak` backups before writing `flawx.yml`.
- Added `GET /settings`, `POST /settings/preview`, `POST /settings/save` in `src/flawx/dashboard/app.py`, created `src/flawx/dashboard/templates/settings.html.j2` (project selector from history + absolute path, Form + Raw YAML Alpine tabs, diff preview card), and enabled the `Settings` sidebar link in `base.html.j2`.
- Added `tests/unit/test_dashboard_settings.py` (round-trip through `load_config`, Form & Raw YAML preview/save, backup creation, comment preservation/warning, invalid YAML/key refusal, raw secret refusal, CSRF + Origin checks).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1043 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** FX-090 (Projects page: trend, routes, `.flawxignore`, baseline, fix patch preview).

## 2026-12-06 · Gemini · Task(s): FX-090
**Done:**
- Added `remove_ignore_line()` in `src/flawx/core/baseline.py` to delete a single 1-based rule line from `.flawxignore` without touching other lines or comments.
- Added `/projects`, `/projects/detail`, `POST /projects/ignores/remove`, `POST /projects/baseline/update`, and `GET /projects/fix/download` in `src/flawx/dashboard/app.py`; created `src/flawx/dashboard/templates/projects.html.j2` (project cards + trend sparkline) and `src/flawx/dashboard/templates/project.html.j2` (Routes tab with "no auth check found" filter, Ignores tab with expiry/expiring-soon pills + Remove, Baseline tab with Alpine confirm modal, Fix tab with CSS-highlighted unified diff preview + copy + patch download); enabled `Projects` nav link in `base.html.j2` and added `.diff-*` CSS in `flawx.css`.
- Added `tests/unit/test_dashboard_projects.py` (parity with `flawx routes --json` on demo app, parity with `flawx fix`, non-destructive `.flawxignore` removal, baseline update, CSRF checks).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1046 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** On Windows, `Path.read_text` translates `\r\n` to `\n`, whereas HTTP `Response.text` preserves raw `\r\n`; compare raw bytes/decoded content when testing patch download parity.
**Next:** FX-091 (Watch toggle).

## 2026-12-06 · Gemini · Task(s): FX-091
**Done:**
- Added optional `stop_event: threading.Event | None` to `watch()` in `src/flawx/core/watch.py` so background watching wakes and exits immediately on stop instead of blocking on `time.sleep`.
- Created `src/flawx/dashboard/watcher.py` (`WatchManager`, `WatchState`, `MIN_INTERVAL_S = 2.0`): single-thread quick-profile code-only watcher with clean `stop()` join and delta tracking (`appeared` / `resolved`).
- Wired `WatchManager` into `src/flawx/dashboard/app.py` (FastAPI `lifespan` shutdown stops watcher, starting a full scan via `POST /scans/new` stops watcher, added `GET /watch/status`, `POST /watch/start`, `POST /watch/stop`, `active_watch` context), added `"Watching <project>"` + Stop strip in `base.html.j2`, created `src/flawx/dashboard/templates/_watch_status.html.j2` (HTMX `every 2s` poll only while watching), and embedded watch controls into `project.html.j2`.
- Added `tests/unit/test_dashboard_watch.py` (start/stop lifecycle, replacement on second start, no thread left alive, full-scan stops watcher, FastAPI lifespan shutdown via `with TestClient(app)`, appeared/resolved tracking, CSRF + Origin checks).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1049 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** FX-088 (ADR-024 + pinned SHA-256 tool manifest + installer + Tools page install/update buttons; needs human checksum confirmation).

## 2026-12-06 · Gemini · Task(s): FX-088 (ADR-024 written; awaiting checksum confirmation)
**Done:** Recorded **ADR-024** in `docs/DECISIONS.md` (superseding ADR-002 to include `$FLAWX_HOME/tools/<tool>-<version>/` and click-only downloads). Tree remains clean (`1049 passed`).
**In progress / unfinished:** `FX-088` claimed (`in-progress`). Waiting for the human to fetch/confirm the official GitHub release SHA-256 checksums for `opengrep 2.1.0`, `gitleaks 8.30.1`, `trivy 0.77.0`, `nuclei 3.11.1`, and `osv-scanner 2.7.1` before writing `src/flawx/tools_manifest.py`.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1049 passed, 11 deselected from FX-091; only docs updated since).
**New deps / pinned tool versions:** Pending checksum confirmation.
**Gotchas:** On Windows, `opengrep` `2.1.0` ships as `opengrep_windows_x86.zip` containing `opengrep.exe` plus 6 MinGW DLLs, so the installer must preserve sibling files from the archive inside `~/.flawx/tools/<tool>-<version>/`.
**Next:** Once the human confirms the SHA-256 checksums, create `src/flawx/tools_manifest.py`, `src/flawx/core/installer.py`, update `runners/base.py`, wire Tools page install/update buttons, and proceed to `FX-092` and `FX-093`.

## 2026-12-06 · Gemini · Task(s): FX-088
**Done:**
- Created `src/flawx/tools_manifest.py` with official pinned release URLs and human-verified SHA-256 digests across all 5 `(os, arch)` targets (`windows/amd64`, `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) for `opengrep 2.1.0`, `gitleaks 8.30.1`, `trivy 0.77.0`, `nuclei 3.11.1`, and `osv-scanner 2.7.1`, plus pinned `ZAP_IMAGE_REF`.
- Created `src/flawx/core/installer.py` (`install_tool`, `pull_zap_image`, `update_nuclei_templates`, `update_trivy_db`, `InstallError`): verifies SHA-256 before extracting, rejects zip/tar path traversal and symlink/hardlink members, preserves sibling files (e.g. Opengrep Windows MinGW DLLs) under `$FLAWX_HOME/tools/<tool>-<version>/`, sets executable bits on POSIX, and refreshes cache cleanly.
- Updated `src/flawx/runners/base.py` (`managed_tools_dir()`, `find_managed_binary()`, `ToolResolver` checking PATH → `$FLAWX_HOME/tools/` → Docker) and `tests/unit/test_runner_base.py` (`fake_path` isolates `FLAWX_HOME`).
- Extended `src/flawx/dashboard/jobs.py` (`ScanJob.redirect_to`, `ScanManager.start_task()` sharing the single busy lock), `dashboard/app.py` (`POST /tools/{name}/install`, `POST /tools/{name}/update`, `job_status` `HX-Redirect`), `dashboard/templates/tools.html.j2`, and `dashboard/templates/job_status.html.j2`.
- Added `tests/unit/test_installer.py` (manifest coverage, SHA-256 mismatch fail without extract, zip-slip / tar symlink rejection, `ToolResolver` + `check_tools_status` detection, ZAP Docker pull + Nuclei/Trivy update invocations, single-job busy-lock mutual exclusion, CSRF + foreign Origin rejection).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1059 passed, 11 deselected).
**New deps / pinned tool versions:** No new Python deps. Pinned manifest: Opengrep `2.1.0`, Gitleaks `8.30.1`, Trivy `0.77.0`, Nuclei `3.11.1`, osv-scanner `2.7.1`.
**Gotchas:** None.
**Next:** FX-092 (First-run wizard).

## 2026-12-06 · Gemini · Task(s): FX-092
**Done:**
- Created `src/flawx/dashboard/templates/_wizard.html.j2` (3-step setup card: cached External tools summary with check/re-check + one-click install buttons & Docker Desktop guidance, `"Scan the demo app"` quick scan on `demo/vulnerable-express` with `"Scan a folder"` fallback, and `"Read the result"` guidance + latest scan link).
- Added `Alpine.data("wizard", ...)` in `src/flawx/dashboard/static/flawx.js` persisting dismissal in `localStorage["flawx-wizard-dismissed"]`; wired About modal in `base.html.j2` to show dismissal state, clear it (`Show on empty dashboard again`), and open `/?wizard=1`; embedded `"How to read this report"` note on `scan.html.j2`; extended `tools_recheck` in `app.py` with whitelisted `next` redirect (`/` or `/?wizard=1` or `/tools`).
- Added `tests/unit/test_dashboard_wizard.py` (empty history shows wizard without spawning tool subprocesses, hides after 1 scan via fake units, About reopen `?wizard=1`, re-check + install buttons + open-redirect/CSRF checks, non-demo fallback, `localStorage` persistence).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1064 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** Do not call `await request.form()` in Starlette when `python-multipart` is absent; use the dashboard's `parse_qs` helper on `await request.body()`.
**Next:** FX-093 (Resource budget tests, Windows RSS measurement, and README/ARCHITECTURE Dashboard docs).

## 2026-12-06 · Gemini · Task(s): FX-093
**Done:**
- Made `flawx.config`, `flawx.core.pipeline`, and `flawx.core.watch` imports lazy inside `src/flawx/dashboard/app.py`, `src/flawx/dashboard/jobs.py`, and `src/flawx/dashboard/watcher.py` so `create_app()` loads neither `yaml`, `flawx.core.pipeline`, nor `flawx.runners.*`.
- Added `tests/unit/test_dashboard_budget.py` verifying: clean-subprocess lazy imports after `create_app()`, zero live `flawx-ui-*` threads when idle, `dashboard/static/` total size (`152,981` B ≤ `153,600` B / 150 KB), and zero inline `<script>`, `on*=`, or `style=` attributes across all `.j2` templates.
- Measured Windows idle dashboard process memory (`uvicorn` + `create_app()` via Windows `GetProcessMemoryInfo`): **57.17 MB** WorkingSet (**45.34 MB** private) before first request; **65.23 MB** WorkingSet (**66.00 MB** peak, **50.87 MB** private) immediately after `GET /` (status 200, 8,241 B). Well under the 150 MB budget.
- Rewrote the Dashboard sections in `README.md` and `docs/ARCHITECTURE.md` to cover all M7 workflows (`FX-084`–`FX-092`).
**In progress / unfinished:** None (all M7 tasks `FX-084`–`FX-093` are `done`).
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1068 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** On Windows, spawning the `.venv\Scripts\python.exe` wrapper shim reports only ~4 MB for the shim itself, so RSS measurements must target the actual Python interpreter process hosting uvicorn.
**Next:** Milestone M7 (`FX-084`–`FX-093`) is complete. Human can capture dashboard screenshots into `docs/img/` and optionally test a live tool install from `/tools`.

## 2026-12-06 · Claude (Opus 5.5) · Task(s): user guide (docs only)
**Done:** Added `docs/USER_GUIDE.md` (step-by-step dashboard walkthrough for users/testers) and a pointer to it in README's Dashboard section.
**In progress / unfinished:** None. Only FX-070 (deferred by the human) remains `todo`.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅.
**New deps / pinned tool versions:** None.
**Gotchas:** A stray file named `''` (contents: "Access denied. Option -c requires administrative privileges.") is committed at `demo/vulnerable-express/''` since commit 0373d7d; it looks like an accidental shell redirect. Left for the human to remove.
**Next:** Human tests the UI with docs/USER_GUIDE.md and captures screenshots into `docs/img/`.

## 2026-12-06 · Claude (Opus 5.5) · Task(s): FX-094
**Done:**
- New page `GET /guide` ("How to use", `templates/guide.html.j2`): the user walkthrough from `docs/USER_GUIDE.md` as 12 linked sections, with the detected demo app path filled in. Linked from the sidebar (System section) and the first-run wizard header.
- `_ui.html.j2` `card` macro gained an optional `id` (additive) for in-page anchors; small `.guide-step` / `.guide-toc` rules in `flawx.css` (static assets now 153,120 B of the 153,600 B budget, so little room is left).
- `tests/unit/test_dashboard_guide.py`: page renders, every contents link has a target, every in-app link returns 200, sidebar link is marked active.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1071 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** The guide text lives in two places (`docs/USER_GUIDE.md` and `guide.html.j2`); keep them in sync when UI labels change.
**Next:** Human tests the UI via **How to use**. Only FX-070 (deferred) remains.

## 2026-12-07 · Gemini · Task(s): Dashboard POST Origin bugfix (ADR-025)
**Done:**
- Fixed `SECURITY_HEADERS["Referrer-Policy"]` in `src/flawx/dashboard/app.py` from `"no-referrer"` to `"same-origin"` so Chromium/Edge browsers send the matching `http://127.0.0.1:<port>` `Origin` header on same-origin `<form method="post">` submissions instead of `Origin: null` (which triggered `403 Cross-origin request refused`).
- Recorded **ADR-025** (refining ADR-013) in `docs/DECISIONS.md` and updated `tests/unit/test_dashboard.py` (verifying `Referrer-Policy: same-origin` and asserting `"origin": "null"` remains blocked).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1071 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** `TestClient` (httpx) never rewrites `Origin` from `Referrer-Policy: no-referrer`, so only real Chromium/Edge form submissions caught this.
**Next:** Restart `flawx ui` and re-test Re-check / form POSTs in browser.

## 2026-12-07 · Gemini · Task(s): Tools page descriptions
**Done:**
- Added `purpose` descriptions to every `ToolSpec` in `src/flawx/runners/base.py` and propagated `ToolRow.purpose` in `src/flawx/core/tools_status.py`.
- Updated `src/flawx/dashboard/templates/tools.html.j2` (**Tool & checks** column with wrapped subtitle per tool), `_wizard.html.j2`, `src/flawx/dashboard/static/flawx.css` (`.tool-purpose`), and `tests/unit/test_dashboard_tools.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1071 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` to inspect the updated `/tools` table.

## 2026-12-07 · Claude (Opus 5.5) · Task(s): ADR-025 follow-up (Origin: null on form POSTs)
**Done:** The ADR-025 header change alone did not fix the bug: `base.html.j2` still had `<meta name="referrer" content="no-referrer">`, which overrides the response header in the browser, so form POSTs (e.g. Re-check on `/tools`) still sent `Origin: null` and got 403. Changed the meta tag to `same-origin` and extended `test_dashboard_security_headers` to assert the meta tag and that `no-referrer` no longer appears in dashboard pages. The standalone HTML report (`report/templates/report.html.j2`) keeps `no-referrer`; it has no forms.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1071 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** A running `flawx ui` must be restarted to pick up template changes; a hard refresh (Ctrl+F5) clears any cached page.
**Next:** Human restarts `flawx ui` and re-tests Re-check / New scan / Settings save in the browser.

## 2026-12-07 · Claude (Opus 5.5) · Task(s): FX-095 (folder picker)
**Done:**
- `src/flawx/dashboard/fsbrowse.py` (`list_folders`, `is_folder`, `filesystem_roots`): read-only folder-name listing, hidden/dot/`$` folders skipped, nearest-existing-parent fallback, 500-entry cap.
- `GET /fs/browse` + `GET /fs/pick` in `dashboard/app.py`; templates `_folder_browser.html.j2` and `_folder_pick.html.j2`; `ui.folder_input` / `ui.folder_field` macros in `_ui.html.j2`. "Browse…" now sits next to the folder fields on Dashboard, New scan and Settings. Zero JS (the chosen path comes back via `hx-swap-oob`); about 130 B of CSS (static assets now 153,312 of 153,600 B).
- ADR-026; the user guide (`docs/USER_GUIDE.md` and `/guide`) mentions Browse….
- `tests/unit/test_dashboard_folder_picker.py` (16 tests).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1087 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** The static-asset budget has only about 290 B left; the next UI change that needs CSS should trim something or record a budget decision.
**Next:** Human restarts `flawx ui` and tries Browse… on New scan.

## 2026-12-07 · Claude (Opus 5.5) · Task(s): FX-096 (readable durations)
**Done:** New `src/flawx/report/duration.py` `format_duration(seconds, decimals=False)`: under a minute `45 s` (or `0.4 s` with `decimals`), then `1 min 5 s`, then `1 h 2 min 5 s`. Registered as Jinja filter `duration` in the dashboard and HTML report environments; used by the live job timer (`job_status.html.j2`), unit progress table (`_ui.html.j2`), scan page header, HTML report header and coverage table, and the CLI coverage table. Tests: `tests/unit/test_duration.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · ruff format ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1105 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** Use `|duration` in new templates instead of `"%.1f"|format(x) }} s`.
**Next:** Human restarts `flawx ui` and checks the timer on a long scan.

## 2026-12-07 · Gemini · Task(s): Tool-task job page labels
**Done:**
- Added `ScanJob.is_task` (`redirect_to is not None`) in `src/flawx/dashboard/jobs.py` and updated `app.py`, `base.html.j2`, `job.html.j2`, `job_status.html.j2`, and `_ui.html.j2` (`progress_list(item_label=...)`) so tool installs/updates show **Tools** nav active, `Running tool task:`, `flawx://tools / task`, `tasks finished`, `Task` column, `Back to Tools` on failure, and hide `Cancel scan` instead of presenting as a security scan.
- Added assertions in `tests/unit/test_installer.py` verifying tool-task labels both while running and after completion.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1106 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` to see the updated tool-task progress UI on installs/updates.

## 2026-12-07 · Gemini · Task(s): ZAP pulled-image status on `/tools`
**Done:**
- Added `zap_image_present` (`_zap_image_pulled` running `docker image inspect` against `ZAP_IMAGE_REF` / `zaproxy/zap-stable`) in `src/flawx/core/tools_status.py`.
- Updated `src/flawx/dashboard/templates/tools.html.j2` to append `(pulled locally)` and flip the ZAP action button to **Re-pull ZAP image** when present locally.
- Added test coverage in `tests/unit/test_dashboard_tools.py` and refined the Docker stub in `tests/unit/test_installer.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1107 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` and click **Re-check** on `/tools` to verify ZAP shows `(pulled locally)` and **Re-pull ZAP image**.

## 2026-12-07 · Gemini · Task(s): One-click Rescan buttons
**Done:**
- Added 1-click **Rescan** POST forms (`POST /scans/new` with folder path + profile) on `/scans/{id}` (`scan.html.j2`, when `rescan_root` exists), `/projects` (`projects.html.j2`), and `/projects/detail` (`project.html.j2`).
- Extended `GET /scan` (`app.py`) to accept optional `?path=` and `?profile=` query params to prefill the full scan form.
- Added test coverage in `tests/unit/test_dashboard_projects.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1108 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` to use the 1-click **Rescan** buttons.

## 2026-12-07 · Gemini · Task(s): Dashboard clickable target links & row Rescan buttons
**Done:**
- Styled `.targets a` in `src/flawx/dashboard/static/flawx.css` with accent color + underline so project paths in `Recent scans` / `/scans` clearly look clickable.
- Shown the `Projects:` quick-filter chip bar on `/` whenever `project_chips` is non-empty (even for a single project) in `src/flawx/dashboard/templates/index.html.j2`.
- Added `_rescan_roots()` in `src/flawx/dashboard/app.py` and added one-click **Rescan** POST buttons next to **Open** and **Report** in `_ui.html.j2` (`scans_table`) for both `/` and `/scans`.
- Extended `tests/unit/test_dashboard_projects.py` to assert row **Rescan**, project chips, and clickable link tooltips on `/` and `/scans`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1108 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` and refresh `/` to inspect the updated Dashboard layout.

## 2026-12-07 · Gemini · Task(s): Clarify running-app vs static targets in UI
**Done:**
- Updated `TOOLS` descriptions in `src/flawx/runners/base.py` to specify whether each scanner targets `Folder only (no running app needed)`, `Folder or image`, or `Live URL (app must be running)`.
- Added a **What runs for each target** card on `/scan` (`src/flawx/dashboard/templates/new_scan.html.j2`) explaining Folder vs URL (passive vs gated active/deep) vs Image scans, plus test assertions in `tests/unit/test_dashboard_new_scan.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1108 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` to see the updated descriptions on `/tools` and `/scan`.

## 2026-12-07 · Gemini · Task(s): Explicit `/tools` columns (`Needs running app?`, `How it runs`)
**Done:**
- Added `needs_running_app` and `target_scope` fields on `ToolSpec` (`src/flawx/runners/base.py`) and `ToolRow` (`src/flawx/core/tools_status.py`).
- Updated `src/flawx/dashboard/templates/tools.html.j2` headings to `Tool & checks | Needs running app? | How it runs | Version | Location / Image | Install / Action`, showing `Yes · Live URL (app must run)` vs `No · Folder ...` and explicit run-mode explanations (`Local executable (.exe / CLI)` / `Docker container` / `Not installed`).
- Updated `tests/unit/test_dashboard_tools.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1108 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` and inspect `/tools`.

## 2026-12-07 · Claude (Opus 5.5) · Task(s): agent usage guide (docs only)
**Done:** New `docs/AGENT_USAGE.md`: how an AI agent *uses* FlawX via the CLI. Covers safety rules (no `--i-own-this` without user confirmation, no installs), `flawx doctor`, scan commands and options, exit codes, report files in `<project>/.flawx/`, the `flawx-results.json` shape and a one-line Python summary, a suggested reporting format, `routes`/`fix`, dashboard driving for browser agents, and troubleshooting. Linked from AGENTS.md section 1 and the README Dashboard section.
**In progress / unfinished:** None.
**Checks:** docs only; no code changed in this entry.
**New deps / pinned tool versions:** None.
**Gotchas:** Keep the exit codes, report file names (`core/pipeline.py` `REPORT_FILES`) and CLI flags in AGENT_USAGE.md in sync if those contracts ever change.
**Next:** Human tries it: ask an agent "read docs/AGENT_USAGE.md and scan demo/vulnerable-express".

## 2026-12-07 · Gemini · Task(s): Update `/guide` (How to use) with run modes & target scopes
**Done:**
- Updated `src/flawx/dashboard/templates/guide.html.j2` (Sections 1, 2, 6, and Troubleshooting) to explain `Needs running app?`, `How it runs` (`binary` / `docker` / `missing`), why URL/image units show `skipped` on folder-only scans, `Rescan` buttons, and public URL passive vs gated active rules (`url.owned_domains` + `I own this target`).
- Updated `tests/unit/test_dashboard_guide.py` assertions.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · mypy ✅ · pytest (`-m "not integration"`) ✅ (1108 passed, 11 deselected).
**New deps / pinned tool versions:** None.
**Gotchas:** None.
**Next:** Restart `flawx ui` and visit `/guide`.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-097, FX-098 (M8: Python support)
**Done:**
- Human asked for more languages; chose **Python first, done well** (PHP/Go/Java added as todo FX-101..103). New milestone M8 in TASKS.md, ADR-027 (one Opengrep rule pack per language).
- FX-097: `rules/opengrep/python/` with **30 rules FX-PY-001..049** (12 Q, 18 S) for Django/Flask/FastAPI: SQLi, command/code injection, path traversal, SSRF, open redirect, SSTI, unsafe deserialization, XXE, ReDoS, Jinja autoescape, `mark_safe`/`Markup`, reflected XSS, JWT no-verify / no `algorithms`, hardcoded `SECRET_KEY` (captures `$SECRET`, masked by the parser), weak password hashing, `random` tokens, timing-unsafe compare, insecure cookies, CORS `*`+credentials, debug mode, `ALLOWED_HOSTS=["*"]`, exception details to client, mass assignment, CSRF off, TLS verify off, weak crypto, secrets logged, upload under client filename. Each has an annotated `rules/opengrep/tests/fx-py-*.py` (`# ruleid:` / `# ok:`). CHECKS.md section A6.
- Taint rules share one source list (Flask `request.*`, Django `request.GET/POST`, Starlette `query_params`/`path_params`, parameters of `@app.route/get/post/...` handlers). FX-PY-006/022 use `taint_assume_safe_functions: true` (direct flows only).
- Precision pass: ran the pack over FlawX's own `src/` (85 files): 29 hits → 2 (both intentional: `checks/web/tls.py` disables verification on purpose to inspect certificates). Fixes, each with a new `# ok:` test: `Path(x)` alone is not a sink (only `.read_text()` etc. on `Path(...)`/`base / x` receivers), relative `"/..."` redirects ignored, FX-PY-043 only for `except Exception/BaseException`, `executescript` (migrations) not an SQL sink, `digest`/`mac` names not treated as secrets.
- `tests/unit/test_rules_opengrep.py` is now multi-language (`LANGUAGE_PACKS`: allowed `languages:`, comment marker, ID prefixes; unknown language folders fail; `opengrep test` integration test per pack).
- FX-098: new `src/flawx/checks/code/python_deps.py`, called from `project_hygiene.run()` (lazy import to avoid a cycle): FX-DEP-004 for unpinned `requirements*.txt` / `requirements/*.txt` and `pyproject.toml`/`Pipfile` without `poetry.lock`/`uv.lock`/`pdm.lock`/`pylock*.toml`/`Pipfile.lock` (in its folder or a parent; a fully pinned requirements file next to pyproject counts); FX-DEP-006 PyPI typosquats (PEP 503 names, ~230 popular packages incl. legit near-twins like scipy/scapy/scrapy, psycopg/psycopg2) in standard/deep only. Coverage note now also counts Python manifests. Tests: `tests/unit/test_python_deps.py`.
- Docs: README (code rules now JS/TS + Python), AGENTS.md (section 1, `opengrep test` command for python, rule-test comment markers + language folders + anchored `metavariable-regex` gotcha), PLAN roadmap M7/M8 rows, CHECKS A6 + FX-DEP-004/006 wording, HTML report "not covered" line, Opengrep tool purpose text.
- Other: `pyproject.toml` ruff `extend-exclude = ["rules/opengrep/tests"]` (deliberately vulnerable samples); `test_demo_app` quick-check coverage now excludes `FX-PY-*` (a JS demo can't show them; Python demo is FX-099).
**In progress / unfinished:** None. Not done (todo tasks): FX-099 Python demo app, FX-100 Flask/Django/FastAPI route map, FX-101..103 PHP/Go/Java packs. `flawx fix`, reachability and `flawx routes` remain JS-only.
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1268 passed, 12 deselected) · `pytest -m integration` for rule packs + Express demo ✅ (Opengrep 2.1.0 from `tools/`) · `opengrep test` python 30/30, javascript 40/40.
**New deps / pinned tool versions:** None (stdlib `tomllib`). Opengrep 2.1.0.
**Gotchas:** Opengrep `metavariable-regex` is left-anchored (`re.match`): `(token)` does not match `reset_token`; use `^.*(token)`. `metavariable-pattern` cannot take `$...ARGS` (internal error); match one argument `$ARG` instead. `metavariable-regex` on a metavariable that one `pattern-either` branch doesn't bind silently drops that branch (e.g. `print(...)` with `$L`): put the regex inside the branch. Python and JS rule tests can share `rules/opengrep/tests/`; `opengrep test --config <one language folder>` ignores other languages' files.
**Next:** FX-099 (Python demo app + expected findings + integration test), so the Python rules get the same end-to-end coverage as the Express demo and can be shown in the dashboard demo flow.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-097 end-to-end test + fix
**Done:** Human asked to test the Python support. Built a throwaway project outside the repo (Flask app, FastAPI app, Django settings/views, unpinned `requirements.txt` with a typosquat and old `requests`/`pyyaml`, `pyproject.toml` without lock; 29 planted lines, 9 safe look-alikes) and ran real `flawx scan -p standard` with Opengrep 2.1.0, Gitleaks 8.30.1 and Trivy 0.77.0 from `tools/`. Result: 28/29 planted lines found on the right line, 0 safe lines flagged, Trivy reported 7 PyPI CVEs, FX-DEP-004 ×2 and FX-DEP-006 (`reqeusts`) found, secrets masked in JSON and HTML. Quick profile ran only Q rules, no typosquat check. **Bug fixed:** FX-PY-045 used `(?m)^\s*@csrf_exempt`; `\s` also matches newlines, so the finding started on the blank line above the decorator. Now `^[ \t]*`. (The rule test missed it because a comment line sits directly above the decorator.)
**In progress / unfinished:** None. New todo FX-104 (osv-scanner binary not used: version shows `?`, unrelated to this work).
**Checks:** pytest ✅ (1268 passed) · rule-pack + demo integration ✅ · `opengrep test` python 30/30.
**New deps / pinned tool versions:** None.
**Gotchas:** In `pattern-regex` never start with `^\s*` under `(?m)`; use `^[ \t]*`.
**Next:** FX-099 (Python demo app with `expected-findings.json`), which would also turn this manual test into an automated one.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-099
**Done:**
- New `demo/vulnerable-flask/`: deliberately vulnerable Flask shop (`app.py`, `auth.py` blueprint, `config.py`, `legacy/reports.py` (not imported; needs pycryptodome), `templates/hello.html`, `requirements.txt` with unpinned `flask`), README with the safety warning, a table of what's planted, the fake secrets (`flawx-demo-fake-{flask,config,jwt}-secret`) and how to scan/run it. Binds `127.0.0.1:5000` only.
- `expected-findings.json` (same format as the Express demo): 33 Opengrep findings covering **29 of the 30 FX-PY rules** (all 12 Q + every S rule that applies to Flask) and FX-DEP-004; `not_demonstrable`: FX-PY-042 (Django-only), FX-DEP-006 (we won't list a typosquat name in an installable requirements file). Includes safe look-alikes (parameterized SQL, `render_template`).
- `tests/unit/test_demo_flask.py` (40 tests): every FX-PY check planted or excused, every Q check planted, snippets exist, localhost-only, secrets fake + listed in README, project-hygiene finds exactly the expected finding (unit, no tools); integration: Opengrep finds **exactly** the expected findings (all rules) and exactly the Q subset with `--profile quick`. Mutation-checked: removing a planted bug and adding an unplanned one both fail the test.
- **Rule fix:** FX-PY-032 now sets `options: constant_propagation: false`; before, a hardcoded `JWT_SECRET` was reported 3 times (definition + every `jwt.encode/decode` using it). New `# ok:` case in the rule test.
- Full `flawx scan demo/vulnerable-flask` (Opengrep, Gitleaks, Trivy 0.77.0): grade F, 55 findings (33 code, 1 FX-DEP-004, 21 Trivy CVEs in the pinned packages), no fake secret unmasked in JSON/HTML.
- Other: ruff `extend-exclude` also covers `demo/vulnerable-flask`; `.gitignore` ignores its `shop.db`, `uploads/`, `.venv/`; AGENTS.md layout and README mention the demo.
**In progress / unfinished:** None. The dashboard first-run wizard still offers only the Express demo (could offer both later).
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1306 passed, 14 deselected) · integration (rule packs, both demos) ✅ · `opengrep test` python 30/30.
**New deps / pinned tool versions:** None. Running the demo (optional) needs `pip install -r demo/vulnerable-flask/requirements.txt` in its own venv, done by the human.
**Gotchas:** Opengrep constant propagation makes `"$SECRET"` match a variable holding a constant string, so secret rules fire at every use site; turn it off per rule when only the definition should be reported. Secret evidence is masked, so demo snippets for secret rules must be the text before the value (e.g. `JWT_SECRET = "`).
**Next:** FX-100 (route map for Flask/Django/FastAPI, so `flawx routes` and the unauthenticated-route inventory work for Python), or FX-104 (osv-scanner binary not used).

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-105
**Done:** Human asked to update the dashboard for Python and whether languages are auto-detected (they are: Opengrep picks rules per file extension; dependency checks look for manifests).
- Dashboard: `_find_demo_app()` → `_find_demo_apps()` (list of `{folder, label, path}` from `DEMO_APPS`); the first-run wizard shows **Scan the Express demo (JavaScript)** and **Scan the Flask demo (Python)** plus a one-line note on language detection; the guide lists both demo paths, explains auto-detection, gives Flask run steps (port 5000) and says Python routes are not mapped yet; project page empty-routes text says the route map is Express/Next.js only; New scan "What runs" card says Opengrep covers JS/TS and Python by file type.
- Coverage: `parsers/opengrep.py` adds `OpengrepParseResult.languages` (`count_languages()` from `paths.scanned` by extension, `language_summary()`); the Opengrep coverage note is now e.g. `opengrep 2.1.0: 9 files scanned (JavaScript/TypeScript 5, Python 4), 24 findings` (shown in the dashboard, HTML report coverage table and JSON).
- Tests: parser language counting, guide (both demos, fallback names), wizard (two buttons, no buttons when no demo found, `_find_demo_apps` finds both).
**In progress / unfinished:** None.
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1311 passed, 14 deselected) · integration (rule packs, both demos, Opengrep parser) ✅ · real quick scan of a mixed Flask + JS folder shows the language breakdown.
**New deps / pinned tool versions:** None. Opengrep 2.1.0.
**Gotchas:** The Opengrep note string changed (language part in brackets after "files scanned"); anything matching the old text exactly must allow the bracket.
**Next:** FX-100 (Python route map) or FX-104 (osv-scanner binary not used).

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-100 (+ FX-105 browser check)
**Done:**
- FX-105 browser check: ran `flawx ui` on port 7879 with a temp `FLAWX_HOME`; wizard shows both demo buttons, **Scan the Flask demo (Python)** runs a quick scan (F, 38 findings), coverage row reads `opengrep 2.1.0: 4 files scanned (Python 4)…`. Shortened the wizard note; guide demo line no longer has nested brackets.
- FX-100: new `src/flawx/checks/code/routes_python.py` (stdlib `ast`, never imports user code). Flask (`@x.route`, `@x.get/...`, `add_url_rule`, Blueprints with `url_prefix`, `register_blueprint(url_prefix=)` override, nested blueprints, `before_request` auth hooks), FastAPI (`@x.get/...`, `api_route`, `APIRouter(prefix=, dependencies=)`, `include_router(prefix=, dependencies=)`, `Depends`/`Security`/`Annotated` auth dependencies), Django (`path`/`re_path`/`url`, `include("mod.urls")`/`include(module)`, DRF `router.register` + `include(router.urls)`/`+= router.urls`, views resolved through imports, decorators, auth mixins, `permission_classes`, `login_required(view)` wrappers, `LoginRequiredMiddleware` and DRF `DEFAULT_PERMISSION_CLASSES` defaults; unresolved view → `auth=None`). Module resolution handles relative imports, `from pkg import module`, aliases and src/ layouts. Skips virtualenvs (`pyvenv.cfg`), `.venv`, `site-packages`, `config.code.exclude`; unparsable files are skipped.
- `routes.route_map()` merges the Python routes (`framework` = `flask`/`fastapi`/`django`), so `flawx routes`, the dashboard Project routes tab, FX-AC-006 runtime check, access-control tests, URL↔code correlation and ZAP seeding (path only) all see Python routes.
- Wording: CLI `routes` help, guide, project page empty text, README, USER_GUIDE, AGENT_USAGE, zap_seed docstring.
- Tests: `tests/unit/test_routes_python.py` (13: converters, Flask app/blueprints/auth, nested blueprints, Flask demo = 19 routes, FastAPI routers/deps, router-level deps, Django includes/views/auth, DRF router + defaults + AllowAny, LoginRequiredMiddleware, venv/exclude/broken files, JS+Python merge). Real-world check: `flawx routes src` maps all 31 FastAPI routes of FlawX's own dashboard.
**In progress / unfinished:** None. New todo: FX-106 (Python query/body param hints for ZAP seeds), FX-107 (`flawx fix` patches for Python).
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1324 passed, 14 deselected).
**New deps / pinned tool versions:** None (stdlib `ast`).
**Gotchas:** Route `line` is the route decorator line for Flask/FastAPI but the view's `def`/`class` line (in views.py) for Django, falling back to the `path()` line in urls.py when the view can't be resolved. In-handler auth detection (`BODY_AUTH`) is a regex over the handler source: it counts `return ..., 401`, `abort(401)`, `current_user()`, `compare_digest(` etc.
**Next:** FX-104 (osv-scanner binary), FX-106 or FX-107.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-106, FX-107
**Done:**
- FX-106: `routes_python.handler_params()` (AST) finds the query/JSON/form parameters a Flask, Django or FastAPI handler reads (`request.args/values/GET` → query; `request.form/POST/files` → form; `request.get_json()`, `await request.json()`, `json.loads(request.body)` and variables holding them → JSON; FastAPI simple-typed/`Query` params → query, `Body`/Pydantic models (same file) → JSON fields, `Form`/`File` → form; path params, `Depends`/`Security`/`Header`/`Cookie` and `request` skipped). `zap_seed._route_params()` uses it for Python routes; form-only handlers are seeded `application/x-www-form-urlencoded`. JS seeding unchanged. Flask demo: every parameter the handlers read shows up in the seeds.
- FX-107: new `src/flawx/core/fix_python.py`, called from `fix.plan_fixes()` over `python_files()` (venvs skipped): `yaml-safe-load`, `tls-verify`, `debug-off` (`app.run(debug=True)`, `DEBUG = True` in settings*/INSTALLED_APPS modules → `DJANGO_DEBUG`, in config*.py → `FLASK_DEBUG`; adds `import os` after docstring/`__future__`), `cookie-flags` (`set_cookie()` + `SESSION_COOKIE_SECURE`/`_HTTPONLY`/`CSRF_COOKIE_SECURE`/`REMEMBER_COOKIE_*` False → True in settings/config), `dependency-bump` for `requirements*.txt` pins (`==`/`>=`/`~=`, extras and markers kept, CRLF kept, `--hash` files skipped with a note; highest version any CVE needs, major bumps flagged). Edits use AST positions (UTF-8 byte columns converted to str offsets). ADR-028 records the Python route map, seeds and fixers.
- End-to-end on a temp copy of `demo/vulnerable-flask` (Opengrep 2.1.0 + Trivy 0.77.0): scan 101 findings → `flawx fix` (7 changes) → `git apply` clean → rescan 33 findings; FX-PY-036/041/046 gone, CVEs 67 → 4 (the 4 left are transitive certifi/idna without a fixed version).
- Docs: ADR-028, USER_GUIDE, AGENT_USAGE, guide + project page fix text, zap_seed docstring.
- Tests: `tests/unit/test_fix_python.py` (24), handler-param + seed tests in `test_routes_python.py` (4).
**In progress / unfinished:** None. Python support (M8 FX-097..FX-100, FX-105..FX-107) is complete except reachability (JS-only). Still todo: FX-101..103 (PHP/Go/Java), FX-104 (osv-scanner binary version).
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1352 passed, 14 deselected) · integration (rule packs, both demos, opengrep parser) ✅.
**New deps / pinned tool versions:** None (stdlib `ast`).
**Gotchas:** `ast` column offsets are UTF-8 bytes; convert before slicing a `str` (`fix_python._Positions`). When several CVEs hit one pinned package, the bump goes to the highest version any of them needs (same as npm).
**Next:** FX-104 (osv-scanner binary not used), then FX-101 (PHP) if more languages are wanted.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-104
**Done:**
- Root cause: osv-scanner 2.x prints `osv-scanner version: 2.7.1` on its first line; `runners/base.parse_version()` only accepted a bare version or a `version:` prefix, so the version was `None` (`doctor` showed `?`, coverage said "unknown version"). The binary itself was resolved and used all along. The "needs Docker" skip seen while testing FX-097 came from that test run's temporary `FLAWX_HOME` (no managed tools), not from FlawX.
- Fix: `_ENGINE_PREFIX` now also strips a leading tool name when the word `version` follows (`osv-scanner version: X`, `osv-scanner version X`). A bare `opengrep 2.1.0` still gives `None`, as before.
- Verified: `flawx doctor` shows `osv | binary | 2.7.1`; `runners.osv.run(demo/vulnerable-flask)` → `osv-scanner 2.7.1: 46 findings`.
- Tests: 3 new `parse_version` cases in `tests/unit/test_runner_base.py`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1355 passed, 14 deselected).
**New deps / pinned tool versions:** None. osv-scanner 2.7.1 (managed, `~/.flawx/tools/osv-2.7.1`).
**Gotchas:** None.
**Next:** FX-101 (PHP rule pack) if more languages are wanted.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-108, FX-109, FX-110, FX-111
**Done:**
- FX-111 (input styles in rules): taint sources in FX-JS-002/005/006/007/008/010/012/022 gain Koa `ctx.query`/`ctx.params`/`ctx.request.*` and NestJS `@Query/@Body/@Param/@Params/@Headers/@Req` parameters; FX-PY-004/005/006/010/022 gain aiohttp `request.query/match_info/rel_url.query`, `await request.post()/json()/text()` (receiver named `request`/`req`) and Tornado `self.get_*argument(s)()`, `self.request.body/arguments` and `RequestHandler` method path args. New sinks: Fastify `reply.type("text/html").send()`, Koa `ctx.body = "<..."`, NestJS handlers returning built strings (FX-JS-022); aiohttp `FileResponse`, `HTTPFound`/`HTTPSeeOther`/... (incl. `location=`), Tornado `self.redirect()`, `self.write/finish()` (not dicts), aiohttp HTML `Response(text=..., content_type="text/html")`, `httpx.AsyncClient`/`aiohttp.ClientSession`/`requests.Session` clients and Tornado `AsyncHTTPClient().fetch()`. Test files for FX-JS-005/006/007/022 renamed `.js` → `.ts` (NestJS parameter decorators need TS).
- FX-110 (settings rules, same check IDs): FX-JS-040 (@fastify/cors, NestJS `enableCors`/`NestFactory.create(.., {cors})`, @koa/cors without `origin` or reflecting it), FX-JS-036 (Fastify `setCookie`, Koa `ctx.cookies.set` with flags off), FX-JS-041 (Fastify/Koa/NestJS apps without helmet), FX-JS-043 (Fastify `reply.code().send(err)`, Koa `ctx.body = {error: err}`; the Koa `ctx.body` patterns never matched before because the rule-wide `$RES` filter required a `res`/`reply` variable — moved to their own branch), FX-JS-044 (NestJS `ValidationPipe` without `whitelist: true`), FX-PY-036 (Tornado `set_secure_cookie`/`set_signed_cookie`), FX-PY-040 (aiohttp-cors `"*"` with credentials, Tornado reflected Origin + credentials), FX-PY-041 (Tornado `debug=True`), FX-PY-043 (aiohttp/Tornado responses with `str(e)`, `serve_traceback=True`), FX-PY-045 (`xsrf_cookies=False`, empty `check_xsrf_cookie`).
- FX-108 (JS route map): Fastify (options-object hooks, `fastify.route({...})`, `register(plugin, {prefix})` for local plugin files, `addHook` auth), Koa (`new Router({prefix})`, `router.prefix()`, named routes, `.routes()` mounts), NestJS (new `checks/code/routes_nest.py`: controllers, verbs, `@UseGuards`, `@Public`, `APP_GUARD`/`useGlobalGuards`, `setGlobalPrefix`; `ThrottlerGuard` is not auth). Global auth middleware before a mount now protects the mounted router (Express too). HTTP-client receivers (`http`, `httpService`, `got`, ...) are no longer read as routes. ZAP hints: `ctx.query.*`, NestJS `@Query("x")`/`@Body("x")` and fields read from `@Query() q` / `@Body() dto`.
- FX-109 (Python route map): aiohttp (`RouteTableDef` decorators incl. `@routes.view`, `add_get/...`, `add_route`, `add_routes([...])`, `add_subapp` incl. factory calls, `middlewares=[...]`/`app.middlewares.append` auth) and Tornado (`Application([...])` incl. `return Application(...)`, `url()`, `add_handlers`, per-method routes, `@authenticated`, `prepare()` auth in project base classes, `StaticFileHandler` public). ZAP hints: aiohttp `request.query`, `await request.post()`; Tornado `get_query_argument` (query), `get_body_argument` (form), `get_argument` (query on GET, form on POST/PUT/PATCH), `json_decode(self.request.body)`.
- ADR-029. Docs: README, AGENTS.md, CHECKS.md (A intro, A6 intro, 10 rows), PLAN.md, USER_GUIDE, AGENT_USAGE, guide + project page text, CLI `routes` help.
- Tests: `tests/unit/test_routes_js_frameworks.py` (7) + 4 aiohttp/Tornado tests in `test_routes_python.py`, fixture projects in `tests/fixtures/routes/{js-frameworks,py-async}/`; new rule-test cases in 13 JS and 13 Python rule test files.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1366 passed, 14 deselected) · integration (rule packs 40/40 JS + 30/30 Python, both demos, opengrep parser) ✅. Demo route counts unchanged (Express 5 / Flask 18 without auth).
**New deps / pinned tool versions:** None. Opengrep 2.1.0.
**Gotchas:** Opengrep TS patterns for parameter decorators must be class-scoped: `class $C { ... $M(..., @$DEC(...) $P, ...) { ... } }`. A rule-wide `metavariable-regex` on a metavariable that one `pattern-either` branch doesn't bind silently kills that branch. The Fastify/Koa framework label is chosen per file from its text (`fastify` anywhere → fastify; a koa/@koa/router import → koa).
**Next:** FX-101 (PHP) if more languages are wanted; known route-map gaps listed in ADR-029.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-112
**Done:**
- Fastify inline plugins: `register(async (i) => {...}, { prefix })` / `register(async function (i) {...}, ...)` create a scope (`_Scope` in `routes.py`); routes inside get the scope's prefix (nested scopes add up), and `addHook` auth now protects only the scope it is added in plus its children. Before, an `addHook` inside any inline plugin marked every route in the file as protected (wrong). File plugins registered inside a scope inherit its prefix and hooks.
- NestJS (`routes_nest.py` rewritten around a text-level decorator reader, `_stack`): multi-line decorators; `RouterModule.register([{ path, module, children }])` + `@Module({ controllers })` prefixes; URI versioning (`enableVersioning` with `VersioningType.URI` or no type, `prefix`, `defaultVersion`; controller `version`, method `@Version()`) → `/<globalPrefix>/v<version>/...`; custom decorators built with `applyDecorators(UseGuards(...))` count as their guards, and `SetMetadata(<...public...>, true)` decorators (arrow or inside `applyDecorators`) count as public. `decorators_end()` is reused by ZAP seeding, so multi-line decorators no longer break parameter hints.
- ADR-029 update note; `routes.py` docstring.
- Tests: 3 new in `test_routes_js_frameworks.py`; fixtures `tests/fixtures/routes/{nest-advanced,fastify-inline}/`.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1369 passed, 14 deselected) · integration (rule packs, both demos, opengrep parser) ✅. Demo route counts unchanged (Express 5 / Flask 18 without auth).
**New deps / pinned tool versions:** None.
**Gotchas:** Header/media-type NestJS versioning doesn't change paths, so it is ignored on purpose. Custom guard decorators are matched by name project-wide (two different decorators with the same name in one project would be merged).
**Next:** FX-101 (PHP rule pack) if more languages are wanted.

## 2026-12-15 · Claude (Opus 5.5) · Task(s): FX-108..FX-112 end-to-end test + fixes
**Done:**
- End-to-end test (throwaway project outside the repo: Fastify, Koa, NestJS, aiohttp and Tornado apps, 36 planted issues, 8 safe look-alikes; real `flawx scan -p standard` with Opengrep 2.1.0, Gitleaks 8.30.1, Trivy 0.77.0, osv-scanner 2.7.1): first run 33/36, after fixes **36/36 caught, 0 safe lines flagged, 0 unexpected findings**; fake cookie secret not in the HTML report.
- Fixes found by the test:
  - FX-JS-041: the Fastify "helmet registered" exception matched any `register(...)` (e.g. `@fastify/cors`), hiding the missing helmet. Now only `require/import("...helmet...")` or identifiers `helmet`/`fastifyHelmet`/`Helmet` count. Regression cases added.
  - Tornado rules (FX-PY-004/005/006/010/022 sources and sinks) required the handler class to extend `RequestHandler` directly; now any `*Handler` base counts (apps usually have their own `BaseHandler`). Regression cases added.
  - Route map: routers declared in the same file as the app are now linked to their mount (`app.use("/api", router)` adds the prefix and mount middleware; Koa `app.use(jwt()); app.use(router.routes())` protects the router's routes). `authMw(...).unless({ path: [...] })` exclusions (strings and regex literals) are honoured. Test added.
- Dashboard check (temp `FLAWX_HOME`, port 7879): the Project page Routes tab lists all 32 routes of the five frameworks with files, lines and auth middleware. Server stopped, temp data deleted.
**In progress / unfinished:** None.
**Checks:** ruff ✅ · format ✅ · mypy ✅ · pytest ✅ (1370 passed, 14 deselected) · integration (rule packs 40/40 + 30/30, both demos, opengrep parser) ✅. Demo route counts unchanged (Express 5 / Flask 18 without auth).
**New deps / pinned tool versions:** None.
**Gotchas:** Opengrep `pattern-not-inside` can't take metavariable filters, so "is X registered" exceptions must name the module/identifier explicitly.
**Next:** FX-101 (PHP rule pack) if more languages are wanted.
