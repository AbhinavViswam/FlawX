# AGENTS.md: FlawX

These rules apply to **every AI agent and human** working on FlawX. Many agents work on this
project one after another, so following the handoff protocol below is mandatory.

## 1. What FlawX is

FlawX is a **free, open-source (Apache-2.0), local-first security scanner** for web apps.
It runs existing open-source scanners (Opengrep, Trivy, Gitleaks, osv-scanner, Nuclei, ZAP,
sqlmap) plus FlawX's own checks. It turns their output into **one normalized `Finding`
format**, deduplicates and scores the results, and shows them as a CLI summary, an HTML report,
SARIF/JSON, and a **local web dashboard**. Results never leave the user's machine.

Code rules (SAST) cover **JavaScript/TypeScript** (Node, Express, Fastify, Koa, NestJS, Next.js, React) and **Python**
(Django, Flask, FastAPI, aiohttp, Tornado); more languages are planned (TASKS.md M8, ADR-027). Dependency,
secret, container and URL checks already work for any language.

Read before coding: `docs/PLAN.md` (what and why), `docs/ARCHITECTURE.md` (how),
`docs/FINDING_SCHEMA.md` (the core contract), `docs/CHECKS.md` (the check catalogue).
UI work (milestone M7, FX-084..FX-093): read `docs/UI_PLAN.md` first.
To **use** FlawX (run scans, read reports) rather than develop it, read `docs/AGENT_USAGE.md`.

## 2. Session protocol (mandatory)

### At the start of every session
1. Read, in order: this file, then the **latest entry** in `docs/HANDOFF.md`, `docs/TASKS.md` and `docs/DECISIONS.md`.
2. Run the checks in section 4 to confirm the tree is green **before** you change anything.
   If it is red and the latest handoff doesn't explain why, fixing it is your first task.
3. Pick **one** task:
   - the task the latest handoff says to continue, otherwise
   - the first `todo` task in `docs/TASKS.md` whose dependencies are all `done`.
4. **Claim it**: in `docs/TASKS.md`, set its status to `in-progress` and its owner to
   `<agent-name> <YYYY-MM-DD>`. Do this before writing code.

### While working
- Stay inside your task's scope. If you find other problems, add them to `docs/TASKS.md` as new
  `todo` tasks instead of fixing them on the side.
- Don't edit files that belong to another `in-progress` task (see its "Files" column).
- Keep changes small and runnable. Prefer finishing one task completely over half-finishing two.

### At the end of every session (even if interrupted early)
1. Run the checks in section 4. **Never leave the tree red.** If a task is unfinished, either
   leave the incomplete code unused (not wired into the CLI) or raise `NotImplementedError` with
   the task ID, and make sure tests still pass.
2. Update `docs/TASKS.md`: set status to `done` (all acceptance criteria met), keep it
   `in-progress` (with a note), or mark it `blocked` (with the reason).
3. **Append** an entry to `docs/HANDOFF.md` using the template there. Never edit or delete old entries.
4. If you made an architectural decision, add an ADR to `docs/DECISIONS.md`.

## 3. Hard rules

1. **Contracts.** These are contracts: the `Finding` model (`src/flawx/models.py` +
   `docs/FINDING_SCHEMA.md`), CLI commands and flags, the `flawx.yml` format, the SQLite schema,
   and the JSON/SARIF output. Changing one requires: an ADR, updating every producer and
   consumer, and updated tests. Additive optional fields are fine; renames and removals are not.
2. **Never silently reverse a decision** in `docs/DECISIONS.md`. To change one, write a new ADR that supersedes it.
3. **Git belongs to the human.** Don't `git init`, commit, push, add remotes, create
   branches or open PRs unless the human explicitly asks in that session.
4. **Safety.**
   - Never run active or intrusive scans (ZAP active, sqlmap, intrusive Nuclei templates) against
     anything other than `localhost`, private IPs or the bundled demo app.
   - Tests must **never** touch the network. Use recorded fixtures (`tests/fixtures/`) and `respx`.
   - Never commit real secrets. Fake secrets in the demo app or fixtures must be obviously fake
     (e.g. `AKIAFLAWXDEMO00000000`) and listed in the demo's README.
5. **Subprocess calls go only through `runners/base.py`**: argument lists, no `shell=True`,
   always a timeout, and capture stdout and stderr.
6. **Parsers never crash** on unexpected tool output. Skip the bad record, log a warning, and continue.
7. **Privacy.** No telemetry. FlawX makes no network calls except the scans the user asked
   for and tool or database updates. The AI feature is off by default.
8. **Dependencies.** Prefer the standard library. Add a runtime dependency only if it is clearly
   needed, has a permissive license, and is mentioned in your HANDOFF entry.
9. **Cross-platform.** It must work on Windows, macOS and Linux. Use `pathlib`, no
   POSIX-only shell calls, and UTF-8 everywhere.
10. **External tool binaries.** The human downloads tools into `tools/` at the repo root.
    - `tools/` is git-ignored. Never commit, move or delete anything in it.
    - **The human does all downloading and installing** (tool binaries, Docker image pulls, new
      Python packages, `npm install`, schema files). Agents never do it themselves. Before a
      task that needs something new, stop and tell the human exactly what to get (official
      URL and which file), where to put it (`tools/<name>/`) and how to check it works. Continue
      once they confirm.
    - FlawX code finds tools **only** via PATH or Docker (ADR-002). Never hard-code `tools/` paths
      in `src/`. To use a tool from `tools/` in your session, prepend its folder to PATH, e.g.
      PowerShell: `$env:Path = "$PWD\tools\opengrep_windows_x86;$env:Path"`.
    - Unit tests never need these tools (they use recorded fixtures). Use the tools to record
      fixtures and for `pytest -m integration`.
    - Record the version you used in your HANDOFF entry. Run `flawx doctor` to see what's available.

    Currently in `tools/` (keep this list updated):

    | Tool | Version | Path |
    |---|---|---|
    | Opengrep | 2.1.0 | `tools/opengrep_windows_x86/opengrep.exe` (Windows build) |
    | Gitleaks | 8.30.1 | `tools/gitleaks_8.30.1_windows_x64/gitleaks.exe` |
    | Trivy | 0.77.0 | `tools/trivy_0.77.0_windows-64bit/trivy.exe` (the vulnerability DB is downloaded by the human on first run) |
    | Nuclei | 3.11.1 | `tools/nuclei_3.11.1_windows_amd64/nuclei.exe` (templates: the human runs `nuclei -update-templates`; they go to `~/nuclei-templates`) |
    | ZAP | 2.17.1 | Docker image `zaproxy/zap-stable@sha256:d0fa70b1…9437c` (pulled by the human; Docker Desktop must be running) |
    | Alpine.js CSP | 3.17.6 | `src/flawx/dashboard/static/alpine-csp.min.js` (vendored browser asset from `@alpinejs/csp`) |

## 4. Commands

```bash
# setup (once)
python -m venv .venv
# Windows: .venv\Scripts\activate   |   macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"

# checks that must pass before ending a session
ruff check .
ruff format --check .
mypy
pytest                       # unit tests, no network, no Docker
pytest -m integration        # optional: needs real tools/Docker

# Opengrep rule pack (needs opengrep on PATH, see rule 10)
opengrep test --config rules/opengrep/javascript rules/opengrep/tests
opengrep test --config rules/opengrep/python rules/opengrep/tests
# NEVER use `opengrep --validate`, `--config auto` or registry/URL configs: they contact the Semgrep Registry.

# run
flawx scan ./demo/vulnerable-express
flawx scan --url http://localhost:3000
flawx ui
```

Note: `mypy` and some commands only become meaningful once FX-001 is done. Until then,
`pip install -e ".[dev]"` and `pytest` are the checks.

## 5. Code layout (details in docs/ARCHITECTURE.md)

```
src/flawx/
  cli.py            Typer commands (thin; no business logic)
  config.py         flawx.yml + CLI flags -> Config
  models.py         Finding & friends (CONTRACT)
  core/             orchestrator, fingerprint, dedupe, scoring, baseline, safety, redact
  runners/          one file per external tool: run it, return raw output
  parsers/          one file per external tool: raw output -> list[Finding] (pure)
  checks/web/       native passive URL checks
  checks/code/      native project/code checks
  access/           IDOR/BOLA + JWT testing (later)
  storage/          SQLite
  report/           json, sarif, html, markdown, badge
  dashboard/        FastAPI + Jinja2 + HTMX local UI (127.0.0.1 only)
  ai/               optional explain/fix
rules/opengrep/     FlawX's own Opengrep rules + rule tests
rules/nuclei/       FlawX's own Nuclei templates
tests/              unit/, integration/, fixtures/<tool>/
demo/vulnerable-express/   deliberately vulnerable JS app used for end-to-end tests
demo/vulnerable-flask/     deliberately vulnerable Python app (FX-099, tests/unit/test_demo_flask.py)
```

## 6. Conventions

- Python 3.11+, full type hints, `mypy --strict` clean, Pydantic v2 models, line length 100.
- Library code uses `logging`, never `print`. Only `cli.py` writes to the console (via `rich`).
- Every external-tool adapter is a **set of four**: `runners/<tool>.py`, `parsers/<tool>.py`,
  `tests/fixtures/<tool>/*.json` (real recorded output) and `tests/unit/test_parser_<tool>.py`.
- Every native check has a `check_id` from `docs/CHECKS.md`. Every finding carries `rule_id`,
  `cwe`, `owasp`, a `remediation` and a severity.
- Every Opengrep rule needs metadata (`cwe`, `owasp`, `confidence`, `flawx-check-id`,
  `flawx-profile` (Q/S/D, same as its CHECKS.md row; quick scans run only Q rules), `remediation`; optional: `references`, `flawx-category`, `flawx-severity`, see
  `parsers/opengrep.py`) and a test file in `rules/opengrep/tests/` with `ruleid:` and `ok:` annotations
  (`// ruleid:` in JS/TS, `# ruleid:` in Python). One folder per language under `rules/opengrep/`
  (`javascript/`, `python/`), registered in `LANGUAGE_PACKS` in `tests/unit/test_rules_opengrep.py`;
  check IDs use the language prefix (`FX-JS-`/`FX-NX-`, `FX-PY-`). Opengrep's `metavariable-regex`
  is anchored at the start (`re.match`): write `^.*token` to find `token` anywhere in a name.
  Rules in the `secrets` category must capture the secret value as `$SECRET`, so the parser
  masks exactly that value (otherwise every string literal of 8+ chars on the line is masked).
- When you implement a check, update its status in `docs/CHECKS.md`.
- Name tests `test_<unit>_<behaviour>`. Test real fixtures, not mocks of our own code.

## 7. Definition of done (for any task)

- All acceptance criteria in `docs/TASKS.md` are met.
- Unit tests were added or updated; the checks in section 4 pass.
- Docs were updated where behaviour changed (README, CHECKS.md, ARCHITECTURE.md, FINDING_SCHEMA.md).
- The task status was updated and a HANDOFF entry appended.
