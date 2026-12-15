# Architecture Decision Records

Append-only. To change a decision, add a new ADR with `Supersedes: ADR-xxx` and set the old one's
status to `superseded`. Never edit the reasoning of an accepted ADR.

Template:
```
## ADR-NNN: Title
Date: YYYY-MM-DD · Status: accepted | superseded by ADR-xxx · Author: <agent/human>
Context: ...
Decision: ...
Consequences: ...
```

---

## ADR-001: Python core with Typer, Pydantic, FastAPI + HTMX, SQLite
Date: 2026-12-04 · Status: accepted · Author: human + Claude
Context: Most of the work is parsing JSON from tools and writing native HTTP checks. The project should be easy for contributors and AI agents.
Decision: Python ≥3.11, Typer CLI, Pydantic v2 models, httpx, Jinja2. Dashboard = FastAPI + Jinja2 + HTMX with no Node build step. Storage = SQLite.
Consequences: One language across the codebase. The code ships as readable source, which is fine because the project is open source.

## ADR-002: Tool resolution: local binary, then official Docker image, then skip
Date: 2026-12-04 · Status: partially superseded by ADR-024 · Author: Claude
Context: Users won't install seven tools by hand (ZAP needs Java and so on). One giant all-in-one image is heavy and slow to update.
Decision: Use the binary on PATH if present. Otherwise run the tool's official image with a pinned tag. Otherwise skip with a coverage note. On Windows/macOS, rewrite localhost URL targets to `host.docker.internal`. An all-in-one image (FX-053) is offered as well, for CI.
Consequences: Docker is effectively required for full coverage; `flawx doctor` reports what's missing.

## ADR-003: Single normalized Finding schema is a contract
Date: 2026-12-04 · Status: accepted · Author: Claude
Decision: All units emit `Finding` (docs/FINDING_SCHEMA.md, schema_version 1). Additive optional fields are allowed; anything else needs an ADR and a version bump.

## ADR-004: Opengrep with FlawX's own rules; no Semgrep Registry rules
Date: 2026-12-04 · Status: accepted · Author: Claude
Context: The Semgrep Rules License restricts redistributing registry rules.
Decision: Use the Opengrep engine (LGPL, run as a separate process) with rules written for FlawX in `rules/opengrep/`, licensed Apache-2.0.

## ADR-005: Gitleaks for secrets (not TruffleHog)
Date: 2026-12-04 · Status: accepted · Author: Claude
Decision: Gitleaks (MIT) instead of TruffleHog (AGPL-3.0), to keep licensing simple.

## ADR-006: Safety guard for active and intrusive testing
Date: 2026-12-04 · Status: accepted · Author: Claude
Decision: Gated units (ZAP active, intrusive Nuclei, sqlmap, access-control tests) run only on loopback or private targets, or on domains listed in `url.owned_domains` **and** confirmed with `--i-own-this` or an interactive prompt. Request caps and rate limits always apply.

## ADR-007: Privacy: offline by default, no telemetry
Date: 2026-12-04 · Status: accepted · Author: human + Claude
Decision: No telemetry. Network use is limited to the scans the user asked for and tool or database updates. The AI feature is opt-in and only sends redacted data.

## ADR-008: License Apache-2.0
Date: 2026-12-04 · Status: accepted · Author: human
Decision: FlawX is open source under Apache-2.0. The first target stack is JS/TS; the interface is a CLI plus a local web dashboard.

## ADR-009: Fingerprint falls back to the line number only when there is no key evidence
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5)
Context: Fingerprints leave out line numbers so they survive line shifts. Some file findings have no
snippet, for example a whole-file check or a tool that reports no code. Without a snippet, every
finding of one rule in one file would share a fingerprint, and dedupe and baselines would merge them.
Decision: `compute_fingerprint` includes `line_start` for **file** locations only when the key
evidence is empty. Producers should pass a stable key evidence (for example the matched snippet or
the secret's rule and redacted value) whenever they have one.
Consequences: Evidence-less file findings change fingerprint when their line moves; they will show up
as fixed + new in a baseline diff. Adapters should prefer providing key evidence.

## ADR-010: Dedupe on overlapping CWEs; grade formula
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5)
Context: ARCHITECTURE.md said dedupe merges findings that "share `(category, cwe, location)`".
Tools label the same issue with different CWE lists (Gitleaks `[798]`, our FX-JS-032 `[798, 259]`),
so exact CWE equality would almost never merge across tools. Merged fingerprints and the grade
feed baselines, badges and `fail_on`, so both must be deterministic.
Decision: Dedupe merges findings with the same fingerprint, then findings with the same category
and location whose CWE sets overlap (transitively). Findings without CWEs need the same `rule_id`;
package findings need the same advisory ID. The kept finding (and its fingerprint) is chosen by
severity, confidence, then smallest fingerprint, so input order never matters. The grade uses
active findings only, with low confidence counting one severity step lower: F = any critical or
5+ high, D = 3–4 high, C = 1–2 high, B = mediums only, A = otherwise. `Grade.E` stays in the
contract but is unused.
Consequences: Two different issues on the same line with overlapping CWEs are shown as one finding
(both rules are listed in `extra["merged"]`). Changing the grade thresholds later needs a new ADR,
because badges and CI gates depend on them.

## ADR-011: SQLite schema v1 and migrations
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5)
Context: The dashboard, triage and trends need scan history. The SQLite schema is a contract.
Decision: Stdlib `sqlite3`, schema v1 in `storage/migrations/0001_initial.sql`: tables `scans`,
`scan_targets`, `findings` and `triage` (see ARCHITECTURE.md "Storage"). Findings keep a few query
columns plus `data_json` (the full Finding JSON) as the source of truth, so additive Finding fields
need no migration. `scan_targets` and `findings` have a `position` column, so a scan reads back in
exactly the saved order. Versions are tracked with `PRAGMA user_version`; migrations are numbered
1..N, each runs in one transaction, and shipped migrations are never edited. A DB with a higher
version than the code knows is refused untouched.
Consequences: Query columns can drift from `data_json` only if someone writes rows outside `Store`,
so don't. Renaming or removing a column needs a new migration and a new ADR.

## ADR-012: `flawx scan` flags and exit codes
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5)
Context: `flawx scan` is the main CLI contract and is used in CI.
Decision: `flawx scan [PATH=.]` with `--url` (repeatable), `--profile/-p`, `--config/-c`,
`--format/-f` (repeatable: html, json, sarif; markdown is accepted but skipped until FX-051),
`--output/-o` (relative to PATH), `--fail-on`, `--i-own-this` and `--no-save`. Flags override
flawx.yml. Exit codes: 0 = no active (new/existing) finding at or above `fail_on`; 1 = at least
one; 2 = usage/config/path error **or nothing was scanned** (every unit skipped or failed), so CI
never passes a scan that didn't happen. Reports go to `<output_dir>/flawx-report.html`,
`flawx-results.json` and `flawx-results.sarif`. Scans are saved to `$FLAWX_HOME/flawx.db` unless
`--no-save`.
Consequences: Ignored (triaged) findings never fail a scan. Baseline status (FX-050) will make
"existing" findings fail too, unless a later ADR adds `--new-only`.

## ADR-013: `flawx ui` and dashboard security
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5)
Context: The dashboard is a web server on the user's machine. Any web page the user visits could
try to reach it (CSRF, DNS rebinding), and it shows sensitive findings.
Decision: `flawx ui [--port 7878] [--no-browser]` always binds `127.0.0.1`, with no host option.
Requests must have Host `127.0.0.1:<port>` or `localhost:<port>` (else 400). Every non-GET needs
the random per-run token (`X-FlawX-Token` header or `csrf_token` form field), and a foreign
`Origin` is refused (403). Responses carry a strict CSP (`default-src 'self'`,
`frame-ancestors 'none'`), nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and
no-store. OpenAPI/docs routes are disabled. Templates autoescape; no third-party JS until HTMX is
vendored (FX-034).
Consequences: Remote access to the dashboard is impossible by design. Users who want that must
use their own tunnel, which is not supported.

## ADR-014: Baseline, `.flawxignore` and "fail only on new"
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5). Refines the consequence note in ADR-012.
Context: PLAN.md promises "CI fails only on *new* findings" and a `.flawxignore` with reason and
expiry. Without them, a project with old issues can't adopt FlawX in CI.
Decision:
- **Baseline file** (`config.baseline`, default `.flawx/baseline.json`, relative to the project):
  JSON `{schema_version: "1", created_at, flawx_version, findings: [Finding]}` with the active,
  already-redacted findings. It's written only by `flawx scan --update-baseline` (new flag; that
  scan exits 0). When it exists: in-baseline → `existing`, otherwise `new`; missing baseline
  findings → `fixed`, but only if a unit in their `sources` ran this time. A broken file gives a
  warning and is treated as absent.
- **`.flawxignore`** (project root): one rule per line, `<selector> [path-glob] [reason="..."]
  [expires=YYYY-MM-DD]`. The selector is a fingerprint, a FlawX rule id or a tool rule id (CVE,
  Gitleaks rule). From `expires` on, the rule no longer applies (the CLI warns). Matches →
  `ignored`, recorded in `extra.ignored_by`. Bad lines are skipped with a warning.
- Order: dedupe → baseline → `.flawxignore` → dashboard triage. `ignored` wins over new/existing;
  `fixed` is never hidden.
- **Exit code:** with a baseline, only `new` findings at or above `fail_on` exit 1 (matching
  flawx.example.yml: "if a NEW finding..."). Without a baseline, all active findings count
  (ADR-012 as before).
Consequences: Teams commit `.flawx/baseline.json` and `.flawxignore` to share accepted risks.
The baseline holds redacted evidence only (ADR on redaction, FX-010/FX-027).

## ADR-015: Opengrep rules are selected by the catalogue profile, not by confidence
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5)
Context: FX-025 said "quick profile runs only high-confidence Opengrep rules" (PLAN.md section 5).
But CHECKS.md puts SQL/command/code injection, XSS and JWT rules (all `confidence: MEDIUM`) in the
quick (Q) profile. A confidence filter would silently drop the most important checks from quick
scans.
Decision: Every rule carries `metadata.flawx-profile` (Q/S/D), which must equal its CHECKS.md row
(enforced by `test_rules_opengrep_match_checks_catalogue`). `runners/opengrep.select_rule_files`
picks quick = Q, standard = Q+S, deep = Q+S+D; a missing or unreadable tag counts as S. When not
every rule is selected, the files are passed as separate `--config` arguments and the coverage note
says "N of M rules (<profile> profile)". The catalogue, which is curated per check, decides what's
"quick"; confidence stays a per-finding signal for scoring.
Consequences: Adding a rule means picking its profile in CHECKS.md and tagging the rule the same.

## ADR-016: URL findings merge only on the same FlawX rule; tools map alerts to FlawX rules
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Refines ADR-010 for URL locations.
Context: Many different web issues share a CWE (CWE-693 is used for both "no CSP" and "no
nosniff"). ADR-010's "same category + location + overlapping CWE" rule therefore merged
*different* header problems on the same URL. This showed up when adding ZAP, whose passive rules
overlap FlawX's native web checks.
Decision: For `url` locations the dedupe group key also includes `rule_id`, plus `tool_rule_id`
for umbrella rules (FX-WEB-025 Nuclei, FX-WEB-026 ZAP), so only the same issue merges. Tool
adapters map their alerts onto FlawX rules where FlawX has an equivalent check (ZAP:
`parsers/zap.ZAP_TO_FLAWX`, e.g. 10038 → FX-WEB-001) and add the native rule's CWE, so a ZAP alert
and the native finding merge into one finding listing both sources. Unmapped alerts stay under the
umbrella rule. ZAP results are one finding per alert (per cookie for cookie alerts), not per URL,
with the other URLs in the evidence. File and package locations keep ADR-010 unchanged.
Consequences: New URL adapters must provide a mapping table to benefit from merging; without one
their results simply don't merge (no wrong merges).

## ADR-017: `flawx routes` command for the code route map
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Additive CLI change (contract).
Context: PLAN.md differentiator 2 needs a route map of Express/Next.js apps showing which routes
have an auth check. Users need to see it on its own, not only as scan findings.
Decision: New command `flawx routes [PATH] [-c FILE] [-u/--unauthenticated] [--json]`. It is static
and offline (`checks/code/routes.py`, regex heuristics, `code.exclude` honoured) and never makes
requests. `auth` is `true` (an auth-like middleware or call was found), `false` (none found) or
`null`. JSON rows: `method, path, file, line, framework, auth, middleware`. The scan pipeline is
unchanged; it doesn't create findings from the map. FX-NX-002 already flags unprotected
state-changing Next.js handlers.
Consequences: Runtime verification of the unauthenticated routes (FX-AC-006) and seeding the URL
scan with them build on this map (FX-078). The JSON row shape is now a contract.

## ADR-018: Access-control testing: `url.auth_b`, `url.har` and the gated `access-control` unit
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Additive config contract change.
Context: PLAN.md differentiator 1 (IDOR/BOLA) and FX-AC-004/005 need a second identity, a list
of user A's requests, and requests that go beyond passive checks.
Decision: Two optional `flawx.yml` keys: `url.auth_b` (same shape as `url.auth`; a different,
*normal* user) and `url.har` (a HAR recording of user A; relative to the project root). One new
**gated** unit `access-control` (deep profile, or `url.active: true`; ADR-006 safety guard; at most
120 requests) runs JWT tampering, the IDOR/auth replay and the login rate-limit test, in that
order. Replays are **GET only**. POSTs go only to the login route (wrong passwords for a made-up
user). Without a HAR the protected GET routes from the code route map are replayed. Evidence
never contains tokens, secrets or response bodies.
Consequences: OpenAPI as a request source is a follow-up (FX-079). Write-method IDOR (PUT/DELETE
on A's objects) is deliberately out of scope: replaying writes can destroy data.

## ADR-019: `url.openapi` as an IDOR request source
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Additive config contract change.
Decision: Optional `url.openapi` (OpenAPI 3.x or Swagger 2.0, JSON/YAML, relative to the project
root). Its GET operations are replayed by the access-control unit alongside `url.har`. The code route
map is used only when neither is set. Parameter values come from examples/defaults/enums (ints → 1,
uuid → a fixed UUID). Operations whose path parameters can't be filled are skipped. An operation
counts as "needs login" (FX-AC-002) only if the spec declares security for it.

## ADR-020: `flawx watch` command
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Additive CLI change (contract).
Decision: `flawx watch [PATH] [-p PROFILE=quick] [-c FILE] [--interval SECONDS=2]` polls file
mtimes (stdlib, no event-library dependency; `code.exclude` pruned), debounces until one interval
passes without a change, re-runs the scan **code-only** (URL targets are dropped) and prints the
findings that appeared or were resolved since the previous run. Nothing is saved to the history
and no report files are written. Ctrl+C stops it.

## ADR-021: `flawx fix` writes a patch, never edits
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Additive CLI change (contract).
Decision: `flawx fix [PATH] [-c FILE] [--from REPORT.json] [-o PATCH]` is dry-run by design. It
writes a unified diff (default `<report.output_dir>/flawx-fix.patch`, applicable with `git apply`)
and prints a table of the proposed changes. It has no flag to apply them. Fixers are mechanical
only: cookie flags on `res.cookie()` (`secure` tied to `NODE_ENV === "production"` so local HTTP
keeps working), helmet for Express apps (+ `helmet` in package.json), and raising **direct** npm
dependency ranges to the needed fixed version (from a scan's JSON report; major bumps flagged).
Lockfiles are not edited; the user runs `npm install`.
Consequences: Anything needing judgment (CORS origins, CSP content, auth) stays a finding with
remediation text, not a patch.

## ADR-022: `--image` and `image.targets` for container image scans
Date: 2026-12-05 · Status: accepted · Author: Claude (Opus 5.5). Additive CLI + config contract change.
Decision: `flawx scan --image NAME` (repeatable) and `image.targets` in flawx.yml add IMAGE targets
(new orchestrator `TargetKind.IMAGE`). Unit `trivy-image` runs `trivy image --image-src
docker,podman,containerd --scanners vuln`: **local images only**. FlawX never pulls from a registry;
a missing image fails with "`docker pull` it first". The unit runs in every profile when an image
is given (CHECKS said D, but asking for an image is explicit). Results are FX-CT-007 on `image`
locations (fingerprints differ from `trivy fs` findings), plus FX-CT-008 when Trivy marks the
image's OS as end of support. Binary only for now: Trivy-in-Docker would need the Docker socket
mounted.

## ADR-023: Complete UI stack: HTMX + Alpine CSP build + CSS design system, no JS build
Date: 2026-12-06 · Status: accepted · Author: Claude (Opus 5.5). Refines ADR-001 and ADR-013.
Context: The human wants every FlawX feature usable from `flawx ui` (scans of all kinds, reports,
settings, tool status and installs). Options were a React/Vite single-page app, a desktop
wrapper, or extending the existing server-rendered dashboard.
Decision: Keep FastAPI + Jinja2 + HTMX. Add only the **Alpine.js CSP build** (vendored, works
under our `default-src 'self'` CSP; standard Alpine needs `unsafe-eval`) for in-page state, and a
hand-written CSS design system (custom properties, light/dark). No Node, npm, bundler, CDN, web
font or JS chart library; charts stay server-rendered SVG. Resource budget: idle RSS <= 150 MB,
no idle threads or polling, polling only while a job runs, one heavy job at a time, static assets
<= 150 KB. Full rules and task specs: `docs/UI_PLAN.md`.
Consequences: One `pip install` still gives the whole product, with few third-party JS files to
trust (a security tool should keep its supply chain small). Very app-like interactions
(drag-and-drop, complex client state) are harder; if one screen ever needs that, a new ADR may
add a small library for that screen only. A desktop window wrapper remains possible later.

## ADR-024: FlawX-managed tool folder (`~/.flawx/tools/`) and opt-in one-click installer
Date: 2026-12-06 · Status: accepted · Author: Gemini. Partially supersedes ADR-002; refines AGENTS.md rule 7.
Context: Installing five CLI scanners by hand or requiring Docker Desktop is a hurdle for dashboard users. At the same time, FlawX must never phone home silently or run unverified binaries from the internet.
Decision: Extend `ToolResolver` (ADR-002) to check binaries on `PATH`, then the FlawX-managed folder `$FLAWX_HOME/tools/<tool>-<version>/` (default `~/.flawx/tools/`), then the pinned official Docker image, then skip. Add an explicit one-click installer and updater (`flawx ui` Tools page / `core/installer.py`) backed by `src/flawx/tools_manifest.py`: pinned versions, official release URLs per `(os, arch)`, SHA-256 verified before archive extraction, zip/tar path-traversal and link-free extraction, no writes outside `~/.flawx/tools/`, and no system `PATH` changes. Tool downloads, ZAP image pulls, Nuclei template updates, and Trivy DB updates run only on an explicit POST click.
Consequences: Dashboard users can install and update scanners with one click without admin rights or Docker, while keeping supply-chain integrity (pinned versions + human-confirmed SHA-256 hashes) and zero background network activity.


## ADR-025: Dashboard `Referrer-Policy: same-origin`
Date: 2026-12-07 · Status: accepted · Author: Gemini. Refines ADR-013.
Context: Under ADR-013 (`Referrer-Policy: no-referrer`), Chromium/Edge browsers follow the Fetch standard by sending `Origin: null` on same-origin HTML `<form method="post">` submissions. Because the dashboard's origin guard refuses any `Origin` outside `http://127.0.0.1:<port>` and `http://localhost:<port>`, every browser form POST (such as clicking Re-check on `/tools`, starting a scan, or saving settings) failed with `403 Cross-origin request refused`.
Decision: Set `Referrer-Policy: same-origin` on interactive dashboard responses while keeping `Origin: null` and foreign `Origin` values rejected (`403`).
Consequences: External links clicked from the dashboard still strip `Referer` completely, same-origin form POSTs send the real `127.0.0.1` / `localhost` `Origin` header, and sandboxed/`file://` `Origin: null` attacks remain blocked.

## ADR-026: Server-side folder picker for path fields
Date: 2026-12-07 · Status: accepted · Author: Claude (Opus 5.5). Refines ADR-013 and ADR-023.
Context: Users want to choose the project folder with a picker instead of typing a path. Browser file/folder inputs (`webkitdirectory`) never expose the real absolute path and would upload copies of every file, but FlawX scans projects in place (including git history), so it needs the real path.
Decision: Add a read-only, server-side folder browser: `GET /fs/browse` returns an HTMX fragment listing the **sub-folder names** of one directory (no files, sizes or contents; dot/`$`/hidden-system folders skipped; at most 500 entries) plus drive roots, Home and Up. `GET /fs/pick` closes it and returns the path `<input>` via `hx-swap-oob`. It is used by `ui.folder_field` on the dashboard quick-scan, New scan and Settings forms. No JavaScript was added. The field id and input name are checked against `[a-z][a-z0-9_-]{0,39}`. Both endpoints sit behind the existing Host check (blocking DNS rebinding); the same-origin policy keeps other sites from reading the listing.
Consequences: Folder names on the local machine are visible to whoever can open the local dashboard, which is the same user who can already scan any folder. Selection still goes through the normal server-side path validation when the form is submitted.

## ADR-027: One Opengrep rule pack per language; Python is the second language
Date: 2026-12-15 · Status: accepted · Author: Claude (Opus 5.5). Extends ADR-004 and ADR-015; refines ADR-008 ("first target stack is JS/TS").
Context: Users asked for languages beyond JS/TS. Dependency (Trivy, osv-scanner), secret (Gitleaks), Dockerfile and URL checks were already language-neutral; only FlawX's own code rules and a few native npm checks were JS-specific. The human chose Python first, done well, with PHP/Go/Java to follow.
Decision: Each language gets its own folder `rules/opengrep/<language>/` (one rule per file, as before) and its own check-ID prefix in CHECKS.md (`FX-PY-` for Python; `FX-PHP-`, `FX-GO-`, `FX-JAVA-` reserved). The runner keeps loading every rule file under `rules/opengrep/` (Opengrep applies each rule only to files of its `languages:`), and profile selection still uses `flawx-profile`, so no runner, parser, config or Finding change is needed. Rule tests for all languages share `rules/opengrep/tests/` (Opengrep pairs test files with rules by name); the unit tests read a `LANGUAGE_PACKS` table (allowed `languages:`, comment marker, ID prefixes). Python rules that follow user input use taint mode with one shared source list (Flask `request`, Django `request.GET/POST`, Starlette params, route-handler parameters); open-redirect and reflected-XSS rules set `taint_assume_safe_functions` to report only direct flows. Native dependency checks keep their rule IDs across ecosystems (FX-DEP-004 lockfiles, FX-DEP-006 typosquats now also cover PyPI) in `checks/code/python_deps.py`, part of the `project-hygiene` unit.
Consequences: Adding a language is a folder of rules + tests + CHECKS.md rows + one `LANGUAGE_PACKS` entry. Quick scans grow by the new language's Q rules (Python adds 12), which Opengrep skips cheaply on projects without that language. The route map, `flawx fix`, reachability and the bundled demo stay JS-only until their M8 follow-up tasks (FX-099, FX-100). (Update: done in FX-099/FX-100/FX-106/FX-107, see ADR-028; reachability is still JS-only.)

## ADR-028: Python in the route map, ZAP seeds and `flawx fix`
Date: 2026-12-15 · Status: accepted · Author: Claude (Opus 5.5). Extends ADR-017 (route map), ADR-021 (`flawx fix`) and ADR-027. No contract change: `Route.framework` gains the values `flask`/`fastapi`/`django`, the CLI flags and patch format are unchanged.
Context: After ADR-027 the route map, ZAP seeding and safe fixes were still JS-only, so `flawx routes`, the Project routes tab, the FX-AC-006 runtime check, access-control tests and `flawx fix` did nothing for Python projects.
Decision:
- Route map: `checks/code/routes_python.py` reads Flask, FastAPI and Django with the stdlib `ast` module (never imports or runs user code) and `route_map()` merges the result. Auth is heuristic as in ADR-017: auth decorators/dependencies/mixins/`permission_classes`, `before_request` hooks, in-handler checks, and project-wide defaults (`LoginRequiredMiddleware`, DRF `DEFAULT_PERMISSION_CLASSES`); an unresolvable Django view gives `auth=None`.
- ZAP seeds: `handler_params()` reads `request.args/form/get_json()`, `request.GET/POST`, `json.loads(request.body)` and FastAPI parameters (simple types and `Query` → query; Pydantic models and `Body` → JSON; `Form`/`File` → form). Form-only handlers are seeded form-encoded.
- `flawx fix` (still patch-only): `core/fix_python.py` adds `yaml-safe-load`, `tls-verify` (drop `verify=False` on requests/httpx), `debug-off` (`debug=True`/`DEBUG = True` → env-driven `FLASK_DEBUG`/`DJANGO_DEBUG`, adding `import os`), `cookie-flags` (`set_cookie()` gets `httponly`/`secure`/`samesite`; `SESSION_COOKIE_SECURE`-style settings `False` → `True`) and `dependency-bump` for pins in `requirements*.txt`. Edits come from AST positions so the rest of the file keeps its formatting. Poetry/Pipenv/uv lockfiles and `--hash` requirement files are not edited (note printed).
Consequences: Python projects get the same route inventory, runtime unauthenticated-route checks, ZAP seeding and fix patches as JS. Judgment calls (pickle, SQL building, shell commands, JWT verification) stay findings with remediation text, as ADR-021 requires. `secure=True` cookies still work on `http://localhost` (browsers treat it as a secure context) but not on plain-HTTP non-local hosts.

## ADR-029: Fastify, Koa, NestJS, aiohttp and Tornado in the route map and rules
Date: 2026-12-15 · Status: accepted · Tasks: FX-108..FX-111
Context: Code rules matched most injection sinks in any framework, but taint rules only knew Express/Flask/Django/FastAPI input styles, framework settings rules (CORS, cookies, helmet, debug, CSRF) only knew those frameworks, and the route map (and everything built on it: FX-AC-006, access-control tests, URL↔code correlation, ZAP seeds) saw no Fastify, Koa, NestJS, aiohttp or Tornado routes.
Decision:
- Rules: extend the existing rules instead of adding check IDs. Taint sources gain Koa `ctx.*`, NestJS `@Query/@Body/@Param/@Headers/@Req` parameters, aiohttp `request.query/match_info/post()/json()` and Tornado `self.get_*argument()`/`self.request.body`/handler path arguments; sinks gain Fastify/Koa/NestJS HTML responses, aiohttp/Tornado redirects, HTML responses, file responses and HTTP clients. Settings rules FX-JS-036/040/041/043/044 and FX-PY-036/040/041/043/045 cover the new frameworks. Rule test files that need TypeScript syntax (NestJS parameter decorators) are `.ts`.
- Route map: `Route.framework` gains `fastify`, `koa`, `nestjs`, `aiohttp` and `tornado` (additive values of a free-form string, no schema change). Fastify/Koa reuse the Express call parser (framework chosen per file from its imports); NestJS uses a decorator parser (`routes_nest.py`); aiohttp/Tornado use the `ast` reader in `routes_python.py`.
- Global auth middleware registered before a mount (`app.use(auth); app.use("/api", router)`, Koa `app.use(jwt()); app.use(router.routes())`) now protects the mounted router's routes. This also changes Express results where that pattern is used (more routes correctly marked as checked).
- HTTP-client receivers (`http`, `httpService`, `got`, `superagent`, `ky`, `request`, `reply`, `ctx`...) are no longer read as route registrations.
Consequences: All ten frameworks get the same route inventory, runtime unauthenticated-route checks, correlation and ZAP seeding. Known gaps: Fastify inline plugin functions, NestJS `RouterModule`/versioning and `applyDecorators` guards, and multi-line NestJS decorators in ZAP parameter hints.
Update (FX-112, 2026-12-15): those gaps are closed. Fastify hooks are now scoped to the plugin they are added in (an inline plugin's hook no longer marks the whole file as protected); NestJS reads `RouterModule.register` trees, URI versioning (`/v<version>` after the global prefix), custom decorators built with `applyDecorators(UseGuards(...))` or `SetMetadata(<public key>, true)`, and decorators spanning several lines.
