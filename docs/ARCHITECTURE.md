# Architecture

## Pipeline

```
           flawx scan / flawx ui / GitHub Action
                         │
                    cli.py (Typer, thin)
                         │
              config.py → Config (flawx.yml + flags)
                         │
                 core/safety.py  ── blocks gated checks on non-local/unconfirmed targets
                         │
              core/orchestrator.py  (runs units in parallel per profile, with timeouts)
        ┌────────────────┼──────────────────────┬────────────────────┐
  runners/<tool>.py   checks/web/*.py     checks/code/*.py       access/*.py
  (external tools)    (native, httpx)     (native, files)       (IDOR/JWT, gated)
        │                 │                     │                    │
  parsers/<tool>.py       └──────── produce Finding directly ────────┘
        │
        └──────────────► list[Finding]  (models.py: THE CONTRACT)
                         │
          core/redact → core/fingerprint → core/dedupe → core/scoring → core/baseline
                         │
                 storage/db.py (SQLite, ~/.flawx/flawx.db)
                         │
     report/ json · sarif · html · markdown · badge        dashboard/ (FastAPI+HTMX, 127.0.0.1)
```

## Units
A **unit** is one runnable thing: a tool adapter (runner + parser), a native check, or an access test.
Each unit:
- declares `id`, `profiles` (quick/standard/deep), `target_kind` (path/url), `gated: bool`
- receives `Config` + target, returns `UnitResult(findings, coverage_note, errors, duration)`
- **never raises out** to the orchestrator; failures become `errors` shown in the report's coverage section

This keeps units independent, so separate agents can build them in parallel without conflicts.

Orchestrator (`core/orchestrator.py`, FX-014):
- A unit registers as `Unit(id, run, target_kind, profiles, gated, scanner, timeout_s)` in
  `default_units()`. `run` takes a `UnitContext` (config, profile, one target, path, timeout and,
  for gated units, the `SafetyDecision` with its request limits).
- `plan()` makes one job per (unit, target) and runs nothing. A job is skipped, with the reason in
  the coverage list, when: the unit has no target of its kind; the profile doesn't include it (a
  gated unit may also run outside its profiles when `url.active: true`); `code.scanners` doesn't
  list its `scanner`; or, for gated units, `core.safety.check_target` refuses the target. Safety is
  **never** bypassed.
- `run()` uses a thread pool (default 4 workers). Deadline = unit timeout + 5 s grace. A unit
  that raises or overruns becomes `failed` (its late findings are dropped) and the others carry on.
  Output follows plan order, whatever finishes first.
- `scan_units(config, project_root)` = plan + run over `code.paths` and `url.targets`. Coverage
  labels are the unit id, or `id [target]` when a unit has several targets.

## Scan pipeline (`core/pipeline.py`, FX-020)
`run_scan(project_root, config, profile, confirmed, units, store)`: orchestrator → dedupe →
active triage marks `ignored` → `sort_findings` → grade/summary → `Scan` → `store.save_scan`.
`write_reports(scan, formats, output_dir, project_root)` writes `flawx-report.html`,
`flawx-results.json` and `flawx-results.sarif`. `failing_findings(scan, fail_on)` holds the
active findings at or above `fail_on`. The CLI (`flawx scan`) and the dashboard both call these;
neither re-implements the steps. CLI exit codes are in ADR-012.

## Passive web checks (`checks/web/`, FX-040)
`checks/web/base.py` is the `web-passive` unit (URL targets, all profiles, not gated). `WebClient`:
a `RequestBudget` per scan (LOCAL_LIMITS for loopback/private, PUBLIC_LIMITS otherwise),
same-host redirects only (max 5), body cap 2 MB, TLS verified except for local targets, and
`url.auth` headers/cookies sent. The target page is fetched once (`WebContext.home`) and shared.
Checks are `@register("name")` functions `(WebContext) -> list[Finding]` in modules that
`_load_checks()` imports. Each new task (cookies, CORS, exposed files, …) adds a module and one
import line. Errors in one check are recorded and the others still run.
Modules (FX-041..049): `headers`, `cookies` (FX-WEB-005), `cors` (008; ≤3 GETs with probe
Origins), `exposed_files` (009-011, 013, 014; content-validated, soft-404/SPA-safe, `.env` names
only), `tls` (006, 007; stdlib handshake, injectable `HANDSHAKE`), `dns_email` (021, 022, 024;
dnspython, injectable `LOOKUP`), `client_bundle` (SEC-004 = credential formats in served JS,
WEB-019 = internal URLs/__NEXT_DATA__ leaks, 018 outdated libs table, 017 SRI, 020 mixed content)
and `api_exposure` (015 GraphQL via GET only, 016 Swagger/OpenAPI). S-profile checks gate on
`ctx.runs("S")`. Checks never send POST/PUT/DELETE. Tests choose their checks with
`base.run(..., checks=base.module_checks("<module>"))` so the global registry doesn't leak between
test files. A standard scan of a typical site is about 45-60 requests.

## Tool resolution (ADR-002)
`runners/base.py: ToolResolver`
1. Use the tool binary if it's on PATH and its version is in the supported range.
2. Otherwise use the tool's **official Docker image**, pinned by tag. Mount the target read-only.
   For URL targets on Windows/macOS, rewrite `localhost`/`127.0.0.1` to `host.docker.internal`.
3. Otherwise skip the unit with a clear coverage note. `flawx doctor` explains how to install it.

| Tool | Binary | Docker image |
|---|---|---|
| Gitleaks | `gitleaks` | `zricethezav/gitleaks` |
| Trivy | `trivy` | `aquasec/trivy` |
| Opengrep | `opengrep` | (none official; binary only, see FX-012) |
| osv-scanner | `osv-scanner` | `ghcr.io/google/osv-scanner` |
| Nuclei | `nuclei` | `projectdiscovery/nuclei` |
| ZAP | `zap.sh`/`zap.bat` | `zaproxy/zap-stable` |
| sqlmap | `sqlmap` | (none official; binary or pip only) |

Supported binary versions (FX-006) live in `ToolSpec.min_version`/`max_version` (opengrep >=2.0,<3;
gitleaks >=8.19,<9; trivy >=0.70,<1). `probe_version` runs `<bin> <version_args>` once per binary
(cached) and `parse_version` reads the first line. Out of range → the pinned Docker image, else
skipped with "found X, but FlawX supports …". Unknown version → used, noted "version unknown".
`flawx doctor` shows the version and supported range.

Pin exact image tags in `runners/<tool>.py` and record them in HANDOFF when they change.

## Fingerprints and dedupe
- `fingerprint = sha256(rule_id | normalized_location | normalized_key_evidence)`.
  File locations use repo-relative path + rule + snippet hash (not the line number), so a
  finding keeps the same fingerprint when unrelated lines shift.
- Implementation: `core/fingerprint.py: compute_fingerprint(rule_id, location, key_evidence)`.
  - Evidence: whitespace is collapsed, then hashed.
  - URLs: lowercase scheme and host, default port dropped, fragment dropped, and the query reduced to
    the sorted parameter **names**.
  - Packages: ecosystem, name, version and manifest path.
  - Domains: lowercased, trailing dot removed.
  - A file finding **without** key evidence falls back to `line_start` (ADR-009).
- Dedupe (`core/dedupe.py`, ADR-010) runs two order-independent passes:
  1. merge findings with the same fingerprint;
  2. merge findings with the same category and location whose CWE sets **overlap**
     (transitively). File locations match on path + `line_start` (+ commit); URLs use
     `normalize_url`. Findings without CWEs only merge with the same `rule_id`; package findings
     also need the same advisory (`tool_rule_id`). CVE/GHSA alias matching is future work.
  The kept finding is the worst one (severity, then confidence, then smallest fingerprint). It gets
  the highest severity and confidence of the group, the union of `sources`, `cwe`, `owasp` and
  `references`, and `extra["merged"]` records what it absorbed.

## Redaction
`core/redact.py` (FX-010): secrets are shown as their first 4 characters plus `****`
(`AKIA****`), and PEM private-key bodies become `[REDACTED]`. Fingerprints use
`secret_digest` (sha256) as key evidence, so a secret keeps its fingerprint when it moves, and the
raw value never reaches a Finding, the database, reports or logs. The Gitleaks parser also drops
the commit author, email and message.
Opengrep `secrets`-category rules (FX-027) mask the value captured as `$SECRET` (fallback: every
string literal of 8+ chars), and fingerprint on the masked line plus the secret digest.

## Baseline and ignore (`core/baseline.py`, FX-050, ADR-014)
The pipeline applies, in order: dedupe → baseline (`new`/`existing`, plus `fixed` for baseline
findings missing from this scan whose tool ran) → `.flawxignore` rules (fingerprint / rule id /
tool rule id, optional path glob, `reason`, `expires`) → dashboard triage. `flawx scan
--update-baseline` writes the active findings to `config.baseline`. With a baseline, `fail_on`
only counts `new` findings.
The dashboard's finding page (FX-032) can add a rule: `POST
/scans/{id}/findings/{fp}/ignore` (CSRF form; scope = this fingerprint, rule + file, or advisory;
"accepted risk" or "false positive"; reason required; optional future expiry). It appends to the
scanned project's `.flawxignore` through `core/baseline.format_ignore_rule` (strict validation,
newlines removed, quotes escaped, the line must parse back as exactly one rule) and
`append_ignore_rule` (adds a `# added by the FlawX dashboard` comment). It takes effect from the
next scan. The SQLite `triage` table stays available, but the dashboard uses `.flawxignore` so
decisions live in the repo.

## Scoring
- `risk = severity_weight × confidence_weight` (critical 10, high 7, medium 4, low 1, info 0 ×
  high 1.0, medium 0.7, low 0.4). Context adjustments (e.g. a dependency that is never imported)
  are future work. Reports sort by risk, then severity.
- Grade (ADR-010) counts only active findings (`new`/`existing`); low confidence counts one
  severity step lower. F: any critical or 5+ high · D: 3–4 high · C: 1–2 high · B: mediums only ·
  A: low/info only or nothing. `E` is in the enum but unused. Details in `core/scoring.py`.
- `summary` counts active findings per reported severity, with every severity present.

## Storage
SQLite at `~/.flawx/flawx.db` (override with `FLAWX_HOME`), via `storage/db.py: Store` (stdlib
`sqlite3`). The schema is a contract (ADR-011):
- `scans`: one row per scan (times, profile, grade, `summary_json`, `coverage_json`, `finding_count`).
- `scan_targets`: (`scan_id`, `position`, `target`), so history can be filtered per project/URL.
- `findings`: PK (`scan_id`, `fingerprint`), with query columns (rule, severity, confidence,
  category, status, location kind/path/url/package) plus `data_json`, the full Finding JSON, which is
  the source of truth when reading back.
- `triage`: fingerprint → status, reason, `expires_at` (NULL = never), `updated_at`.

Timestamps are fixed-width ISO-8601 UTC text (`...T10:00:00.000000Z`), so they sort as strings.
Migrations are `storage/migrations/NNNN_name.sql`, numbered 1..N without gaps, and tracked with
`PRAGMA user_version`. Each one runs in one transaction with its version bump. **Never edit a
shipped migration**; add a new file. A DB from a newer FlawX is refused and never modified. Writes
are transactional, so a failed `save_scan` (e.g. duplicate fingerprint) leaves nothing behind.
Project-local state lives in `<project>/.flawx/` (reports, baseline).

## Dashboard
FastAPI + Jinja2 + HTMX + Alpine.js CSP + plain CSS under strict size and runtime budgets
(≤ 150 KB static assets, lazy imports so `create_app()` does not load `yaml`, `core.pipeline`, or
`runners.*`, zero idle worker threads). **No Node build step.** It binds to `127.0.0.1` only and
protects every state-changing request with a random per-run CSRF token and Origin check.

Implemented in `dashboard/`:
- **`dashboard/app.py: create_app()` (FX-030, FX-084–FX-093, ADR-013, ADR-023):**
  - Host-header check (`127.0.0.1:<port>` and `localhost:<port>`, blocking DNS rebinding); per-run
    CSRF check (`X-FlawX-Token` header or `csrf_token` field) + foreign `Origin` rejection (`403`);
    strict CSP (`PAGE_CSP` without `'unsafe-eval'` or inline scripts/styles; `REPORT_CSP` on
    HTML report downloads); FastAPI docs disabled; SQLite `Store` opened per request.
  - **Pages & workflows:** `/` (dashboard KPIs, quick scan, project trend via
    `dashboard/trend.py: build_trend`, and `_wizard.html.j2` first-run setup), `/scans` (full
    history), `/scan` (folder/URL/image scan form + `"I own this"` authorization), `/scans/{id}`
    (findings pagination/filtering via `dashboard/filters.py`, coverage, downloads via
    `write_reports` in `html`/`json`/`sarif`/`markdown`/`badge`), `/scans/{id}/findings/{fp}`
    (2-column triage, redacted evidence, history, `.flawxignore` append), `/projects` &
    `/projects/detail` (routes map, ignore removal, baseline update, dry-run patch preview, live
    watcher toggle), `/tools` (cached doctor view, Docker guidance, pinned installer & DB updates),
    and `/settings` (`flawx.yml` form/raw editor via `core/settings_editor.py`, validated and
    `${ENV}`-only).
- **`dashboard/jobs.py: ScanManager` (FX-034, FX-085, FX-088):** single busy lock shared by scans
  and tool installs/updates; runs `core.pipeline.run_scan` in a daemon thread with cancellation
  support and **never writes report files into the scanned project**; polls `/jobs/{id}/status`
  via HTMX (`static/htmx.min.js` 2.0.11) + `<noscript>` fallback and redirects on completion.
- **`dashboard/watcher.py: WatchManager` (FX-091):** at most one background `core/watch.py`
  (`quick` profile, interval ≥ 2 s) thread tracked cleanly across start/stop, stopped before full
  scans and on FastAPI lifespan shutdown.
- **`tools_manifest.py` + `core/installer.py` (FX-088, ADR-024):** official pinned release URLs
  and SHA-256 digests verified before archive extraction into `~/.flawx/tools/<tool>-<version>/`,
  with path-traversal and symlink/hardlink rejection.

## Safety guard (ADR-006)
A gated unit runs only if the target host resolves to loopback/private ranges **or** the domain is
in `url.owned_domains` **and** the user passed `--i-own-this` (or confirmed interactively).
Gated scans also get rate limits and request caps.

Implementation: `core/safety.py`.
- `check_target(url, owned_domains, confirmed)` returns a `SafetyDecision`.
- A hostname counts as local only if **every** address it resolves to is loopback, RFC 1918,
  IPv6 ULA or link-local. A host with any public address counts as public.
- Unresolvable hosts are denied.
- Owned domains match exactly or as a parent domain (`api.example.com` is covered by
  `example.com`; `evilexample.com` is not).
- Allowed decisions carry `RequestLimits`:
  - local targets: 50 req/s, at most 20,000 requests;
  - owned public targets: 5 req/s, at most 5,000 requests.
- Gated units spend these limits through `RequestBudget.acquire()`.
- The CLI/orchestrator owns `--i-own-this` and the interactive prompt, and passes `confirmed`.
