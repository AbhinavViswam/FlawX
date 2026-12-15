# Task board

Rules: see AGENTS.md section 2. Claim a task before working on it (`in-progress` + owner + date).
**Status:** `todo` · `in-progress` · `blocked` · `done`
Pick the first `todo` task whose **Deps** are all `done`. Tasks in the same milestone with no
shared files can be done in parallel by different agents.

## M0: Foundation

| ID | Task | Deps | Files | Status | Owner |
|---|---|---|---|---|---|
| FX-001 | Bootstrap: `pip install -e .[dev]` works; Typer `app` in cli.py with `flawx version` and placeholder `scan`, `ui`, `doctor`; logging setup; smoke test | — | cli.py, __main__.py, log.py, tests/unit/test_cli.py | done | Claude (Opus 5.5) 2026-12-04 |
| FX-002 | Finding/Location/Scan models exactly per FINDING_SCHEMA.md + fingerprint function | FX-001 | models.py, core/fingerprint.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-003 | Config: load `flawx.yml` (format = flawx.example.yml) + CLI overrides + env var expansion; validation errors are readable | FX-002 | config.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-004 | Runner base + ToolResolver (PATH → Docker image → skip), timeouts, `host.docker.internal` rewrite, `UnitResult`; `flawx doctor` lists tool availability | FX-002 | runners/base.py, cli.py (doctor only), tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-005 | Safety guard: classify target (loopback/private/public), owned_domains + `--i-own-this`, request caps | FX-003 | core/safety.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-006 | ToolResolver: detect the tool version (`<bin> version`) and skip binaries outside the supported range, with a coverage note; show versions in `flawx doctor` | FX-004 | runners/base.py, cli.py (doctor only), tests | done | Claude (Opus 5.5) 2026-12-05 |
| FX-007 | `run_command` timeout: kill the whole process tree on Windows (e.g. `.bat` wrappers or tools that spawn children), not just the direct child; and keep secrets out of `docker run -e` argv (use `--env-file` in a temp file) | FX-004 | runners/base.py, tests | done | Claude (Opus 5.5) 2026-12-05 |

**Acceptance criteria**
- FX-001: `flawx version` prints the version; `pytest`, `ruff check` and `mypy` all pass.
- FX-002: models round-trip JSON; the fingerprint stays stable when only the line number changes; there's a unit test for every Location kind.
- FX-004: a fake tool on PATH is resolved; the Docker fallback builds the correct argument list (unit-tested without running Docker); a timeout kills the process; doctor output is tested.
- FX-005: tests for 127.0.0.1, ::1, 10/8, 172.16/12, 192.168/16, localhost, a public domain with and without confirmation, and DNS resolving to a private IP.

## M1: Code scan (v0.1)

| ID | Task | Deps | Files | Status | Owner |
|---|---|---|---|---|---|
| FX-010 | Gitleaks adapter (working tree + history) + redaction | FX-004 | runners/gitleaks.py, parsers/gitleaks.py, core/redact.py, fixtures, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-011 | Trivy adapter: `fs` (npm deps, licenses) + `config` (Dockerfile/compose) | FX-004 | runners/trivy.py, parsers/trivy.py, fixtures, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-012 | Opengrep adapter running `rules/opengrep` | FX-004 | runners/opengrep.py, parsers/opengrep.py, fixtures, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-013 | FlawX JS/TS rule pack, first batch: every **Q-profile** FX-JS/FX-NX rule from CHECKS.md, each with a test file | FX-012 | rules/opengrep/** | done | Claude (Opus 5.5) 2026-12-04 |
| FX-014 | Orchestrator: profiles, parallel units, per-unit timeout, coverage list | FX-004, FX-005 | core/orchestrator.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-015 | Dedupe + scoring + grade | FX-002 | core/dedupe.py, core/scoring.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-016 | SQLite storage + migrations | FX-002 | storage/**, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-017 | JSON + SARIF 2.1.0 output | FX-002 | report/json_out.py, report/sarif.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-018 | HTML report (single file, no external assets, works offline) incl. coverage + "not covered" section | FX-015 | report/html.py, report/templates/**, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-019 | Demo app `demo/vulnerable-express` with ≥1 instance of each Q-profile check + `expected-findings.json` | — | demo/** | done | Claude (Opus 5.5) 2026-12-04 |
| FX-020 | `flawx scan <path>` end-to-end wiring + rich terminal summary + exit codes (`fail_on`) | FX-010..FX-018 | cli.py, tests/integration | done | Claude (Opus 5.5) 2026-12-04 |
| FX-021 | Native project hygiene checks: FX-DEP-004, FX-DEP-005, FX-SEC-003, FX-NX-003 | FX-014 | checks/code/project_hygiene.py, tests | done | Claude (Opus 5.5) 2026-12-04 |
| FX-022 | Rule pack second batch: remaining S-profile FX-JS/FX-NX rules | FX-013 | rules/opengrep/** | done | Claude (Opus 5.5) 2026-12-05 |
| FX-023 | Validate SARIF output against the official 2.1.0 JSON schema in unit tests: vendor the schema in `tests/fixtures/sarif/` (check its license first) and add `jsonschema` as a dev dependency | FX-017 | tests/fixtures/sarif/**, tests/unit/test_report_json_sarif.py, pyproject.toml (dev deps) | done | Claude (Opus 5.5) 2026-12-05 |
| FX-024 | Ship `rules/opengrep/` inside the wheel (e.g. hatch `force-include` to `flawx/rules/opengrep`) and make `runners/opengrep.default_rules_dir()` find it when FlawX is pip-installed, not only from the source tree | FX-012 | pyproject.toml, runners/opengrep.py, tests | done | Claude (Opus 5.5) 2026-12-05 |
| FX-025 | Quick profile runs only high-confidence Opengrep rules (PLAN.md section 5), e.g. by filtering rule files on `metadata.confidence` into a temp config dir or a separate `quick` rule set | FX-014 | runners/opengrep.py, core/orchestrator.py (opengrep unit only), tests | done | Claude (Opus 5.5) 2026-12-05 |
| FX-026 | Gitleaks history scan when the target is a subfolder of a repo (`--log-opts -- <relpath>` + strip the prefix) and via Docker (git `safe.directory`) | FX-010 | runners/gitleaks.py, tests | done | Claude (Opus 5.5) 2026-12-05 |
| FX-027 | **Priority.** Redact secrets in Opengrep evidence: FX-JS-032 (and any `secrets`-category rule) stores the matched line with the secret in clear text (found by FX-020's integration test). Mask string literals with `core/redact.mask` before fingerprinting; update the demo's FX-JS-032 snippets/test and assert the absence in `tests/integration/test_scan_demo.py` | FX-012, FX-010 | parsers/opengrep.py, demo/vulnerable-express/expected-findings.json, tests | done | Claude (Opus 5.5) 2026-12-04 |

**Acceptance criteria (M1 overall):** `flawx scan demo/vulnerable-express` finds every entry in
`expected-findings.json` (integration test), produces HTML+JSON+SARIF, and the SARIF validates against the 2.1.0 schema.

## M2: Dashboard (v0.2)
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-030 | FastAPI app, `flawx ui`, 127.0.0.1 only, per-run CSRF token | FX-016 | done (Claude (Opus 5.5) 2026-12-04) |
| FX-031 | Scans list, scan detail, finding detail, filters (severity/category/tool/status) | FX-030 | done (Claude (Opus 5.5) 2026-12-04) |
| FX-032 | Triage: ignore (with reason + expiry), mark false positive → writes `.flawxignore` | FX-031, FX-050 | done (Claude (Opus 5.5) 2026-12-04) |
| FX-033 | Trend chart across scans (inline SVG, no JS chart library) | FX-031 | done (Claude (Opus 5.5) 2026-12-04) |
| FX-034 | Start a scan from the UI with live progress (HTMX polling) | FX-031 | done (Claude (Opus 5.5) 2026-12-04) |

## M3: URL scan (v0.3)
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-040 | Check base/registry + headers + CSP quality (FX-WEB-001..004, 012) | FX-014 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-041 | Cookies (FX-WEB-005) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-042 | TLS + HTTPS redirect (FX-WEB-002, 006, 007) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-043 | CORS probes (FX-WEB-008) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-044 | Exposed files, source maps, dir listing, verbose errors, methods (FX-WEB-009..011, 013, 014) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-045 | DNS/email (FX-WEB-021, 022, 024) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-046 | Nuclei adapter, curated safe template list (FX-WEB-023, 025) | FX-004 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-038 | Nuclei via Docker (mount a persistent templates volume like Trivy's cache) + optional FlawX templates in `rules/nuclei/` passed with `-t` alongside the community set | FX-046 | done (Gemini 2026-12-06) |
| FX-047 | ZAP baseline adapter (FX-WEB-026) | FX-004 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-048 | Client bundle analysis: secrets, internal URLs, outdated libs, SRI, mixed content (FX-WEB-017..020, FX-SEC-004) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-049 | GraphQL introspection + Swagger exposure (FX-WEB-015, 016) | FX-040 | done (Claude (Opus 5.5) + sub-agents 2026-12-05) |
| FX-039 | `flawx scan --url` end-to-end + demo app served locally in integration test | FX-040..FX-049 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-037 | Code scans of a project folder skip git-ignored/build noise (Gitleaks dir mode flags `__pycache__/*.pyc`, `node_modules`); found during FX-039 when `flawx scan --url` defaulted PATH to the FlawX repo | FX-011 | done (Claude (Opus 5.5) 2026-12-05) |

## M4: CI & distribution (v0.4)
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-050 | Baseline file, new/existing/fixed diff, `.flawxignore` with expiry | FX-015 | done (Claude (Opus 5.5) 2026-12-04) |
| FX-051 | Markdown PR summary (new findings only) | FX-050 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-052 | `action/action.yml` (to be published from a separate public repo by the human) + SARIF upload docs | FX-051, FX-053 | done (Gemini 2026-12-06) |
| FX-053 | `docker/Dockerfile`: all tools preinstalled, pinned versions, non-root | FX-020 | done (Gemini 2026-12-06) |
| FX-054 | Pre-commit hook config (secrets + quick rules) | FX-020 | done (Claude (Opus 5.5) 2026-12-05) |

## M5: Deep & access control (v0.5)
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-060 | ZAP active scan + authenticated scanning (FX-ACT-001, 005) | FX-047, FX-005 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-080 | Seed the ZAP spider (baseline + active) with routes from the code map / OpenAPI / HAR, so query and POST endpoints get tested | FX-060, FX-064 | done (Gemini 2026-12-06) |
| FX-081 | `zap-active` (`run_active`) should tag findings with `sources: ["zap-active"]` instead of `"zap-baseline"` (`parsers/zap.py`) | FX-060 | done (Gemini 2026-12-06) |
| FX-061 | sqlmap adapter, `--deep` only (FX-ACT-003) | FX-005 | done (Gemini 2026-12-06) |
| FX-062 | IDOR/BOLA two-session tester from OpenAPI or HAR (FX-AC-001..003) | FX-005 | done (Claude (Opus 5.5) 2026-12-05; HAR + route map, OpenAPI → FX-079) |
| FX-079 | OpenAPI spec as a request source for the IDOR replay (GET operations, example/default parameter values) | FX-062 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-063 | JWT tampering + login rate-limit check (FX-AC-004, 005) | FX-005 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-064 | Route map for Express/Next.js + unauthenticated route inventory (FX-AC-006, FX-NX-002) | FX-014 | done (Claude (Opus 5.5) 2026-12-05; static map + `flawx routes`, runtime part → FX-078) |
| FX-078 | FX-AC-006 runtime part: request each unauthenticated route from the map (GET/HEAD only, local targets) during `--url` scans and seed the URL checks with them | FX-064, FX-039 | done (Claude (Opus 5.5) 2026-12-05; seeding other checks → FX-065) |
| FX-065 | Code↔runtime correlation (link URL findings to route handlers) | FX-064 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-066 | Nuclei intrusive templates (FX-ACT-002; open redirect probing → FX-082) | FX-046, FX-005 | done (Gemini 2026-12-06) |
| FX-082 | Open redirect parameter probing (FX-ACT-004, gated in `access-control`) | FX-005 | done (Gemini 2026-12-06) |
| FX-083 | `test_demo_gitleaks_finds_exactly_the_expected_findings` should exclude `.flawx` (or use `DEFAULT_EXCLUDE`) so local demo reports don't trigger `FX-SEC-005` | FX-010 | done (Gemini 2026-12-06) |

## M6: Extras
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-070 | AI explain/fix (Ollama / BYO key), off by default, redacted input only | FX-020 | todo (deferred by the human 2026-12-05: "later, not needed now"; needs the `anthropic` SDK + provider decision) |
| FX-071 | `flawx fix --dry-run` safe patches (helmet, cookie flags, dep bumps) | FX-020 | done (Claude (Opus 5.5) 2026-12-05; `flawx fix` is always a dry run, ADR-021) |
| FX-072 | SVG grade badge | FX-015 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-073 | Basic dependency reachability (is the package imported?) | FX-011 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-074 | osv-scanner adapter + malicious packages + typosquat + deprecated (FX-DEP-002, 003, 006, 007, 009) | FX-004 | done (Gemini 2026-12-06) |
| FX-075 | `flawx watch` | FX-020 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-076 | Container image scan `--image` (FX-CT-007) | FX-011 | done (Claude (Opus 5.5) 2026-12-05) |
| FX-077 | Show `extra.reachability` ("not imported") in the HTML report and dashboard finding page | FX-073 | done (Claude (Opus 5.5) 2026-12-05) |

## M7: Complete UI (spec: [docs/UI_PLAN.md](UI_PLAN.md); read it before claiming)
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-084 | Design system + sidebar layout + restyle all pages; vendor Alpine CSP build (human downloads it); human reviews the look before the rest start ([UI_PLAN §FX-084](UI_PLAN.md#fx-084-design-system-layout-and-restyle)) | FX-034 | done (Gemini 2026-12-06) |
| FX-085 | Full "New scan" form (folder / URL / image, profile, formats, "I own this") + cancel ([§FX-085](UI_PLAN.md#fx-085-full-new-scan-form-and-cancel)) | FX-084 | done (Gemini 2026-12-06) |
| FX-086 | Report downloads (HTML/JSON/SARIF/Markdown/badge) from the scan page ([§FX-086](UI_PLAN.md#fx-086-report-downloads)) | FX-084 | done (Gemini 2026-12-06) |
| FX-087 | Tools page: doctor data shared with `flawx doctor`, Docker status + guidance, Re-check ([§FX-087](UI_PLAN.md#fx-087-tools-page)) | FX-084 | done (Gemini 2026-12-06) |
| FX-088 | One-click tool installer + updates (ADR-024; pinned, SHA-256 verified, `~/.flawx/tools/`) ([§FX-088](UI_PLAN.md#fx-088-one-click-installer-and-updates)) | FX-087 | done (Gemini 2026-12-06) |
| FX-089 | Settings page: `flawx.yml` form + raw YAML, validated, `${ENV}` secrets only ([§FX-089](UI_PLAN.md#fx-089-settings-page)) | FX-084 | done (Gemini 2026-12-06) |
| FX-090 | Projects page: trend, routes, `.flawxignore`, baseline, fix patch preview ([§FX-090](UI_PLAN.md#fx-090-projects-page-routes-ignores-baseline-fix-patch)) | FX-085 | done (Gemini 2026-12-06) |
| FX-091 | Watch toggle (one watcher, interval >= 2 s, stops on shutdown) ([§FX-091](UI_PLAN.md#fx-091-watch-toggle)) | FX-090 | done (Gemini 2026-12-06) |
| FX-092 | First-run wizard (tools, installs, demo scan) ([§FX-092](UI_PLAN.md#fx-092-first-run-wizard)) | FX-086, FX-088 | done (Gemini 2026-12-06) |
| FX-093 | Resource budget tests (lazy imports, idle threads, asset size) + README/ARCHITECTURE docs ([§FX-093](UI_PLAN.md#fx-093-resource-budget-checks-and-docs)) | FX-084..FX-092 | done (Gemini 2026-12-06) |
| FX-094 | In-app "How to use" guide page (`/guide`, sidebar link) mirroring `docs/USER_GUIDE.md` | FX-093 | done (Claude 2026-12-06) |
| FX-095 | Folder picker: "Browse…" next to project-folder fields (server-side folder listing, names only, no upload; ADR-026) | FX-094 | done (Claude 2026-12-07) |
| FX-096 | Human-readable durations (`45 s`, `1 min 5 s`, `1 h 2 min 5 s`) in the live scan timer, scan page, HTML report and CLI | FX-095 | done (Claude 2026-12-07) |

## M8: More languages (ADR-027)
| ID | Task | Deps | Status |
|---|---|---|---|
| FX-097 | Python rule pack `rules/opengrep/python/` (FX-PY-001..049 in CHECKS.md A6: Django/Flask/FastAPI injection, deserialization, SSTI, XSS, JWT, secrets, TLS, crypto, CORS, debug, CSRF, uploads), each with an annotated `.py` test; rule-pack unit tests per language | FX-022 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-098 | Python dependency hygiene: FX-DEP-004 missing lockfile / unpinned `requirements*.txt`, FX-DEP-006 PyPI typosquats (`checks/code/project_hygiene.py`) | FX-021 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-099 | `demo/vulnerable-flask` deliberately vulnerable Python app + `expected-findings.json` + integration test (like the Express demo) | FX-097 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-100 | Route map for Flask/Django/FastAPI (`flawx routes`, FX-AC-006 inventory, auth decorator vocabulary) | FX-064, FX-097 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-101 | PHP/Laravel rule pack (`rules/opengrep/php/`, FX-PHP-*) | FX-097 | todo |
| FX-102 | Go rule pack (`rules/opengrep/go/`, FX-GO-*) | FX-097 | todo |
| FX-103 | Java/Spring rule pack (`rules/opengrep/java/`, FX-JAVA-*) | FX-097 | todo |
| FX-104 | `flawx doctor` shows the managed osv-scanner (`~/.flawx/tools/osv-2.7.1/osv-scanner.exe`) with version `?`, and scans skip osv ("needs Docker") even though the binary exists; fix version detection for osv-scanner 2.x (found 2026-12-15 while testing FX-097) | FX-074, FX-088 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-105 | Dashboard multi-language: wizard and guide offer both demo apps (Express and Flask), Python run steps, route-map text says Express/Next.js only; Opengrep coverage note lists the languages detected in scanned files (e.g. `Python 4, JavaScript/TypeScript 8`) | FX-099 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-106 | ZAP seeds for Python routes: extract query/body parameter hints from Flask (`request.args.get(...)`, `request.form[...]`, `request.get_json()`), Django (`request.GET.get(...)`) and FastAPI (handler parameters) handlers, like `req.query.*` for JS; today Python routes are seeded by path only | FX-100 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-107 | `flawx fix` safe-fix patches for Python findings (e.g. `yaml.load` → `yaml.safe_load`, `verify=False` → remove, `debug=True` → env-driven); today patches cover JS/TS only | FX-071, FX-097 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-108 | Route map for Fastify (`route({...})`, options `preHandler`/`onRequest`, `register(plugin, {prefix})`, `addHook` auth), Koa (`@koa/router`/`koa-router` with `prefix`, nested `router.use`) and NestJS (`@Controller`/`@Get`..., `@UseGuards`, `@Public`, global guards, `setGlobalPrefix`), plus ZAP param hints for them | FX-064 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-109 | Route map for aiohttp (`add_get`/`add_route`, `web.get` in `add_routes`, `RouteTableDef`) and Tornado (`Application([(r"/x", Handler)])`, `url()`, `@authenticated`), plus ZAP param hints | FX-100 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-110 | Framework settings checks for Fastify, Koa, NestJS, aiohttp and Tornado: extend CORS, cookie, helmet, error-detail, mass-assignment, debug and CSRF rules (same check IDs) | FX-097 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-111 | Rule tests for Fastify, Koa, NestJS, aiohttp and Tornado input styles in the injection rules (fix any misses) | FX-097 | done (Claude (Opus 5.5) 2026-12-15) |
| FX-112 | Route-map gaps from ADR-029: Fastify inline plugin functions (`register(async (i) => {...}, {prefix})`), NestJS `RouterModule.register([...])` path trees, URI versioning (`enableVersioning` + `version`), guards wrapped in `applyDecorators(UseGuards(...))` custom decorators, multi-line NestJS decorators in ZAP hints | FX-108 | done (Claude (Opus 5.5) 2026-12-15) |
