# UI_PLAN.md: the complete FlawX dashboard (milestone M7)

Read this before working on any task from FX-084 to FX-093. It works together with AGENTS.md:
the session protocol, hard rules and definition of done still apply. ADR-023 records the stack
decision. If something here conflicts with AGENTS.md, AGENTS.md wins; raise it in your HANDOFF
entry.

## 1. Goal and non-goals

**Goal:** a user can do everything from `flawx ui` without touching a terminal:
- start any scan (folder, URL, container image, any profile);
- watch it run, and read, filter, ignore and export results;
- see which tools are installed and install or update them with one click;
- edit the project settings (`flawx.yml`).

The CLI stays fully supported; the UI is another front end over the same core. **No business
logic in the dashboard:** routes call existing functions in `core/`, `runners/`, `checks/` and
`report/`.

**Non-goals for M7:**
- Remote access, multi-user use or login. The UI stays 127.0.0.1-only (ADR-013).
- A desktop wrapper (Electron, Tauri, pywebview). This may come later as a separate task.
- The AI explain/fix feature (FX-070 is deferred by the human).
- Installing Docker Desktop. FlawX only detects it and guides the user.

## 2. Stack rules (ADR-023)

| Layer | Use | Never |
|---|---|---|
| Server | FastAPI routes in `dashboard/app.py` (split into `dashboard/routes/*.py` once it grows past ~500 lines) | business logic in routes |
| HTML | Jinja2 templates in `dashboard/templates/`, autoescape on | `\|safe` on anything that came from a tool, a finding or the user |
| Server round-trips | HTMX (vendored `static/htmx.min.js`) | fetch calls written by hand, WebSockets, SSE |
| In-page state | **Alpine.js CSP build** (vendored `static/alpine-csp.min.js`): tabs, modals, dropdowns, copy buttons, theme toggle | standard Alpine (needs `unsafe-eval`), React, Vue, jQuery |
| Styling | hand-written `static/flawx.css` with CSS custom properties | CSS frameworks at runtime, CDNs, web fonts |
| Charts | server-rendered inline SVG (like `dashboard/trend.py`) | JS chart libraries |
| Build | none: files are served as they are | Node, npm, bundlers |

**Details:**
- **CSP is `default-src 'self'`:**
  - No inline `<script>` and no `on*=` attributes.
  - No `style=` attributes that need `unsafe-inline`; use classes.
  - Alpine's CSP build only accepts components registered with `Alpine.data(...)`. Put them in
    `static/flawx.js`, a small hand-written file loaded with `defer`.
- **Vendored third-party files are downloaded by the human** (AGENTS.md rule 10).
  - Before a task needs a new one, stop and ask for it, giving the official URL and the target
    path.
  - Record the name, version and licence in `THIRD_PARTY_NOTICES.md`.
- **Static file URLs carry the FlawX version** (`/static/flawx.css?v={{ version }}`) so they
  can be cached for a long time.

## 3. Resource budget (hard limits)

FlawX runs next to the user's IDE, browser and app, so the dashboard must be light.

| Item | Budget |
|---|---|
| Idle `flawx ui` (no job running) | RSS ≤ 150 MB, about 0% CPU, **no background threads, timers or polling** |
| Startup | `flawx ui` serves the first page in < 2 s; heavy modules (`core.pipeline`, `runners.*`, `checks.*`, `yaml`, `report.*`) are imported lazily inside handlers or jobs |
| Live progress | HTMX polls `every 1s` **only while a job runs**; when the job ends, the returned fragment has no `hx-trigger`, so polling stops by itself |
| Jobs | one heavy job at a time (scan, install or update). A second request gets a friendly "busy" message. Watch mode: at most one watcher, interval ≥ 2 s, stops when the UI process exits |
| Pages | finding tables paginated at 50 rows; evidence and long text collapsed and loaded on demand; history pages limited (`HISTORY_LIMIT`) |
| Static assets | everything in `static/` ≤ 150 KB uncompressed in total (htmx about 52 KB, Alpine CSP about 45 KB, our CSS and JS the rest) |
| Database | list pages use indexed queries and never load every finding of every scan |
| Server | uvicorn, 1 worker, `access_log=False` (already so in `cli.serve`) |

FX-093 turns these into tests where it can: lazy imports, no idle threads, asset size. It records
an RSS measurement in HANDOFF.

## 4. Security rules (from ADR-013, never weakened)

- **Network and headers:**
  - Bind 127.0.0.1 only and check the Host header.
  - Every non-GET needs the per-run CSRF token (form field `csrf_token` or `X-FlawX-Token`); a
    foreign `Origin` gets 403.
  - Use the strict CSP and `_secure()` headers on every response, including downloads and
    fragments.
  - HTMX is configured `selfRequestsOnly`.
- **State-changing actions are POST, never GET:** start scan, cancel, install, save settings,
  ignore, update baseline, watch on/off.
- **Paths typed by the user** must be absolute and are checked on the server (`is_dir()`,
  `resolve()`). Never serve arbitrary files: downloads come only from FlawX's own report writers
  or temp dirs.
- **Gated (active) scans:**
  - The UI passes `urls`, `images` and `i_own_this` through to the orchestrator and **never
    decides gating itself** (`core/orchestrator.plan` + ADR-006).
  - The "I own this target" checkbox maps to `--i-own-this`.
  - Skipped gated units show the orchestrator's note.
- **Secrets:**
  - Settings writes credentials only as `${ENV_VAR}` references. If a value looks like a raw
    token, show a warning and refuse to save it.
  - Redaction (`core/redact`) stays on for everything the UI shows or exports.
- **Tool installer:** see FX-088. Pinned versions, official URLs, SHA-256 verified, safe
  extraction, and only after a click.

## 5. Page map

Layout: a left sidebar (collapses to a top bar on narrow screens) with **Dashboard · New scan ·
Scans · Projects · Tools · Settings · About**. A header strip shows the running job, if any, on
every page, with a link to it.

| Page | Route(s) | Template | Task |
|---|---|---|---|
| Dashboard (home) | `GET /` | `index.html.j2` | FX-084 (restyle), FX-092 (wizard when empty) |
| New scan | `GET /scan`, `POST /scans/new` | `new_scan.html.j2` | FX-085 |
| Scan job (live) | `GET /jobs/{id}`, `GET /jobs/{id}/status`, `POST /jobs/{id}/cancel` | `job.html.j2`, `job_status.html.j2` | FX-085 |
| Scan list | `GET /scans` | `scans.html.j2` | FX-084 |
| Scan result | `GET /scans/{id}` (+ `?page=`) | `scan.html.j2` | FX-084, FX-086 |
| Finding | `GET /scans/{id}/findings/{fp}` | `finding.html.j2` | FX-084 |
| Downloads | `GET /scans/{id}/download/{format}` | — | FX-086 |
| Projects | `GET /projects`, `GET /projects/detail?path=` | `projects.html.j2`, `project.html.j2` | FX-090 |
| Tools | `GET /tools`, `POST /tools/recheck`, `POST /tools/{name}/install`, `POST /tools/{name}/update` | `tools.html.j2` | FX-087, FX-088 |
| Settings | `GET /settings?path=`, `POST /settings/preview`, `POST /settings/save` | `settings.html.j2` | FX-089 |
| Watch | `POST /watch/start`, `POST /watch/stop`, `GET /watch/status` | fragment | FX-091 |
| First run | part of `GET /` | `_wizard.html.j2` | FX-092 |

Keep the existing routes working: `/`, `/scans/new`, `/jobs/...`, `/scans/...`, the ignore
POST and `/scans/{id}/report`. Existing tests must keep passing. Change a test only when a page
deliberately changes, and say so in HANDOFF.

## 6. Design system (FX-084 owns it)

- **Tokens:** CSS custom properties in `:root` cover colour (background, surface, text, muted,
  border, accent, plus severity colours critical/high/medium/low/info and grades A–F), spacing
  scale (4/8/12/16/24/32), radius, shadow and the system font stack
  (`system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`; `ui-monospace, Consolas` for
  code).
- **Themes:** light and dark.
  - Follow `prefers-color-scheme` by default.
  - The toggle (Alpine) sets `data-theme` on `<html>` and remembers the choice in
    `localStorage`. No server round-trip.
- **Contrast:** text and badge colours ≥ 4.5:1 in both themes. Reuse the grade colours from
  `report/badge.py` (`GRADE_COLOURS`).
- **Components:** Jinja macros in `templates/_ui.html.j2`, the only place their markup lives:
  - `button(label, kind="primary|secondary|danger", type, attrs)`;
  - `card(title)` (call block);
  - `severity_badge(sev)`, `grade_badge(grade)`, `status_pill(status)`;
  - `table` helpers, `empty_state(title, text, action)`, `alert(kind, text)`;
  - `field(label, name, type, value, help, error)`, `select`, `checkbox`;
  - `tabs` (Alpine), `modal` (Alpine), `progress_list(units)`.
- **Accessibility:**
  - Everything is reachable by keyboard and focus is visible.
  - Every input has a `<label>`.
  - Live regions (`aria-live="polite"`) on job progress.
  - Use buttons rather than links for actions, and don't rely on colour alone (badges also
    carry text).
- **Look and feel:** a calm, professional security-tool style. A dense but readable table view
  for findings, cards for summaries, and one accent colour. Severity colours appear only on
  severity.

## 7. Task specs

Each task:
- claims its row in `docs/TASKS.md`;
- follows AGENTS.md (plan mode if it touches a contract);
- adds tests under `tests/unit/test_dashboard_*.py`;
- updates README (Dashboard section) when user-visible behaviour changes;
- appends HANDOFF.

### FX-084: Design system, layout and restyle
**Needs from the human first:** the Alpine.js CSP build.
- **Where to get it:** `@alpinejs/csp`, file `dist/cdn.min.js`, from https://www.npmjs.com/package/@alpinejs/csp
  (or the jsDelivr "download" of that exact file).
- **Where it goes:** `src/flawx/dashboard/static/alpine-csp.min.js`.
- **Record:** the version, in AGENTS.md rule 10's table and THIRD_PARTY_NOTICES.md.

**Files:** `static/flawx.css` (rewrite with tokens), `static/flawx.js` (new: theme toggle, tabs,
modal and copy as `Alpine.data` components), `templates/base.html.j2` (sidebar layout, header
job strip), `templates/_ui.html.j2` (new macros). All existing templates are restyled to use the
macros. Add `GET /scans`, the full history list; the home page becomes a summary.

**Acceptance:**
- every existing page uses the new layout and macros;
- light and dark themes both work;
- no inline script or style;
- existing dashboard tests pass;
- a new test asserts that no template contains `<script>` without `src`, `on[a-z]+=` or
  `style=`;
- assets stay within the §3 budget.

**Stop point:** after FX-084 the human reviews the look (screenshots or `flawx ui`) **before**
FX-085 to FX-092 start. Note this in HANDOFF.

### FX-085: Full "New scan" form and cancel
**Files:** `templates/new_scan.html.j2`, `dashboard/jobs.py`, `dashboard/app.py` (routes).

**Form:**
- Tabs: **Folder** (absolute path), **URL** (one or more), **Image** (local image name). Folder
  and URL can be combined, as in the CLI.
- Profile quick/standard/deep, and output formats as checkboxes.
- An **"I own this target"** checkbox, shown when a URL is entered, with the ADR-006
  explanation.
- An "Advanced" disclosure: config file path (defaults to the project's `flawx.yml`).

**Backend:**
- `ScanManager.start()` gains `urls: list[str]`, `images: list[str]`, `i_own_this: bool` and
  `formats`. They are passed to `run_scan` exactly as `cli.scan` does. Reuse the same
  config-merging code, and factor out a helper if needed rather than copying it.
- **Cancel:** `POST /jobs/{id}/cancel` sets a flag. The pipeline listener checks it between
  units and stops scheduling new ones; a running tool finishes or times out. The job ends as
  `cancelled` and partial results are **not** saved. Document this if `run_scan` needs a small
  hook.
- The job page shows per-unit status, including skipped gated units with the orchestrator's
  reason.

**Acceptance:**
- **Fake-unit scans** (folder, URL, image) all reach `run_scan` with the right arguments.
- **Gating:** a public URL without "I own this" leaves gated units skipped. This is asserted via
  the orchestrator note, not via UI logic.
- **Busy and cancel:** a second scan while one runs returns "busy", and cancel works.

### FX-086: Report downloads
**Files:** `dashboard/app.py`, `templates/scan.html.j2`.

**Behaviour:**
- **Routes:** `GET /scans/{id}/download/{format}`, where format is html, json, sarif, markdown
  or badge.
- **Generation:**
  - Load the stored scan and run `report.write_reports` into a `tempfile.TemporaryDirectory`.
  - Return the file with `Content-Disposition: attachment` and the `_secure()` headers.
  - Delete the temp files afterwards.
- **Page:** a "Download" menu on the scan page, plus a "Copy badge Markdown" button (Alpine
  copy).

**Acceptance:**
- each format downloads and parses (JSON loads, SARIF validates against the bundled schema
  test);
- an unknown format gives 404;
- no temp files are left behind.

### FX-087: Tools page
**Files:** `templates/tools.html.j2`, `dashboard/app.py`, possibly a small `core/tools_status.py`
shared with `cli.doctor`. Move the doctor logic there; don't duplicate it.

**Behaviour:**
- **One row per `runners.base.TOOLS` entry:**
  - mode (binary / Docker / missing), path or image, version and supported range (`ToolSpec.version_range`);
  - install hint (`ToolSpec.install_hint`).
- **Docker:** installed? daemon running (`docker_daemon_down`)? If missing, show the "Get Docker
  Desktop" link (https://www.docker.com/products/docker-desktop/) and three short steps.
- **Extras:** Nuclei templates present? Trivy DB present?
- **"Re-check" button** (POST) re-runs detection; results are cached until then. Detection
  spawns processes, so it never runs on every page load.

**Acceptance:**
- `flawx doctor` and the Tools page show the same data (one shared function, tested once);
- no subprocess runs on a plain `GET /` (asserted with a fake resolver).

### FX-088: One-click installer and updates
**Write ADR-024 first.** It supersedes part of ADR-002: tools are found on PATH, in Docker,
**or in the FlawX-managed folder `~/.flawx/tools/`** (respects `FLAWX_HOME`). It also refines
AGENTS.md rule 7: tool downloads happen only when the user clicks.

**Needs from the human:**
- **Checksums.** Copy the release `checksums.txt` values (SHA-256) for each pinned tool, OS and
  arch into the manifest, and have the human confirm them.
- **No real downloads by agents.** Agents never run a real download; tests use respx. The human
  does the one live check at the end.

**Files:**
- `src/flawx/tools_manifest.py`: a frozen dataclass per tool listing version, URLs by
  (os, arch), sha256, archive type and binary path inside the archive. Start with opengrep,
  gitleaks, trivy, nuclei and osv-scanner at the versions in AGENTS.md rule 10.
- `src/flawx/core/installer.py`: download, verify and extract.
- `runners/base.py`: the resolver also checks the managed folder.
- The Tools page buttons.

**Download and extract:**
- **Download:**
  - httpx streaming with a timeout and size cap; progress through the job pattern.
  - Verify SHA-256 **before** extracting.
  - Extract into a temp dir, then move into `~/.flawx/tools/<tool>-<version>/`.
- **Archive safety (zip and tar):** reject absolute paths, `..`, symlinks and hardlinks.
- **No admin rights:** never write outside the managed folder and never modify the system PATH.

**Other buttons:**
- **ZAP image:** `docker pull zaproxy/zap-stable@<pinned digest>` via `runners/base.run_command`
  with a long timeout.
- **Updates:**
  - "Update Nuclei templates": `nuclei -update-templates`.
  - "Update Trivy DB": `trivy image --download-db-only`.

  Both are explicit clicks; nothing runs automatically.
- **Docker Desktop:** never installed; link and steps only (FX-087).

**Acceptance:**
- **Download safety:** a respx-faked download installs and `flawx doctor` then finds the tool;
  a wrong checksum is rejected and leaves nothing behind; zip-slip and symlink archives are
  rejected.
- **Job rules:** an install while a scan runs gets "busy".
- **Privacy:** no network call happens without a POST. Tests fail on unexpected requests (respx
  `assert_all_mocked`).

### FX-089: Settings page
**Files:** `templates/settings.html.j2`, `dashboard/app.py`, a small helper in `config.py` to
dump a `Config` back to YAML if one doesn't exist.

**Behaviour:**
- **Choosing a project:** pick one from history, or type an absolute path.
- **Form fields** for common keys: profile, fail_on, report formats, `code.exclude`, `url.targets`,
  `url.auth` / `url.auth_b` header names with **`${ENV}` values only**, `url.har`, `url.openapi`,
  `image.targets`.
- **"Raw YAML" tab** with a textarea.
- **Save flow:**
  - `POST /settings/preview` validates with `load_config` on a temp copy and shows a diff.
  - `POST /settings/save` writes `flawx.yml`, first keeping one backup as `flawx.yml.bak`.
- **Secrets:** a value that looks like a raw secret (reuse `core/redact` patterns) blocks saving
  and explains how to use `${ENV_VAR}`.
- **Comments:** preserve existing comments where possible. If not possible, warn and show the
  diff.

**Acceptance:**
- invalid YAML or keys show the `ConfigError` message and write nothing;
- a valid save round-trips through `load_config`;
- a raw token is refused.

### FX-090: Projects page (routes, ignores, baseline, fix patch)
**Files:** `templates/projects.html.j2`, `templates/project.html.j2`, `dashboard/app.py`.

**Behaviour:**
- **Projects list:** taken from scan history (distinct project roots), with latest grade and
  trend sparkline (reuse `dashboard/trend.py`).
- **Project detail:**
  - **Routes tab:** `checks/code/routes.py`, with a filter "no auth check found"; the same data
    as `flawx routes`.
  - **Ignores tab:** `.flawxignore` rules (parsed with `core/baseline`), with remove (POST) and
    expiry warnings.
  - **Baseline tab:** whether a baseline exists, its date, and "Update baseline from the latest
    scan" (POST, confirm modal).
  - **Fix tab:** "Generate fix patch" (`core/fix.FixPlan.patch()`) shows the patch with syntax
    colouring by CSS classes and downloads it. **Never applies it** (ADR-021).

**Acceptance:**
- **Parity:** routes output equals `flawx routes --json` for the demo app; the patch equals
  `flawx fix` output.
- **Actions:** removing an ignore rule rewrites `.flawxignore` without touching other lines.

### FX-091: Watch toggle
**Files:** `dashboard/jobs.py` (or `dashboard/watcher.py`), the header strip in
`base.html.j2` (coordinate: FX-084 must be done), `dashboard/app.py`.

**Behaviour:**
- **Starting and stopping:**
  - "Watch this project" on the project page starts **one** watcher thread reusing
    `core/watch.py` (quick profile, interval ≥ 2 s).
  - The header strip shows "Watching <project>" and a Stop button. Only one watcher runs at a
    time.
  - It stops on Stop, on UI shutdown (FastAPI lifespan), or when a full scan starts.
- **Results:** new and fixed findings since the last run appear on the project page; the
  fragment is polled only while watching.

**Acceptance:**
- **Lifecycle:** start and stop work; a second start replaces or refuses the first; no thread is
  left alive after stop.
- **Shutdown:** the lifespan shutdown stops the watcher (tested with TestClient's context
  manager).

### FX-092: First-run wizard
**Files:** `templates/_wizard.html.j2`, `dashboard/app.py`.

**When:** shown on `GET /` when there is no scan history, or when the user opens it from About.

**Steps:**
1. **Tools:** the FX-087 status, with install buttons (FX-088) for missing tools and Docker
   guidance.
2. **Try it:** "Scan the demo app" runs a quick scan of `demo/vulnerable-express` if it exists;
   otherwise, "Scan a folder".
3. **Result:** opens the scan page with a short "how to read this" note.

The wizard can be dismissed; that is remembered in `localStorage` and also shown on About.

**Acceptance:**
- the wizard shows with empty history and is hidden after one scan or after dismissal;
- every step works with fake units.

### FX-093: Resource budget checks and docs
**Tests:**
- **Lazy imports:** after `create_app()`, `sys.modules` has no `flawx.core.pipeline`,
  `flawx.runners.*` or `yaml` (run it in a subprocess for a clean interpreter, through
  `runners/base`, or use `importlib` isolation).
- **Idle threads:** no `flawx-ui-*` threads alive when no job runs.
- **Assets:** `static/` totals ≤ 150 KB.
- **Templates:** no inline scripts (moved here if FX-084 didn't add it).

**Measure:** RSS of an idle `flawx ui` on Windows (Task Manager or `psutil` if already
installed; don't add a dependency) and record it in HANDOFF.

**Docs:**
- README Dashboard section rewritten (the UI is now the main way in).
- ARCHITECTURE dashboard section.
- Screenshots: the human takes them and saves them to `docs/img/`.

## 8. Testing approach

- `fastapi.testclient.TestClient(create_app(db_path=tmp, units=fake_units, token="t"))`, as in
  the existing dashboard tests. Look at `tests/unit/test_dashboard*.py` before writing new ones.
- **No network and no real tools:**
  - fake units for scans; fake resolvers for tool status;
  - respx for the installer, with `assert_all_called` / `assert_all_mocked`.
- **Every POST test also checks** that the request is refused without the CSRF token, and with
  a foreign Origin.
- **Templates are tested by content:** the key text is present, with no `<script>` without `src`.
  Don't use snapshot tests of whole pages; they break on every style change.

## 9. Notes for agents

- **Order:**
  1. FX-084 first, then **the human reviews the look**.
  2. FX-085, FX-086, FX-087 and FX-089 can run in parallel by different agents: they touch
     different templates. Each adds routes to `app.py`, so keep additions in separate blocks
     or move them to `dashboard/routes/<area>.py`.
  3. FX-090, then FX-088 (needs FX-087).
  4. FX-091 and FX-092.
  5. FX-093 last.
- **File ownership:**
  - `base.html.j2`, `_ui.html.j2`, `flawx.css` and `flawx.js` belong to FX-084. Later tasks may
    *add* a macro or a CSS block at the end. They must not restyle existing parts without a
    note in HANDOFF.
  - Two agents must never edit the same file at the same time (AGENTS.md section 2).
- **Contracts:** the CLI flags, `flawx.yml` format, SQLite schema and JSON/SARIF output are
  contracts (AGENTS.md 3.1). The UI should need **no** contract change. If it does (for
  example, a new stored "cancelled" scan state), write an ADR first.
- **Windows:** write regexes or files containing backslashes with the Write tool, not shell
  heredocs, which mangle them.
- **The human downloads everything:** Alpine CSP build, tool checksums confirmation, Docker
  Desktop, screenshots. Ask, naming the exact URL, file and target path, then wait.
