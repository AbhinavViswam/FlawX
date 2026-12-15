# FlawX

**Free, open-source, local-first security scanner for web apps.**
Scan your code, dependencies, secrets and running app in one command, and get one clear report.
Nothing leaves your machine.

> Status: **pre-alpha, in development.** See [docs/PLAN.md](docs/PLAN.md) and [docs/TASKS.md](docs/TASKS.md).

## What it does (planned for v0.1)

```bash
flawx scan ./my-app                         # code + dependencies + secrets + Dockerfile
flawx scan --url http://localhost:3000      # passive web checks + ZAP baseline + Nuclei
flawx ui                                    # local dashboard at http://127.0.0.1:7878
```

- **Code (SAST):** FlawX's own rules for JS/TS (Express, Fastify, Koa, NestJS, Next.js, React) and Python (Django, Flask, FastAPI, aiohttp, Tornado): injection, XSS, SSRF, deserialization, auth/JWT mistakes, secrets, TLS and framework pitfalls (engine: Opengrep)
- **Dependencies:** known CVEs plus malicious packages (Trivy, osv-scanner)
- **Secrets:** API keys and tokens in files and git history (Gitleaks)
- **Running app (DAST):** headers, TLS, cookies, CORS, exposed files, source maps, plus ZAP and Nuclei
- **One report:** deduplicated, graded A–F, with plain-English fixes. Output as HTML, JSON, SARIF or Markdown.

Code rules: **JavaScript/TypeScript** (Node, Express, Fastify, Koa, NestJS, Next.js, React) and
**Python** (Django, Flask, FastAPI, aiohttp, Tornado). Dependency (npm, PyPI and every ecosystem Trivy/osv-scanner read), secret,
Dockerfile and URL checks work for any language.

## Scanning a project (works now)
```bash
flawx doctor                                  # check that opengrep, gitleaks and trivy are found
flawx routes ./my-app -u                      # routes with no auth check (Express, Fastify, Koa, NestJS, Next.js, Flask, FastAPI, Django, aiohttp, Tornado)
flawx watch ./my-app                          # re-scan (quick) on every save; shows new/fixed findings
flawx fix ./my-app                            # safe fixes as .flawx/flawx-fix.patch (never edits; `git apply` it)
flawx scan . --image myapp:latest             # also scan a local container image (never pulled)
flawx scan ./my-app                           # standard profile, HTML + JSON reports in ./my-app/.flawx/
flawx scan ./my-app -p quick -f sarif         # quick profile, SARIF for GitHub code scanning
flawx scan ./my-app --fail-on critical        # CI: only fail on critical findings
flawx scan demo/vulnerable-flask              # try it on the bundled vulnerable Python demo
```
Options: `--profile/-p quick|standard|deep`, `--config/-c FILE`, `--format/-f html|json|sarif|markdown|badge` (`markdown` writes `flawx-summary.md`, a PR-comment summary of new findings; `badge` writes `flawx-badge.svg`, a grade badge for your README)
(repeatable), `--output/-o DIR`, `--fail-on SEVERITY`, `--url URL`, `--i-own-this`, `--no-save`,
`--update-baseline`.

Project settings (profile, excludes, URL targets and login, images, report formats, `fail_on`)
go in an optional `flawx.yml` in the scanned project's root. Copy
[`flawx.example.yml`](flawx.example.yml), which lists every setting with its default, and keep
only what you change. Secrets are written as `${ENV_VAR}`, never in plain text.

Exit codes: **0** no finding at or above `fail_on` (default `high`) · **1** there is one ·
**2** error (bad path or config) or nothing was scanned (no tools found). Every scan is also saved
to the local history in `~/.flawx/flawx.db` (`FLAWX_HOME` changes the folder) unless you pass `--no-save`.

### Adopting FlawX in an existing project (baseline + ignore)
```bash
flawx scan . --update-baseline      # accept today's findings (writes .flawx/baseline.json)
flawx scan .                        # later: shows new / existing / fixed; CI fails only on NEW ones
```
Accept a specific risk or false positive in `.flawxignore` at the project root (commit it):
```
# <fingerprint | rule id | CVE/tool rule>  [path glob]  reason="..."  expires=YYYY-MM-DD
FX-JS-032  test/**        reason="fake keys used by tests"
CVE-2020-8203             reason="lodash.template is never called"  expires=2027-03-31
```

### CI and git hooks
- **GitHub Action & Docker:** see [docs/CI.md](docs/CI.md) for `docker/Dockerfile`, `action/action.yml`
  and SARIF upload to GitHub Code Scanning.
- **PR summary:** `flawx scan . -f markdown -f sarif` writes `flawx-summary.md` (new findings only,
  ready to post as a PR comment) and SARIF for GitHub code scanning.
- **README badge:** `flawx scan . -f badge` writes `flawx-badge.svg` (made locally, no badge service).
- **pre-commit:** add the `flawx-quick` hook (see `.pre-commit-hooks.yaml`) to block commits with
  new high/critical findings from the quick profile (secrets + quick rules).

### Access-control tests (deep profile, your own app only)
`flawx scan . --url http://localhost:3000 -p deep` adds the gated `access-control` unit (local
targets, or owned domains confirmed with `--i-own-this`). Give it two users in `flawx.yml`:
```yaml
url:
  auth:   { headers: { Authorization: "Bearer ${FLAWX_TOKEN_A}" } }   # user A
  auth_b: { headers: { Authorization: "Bearer ${FLAWX_TOKEN_B}" } }   # another normal user
  har: session-a.har        # optional: browser recording of user A (DevTools > Network > Save as HAR)
  openapi: openapi.yaml     # optional: GET operations from your API spec are replayed too
```
It tests forged/expired JWTs, whether user B (or nobody) can read user A's objects (GET replay
only) and whether the login has a rate limit (15 wrong-password attempts at most).
**A HAR file contains live cookies and tokens:** keep it out of git (add `*.har` to `.gitignore`)
and use short-lived test accounts.

## Dashboard
The local web console is the fastest way to run FlawX, inspect findings, manage tools, and track fixes across scans:
```bash
flawx ui                     # opens http://127.0.0.1:7878 in your browser; Ctrl+C to stop
flawx ui --port 8000 --no-browser
```

**AI agents** (Claude, Codex, Gemini…) that should run scans and read the reports: see
[docs/AGENT_USAGE.md](docs/AGENT_USAGE.md).

**New here?** Open **How to use** in the dashboard sidebar, or read [docs/USER_GUIDE.md](docs/USER_GUIDE.md), for a step-by-step walkthrough:
install, set up the tools, scan the bundled demo app, triage findings, download reports, and
try every page.

- **First-run wizard:** empty history walks you through checking external tools, scanning the bundled demo app (or your folder), and reading grades and findings. Reopen it anytime from **About** in the sidebar.
- **Run & cancel scans (`/scan`):** scan a project folder, target URLs, or container images with `quick`/`standard`/`deep` profiles, custom report formats, custom `flawx.yml`, explicit **I own this target** authorization (ADR-006), live per-unit progress, and one-click **Cancel**.
- **Findings triage & reports (`/scans/{id}`):** inspect interactive trend charts per project, paginate and filter findings by severity, category checkboxes, tool, status, or text, inspect redacted terminal evidence, ignore rules with reasons/expiry into `.flawxignore`, and download **HTML, JSON, SARIF, Markdown**, or **SVG grade badges**.
- **Projects & live watcher (`/projects`):** inspect per-project trends, discovered routes (`no auth check found` filter), active/expiring `.flawxignore` entries, baseline snapshots, dry-run unified fix diffs, and toggle **Watch mode** for automatic code rescans on save.
- **Tools & one-click installer (`/tools`):** mirrors `flawx doctor`, checks Docker Desktop status, runs pinned SHA-256 verified installs under `~/.flawx/tools/`, and triggers Nuclei template / Trivy DB updates.
- **Settings (`/settings`):** edit `flawx.yml` via typed fields or raw YAML with preview diff, schema validation, and `${ENV_VAR}` secret rejection.
- **Light / Dark / System theme & local security:** binds exclusively to `127.0.0.1`, validates Host headers and per-run CSRF tokens/Origins on every mutation, and enforces strict CSP without inline scripts or styles (FastAPI + Jinja2 + vendored HTMX & Alpine.js CSP; zero Node build step).

> Visual walkthrough screenshots live under `docs/img/` when captured locally.

## Use responsibly
Only scan systems you own or have explicit permission to test. Active scans are restricted to
local targets unless you confirm ownership.

## Development
```bash
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
flawx version
flawx doctor                       # which external tools are available (binary / Docker / missing)
```

## Contributing / agents
Read [AGENTS.md](AGENTS.md) first.

## License
Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
