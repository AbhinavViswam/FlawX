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

- **Code (SAST):** FlawX's own JS/TS rules for injection, XSS, SSRF, auth/JWT mistakes and Next.js pitfalls (engine: Opengrep)
- **Dependencies:** known CVEs plus malicious packages (Trivy, osv-scanner)
- **Secrets:** API keys and tokens in files and git history (Gitleaks)
- **Running app (DAST):** headers, TLS, cookies, CORS, exposed files, source maps, plus ZAP and Nuclei
- **One report:** deduplicated, graded A–F, with plain-English fixes. Output as HTML, JSON, SARIF or Markdown.

First supported stack: **JavaScript/TypeScript** (Node, Express, Next.js, React).

## Scanning a project (works now)
```bash
flawx doctor                                  # check that opengrep, gitleaks and trivy are found
flawx routes ./my-app -u                      # Express/Next.js routes with no auth check found
flawx watch ./my-app                          # re-scan (quick) on every save; shows new/fixed findings
flawx fix ./my-app                            # safe fixes as .flawx/flawx-fix.patch (never edits; `git apply` it)
flawx scan . --image myapp:latest             # also scan a local container image (never pulled)
flawx scan ./my-app                           # standard profile, HTML + JSON reports in ./my-app/.flawx/
flawx scan ./my-app -p quick -f sarif         # quick profile, SARIF for GitHub code scanning
flawx scan ./my-app --fail-on critical        # CI: only fail on critical findings
```
Options: `--profile/-p quick|standard|deep`, `--config/-c FILE`, `--format/-f html|json|sarif|markdown|badge` (`markdown` writes `flawx-summary.md`, a PR-comment summary of new findings; `badge` writes `flawx-badge.svg`, a grade badge for your README)
(repeatable), `--output/-o DIR`, `--fail-on SEVERITY`, `--url URL`, `--i-own-this`, `--no-save`,
`--update-baseline`.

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

## Dashboard (works now)
```bash
flawx ui                     # opens http://127.0.0.1:7878 in your browser; Ctrl+C to stop
flawx ui --port 8000 --no-browser
```
Shows your scan history (everything `flawx scan` saved). Open a scan to filter its findings by
severity, category, tool, status or text, open any finding for its details and fix, see in
which earlier scans it appeared, or **Ignore** it (accepted risk or false positive, with a reason
and optional expiry), which adds a rule to the project's `.flawxignore`. Click a project path to see its **trend chart** (findings per severity and the grade across
scans). Or type a folder into **Scan a folder** to start a scan right from the
dashboard and watch each tool finish live. Start `flawx ui` from a terminal where the scanners are
on PATH (`flawx doctor` shows them). It only
listens on 127.0.0.1, rejects other Host headers and needs a per-run token for any change.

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
