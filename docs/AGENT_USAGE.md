# Using FlawX from an AI agent (Claude, Codex, Gemini, Antigravity…)

This guide is for an AI agent that should **use** FlawX: run a security scan on a project or a
running app, read the results, and hand the reports to the user. To **develop** FlawX itself,
read `AGENTS.md` instead.

The short version:

```bash
flawx doctor                                    # 1. which scanners are available?
flawx scan <project> -p quick -f json -f html  # 2. scan (exit code 0/1/2)
# 3. read <project>/.flawx/flawx-results.json and summarize; give the user the HTML report path
```

Use the **CLI** as an agent. It is scriptable, prints a summary, writes machine-readable JSON and
gives clear exit codes. The web dashboard (`flawx ui`) is for people; see section 8 if you must
drive it.

---

## 1. Rules for agents (read first)

1. **Only scan what the user asked you to scan.** Folder scans are always fine on the user's
   own code. URL scans: `localhost`, `127.0.0.1` and private IPs are fine. **Never pass
   `--i-own-this`** or set `url.active: true` / `url.owned_domains` unless the user has
   explicitly confirmed, in this conversation, that they own or may test that domain.
2. **Don't install or download anything on your own.** That includes scanner binaries, Docker
   images, Nuclei templates and the Trivy database. If a tool is missing, tell the user what's
   missing and how to get it (section 2); continue once they confirm.
3. **Don't edit the user's code to "fix" findings unless asked.** `flawx fix` only writes a
   patch file; show it and let the user decide.
4. **Don't paste secrets.** Findings in the `secrets` category have redacted evidence. Keep it
   that way in your answer: quote the file and line, never a full key.
5. **FlawX makes no network calls except the scans you start and tool/database updates.** URL
   scans send requests to the target; that is expected.
6. A scan can take minutes (`standard`/`deep`). Run it with a generous timeout (10–30 min), or
   in the background and wait for it to finish.

## 2. Setup and checking the tools

```bash
# from the FlawX repo, once
python -m venv .venv
.venv\Scripts\activate            # Windows  (macOS/Linux: source .venv/bin/activate)
pip install -e .
flawx version
flawx doctor
```

`flawx doctor` lists each scanner (opengrep, gitleaks, trivy, osv, nuclei, zap, sqlmap) and how
it will run: a binary on PATH, a binary in the FlawX tools folder (`~/.flawx/tools/`, filled by
the dashboard's one-click installer) or Docker. A missing tool is **skipped**, not an error; the
scan just covers less.

| Scan type | Needs at least |
|---|---|
| Folder (code, secrets, dependencies) | opengrep, gitleaks, trivy (osv optional) |
| URL (website) | nothing extra for FlawX's own checks; nuclei and ZAP (Docker) add more |
| Image | trivy + Docker with the image already present locally |

If tools are missing, tell the user: *"Open `flawx ui` → Tools → Download and install"*. Or point
them to each tool's official release page (`flawx doctor` prints the install hint).

## 3. Running scans

```bash
# Folder scan: code + dependencies + secrets + Dockerfile
flawx scan C:\code\my-app -p quick    -f json -f html
flawx scan C:\code\my-app -p standard -f json -f html -f sarif -f markdown

# A running local app (start it first)
flawx scan C:\code\my-app --url http://localhost:3000 -p standard -f json -f html

# URL only (no code)
flawx scan --url http://localhost:3000 -p standard -f json -f html

# A local container image (never pulled)
flawx scan C:\code\my-app --image myapp:latest -f json

# Don't add the scan to the local history
flawx scan C:\code\my-app -f json --no-save
```

| Option | Meaning |
|---|---|
| `path` | project folder (default `.`) |
| `-p quick\|standard\|deep` | `quick`: secrets + fast rules (seconds to about a minute). `standard`: the default. `deep`: adds slower and gated checks |
| `-f html\|json\|sarif\|markdown\|badge` | report formats (repeatable) |
| `-o DIR` | report folder (default `<project>/.flawx/`) |
| `--url URL` / `--image IMG` | add a URL or image target (repeatable) |
| `--fail-on SEVERITY` | exit 1 if a finding is at or above this severity (default `high`) |
| `-c FILE` | use a specific `flawx.yml` |
| `--no-save` | don't store the scan in `~/.flawx/flawx.db` |
| `--update-baseline` | accept current findings as the baseline. **Only if the user asks** |

### Exit codes

| Code | Meaning | What to tell the user |
|---|---|---|
| `0` | no finding at or above `--fail-on` | scan passed at that level (there may still be lower-severity findings) |
| `1` | at least one finding at or above `--fail-on` | it found issues; summarize them |
| `2` | error (bad path or config) or **nothing was scanned** (no tools found) | read stderr; usually missing tools or a bad `flawx.yml` |

When a baseline exists (`.flawx/baseline.json`), only **new** findings count for the exit code.

## 4. Where the reports are

By default, in `<project>/.flawx/`:

| File | Format | Use |
|---|---|---|
| `flawx-results.json` | the full scan (schema below) | **read this** to analyse results |
| `flawx-report.html` | standalone HTML report | give the path to the user, who opens it in a browser |
| `flawx-results.sarif` | SARIF 2.1.0 | GitHub code scanning / IDEs |
| `flawx-summary.md` | Markdown, new findings only | paste into a PR or chat |
| `flawx-badge.svg` | grade badge | README |

The CLI also prints the report paths at the end.

## 5. Reading `flawx-results.json`

It is the `Scan` object from `docs/FINDING_SCHEMA.md` (`schema_version: "1"`). The parts you
need:

```jsonc
{
  "grade": "F",                                  // A (best) to F
  "summary": {"critical": 2, "high": 9, "medium": 7, "low": 3, "info": 1},
  "targets": ["C:\\code\\my-app"],
  "coverage": [                                  // what actually ran
    {"unit": "opengrep", "status": "ran", "note": "...", "duration_s": 4.2},
    {"unit": "zap", "status": "skipped", "note": "Docker not running", "duration_s": 0}
  ],
  "findings": [
    {
      "rule_id": "FX-JS-001", "title": "SQL injection via string concatenation",
      "severity": "high", "confidence": "high", "category": "injection",
      "cwe": [89], "owasp": ["A03:2021"],
      "location": {"kind": "file", "path": "src/routes/users.js", "line_start": 12, "line_end": 12},
      "evidence": "db.query(\"SELECT ... \" + req.query.id)",   // redacted
      "remediation": "Use parameterised queries ...",
      "sources": ["opengrep"], "status": "new"   // new | existing | fixed | ignored
    }
  ]
}
```

- `location.kind` is one of:
  - `file`: `path` and `line_start`;
  - `url`: `url`, `method` and `parameter`;
  - `package`: `package`, `version` and `fixed_version`;
  - `image` or `domain`.
- Report the **active** findings: `status` `new` or `existing`. Skip `fixed` and `ignored`
  unless the user asks.
- Always check `coverage`. A `skipped` or `failed` unit means part of the project was **not**
  checked, and you must say so. Never claim a project is "clean" when units were skipped.

Quick summary (Python, no extra packages):

```bash
python -c "import json,sys; s=json.load(open(sys.argv[1],encoding='utf-8')); print('Grade',s['grade'],s['summary']); [print(c['unit'],c['status'],c['note']) for c in s['coverage'] if c['status']!='ran']; [print(f['severity'].upper(),f['rule_id'],f['title'],'@',f['location'].get('path') or f['location'].get('url') or f['location'].get('package'),f['location'].get('line_start') or '') for f in s['findings'] if f['status'] in ('new','existing')]" C:\code\my-app\.flawx\flawx-results.json
```

## 6. Reporting back to the user (suggested format)

1. **Grade and counts**, e.g. "Grade D: 2 critical, 5 high, 7 medium."
2. **Coverage gaps:** which units were skipped or failed, and why (from `note`).
3. **Top findings:** critical and high first. For each: title, file:line (or URL or package),
   why it matters (one line) and the `remediation`.
4. **Report paths:** the HTML report for reading, and SARIF/Markdown if requested.
5. **Next steps:** offer to explain a finding, run `flawx fix` for a patch, or rescan after fixes.

## 7. Other useful commands

```bash
flawx routes C:\code\my-app -u --json   # routes (Express/Fastify/Koa/NestJS/Next.js/Flask/FastAPI/Django/aiohttp/Tornado) with no auth check (JSON)
flawx fix C:\code\my-app                # writes .flawx/flawx-fix.patch; never edits files
flawx watch C:\code\my-app -p quick     # re-scan on every save (Ctrl+C to stop; for humans)
flawx ui                                # dashboard at http://127.0.0.1:7878 (for humans)
```

- **Fix patch:** `flawx fix` writes safe, mechanical fixes as a patch: dependency version bumps
  (package.json, requirements.txt), cookie flags, helmet (Express), `yaml.safe_load`, removing
  `verify=False`, env-driven debug mode (Python). Show the patch; the user applies it with `git apply .flawx/flawx-fix.patch`.
- **Ignoring findings:** add a line to `<project>/.flawxignore`, but only if the user accepts the
  risk, and always with a reason:
  `FX-JS-032  test/**  reason="fake keys used by tests"  expires=2027-03-31`.
- **Project settings:** `<project>/flawx.yml`. Every setting is in `flawx.example.yml` at the
  FlawX repo root. Secrets must be written as `${ENV_VAR}`.

## 8. Driving the dashboard instead (browser agents only)

Use this only if you control a real browser, e.g. Antigravity or a computer-use agent, and the user
wants the UI.

1. Start it: `flawx ui --no-browser` (port 7878; `--port N` to change it). It listens on
   `127.0.0.1` only.
2. Open `http://127.0.0.1:7878`, then go to **New scan**. Choose **Folder** (or **Browse…**),
   **URL** or **Image**, pick a profile and start.
3. The job page updates by itself. When it's done, the scan page shows the grade and findings,
   and has **Download** buttons for HTML, JSON, SARIF, Markdown and badge.
4. **How to use** in the sidebar has the full walkthrough.

Raw HTTP clients (curl, scripts) will fail on POSTs **by design**. Every POST needs the
per-run CSRF token from the page *and* a matching `Origin: http://127.0.0.1:<port>`. Don't
try to work around it; use the CLI.

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| exit 2, "nothing was scanned" | no scanners found. Run `flawx doctor` and ask the user to install them |
| `trivy` very slow or fails the first time | it needs its vulnerability DB (a one-time download). Ask the user to run **Tools → Trivy DB** or `trivy image --download-db-only` |
| `zap` skipped | Docker Desktop isn't running, or the ZAP image isn't pulled |
| URL active checks skipped on a public domain | expected without ownership confirmation (see rule 1) |
| `ConfigError: unknown setting` | typo in `flawx.yml`; compare with `flawx.example.yml` |
| the command isn't found | activate the venv first, or run `python -m flawx …` with the venv's Python |
