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
| Opengrep | `opengrep` | (official image; confirm the name in FX-012) |
| osv-scanner | `osv-scanner` | `ghcr.io/google/osv-scanner` |
| Nuclei | `nuclei` | `projectdiscovery/nuclei` |
| ZAP | `zap.sh`/`zap.bat` | `zaproxy/zap-stable` |
| sqlmap | `sqlmap` | (none official; binary or pip only) |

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
- Dedupe merges findings that share `(category, cwe, location)` across tools. It keeps the highest
  severity and confidence and lists every tool in `sources`.

## Scoring
- `risk = severity_weight × confidence_weight` (± context, e.g. a dependency that is never imported).
- Grade A–F from the counts of high and critical findings. The exact formula lives in `core/scoring.py`
  and is documented there.

## Storage
SQLite at `~/.flawx/flawx.db` (override with `FLAWX_HOME`). Tables: `scans`, `findings`,
`triage` (fingerprint → status, reason, expiry). Migrations live in `storage/migrations/` and are numbered.
Project-local state lives in `<project>/.flawx/` (reports, baseline).

## Dashboard
FastAPI + Jinja2 + HTMX + one small CSS file. **No Node build step.** It binds to
`127.0.0.1` only and protects triage POSTs with a random per-run token (the dashboard itself
must not be vulnerable to CSRF).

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
