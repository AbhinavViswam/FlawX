# FlawX: Product plan

## 1. Vision
One free, local tool that gives a developer a trustworthy security baseline for their web app.
It covers code, dependencies, secrets and the running app, in one report that tells them
**what's wrong, how bad it is, and exactly how to fix it.**

## 2. Principles
1. **Local-first and private.** No accounts, no telemetry, results stay on the machine.
2. **Low noise over high count.** Dedupe, score by confidence, show only new findings in CI. Uninstall-level noise kills scanners.
3. **Safe by default.** Passive checks run anywhere. Active or intrusive tests only run on local targets or domains the user explicitly confirms owning.
4. **Honest coverage.** It's an automated baseline, not a pentest. The report says what was and wasn't tested.
5. **Orchestrate, don't reinvent.** Use mature tools where they exist. Write our own checks where they don't (JS/TS rules, web checks, access control).
6. **Agent-friendly codebase.** Small isolated modules, contracts, fixtures. See AGENTS.md.

## 3. Users
- Solo devs and small teams shipping Node/Next.js apps who have no security person.
- Students and indie hackers learning AppSec.
- OSS maintainers who want a free CI security check.

## 4. Interfaces
| Interface | Milestone |
|---|---|
| `flawx scan <path>` / `--url` CLI with rich terminal summary | M1 / M3 |
| Self-contained HTML report, JSON, SARIF | M1 |
| Local dashboard `flawx ui` (FastAPI + HTMX, 127.0.0.1 only): history, filters, triage, trends | M2 |
| GitHub Action (same engine; Markdown PR summary + SARIF upload; new findings only) | M4 |
| Docker image with all tools preinstalled | M4 |
| Pre-commit hook (secrets + quick rules) | M4 |

## 5. Scan profiles
| Profile | Target time | What runs |
|---|---|---|
| `quick` | < 1 min | Gitleaks (working tree only), FlawX high-confidence rules, Trivy deps, passive URL checks |
| `standard` (default) | < 5 min | Everything in quick + git history, full rule pack, osv-scanner, Trivy config, Nuclei safe templates, ZAP baseline |
| `deep` | user-bounded | Everything + ZAP active scan, intrusive Nuclei templates, sqlmap, access-control tests. **Local or confirmed targets only.** |

## 6. What we test
The full catalogue with IDs, engines and severities is in **[CHECKS.md](CHECKS.md)**. Summary:

| Area | Examples | Engine |
|---|---|---|
| A. Code (SAST) | SQL/NoSQL/command/code injection, XSS, SSRF, path traversal, open redirect, prototype pollution, ReDoS, insecure JWT, weak crypto, insecure cookies/CORS/session, mass assignment, Next.js server actions and API route pitfalls | Opengrep + FlawX rules |
| B. Dependencies & supply chain | Known CVEs, **malicious packages**, missing lockfile, risky install scripts, typosquats, abandoned packages, license risk | Trivy, osv-scanner, native |
| C. Secrets | Keys and tokens in files **and git history**, committed `.env`, secrets exposed to the browser (`NEXT_PUBLIC_*`), secrets in built JS bundles | Gitleaks, native |
| D. Container & IaC | Dockerfile as root, `latest` tags, secrets in ENV/ARG, privileged compose services, exposed DB ports | Trivy config |
| E. Web passive | Security headers + **CSP quality**, cookies, TLS/HSTS, CORS, exposed `.git`/`.env`/backups/**source maps**, directory listing, version disclosure, GraphQL introspection, Swagger exposed, SRI, outdated client-side libraries, SPF/DMARC, subdomain takeover | Native, Nuclei, ZAP baseline |
| F. Web active (gated) | XSS, SQLi, command injection, path traversal, SSRF probes, CVE templates | ZAP active, Nuclei, sqlmap |
| G. Access control (gated) | **IDOR/BOLA two-session test**, unauthenticated access, JWT tampering, missing rate limit on login | Native (`access/`) |

## 7. New ideas beyond the original tool list
These are what make FlawX more than a wrapper. Ranked by value ÷ effort.

1. **IDOR/BOLA two-session tester** (G). The user gives two logins (user A and user B) and
   either an OpenAPI spec or a recorded HAR. FlawX replays A's requests with B's session and with no
   session, then flags responses that still succeed and return A's data. This is the main class of bug
   scanners normally miss.
2. **Route map and unauthenticated route inventory.** Parse Express and Next.js routes (later also
   Fastify, Koa, NestJS, Flask, FastAPI, Django, aiohttp and Tornado) from code, show
   which have auth middleware, and use the list as the URL scan's starting points.
3. **Code↔runtime correlation.** Link a DAST finding at `/api/users` to the handler file and line, and
   raise confidence when both the code and runtime scans agree.
4. **Client bundle analysis.** Scan built JS (`.next/static`, `dist/`) and served bundles for
   leaked secrets, internal URLs and exposed source maps. This is very common in Next.js and React apps.
5. **Supply-chain checks.** Flag malicious packages (OSV `MAL-` advisories), new `postinstall`
   scripts, and typosquat names close to popular packages.
6. **CSP quality analysis.** Don't just check that a CSP exists: flag `unsafe-inline`,
   wildcards, missing `object-src` and so on (the way Google's CSP Evaluator does).
7. **Baseline and diff mode.** CI fails only on *new* findings; there's a `.flawxignore` with reason and expiry date.
8. **Grade A–F and an SVG badge** for READMEs.
9. **OWASP Top 10 / CWE / ASVS mapping** on every finding, giving a compliance-style report for free.
10. **Optional AI explain and fix** with the user's own API key or **local Ollama** (fully offline). Off by default.
11. **Safe auto-fix** (`flawx fix --dry-run`): only for mechanical cases such as adding helmet, setting cookie flags or bumping a dependency. Produces a patch file and never edits silently.
12. **Dependency reachability (basic).** Lower the priority of a CVE when the vulnerable package is never imported.
13. **Watch mode** (`flawx watch`) that re-runs quick checks when files change during development.
14. **Coverage statement** in every report: what was tested, what was skipped and why, what needs manual review.

## 8. Roadmap (task-level detail in TASKS.md)
| Milestone | Outcome |
|---|---|
| **M0 Foundation** | Package, CLI skeleton, Finding model, config, tool resolver, safety guard |
| **M1 Code scan (v0.1)** | `flawx scan ./app` → Gitleaks + Trivy + Opengrep (FlawX JS/TS rules) → dedupe → HTML/JSON/SARIF, plus demo app and end-to-end test |
| **M2 Dashboard (v0.2)** | `flawx ui`: scan history, finding detail, filters, triage/ignore, trend |
| **M3 URL scan (v0.3)** | Native passive web checks + Nuclei + ZAP baseline + bundle/source map analysis |
| **M4 CI & distribution (v0.4)** | Baseline/diff, Markdown PR summary, GitHub Action, Docker image, pre-commit |
| **M5 Deep & access control (v0.5)** | ZAP active, sqlmap, route map, IDOR/BOLA tester, JWT tests, correlation |
| **M6 Extras** | AI explain/fix, auto-fix, badge, reachability, osv supply chain, watch mode |
| **M7 Complete UI** | Full local dashboard (see UI_PLAN.md) |
| **M8 More languages** | Python rule pack + PyPI hygiene (done), Python demo and route map, then PHP, Go, Java (ADR-027) |

## 9. Risks and mitigations
| Risk | Mitigation |
|---|---|
| Too noisy, users give up | Confidence field, curated rules, baseline/diff, dedupe |
| Users scan targets they don't own | Safety guard (ADR-006), EULA-style warning, active scans local-only by default |
| Tool installation pain (ZAP needs Java and so on) | Tool resolver falls back to official Docker images (ADR-002); `flawx doctor` |
| Rule licensing | Own rules only (ADR-004) |
| Docker cannot reach `localhost` on Windows/macOS | Rewrite to `host.docker.internal` in the resolver (ADR-002) |
| Multi-agent drift | AGENTS.md protocol, contracts, ADRs, HANDOFF log |
