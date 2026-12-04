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
