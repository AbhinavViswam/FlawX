# Third-party tools

FlawX runs these tools as **separate, unmodified programs** (a local binary on PATH, or the
tool's official Docker image). FlawX does not copy or link their source code.

> Before each release, re-check each project's current LICENSE file. License terms can change.

| Tool | Used for | License | Notes |
|---|---|---|---|
| [Trivy](https://github.com/aquasecurity/trivy) | Dependency CVEs, Dockerfile/IaC misconfig | Apache-2.0 | |
| [Opengrep](https://github.com/opengrep/opengrep) | Static code analysis engine | LGPL-2.1 | Runs with **FlawX's own rules** (`rules/opengrep`). Do NOT ship Semgrep Registry rules: their license restricts redistribution. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets in files + git history | MIT | Chosen over TruffleHog (AGPL-3.0) |
| [osv-scanner](https://github.com/google/osv-scanner) | Malicious packages, second CVE source | Apache-2.0 | |
| [Nuclei](https://github.com/projectdiscovery/nuclei) + templates | Template-based URL checks | MIT | |
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | DAST baseline + active scan | Apache-2.0 | |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | Opt-in deep SQLi testing | GPL-2.0 (with sqlmap's own terms) | Only invoked with `--deep`; never bundled into FlawX source |

## Python dependencies
Python dependencies are listed in `pyproject.toml`. All use permissive licenses (MIT, BSD or Apache-2.0).
