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

## Bundled files
These files are copied into FlawX unmodified and shipped with it, so the dashboard works offline.

| File | Project | Version | License | Source |
|---|---|---|---|---|
| `src/flawx/dashboard/static/htmx.min.js` | [htmx](https://github.com/bigskysoftware/htmx) | 2.0.11 | 0BSD (Zero-Clause BSD) | npm `htmx.org@2.0.11`, `package/dist/htmx.min.js`; tarball integrity `sha512-Thx/WtpeOQqSrqBCw/A1cwGJGg4UrVa3+sW0GmrM3p4gJgO89ecH4qtbnyzDDWFvBTqjnIMCgELTNt636dtamA==` |
| `src/flawx/dashboard/static/alpine-csp.min.js` | [Alpine.js CSP build](https://github.com/alpinejs/alpine) | 3.17.6 | MIT | npm `@alpinejs/csp@3.17.6`, `dist/cdn.min.js`; sha256 `4f1fac7f289fcd8ef4d00f8d0d99a002afe0bcc98c8807bc585b0992bf7fc892` |

## Test fixtures (not shipped)
| File | Source | License | Notes |
|---|---|---|---|
| `tests/fixtures/sarif/sarif-2.1.0.json` | OASIS SARIF 2.1.0 JSON schema (`$id` https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json), downloaded from https://json.schemastore.org/sarif-2.1.0.json on 2026-12-05 | OASIS (published standard schema; SchemaStore distributes it under Apache-2.0) | Used only by unit tests to validate FlawX's SARIF output; sha256 `c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785` |
