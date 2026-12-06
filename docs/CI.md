# CI, Docker & GitHub SARIF Upload

FlawX runs identically in CI and locally: it scans code, secrets, dependencies and IaC files,
compares against `.flawx/baseline.json` + `.flawxignore`, writes `flawx-results.sarif` and
`flawx-summary.md`, and exits `1` only when **new** findings meet or exceed `fail_on`.

---

## 1. All-in-one Docker image (`docker/Dockerfile`)

`docker/Dockerfile` packages FlawX (including its Opengrep rules) with pinned versions of
**Opengrep**, **Gitleaks**, **Trivy** and **Nuclei**, running as a non-root user (`flawx`).

Build locally from the repository root:

```bash
docker build -f docker/Dockerfile -t flawx:local .
```

Scan a local project directory (mount as `/workspace` and run with your host UID so report files
written to `.flawx/` are owned by your user):

```bash
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp -e FLAWX_HOME=/tmp/.flawx \
  -v "$PWD:/workspace" \
  flawx:local scan . --no-save -f html -f json -f sarif -f markdown
```

---

## 2. GitHub Actions workflow (with SARIF upload & PR summary)

### Required workflow permissions
- `contents: read` — check out the repository.
- `security-events: write` — upload `flawx-results.sarif` to **Security → Code scanning**.
  *(Private repositories without GitHub Advanced Security cannot use Code Scanning; set
  `upload-sarif: "false"` in that case and rely on the PR summary + job artifact instead.)*
- `pull-requests: write` — post or update the `flawx-summary.md` comment on pull requests.

### Example workflow (`.github/workflows/flawx.yml`)

```yaml
name: Security scan (FlawX)

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  flawx:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # needed so gitleaks-history can scan git commits

      - name: Run FlawX
        uses: <your-org>/flawx-action@v0   # published from action/action.yml
        with:
          profile: standard
          fail-on: high
          upload-sarif: "true"
          pr-comment: "true"
```

### Direct SARIF upload without the composite action

If you run the `flawx` CLI or Docker image directly in a workflow step, upload the generated SARIF
file with `github/codeql-action/upload-sarif@v3` using `if: ${{ !cancelled() }}` so alerts are
still uploaded when FlawX exits `1`:

```yaml
      - name: Run FlawX
        run: |
          docker run --rm \
            --user "$(id -u):$(id -g)" \
            -e HOME=/tmp -e FLAWX_HOME=/tmp/.flawx \
            -v "${{ github.workspace }}:/workspace" \
            flawx:local scan . --no-save -f sarif -f markdown

      - name: Upload SARIF
        if: ${{ !cancelled() && hashFiles('.flawx/flawx-results.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .flawx/flawx-results.sarif
          category: flawx
```

---

## 3. Adopting FlawX in CI (fail only on *new* findings)

1. Generate and commit an initial baseline locally:
   ```bash
   flawx scan . --update-baseline
   git add .flawx/baseline.json
   ```
2. Record accepted risks or false positives in `.flawxignore` (with a `reason="..."` and optional
   `expires=YYYY-MM-DD`) and commit it.
3. In CI, `flawx scan` exits `0` when all active findings are already in the baseline or ignored,
   and exits `1` only when **new** findings at or above `fail_on` are introduced.

---

## 4. Publishing `action/action.yml` to a standalone repository

To publish the GitHub Action from its own public repository:
1. Copy `action/action.yml` to the root as `action.yml`.
2. Either copy `docker/Dockerfile` (plus `pyproject.toml`, `LICENSE`, `NOTICE`, `README.md`, `src/`,
   `rules/`) or publish the built image from `docker/Dockerfile` to GHCR and set `inputs.image`'s
   default to that pinned image tag/digest.
3. Tag a release (e.g. `v0.1.0` and major tag `v0`).
