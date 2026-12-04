# Architecture Decision Records

Append-only. To change a decision, add a new ADR with `Supersedes: ADR-xxx` and set the old one's
status to `superseded`. Never edit the reasoning of an accepted ADR.

Template:
```
## ADR-NNN: Title
Date: YYYY-MM-DD · Status: accepted | superseded by ADR-xxx · Author: <agent/human>
Context: ...
Decision: ...
Consequences: ...
```

---

## ADR-001: Python core with Typer, Pydantic, FastAPI + HTMX, SQLite
Date: 2026-12-04 · Status: accepted · Author: human + Claude
Context: Most of the work is parsing JSON from tools and writing native HTTP checks. The project should be easy for contributors and AI agents.
Decision: Python ≥3.11, Typer CLI, Pydantic v2 models, httpx, Jinja2. Dashboard = FastAPI + Jinja2 + HTMX with no Node build step. Storage = SQLite.
Consequences: One language across the codebase. The code ships as readable source, which is fine because the project is open source.

## ADR-002: Tool resolution: local binary, then official Docker image, then skip
Date: 2026-12-04 · Status: accepted · Author: Claude
Context: Users won't install seven tools by hand (ZAP needs Java and so on). One giant all-in-one image is heavy and slow to update.
Decision: Use the binary on PATH if present. Otherwise run the tool's official image with a pinned tag. Otherwise skip with a coverage note. On Windows/macOS, rewrite localhost URL targets to `host.docker.internal`. An all-in-one image (FX-053) is offered as well, for CI.
Consequences: Docker is effectively required for full coverage; `flawx doctor` reports what's missing.

## ADR-003: Single normalized Finding schema is a contract
Date: 2026-12-04 · Status: accepted · Author: Claude
Decision: All units emit `Finding` (docs/FINDING_SCHEMA.md, schema_version 1). Additive optional fields are allowed; anything else needs an ADR and a version bump.

## ADR-004: Opengrep with FlawX's own rules; no Semgrep Registry rules
Date: 2026-12-04 · Status: accepted · Author: Claude
Context: The Semgrep Rules License restricts redistributing registry rules.
Decision: Use the Opengrep engine (LGPL, run as a separate process) with rules written for FlawX in `rules/opengrep/`, licensed Apache-2.0.

## ADR-005: Gitleaks for secrets (not TruffleHog)
Date: 2026-12-04 · Status: accepted · Author: Claude
Decision: Gitleaks (MIT) instead of TruffleHog (AGPL-3.0), to keep licensing simple.

## ADR-006: Safety guard for active and intrusive testing
Date: 2026-12-04 · Status: accepted · Author: Claude
Decision: Gated units (ZAP active, intrusive Nuclei, sqlmap, access-control tests) run only on loopback or private targets, or on domains listed in `url.owned_domains` **and** confirmed with `--i-own-this` or an interactive prompt. Request caps and rate limits always apply.

## ADR-007: Privacy: offline by default, no telemetry
Date: 2026-12-04 · Status: accepted · Author: human + Claude
Decision: No telemetry. Network use is limited to the scans the user asked for and tool or database updates. The AI feature is opt-in and only sends redacted data.

## ADR-008: License Apache-2.0
Date: 2026-12-04 · Status: accepted · Author: human
Decision: FlawX is open source under Apache-2.0. The first target stack is JS/TS; the interface is a CLI plus a local web dashboard.

## ADR-009: Fingerprint falls back to the line number only when there is no key evidence
Date: 2026-12-04 · Status: accepted · Author: Claude (Opus 5.5)
Context: Fingerprints leave out line numbers so they survive line shifts. Some file findings have no
snippet, for example a whole-file check or a tool that reports no code. Without a snippet, every
finding of one rule in one file would share a fingerprint, and dedupe and baselines would merge them.
Decision: `compute_fingerprint` includes `line_start` for **file** locations only when the key
evidence is empty. Producers should pass a stable key evidence (for example the matched snippet or
the secret's rule and redacted value) whenever they have one.
Consequences: Evidence-less file findings change fingerprint when their line moves; they will show up
as fixed + new in a baseline diff. Adapters should prefer providing key evidence.

