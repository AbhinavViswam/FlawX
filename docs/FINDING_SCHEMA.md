# Finding schema (CONTRACT)

The `Finding` model in `src/flawx/models.py` must match this document exactly.
Changes require an ADR (AGENTS.md section 3.1). Adding optional fields is allowed; renames and removals are not.

`schema_version: "1"`

## Finding
| Field | Type | Required | Notes |
|---|---|---|---|
| `fingerprint` | str (sha256 hex) | yes | Stable ID, see ARCHITECTURE.md |
| `rule_id` | str | yes | FlawX check ID from CHECKS.md (e.g. `FX-JS-001`) |
| `tool_rule_id` | str \| null | no | Original rule ID from the external tool (e.g. `CVE-2024-1234`, `aws-access-token`) |
| `title` | str | yes | Short, human readable |
| `description` | str | yes | What and why it matters (plain English) |
| `severity` | enum | yes | `critical` `high` `medium` `low` `info` |
| `confidence` | enum | yes | `high` `medium` `low` |
| `category` | enum | yes | see below |
| `cwe` | list[int] | yes (may be empty) | |
| `owasp` | list[str] | yes (may be empty) | e.g. `A03:2021` |
| `location` | Location | yes | |
| `evidence` | str \| null | no | **Redacted** snippet / response excerpt, max 2 KB |
| `remediation` | str | yes | Concrete fix steps |
| `references` | list[str] | yes (may be empty) | URLs |
| `sources` | list[str] | yes | Tools/checks that reported it, e.g. `["opengrep", "zap"]` |
| `status` | enum | yes | `new` `existing` `fixed` `ignored` (set by baseline/triage) |
| `extra` | dict[str, Any] | no | Tool-specific details; consumers must not depend on them. Known key: `reachability` = `imported` / `not-imported` on npm dependency findings for direct dependencies (FX-073; `not-imported` also lowers `confidence` one step); `handler` (`file:line`), `route` (`METHOD /path`), `confirmed_by` (code rule ids) on URL findings and `confirmed_at` (URLs) on code findings (FX-065) |

## Location (one of these kinds)
| Field | Type | Used by |
|---|---|---|
| `kind` | `file` \| `url` \| `package` \| `image` \| `domain` | all |
| `path` | str (repo-relative, `/` separators) | file, package (manifest) |
| `line_start`, `line_end` | int | file |
| `commit` | str | file (git history secrets) |
| `url`, `method`, `parameter` | str | url |
| `package`, `version`, `fixed_version`, `ecosystem` | str | package |
| `image` | str | image |
| `domain` | str | domain (DNS/email checks) |

## category enum
`injection`, `xss`, `ssrf`, `path-traversal`, `auth`, `access-control`, `session`, `crypto`,
`secrets`, `dependency`, `supply-chain`, `config`, `headers`, `tls`, `cors`,
`info-disclosure`, `container`, `iac`, `other`

## Scan
| Field | Type |
|---|---|
| `id` | str (uuid4) |
| `schema_version` | "1" |
| `flawx_version` | str |
| `started_at`, `finished_at` | ISO-8601 UTC |
| `profile` | `quick` \| `standard` \| `deep` |
| `targets` | list[str] |
| `findings` | list[Finding] |
| `coverage` | list[{unit, status: ran\|skipped\|failed, note, duration_s}] |
| `grade` | `A`–`F` |
| `summary` | counts per severity |
