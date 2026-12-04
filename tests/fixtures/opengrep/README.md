# Opengrep fixtures (FX-012)

Real output recorded with **Opengrep 2.1.0** (Windows build), using the command the runner uses:

    cd <sample-dir>
    opengrep scan --config <rules-dir> --json --quiet --exclude node_modules .

| Fixture | Sample dir | Rules | Exit code |
|---|---|---|---|
| `findings.json` | `project/` | `rules/` | 0 |
| `empty.json` | `clean/` | `rules/` | 0 |
| `partial-parse-error.json` | `broken/` | `rules/` | 0 |
| `invalid-rule.json` | `clean/` | `bad-rules/` | 2 |

`rules/flawx-test-rules.yml` is test-only. The real rule pack is `rules/opengrep/` (FX-013).
The sample code is deliberately vulnerable. Re-record after upgrading Opengrep and note it in HANDOFF.
