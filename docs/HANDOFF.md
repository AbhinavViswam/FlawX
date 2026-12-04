# Handoff log

**Append-only.** Newest entry at the bottom. Every session ends with an entry, even if it was interrupted.

Template:
```
## YYYY-MM-DD · <agent name/model> · Task(s): FX-xxx
**Done:** what was completed (files touched)
**In progress / unfinished:** exact state, what is stubbed, what's not wired
**Checks:** ruff ✅/❌ · mypy ✅/❌ · pytest ✅/❌ (N passed)
**New deps / pinned tool versions:** ...
**Gotchas:** surprises, tool quirks, Windows issues
**Next:** the single most useful next task and why
```

---

## 2026-12-04 · Claude (Opus 5.5) · Task(s): project setup
**Done:** Created the folder structure, stub modules (docstrings only, no logic), pyproject.toml,
LICENSE (Apache-2.0), NOTICE, THIRD_PARTY_NOTICES.md, flawx.example.yml, AGENTS.md, CLAUDE.md,
README.md, docs/PLAN.md, CHECKS.md, ARCHITECTURE.md, FINDING_SCHEMA.md, TASKS.md, DECISIONS.md (ADR-001..008).
**In progress / unfinished:** No functional code yet. `cli.py` has no `app` object, so the
`flawx` console script won't work until FX-001.
**Checks:** n/a (no code). No git repo; the human owns git.
**New deps / pinned tool versions:** Declared in pyproject only; not installed yet.
**Gotchas:** The project currently lives inside a OneDrive folder. Sync can lock files and slow
down Docker mounts; the human may move it (e.g. to `C:\dev\flawx`). All paths in the docs are relative.
**Next:** FX-001 (bootstrap), then FX-002. FX-019 (demo app) has no dependencies and can run in parallel.
