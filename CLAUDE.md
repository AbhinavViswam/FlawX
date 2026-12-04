@AGENTS.md

# Claude Code notes

- `AGENTS.md` (imported above) is the single source of truth for every agent. Put shared rules
  **there**, not here. This file only holds Claude-specific notes.
- The development machine is Windows. Use PowerShell or Git Bash; activate the venv with `.venv\Scripts\activate`.
- Use plan mode before any task that touches a contract (see AGENTS.md section 3.1).
- If you use subagents, never let two of them edit the same file in parallel. Give each
  one a separate adapter or check (the four-file adapter layout keeps this easy).
- Don't run git commands that change state (see AGENTS.md section 3.3).
