"""Gitleaks runner (working tree + git history). Task: FX-010.

Two units:
- `gitleaks` (all profiles): `gitleaks dir .` with the target as working directory, so paths in
  the report are relative to the target.
- `gitleaks-history` (standard/deep, only with `code.git_history: true`): `gitleaks git .`. It
  only runs when the target is a git repository **root**. Otherwise history paths would be
  relative to another folder, so the unit is skipped with a note. Binary only for now: history
  via Docker is skipped (git refuses repositories owned by another user inside containers).

Config: FlawX writes a temporary Gitleaks config that extends the target's own `.gitleaks.toml`
(or Gitleaks' default rules when there is none) and allowlists the `code.exclude` paths.
`--exit-code 2` separates "leaks found" (2) from errors (1). The raw secrets in the report are
redacted by `parsers/gitleaks.py` and never stored. Tested with Gitleaks 8.30.1.
"""

from __future__ import annotations

import dataclasses
import re
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from flawx.models import CoverageStatus
from flawx.parsers.gitleaks import parse
from flawx.runners.base import (
    TOOLS,
    Mount,
    ProcessResult,
    ResolvedTool,
    ToolMode,
    ToolResolver,
    UnitResult,
    run_command,
    run_docker,
)

UNIT_ID = "gitleaks"
HISTORY_UNIT_ID = "gitleaks-history"
TESTED_VERSION = "8.30.1"
IMAGE_TAG = "v8.30.1"
DEFAULT_TIMEOUT_S = 600.0
CONFIG_NAME = "flawx-gitleaks.toml"
PROJECT_CONFIG = ".gitleaks.toml"
EXIT_NO_LEAKS = 0
EXIT_LEAKS = 2  # we pass --exit-code 2; Gitleaks uses 1 for errors
_CONTAINER_SRC = "/src"
_CONTAINER_CFG = "/flawx-config"

SPEC = dataclasses.replace(TOOLS[UNIT_ID], image_tag=IMAGE_TAG)


def exclude_regex(pattern: str) -> str:
    """A `code.exclude` entry (folder name or simple glob) -> Gitleaks path regex."""
    parts = [
        "[^\\\\/]*" if ch == "*" else "[^\\\\/]" if ch == "?" else re.escape(ch)
        for ch in pattern.strip("/\\")
    ]
    return "(^|[\\\\/])" + "".join(parts) + "([\\\\/]|$)"


def build_config(exclude: Sequence[str], project_config: str | None) -> str:
    """TOML for a config that extends the project's config (or the defaults) plus exclusions."""
    lines = ['title = "FlawX (generated)"', "", "[extend]"]
    if project_config is not None:
        lines.append(f"path = '''{project_config}'''")
    else:
        lines.append("useDefault = true")
    patterns = [exclude_regex(p) for p in exclude if p.strip("/\\")]
    if patterns:
        lines += ["", "[allowlist]", 'description = "FlawX code.exclude"', "paths = ["]
        lines += [f"  '''{p}'''," for p in patterns]
        lines.append("]")
    return "\n".join(lines) + "\n"


def report_args(subcommand: str, config_path: str) -> list[str]:
    return [
        subcommand,
        ".",
        "--config",
        config_path,
        "--report-format",
        "json",
        "--report-path",
        "-",
        "--exit-code",
        str(EXIT_LEAKS),
        "--no-banner",
        "--no-color",
        "--log-level",
        "error",
    ]


def is_git_root(path: Path) -> bool:
    return (path / ".git").exists()


def run(
    target: Path,
    *,
    exclude: Sequence[str] = (),
    history: bool = False,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """Scan `target` (working tree, or git history with `history=True`). Never raises."""
    started = time.monotonic()
    label = HISTORY_UNIT_ID if history else UNIT_ID
    if not target.is_dir():
        return UnitResult(
            status=CoverageStatus.FAILED, errors=[f"{label} target is not a directory: {target}"]
        )
    if history and not is_git_root(target):
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note=f"{target.name or target} is not a git repository root; "
            "history scan skipped",
        )
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is ToolMode.MISSING or resolved.executable is None:
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=f"gitleaks {resolved.note}")
    if history and resolved.mode is ToolMode.DOCKER:
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note="git history scan needs the gitleaks binary (Docker not supported yet)",
        )

    has_project_config = (target / PROJECT_CONFIG).is_file()
    subcommand = "git" if history else "dir"
    with tempfile.TemporaryDirectory(prefix="flawx-gitleaks-") as tmp:
        proc = _execute(
            resolved, target, Path(tmp), subcommand, exclude, has_project_config, timeout
        )
    duration = time.monotonic() - started

    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"gitleaks could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"gitleaks timed out after {timeout:.0f}s"],
            duration_s=duration,
        )
    if proc.returncode not in (EXIT_NO_LEAKS, EXIT_LEAKS):
        last = proc.stderr.strip().splitlines()[-1:] or ["no error output"]
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"gitleaks exited with code {proc.returncode}: {last[0]}"],
            duration_s=duration,
        )

    parsed = parse(proc.stdout, history=history)
    mode = f" via Docker {resolved.image}" if resolved.mode is ToolMode.DOCKER else ""
    scope = "git history" if history else "working tree"
    note = f"gitleaks{mode} ({scope}): {len(parsed.findings)} findings"
    if has_project_config:
        note += f", using the project's {PROJECT_CONFIG}"
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )


def _execute(
    resolved: ResolvedTool,
    target: Path,
    tmp: Path,
    subcommand: str,
    exclude: Sequence[str],
    has_project_config: bool,
    timeout: float,
) -> ProcessResult:
    executable = resolved.executable or ""
    config_file = tmp / CONFIG_NAME
    if resolved.mode is ToolMode.DOCKER:
        project = f"{_CONTAINER_SRC}/{PROJECT_CONFIG}" if has_project_config else None
        config_file.write_text(build_config(exclude, project), encoding="utf-8")
        return run_docker(
            executable,
            resolved.image or SPEC.image_ref or "",
            report_args(subcommand, f"{_CONTAINER_CFG}/{CONFIG_NAME}"),
            timeout=timeout,
            mounts=[
                Mount(target.resolve(), _CONTAINER_SRC),
                Mount(tmp.resolve(), _CONTAINER_CFG),
            ],
            workdir=_CONTAINER_SRC,
        )
    project = str((target / PROJECT_CONFIG).resolve()) if has_project_config else None
    config_file.write_text(build_config(exclude, project), encoding="utf-8")
    return run_command(
        [executable, *report_args(subcommand, str(config_file))], timeout=timeout, cwd=target
    )
