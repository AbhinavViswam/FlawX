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
import json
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
# The mounted repository is owned by another user inside the container; let git read it anyway.
DOCKER_GIT_SAFE_ENV = {
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "safe.directory",
    "GIT_CONFIG_VALUE_0": "*",
}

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


def find_repo(target: Path) -> tuple[Path, str] | None:
    """(repository root, target path relative to it in posix form) or None if not in a repo."""
    resolved = target.resolve()
    for folder in (resolved, *resolved.parents):
        if (folder / ".git").exists():
            rel = resolved.relative_to(folder).as_posix()
            return folder, "" if rel == "." else rel
    return None


def history_log_opts(rel: str) -> list[str]:
    """Limit `gitleaks git` to a subfolder (git log pathspec)."""
    return ["--log-opts", f"-- {rel}"] if rel else []


def rebase_history_paths(output: str, rel: str) -> str:
    """Keep records under `rel/` and make their paths relative to the target."""
    if not rel or not output.strip():
        return output
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return output  # the parser reports the error
    if not isinstance(data, list):
        return output
    prefix = rel.rstrip("/") + "/"
    kept = []
    for record in data:
        if not isinstance(record, dict):
            continue
        path = str(record.get("File", "")).replace("\\", "/")
        if path.startswith(prefix):
            kept.append({**record, "File": path[len(prefix) :]})
    return json.dumps(kept)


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
    repo: tuple[Path, str] | None = None
    if history:
        repo = find_repo(target)
        if repo is None:
            return UnitResult(
                status=CoverageStatus.SKIPPED,
                coverage_note=f"{target.name or target} is not in a git repository; "
                "history scan skipped",
            )
        if any(ch.isspace() for ch in repo[1]):
            return UnitResult(
                status=CoverageStatus.SKIPPED,
                coverage_note="history scan of a folder whose path has spaces isn't supported yet",
            )
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is ToolMode.MISSING or resolved.executable is None:
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=f"gitleaks {resolved.note}")

    has_project_config = (target / PROJECT_CONFIG).is_file()
    subcommand = "git" if history else "dir"
    with tempfile.TemporaryDirectory(prefix="flawx-gitleaks-") as tmp:
        proc = _execute(
            resolved, target, Path(tmp), subcommand, exclude, has_project_config, timeout, repo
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

    output = rebase_history_paths(proc.stdout, repo[1]) if repo else proc.stdout
    parsed = parse(output, history=history)
    mode = f" via Docker {resolved.image}" if resolved.mode is ToolMode.DOCKER else ""
    scope = "git history" if history else "working tree"
    if repo and repo[1]:
        scope += f" of {repo[1]}/ in {repo[0].name}"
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
    repo: tuple[Path, str] | None = None,
) -> ProcessResult:
    executable = resolved.executable or ""
    config_file = tmp / CONFIG_NAME
    # History scans run from the repository root, limited to the target subfolder.
    workdir = repo[0] if repo else target.resolve()
    rel = repo[1] if repo else ""
    extra = history_log_opts(rel)
    if resolved.mode is ToolMode.DOCKER:
        inside = f"{_CONTAINER_SRC}/{rel}" if rel else _CONTAINER_SRC
        project = f"{inside}/{PROJECT_CONFIG}" if has_project_config else None
        config_file.write_text(build_config(exclude, project), encoding="utf-8")
        return run_docker(
            executable,
            resolved.image or SPEC.image_ref or "",
            [*report_args(subcommand, f"{_CONTAINER_CFG}/{CONFIG_NAME}"), *extra],
            timeout=timeout,
            mounts=[
                Mount(workdir, _CONTAINER_SRC),
                Mount(tmp.resolve(), _CONTAINER_CFG),
            ],
            workdir=_CONTAINER_SRC,
            env=DOCKER_GIT_SAFE_ENV if repo else None,
        )
    project = str((target / PROJECT_CONFIG).resolve()) if has_project_config else None
    config_file.write_text(build_config(exclude, project), encoding="utf-8")
    return run_command(
        [executable, *report_args(subcommand, str(config_file)), *extra],
        timeout=timeout,
        cwd=workdir,
    )
