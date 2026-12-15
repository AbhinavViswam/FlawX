"""Opengrep runner using FlawX rule packs in rules/opengrep. Task: FX-012.

Runs `opengrep scan --config <local rules dir> --json --quiet [--exclude ...] .` with the scanned
project as working directory, so result paths come back relative to the project.

Privacy (ADR-004, ADR-007): `--config` is **always** an existing local directory. Opengrep would
contact the Semgrep Registry for `auto`, registry names or URLs, so those are never passed.

Opengrep has no official Docker image (ADR-002 table), so it only runs as a local binary;
otherwise the unit is skipped with a coverage note. Tested with Opengrep 2.1.0.
"""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Sequence
from pathlib import Path

import yaml

from flawx.models import CoverageStatus, Profile
from flawx.parsers.opengrep import language_summary, parse
from flawx.runners.base import TOOLS, ToolMode, ToolResolver, UnitResult, run_command

logger = logging.getLogger(__name__)

UNIT_ID = "opengrep"
TESTED_VERSION = "2.1.0"
DEFAULT_TIMEOUT_S = 600.0
RULES_ENV_VAR = "FLAWX_OPENGREP_RULES"
PROFILE_RULE_LEVELS: dict[Profile, frozenset[str]] = {
    Profile.QUICK: frozenset({"Q"}),
    Profile.STANDARD: frozenset({"Q", "S"}),
    Profile.DEEP: frozenset({"Q", "S", "D"}),
}
_OK_EXIT_CODES = {0, 1}  # 1 = findings reported as errors (only with --error)
_EXIT_MEANING = {
    2: "fatal error",
    3: "a target file could not be parsed",
    4: "a rule pattern could not be parsed",
    5: "a rule file is not valid YAML",
    7: "no valid configuration could be loaded",
    8: "a rule names an unsupported language",
}


PACKAGED_RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "opengrep"
SOURCE_RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "opengrep"


def default_rules_dir() -> Path:
    """Where FlawX's rules are (FX-024), first match wins:

    1. `$FLAWX_OPENGREP_RULES`;
    2. `flawx/rules/opengrep` inside the installed package (wheel `force-include`);
    3. `rules/opengrep` in the source tree (editable installs and development).
    """
    override = os.environ.get(RULES_ENV_VAR)
    if override:
        return Path(override)
    if PACKAGED_RULES_DIR.is_dir():
        return PACKAGED_RULES_DIR
    return SOURCE_RULES_DIR


def find_rule_files(rules_dir: Path) -> list[Path]:
    """Rule YAML files under `rules_dir`, ignoring the rule tests folder."""
    if not rules_dir.is_dir():
        return []
    files = [*rules_dir.rglob("*.yml"), *rules_dir.rglob("*.yaml")]
    return sorted(p for p in files if "tests" not in p.relative_to(rules_dir).parts)


def build_argv(
    executable: str, rules: Path | Sequence[Path], exclude: Sequence[str] = ()
) -> list[str]:
    """`rules` is the rules folder, or a list of rule files (one `--config` each)."""
    configs = [rules] if isinstance(rules, Path) else list(rules)
    argv = [executable, "scan"]
    for config in configs:
        argv += ["--config", str(config.resolve())]
    argv += ["--json", "--quiet"]
    for pattern in exclude:
        argv += ["--exclude", pattern]
    argv.append(".")
    return argv


def rule_profile(path: Path) -> str:
    """The `flawx-profile` (Q/S/D) of a rule file; missing or unreadable -> 'S' (not quick)."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules = data.get("rules") if isinstance(data, dict) else None
        levels = [
            str((rule.get("metadata") or {}).get("flawx-profile", "S")).upper()
            for rule in rules or []
            if isinstance(rule, dict)
        ]
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("cannot read rule profile of %s: %s", path, exc)
        return "S"
    order = "QSD"
    known = [lvl for lvl in levels if lvl in order]
    return min(known, key=order.index) if known else "S"


def select_rule_files(rules_dir: Path, profile: Profile) -> list[Path]:
    """Rule files for a scan profile (ADR-015): quick = Q, standard = Q+S, deep = all."""
    allowed = PROFILE_RULE_LEVELS[profile]
    return [p for p in find_rule_files(rules_dir) if rule_profile(p) in allowed]


def run(
    target: Path,
    *,
    exclude: Sequence[str] = (),
    rules_dir: Path | None = None,
    profile: Profile | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """Scan `target` with Opengrep and FlawX rules. Never raises."""
    started = time.monotonic()
    resolved = (resolver or ToolResolver()).resolve(TOOLS[UNIT_ID])
    if resolved.mode is not ToolMode.BINARY or resolved.executable is None:
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=f"opengrep {resolved.note}")

    rules = rules_dir if rules_dir is not None else default_rules_dir()
    if not find_rule_files(rules):
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note=f"no Opengrep rules found in {rules} (rule pack: FX-013)",
        )
    if not target.is_dir():
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"opengrep target is not a directory: {target}"],
        )

    selected: Path | list[Path] = rules
    profile_note = ""
    if profile is not None:
        all_files = find_rule_files(rules)
        chosen = select_rule_files(rules, profile)
        if not chosen:
            return UnitResult(
                status=CoverageStatus.SKIPPED,
                coverage_note=f"no Opengrep rules for the {profile.value} profile",
            )
        if len(chosen) < len(all_files):
            selected = chosen
            profile_note = f"; {len(chosen)} of {len(all_files)} rules ({profile.value} profile)"
    proc = run_command(
        build_argv(resolved.executable, selected, exclude), timeout=timeout, cwd=target
    )
    duration = time.monotonic() - started
    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"opengrep could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"opengrep timed out after {timeout:.0f}s"],
            duration_s=duration,
        )

    parsed = parse(proc.stdout, root=target)
    errors = list(parsed.errors)
    status = CoverageStatus.RAN
    if proc.returncode not in _OK_EXIT_CODES:
        meaning = _EXIT_MEANING.get(proc.returncode or -1, "unexpected exit code")
        errors.append(f"opengrep exited with code {proc.returncode} ({meaning})")
        if not parsed.findings:
            status = CoverageStatus.FAILED
        stderr = proc.stderr.strip()
        if stderr:
            errors.append(f"opengrep stderr: {stderr.splitlines()[-1]}")

    version = parsed.version or "unknown version"
    languages = language_summary(parsed.languages)
    scanned = f"{parsed.files_scanned} files scanned" + (f" ({languages})" if languages else "")
    note = f"opengrep {version}: {scanned}, {len(parsed.findings)} findings" + profile_note
    if parsed.version and parsed.version != TESTED_VERSION:
        note += f" (tested with {TESTED_VERSION})"
    return UnitResult(
        findings=parsed.findings,
        status=status,
        coverage_note=note,
        errors=errors,
        duration_s=duration,
    )
