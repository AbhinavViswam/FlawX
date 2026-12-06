"""Baseline file + new/existing/fixed diffing, .flawxignore. Task: FX-050 (ADR-014).

**Baseline** (`config.baseline`, default `<project>/.flawx/baseline.json`): the active findings
of an accepted scan, written by `flawx scan --update-baseline`. When it exists:
- findings whose fingerprint is in the baseline -> `existing`, others -> `new`;
- baseline findings missing from this scan -> appended as `fixed`, but only if a unit that
  reported them actually ran this time (a skipped tool doesn't mean the issue was fixed).

**.flawxignore** (project root), one rule per line::

    # comment
    <fingerprint>        reason="test fixture" expires=2027-01-31
    FX-JS-032  test/**   reason="fake keys in tests"
    CVE-2020-8203        reason="not reachable"

The selector is a fingerprint, a FlawX rule id or a tool rule id. An optional path glob limits
it to matching `location.path`. From the `expires` date on, the rule no longer applies. Matching
findings become `ignored`. Bad lines are skipped with a warning.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import re
import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from pydantic import ValidationError

from flawx import __version__
from flawx.models import CoverageEntry, CoverageStatus, Finding, FindingStatus

log = logging.getLogger(__name__)

BASELINE_SCHEMA_VERSION = "1"
IGNORE_FILENAME = ".flawxignore"
ACTIVE = (FindingStatus.NEW, FindingStatus.EXISTING)
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------- baseline


@dataclass
class Baseline:
    findings: list[Finding]
    created_at: str = ""

    @property
    def fingerprints(self) -> set[str]:
        return {f.fingerprint for f in self.findings}


def load_baseline(path: Path) -> Baseline | None:
    """The baseline at `path`, or None if missing or unreadable (logged)."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            raise ValueError("not a FlawX baseline file")
        findings = [Finding.model_validate(item) for item in data["findings"]]
    except (OSError, ValueError, ValidationError) as exc:
        log.warning("ignoring unreadable baseline %s: %s", path, exc)
        return None
    return Baseline(findings=findings, created_at=str(data.get("created_at", "")))


def write_baseline(findings: Iterable[Finding], path: Path) -> int:
    """Write the active findings as the new baseline. Returns how many were written."""
    active = [
        f.model_copy(update={"status": FindingStatus.EXISTING})
        for f in findings
        if f.status in ACTIVE
    ]
    payload = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "created_at": datetime.now(UTC).isoformat(),
        "flawx_version": __version__,
        "findings": [f.model_dump(mode="json") for f in active],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    return len(active)


def units_that_ran(coverage: Iterable[CoverageEntry]) -> set[str]:
    """Unit ids that ran (labels like `gitleaks [path]` are reduced to `gitleaks`)."""
    return {c.unit.split(" [", 1)[0] for c in coverage if c.status is CoverageStatus.RAN}


def apply_baseline(findings: Sequence[Finding], baseline: Baseline, ran: set[str]) -> list[Finding]:
    """Mark existing/new and append fixed findings (only from units that ran)."""
    known = baseline.fingerprints
    current = {f.fingerprint for f in findings}
    result = [
        f
        if f.status not in ACTIVE
        else f.model_copy(
            update={
                "status": FindingStatus.EXISTING if f.fingerprint in known else FindingStatus.NEW
            }
        )
        for f in findings
    ]
    for old in baseline.findings:
        if old.fingerprint not in current and ran.intersection(old.sources):
            result.append(old.model_copy(update={"status": FindingStatus.FIXED}))
    return result


# ---------------------------------------------------------------- .flawxignore


@dataclass(frozen=True)
class IgnoreRule:
    selector: str
    path_glob: str | None = None
    reason: str = ""
    expires: date | None = None
    line: int = 0

    def is_expired(self, today: date) -> bool:
        return self.expires is not None and today >= self.expires

    def matches(self, finding: Finding) -> bool:
        if _FINGERPRINT.match(self.selector):
            hit = finding.fingerprint == self.selector
        else:
            hit = self.selector in (finding.rule_id, finding.tool_rule_id)
        if not hit:
            return False
        if self.path_glob is None:
            return True
        path = finding.location.path or ""
        return fnmatch.fnmatchcase(path, self.path_glob)


@dataclass
class IgnoreFile:
    rules: list[IgnoreRule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def parse_ignore(text: str) -> IgnoreFile:
    """Parse `.flawxignore` text. Never raises; bad lines go to `errors`."""
    result = IgnoreFile()
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            tokens = shlex.split(line, comments=True, posix=True)
        except ValueError as exc:
            result.errors.append(f"line {number}: {exc}")
            continue
        positional = [t for t in tokens if "=" not in t]
        options = dict(t.split("=", 1) for t in tokens if "=" in t)
        unknown = set(options) - {"reason", "expires"}
        if not positional or len(positional) > 2 or unknown:
            problem = f"unknown option(s) {sorted(unknown)}" if unknown else "expected 1-2 tokens"
            result.errors.append(f"line {number}: {problem}")
            continue
        expires = None
        if "expires" in options:
            try:
                expires = date.fromisoformat(options["expires"])
            except ValueError:
                result.errors.append(f"line {number}: expires must be YYYY-MM-DD")
                continue
        result.rules.append(
            IgnoreRule(
                selector=positional[0],
                path_glob=positional[1].replace("\\", "/") if len(positional) == 2 else None,
                reason=options.get("reason", ""),
                expires=expires,
                line=number,
            )
        )
    for error in result.errors:
        log.warning("%s: %s", IGNORE_FILENAME, error)
    return result


def load_ignore(project_root: Path) -> IgnoreFile:
    path = project_root / IGNORE_FILENAME
    if not path.is_file():
        return IgnoreFile()
    try:
        return parse_ignore(path.read_text(encoding="utf-8"))
    except OSError as exc:
        log.warning("cannot read %s: %s", path, exc)
        return IgnoreFile(errors=[str(exc)])


def apply_ignore(
    findings: Sequence[Finding], ignore: IgnoreFile, today: date
) -> tuple[list[Finding], list[IgnoreRule]]:
    """Mark matching findings `ignored`. Returns (findings, expired rules)."""
    live = [r for r in ignore.rules if not r.is_expired(today)]
    expired = [r for r in ignore.rules if r.is_expired(today)]
    result: list[Finding] = []
    for finding in findings:
        rule = next((r for r in live if r.matches(finding)), None)
        if rule is None or finding.status is FindingStatus.FIXED:
            result.append(finding)
            continue
        extra = dict(finding.extra)
        extra["ignored_by"] = {"source": IGNORE_FILENAME, "line": rule.line, "reason": rule.reason}
        result.append(finding.model_copy(update={"status": FindingStatus.IGNORED, "extra": extra}))
    return result, expired


# ---------------------------------------------------------------- writing rules (dashboard, FX-032)

MAX_REASON = 300
_SELECTOR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_GLOB = re.compile(r"""^[^\s"'#=\\]{1,300}$""")  # no spaces, quotes, comments, '=' or '\'


def format_ignore_rule(
    selector: str, *, path_glob: str | None = None, reason: str = "", expires: date | None = None
) -> str:
    """One `.flawxignore` line. Raises ValueError for input that could break the file format."""
    if not _SELECTOR.match(selector):
        raise ValueError("invalid selector")
    if path_glob is not None and not _GLOB.match(path_glob):
        raise ValueError("invalid path pattern")
    clean_reason = " ".join(reason.split())[:MAX_REASON]  # no newlines -> no injected rules
    parts = [selector]
    if path_glob:
        parts.append(path_glob)
    if clean_reason:
        escaped = clean_reason.replace("\\", "\\\\").replace('"', '\\"')
        parts.append(f'reason="{escaped}"')
    if expires is not None:
        parts.append(f"expires={expires.isoformat()}")
    line = "  ".join(parts)
    parsed = parse_ignore(line)  # the line must read back exactly as one rule
    if parsed.errors or len(parsed.rules) != 1 or parsed.rules[0].reason != clean_reason:
        raise ValueError("rule could not be written safely")
    return line


def append_ignore_rule(project_root: Path, line: str, note: str) -> int:
    """Append a rule plus a `# note` comment to `<project>/.flawxignore`. Returns its line."""
    path = project_root / IGNORE_FILENAME
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    prefix = "" if not existing or existing.endswith("\n") else "\n"
    comment = "# " + " ".join(note.split())[:200]
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"{prefix}{comment}\n{line}\n")
    return (existing + prefix).count("\n") + 2


def remove_ignore_line(project_root: Path, line_number: int) -> bool:
    """Delete 1-based `line_number` from `<project>/.flawxignore` without altering other lines."""
    path = project_root / IGNORE_FILENAME
    if line_number < 1 or not path.is_file():
        return False
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    if line_number > len(lines):
        return False
    del lines[line_number - 1]
    path.write_text("".join(lines), encoding="utf-8", newline="")
    return True
