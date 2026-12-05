"""Markdown summary for PR comments. Task: FX-051.

Shows only what a reviewer needs: the grade, the counts per status, and a table of **new**
findings (with a baseline that means "introduced by this change"; without one every active
finding is new, ADR-014). Fixed findings are listed briefly, coverage gaps are folded away.

Safety: evidence is never included (it may hold masked secrets or page content), and every cell
is escaped, because titles and URLs can come from the scanned site and a PR comment renders
Markdown/HTML (no injected links, images, mentions or broken tables).
"""

from __future__ import annotations

import re
from pathlib import Path

from flawx.models import CoverageStatus, Finding, FindingStatus, Scan, Severity

MAX_ROWS = 50
MAX_CELL = 120
_SEVERITY_ICON = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}
_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_ZWSP = "​"


def escape(text: str, limit: int = MAX_CELL) -> str:
    """One table-safe line: no newlines, no HTML, Markdown metacharacters backslash-escaped,
    and `@` followed by a zero-width space so no @mention notifies anyone."""
    flat = " ".join(text.split())
    if len(flat) > limit:
        flat = flat[: limit - 1] + "…"
    flat = flat.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _SPECIAL.sub(r"\\\1", flat).replace("@", "@" + _ZWSP)


def location_text(finding: Finding) -> str:
    loc = finding.location
    if loc.url:
        text = f"{loc.method + ' ' if loc.method else ''}{loc.url}"
    elif loc.package:
        text = f"{loc.package}@{loc.version or '?'}"
        if loc.path:
            text += f" ({loc.path})"
    elif loc.path:
        text = loc.path + (f":{loc.line_start}" if loc.line_start else "")
    else:
        text = loc.kind.value
    return escape(text)


def _counts(scan: Scan) -> dict[FindingStatus, int]:
    counts = dict.fromkeys(FindingStatus, 0)
    for finding in scan.findings:
        counts[finding.status] += 1
    return counts


def _table(findings: list[Finding]) -> list[str]:
    lines = ["| Severity | Rule | Title | Location |", "|---|---|---|---|"]
    for f in findings[:MAX_ROWS]:
        sev = f"{_SEVERITY_ICON[f.severity]} {f.severity.value}"
        lines.append(f"| {sev} | {escape(f.rule_id)} | {escape(f.title)} | {location_text(f)} |")
    if len(findings) > MAX_ROWS:
        lines.append(f"\n…and {len(findings) - MAX_ROWS} more in the full report.")
    return lines


def render_markdown(scan: Scan) -> str:
    """The PR summary as Markdown text."""
    counts = _counts(scan)
    new = [f for f in scan.findings if f.status is FindingStatus.NEW]
    fixed = [f for f in scan.findings if f.status is FindingStatus.FIXED]
    by_severity = (
        ", ".join(f"{n} {sev.value}" for sev, n in scan.summary.items() if n)
        or "no active findings"
    )
    lines = [
        f"## FlawX security scan: grade {scan.grade.value}",
        "",
        f"**{counts[FindingStatus.NEW]} new** · {counts[FindingStatus.EXISTING]} existing · "
        f"{counts[FindingStatus.FIXED]} fixed · {counts[FindingStatus.IGNORED]} ignored "
        f"({by_severity}; profile {scan.profile.value})",
        "",
    ]
    if new:
        lines += ["### New findings", "", *_table(new), ""]
    else:
        lines += ["✅ No new findings.", ""]
    if fixed:
        lines += [f"### Fixed ({len(fixed)})", ""]
        lines += [
            f"- {escape(f.rule_id)}: {escape(f.title)} ({location_text(f)})" for f in fixed[:20]
        ]
        if len(fixed) > 20:
            lines.append(f"- …and {len(fixed) - 20} more")
        lines.append("")
    gaps = [c for c in scan.coverage if c.status is not CoverageStatus.RAN]
    if gaps:
        lines += [
            f"<details><summary>Coverage gaps: {len(gaps)} scanner(s) skipped or failed</summary>",
            "",
        ]
        lines += [
            f"- {escape(c.unit)}: {c.status.value}, {escape(c.note or 'no note')}" for c in gaps
        ]
        lines += ["", "</details>", ""]
    lines.append(f"<sub>FlawX {escape(scan.flawx_version)} · scan {escape(scan.id)}</sub>")
    return "\n".join(lines) + "\n"


def write_markdown(scan: Scan, path: Path) -> Path:
    """Write the Markdown summary (UTF-8), creating parent directories. Returns the path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(scan), encoding="utf-8")
    return path
