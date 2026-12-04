"""Risk score, severity summary and the A-F grade. Task: FX-015.

Risk score (used to sort findings, worst first)::

    risk = SEVERITY_WEIGHT[severity] x CONFIDENCE_WEIGHT[confidence]     (0.0 .. 10.0)

Grade. Only **active** findings count (status `new` or `existing`; `fixed` and `ignored` don't).
A finding with `low` confidence counts one severity step lower (a low-confidence critical
counts as high, a low-confidence high as medium). With those effective severities:

| Grade | Rule (first match wins)                         |
|-------|-------------------------------------------------|
| F     | any critical, or 5+ high                        |
| D     | 3-4 high                                        |
| C     | 1-2 high                                        |
| B     | no high/critical, but at least one medium       |
| A     | only low/info findings, or none                 |

`E` exists in the `Grade` enum (contract) but is not used by this formula.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from flawx.models import Confidence, Finding, FindingStatus, Grade, Severity

SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}
CONFIDENCE_WEIGHT: dict[Confidence, float] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}
ACTIVE_STATUSES = frozenset({FindingStatus.NEW, FindingStatus.EXISTING})

F_HIGH_COUNT = 5
D_HIGH_COUNT = 3

_BY_RANK = sorted(Severity, key=lambda s: s.rank)


def risk_score(finding: Finding) -> float:
    """Severity weight x confidence weight, rounded to one decimal."""
    score = SEVERITY_WEIGHT[finding.severity] * CONFIDENCE_WEIGHT[finding.confidence]
    return round(score, 1)


def is_active(finding: Finding) -> bool:
    return finding.status in ACTIVE_STATUSES


def effective_severity(finding: Finding) -> Severity:
    """Severity used for grading: one step lower when confidence is low."""
    if finding.confidence is Confidence.LOW and finding.severity is not Severity.INFO:
        return _BY_RANK[finding.severity.rank - 1]
    return finding.severity


def summarize(findings: Iterable[Finding]) -> dict[Severity, int]:
    """Active findings per (reported) severity. Every severity is present, worst first."""
    counts = Counter(f.severity for f in findings if is_active(f))
    return {severity: counts.get(severity, 0) for severity in reversed(_BY_RANK)}


def grade(findings: Iterable[Finding]) -> Grade:
    """A-F grade of the active findings (formula in the module docstring)."""
    counts = Counter(effective_severity(f) for f in findings if is_active(f))
    high = counts[Severity.HIGH]
    if counts[Severity.CRITICAL] or high >= F_HIGH_COUNT:
        return Grade.F
    if high >= D_HIGH_COUNT:
        return Grade.D
    if high:
        return Grade.C
    if counts[Severity.MEDIUM]:
        return Grade.B
    return Grade.A


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Worst first: risk, then severity, then rule and location so the order is stable."""

    def key(f: Finding) -> tuple[float, int, str, str, int, str]:
        loc = f.location
        where = loc.path or loc.url or loc.package or loc.image or loc.domain or ""
        return (
            -risk_score(f),
            -f.severity.rank,
            f.rule_id,
            where,
            loc.line_start or 0,
            f.fingerprint,
        )

    return sorted(findings, key=key)
