"""Fake units and findings shared by the pipeline and CLI scan tests (no real tools)."""

from __future__ import annotations

from collections.abc import Callable

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.models import (
    Category,
    Confidence,
    CoverageStatus,
    Finding,
    Location,
    LocationKind,
    Severity,
)
from flawx.runners.base import UnitResult


def make_finding(
    rule_id: str, severity: Severity, path: str = "src/app.js", line: int = 1, cwe: int = 89
) -> Finding:
    location = Location(kind=LocationKind.FILE, path=path, line_start=line)
    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, f"{rule_id}:{path}:{line}"),
        rule_id=rule_id,
        title=f"Title {rule_id}",
        description="Why it matters.",
        severity=severity,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe=[cwe],
        owasp=["A03:2021"],
        location=location,
        evidence=f"evidence {rule_id}",
        remediation="Fix it.",
        references=["https://owasp.org/"],
        sources=["fake"],
    )


def unit(
    uid: str,
    findings: list[Finding] | None = None,
    status: CoverageStatus = CoverageStatus.RAN,
) -> Unit:
    def run(ctx: UnitContext) -> UnitResult:
        return UnitResult(findings=list(findings or []), status=status, coverage_note=f"{uid} note")

    return Unit(id=uid, run=run, target_kind=TargetKind.PATH)


def units_factory(*units: Unit) -> Callable[[], list[Unit]]:
    return lambda: list(units)
