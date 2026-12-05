"""Markdown PR summary (FX-051)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from flawx.core.scoring import grade, summarize
from flawx.models import (
    CoverageEntry,
    CoverageStatus,
    Finding,
    FindingStatus,
    Location,
    LocationKind,
    Profile,
    Scan,
    Severity,
)
from flawx.report.markdown import MAX_ROWS, escape, render_markdown, write_markdown

from .scan_fakes import make_finding

NOW = datetime(2026, 12, 5, tzinfo=UTC)


def scan_of(findings: list[Finding], coverage: list[CoverageEntry] | None = None) -> Scan:
    return Scan(
        started_at=NOW,
        finished_at=NOW,
        profile=Profile.STANDARD,
        targets=["."],
        findings=findings,
        coverage=coverage or [],
        grade=grade(findings),
        summary=summarize(findings),
    )


def with_status(finding: Finding, status: FindingStatus) -> Finding:
    return finding.model_copy(update={"status": status})


def test_report_markdown_lists_only_new_findings() -> None:
    new = make_finding("FX-JS-001", Severity.HIGH, line=4)
    old = with_status(make_finding("FX-JS-002", Severity.CRITICAL), FindingStatus.EXISTING)
    gone = with_status(make_finding("FX-JS-003", Severity.HIGH), FindingStatus.FIXED)
    text = render_markdown(scan_of([new, old, gone]))
    table = text.split("### New findings")[1].split("### Fixed")[0]
    assert "FX-JS-001" in table and "src/app.js:4" in table and "FX-JS-002" not in table
    assert "**1 new** · 1 existing · 1 fixed · 0 ignored" in text
    assert "### Fixed (1)" in text and "FX-JS-003" in text
    assert "grade F" in text  # the existing critical still counts for the grade


def test_report_markdown_no_new_findings_and_coverage_gaps() -> None:
    old = with_status(make_finding("FX-JS-002", Severity.LOW), FindingStatus.EXISTING)
    coverage = [
        CoverageEntry(unit="trivy", status=CoverageStatus.RAN, note="ok"),
        CoverageEntry(
            unit="zap-baseline", status=CoverageStatus.SKIPPED, note="Docker isn't running"
        ),
    ]
    text = render_markdown(scan_of([old], coverage))
    assert "✅ No new findings." in text
    assert "1 scanner(s) skipped or failed" in text and "zap\\-baseline" not in text
    assert "zap-baseline: skipped" in text and "trivy" not in text


def test_report_markdown_never_includes_evidence() -> None:
    finding = make_finding("FX-SEC-001", Severity.CRITICAL).model_copy(
        update={"evidence": "AKIA****"}
    )
    assert "AKIA" not in render_markdown(scan_of([finding]))


def test_report_markdown_escapes_untrusted_text() -> None:
    hostile = make_finding("FX-WEB-025", Severity.HIGH).model_copy(
        update={
            "title": "x | <img src=x onerror=alert(1)> [click](http://evil) @everyone\nrow",
            "location": Location(kind=LocationKind.URL, url="http://127.0.0.1/a|b<script>"),
        }
    )
    text = render_markdown(scan_of([hostile]))
    row = next(line for line in text.splitlines() if "FX\\-WEB\\-025" in line or "FX-WEB" in line)
    assert row.count(" | ") == 3  # the hostile pipe doesn't add a column
    assert "<img" not in text and "<script>" not in text and "](http" not in text
    assert "@everyone" not in text and "\nrow" not in text
    assert escape("a" * 500).endswith("…") and len(escape("a" * 500)) <= 120


def test_report_markdown_caps_rows_and_writes_file(tmp_path: Path) -> None:
    findings = [make_finding("FX-JS-001", Severity.LOW, line=i + 1) for i in range(MAX_ROWS + 5)]
    path = write_markdown(scan_of(findings), tmp_path / "out" / "summary.md")
    text = path.read_text(encoding="utf-8")
    assert "…and 5 more in the full report." in text
    assert sum(1 for line in text.splitlines() if line.startswith("| 🔵")) == MAX_ROWS
