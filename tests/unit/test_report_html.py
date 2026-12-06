"""HTML report (FX-018): self-contained, escaped, coverage + not-covered sections."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from flawx.core.fingerprint import compute_fingerprint
from flawx.models import (
    Category,
    Confidence,
    CoverageEntry,
    CoverageStatus,
    Finding,
    FindingStatus,
    Grade,
    Location,
    LocationKind,
    Profile,
    Scan,
    Severity,
)
from flawx.report.html import CSP, format_location, render_html, write_html

T0 = datetime(2026, 12, 4, 10, 0, tzinfo=UTC)
XSS = '<script>alert("x")</script><img src=x onerror=alert(1)>'


def finding(rule_id: str, severity: Severity, location: Location, **fields: object) -> Finding:
    data: dict[str, object] = {
        "fingerprint": compute_fingerprint(rule_id, location, rule_id),
        "rule_id": rule_id,
        "title": f"Title {rule_id}",
        "description": "Why it matters.",
        "severity": severity,
        "confidence": Confidence.HIGH,
        "category": Category.INJECTION,
        "cwe": [89],
        "owasp": ["A03:2021"],
        "location": location,
        "remediation": "Use parameterized queries.",
        "references": ["https://owasp.org/Top10/"],
        "sources": ["opengrep"],
    }
    data.update(fields)
    return Finding.model_validate(data)


FILE = Location(kind=LocationKind.FILE, path="src/db.js", line_start=4, line_end=6)


def make_scan(findings: list[Finding] | None = None) -> Scan:
    items = (
        [
            finding("FX-JS-LOW", Severity.LOW, FILE),
            finding("FX-JS-CRIT", Severity.CRITICAL, FILE, evidence="db.query('...' + id)"),
        ]
        if findings is None
        else findings
    )
    return Scan(
        started_at=T0,
        finished_at=T0 + timedelta(seconds=12.5),
        profile=Profile.QUICK,
        targets=["/work/app"],
        findings=items,
        coverage=[
            CoverageEntry(
                unit="opengrep", status=CoverageStatus.RAN, note="14 findings", duration_s=1.5
            ),
            CoverageEntry(
                unit="trivy",
                status=CoverageStatus.SKIPPED,
                note="trivy not found on PATH and Docker is unavailable",
            ),
            CoverageEntry(unit="gitleaks", status=CoverageStatus.FAILED, note="exited with 2"),
        ],
        grade=Grade.F,
        summary={Severity.CRITICAL: 1, Severity.LOW: 1},
    )


def test_report_html_has_all_sections_and_grade() -> None:
    html = render_html(make_scan())
    assert html.startswith("<!DOCTYPE html>")
    for anchor in ('id="summary"', 'id="findings"', 'id="coverage"', 'id="not-covered"'):
        assert anchor in html
    assert 'class="grade grade-F"' in html
    assert '<svg class="logo"' in html
    assert "Findings (2)" in html
    assert "12.5 s" in html
    assert "2026-12-04 10:00:00 UTC" in html


def test_report_html_findings_worst_first() -> None:
    html = render_html(make_scan())
    assert html.index("Title FX-JS-CRIT") < html.index("Title FX-JS-LOW")


def test_report_html_summary_shows_every_severity() -> None:
    html = render_html(make_scan())
    for sev in Severity:
        assert f'<span class="sev sev-{sev.value}">{sev.value}</span><b>' in html


def test_report_html_not_covered_lists_skipped_and_failed_units() -> None:
    html = render_html(make_scan())
    section = html[html.index('id="not-covered"') :]
    assert "<strong>trivy</strong> (skipped)" in section
    assert "<strong>gitleaks</strong> (failed)" in section
    assert "<strong>opengrep</strong>" not in section
    assert "Business-logic flaws" in section


def test_report_html_all_ran_says_so() -> None:
    scan = make_scan().model_copy(
        update={"coverage": [CoverageEntry(unit="opengrep", status=CoverageStatus.RAN)]}
    )
    assert "Every planned check ran." in render_html(scan)


def test_report_html_escapes_untrusted_content() -> None:
    evil = finding(
        "FX-JS-021",
        Severity.HIGH,
        Location(kind=LocationKind.FILE, path=f"src/{XSS}.js", line_start=1),
        title=f"title {XSS}",
        description=XSS,
        evidence=XSS,
        remediation=XSS,
        references=["javascript:alert(1)", "https://example.test/ok"],
        sources=[XSS],
    )
    scan = make_scan([evil]).model_copy(
        update={
            "targets": [XSS],
            "coverage": [CoverageEntry(unit=XSS, status=CoverageStatus.FAILED, note=XSS)],
        }
    )
    html = render_html(scan)
    assert "<script" not in html
    assert "<img" not in html
    assert "&lt;script&gt;" in html
    assert 'href="javascript:' not in html
    assert "javascript:alert(1)" in html  # shown as text
    assert 'href="https://example.test/ok" rel="noopener noreferrer"' in html


def test_report_html_is_self_contained() -> None:
    html = render_html(make_scan())
    assert f'content="{CSP}"' in html.replace("&#39;", "'")
    assert "default-src 'none'" in CSP
    assert "<script" not in html and "<link" not in html and "@import" not in html
    assert not re.search(r"\bsrc\s*=", html)
    assert "url(" not in html
    hrefs = re.findall(r'href="([^"]+)"', html)
    assert hrefs == ["https://owasp.org/Top10/"] * 2  # only finding references


def test_report_html_empty_scan() -> None:
    scan = make_scan([]).model_copy(update={"coverage": [], "grade": Grade.A, "summary": {}})
    html = render_html(scan)
    assert "Findings (0)" in html
    assert "No findings." in html
    assert "No units were run." in html


def test_report_html_shows_non_new_status() -> None:
    f = finding("FX-JS-001", Severity.HIGH, FILE, status=FindingStatus.EXISTING)
    assert "FX-JS-001 · existing" in render_html(make_scan([f]))


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        (FILE, "src/db.js:4-6"),
        (
            Location(
                kind=LocationKind.FILE,
                path="a.js",
                line_start=3,
                line_end=3,
                commit="0123456789abcdef",
            ),
            "a.js:3 (commit 0123456789ab)",
        ),
        (Location(kind=LocationKind.FILE, path="a.js"), "a.js"),
        (
            Location(
                kind=LocationKind.URL, url="http://localhost:3000/u", method="post", parameter="id"
            ),
            "POST http://localhost:3000/u (parameter: id)",
        ),
        (Location(kind=LocationKind.URL, url="http://localhost:3000/"), "http://localhost:3000/"),
        (
            Location(
                kind=LocationKind.PACKAGE,
                package="lodash",
                version="4.17.15",
                fixed_version="4.17.21",
                ecosystem="npm",
                path="package-lock.json",
            ),
            "npm: lodash@4.17.15 (fixed in 4.17.21) in package-lock.json",
        ),
        (Location(kind=LocationKind.IMAGE, image="node:14"), "node:14"),
        (Location(kind=LocationKind.DOMAIN, domain="example.test"), "example.test"),
    ],
)
def test_report_html_format_location(location: Location, expected: str) -> None:
    assert format_location(location) == expected


def test_report_html_write_creates_parent_dirs(tmp_path: Path) -> None:
    out = write_html(make_scan(), tmp_path / ".flawx" / "report.html")
    text = out.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert "\r\n" not in text


def test_report_html_shows_reachability() -> None:
    unused = finding("FX-DEP-001", Severity.HIGH, FILE, extra={"reachability": "not-imported"})
    used = finding("FX-DEP-002", Severity.HIGH, FILE, extra={"reachability": "imported"})
    html = render_html(make_scan([unused, used]))
    assert "never imported by this project" in html
    assert "is imported by this project" in html
    assert "Reachability" not in render_html(make_scan())


def test_report_html_shows_code_runtime_correlation() -> None:
    linked = finding(
        "FX-WEB-026",
        Severity.HIGH,
        FILE,
        extra={"handler": "src/a.js:4", "route": "GET /a/:id", "confirmed_by": ["FX-JS-001"]},
    )
    code = finding("FX-JS-001", Severity.HIGH, FILE, extra={"confirmed_at": ["http://x/a/1"]})
    html = render_html(make_scan([linked, code]))
    assert "GET /a/:id at src/a.js:4" in html and "confirmed by code finding FX-JS-001" in html
    assert "Confirmed at runtime" in html and "http://x/a/1" in html
