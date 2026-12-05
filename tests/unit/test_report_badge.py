"""SVG grade badge (FX-072)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

import pytest

from flawx.core.scoring import grade, summarize
from flawx.models import Grade, Profile, Scan, Severity
from flawx.report.badge import GRADE_COLOURS, badge_value, render_badge, write_badge

from .scan_fakes import make_finding

NOW = datetime(2026, 12, 5, tzinfo=UTC)


def contrast_with_white(hex_colour: str) -> float:
    def channel(c: int) -> float:
        v = c / 255
        return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

    r, g, b = (int(hex_colour[i : i + 2], 16) for i in (1, 3, 5))
    lum = 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
    return 1.05 / (lum + 0.05)


@pytest.mark.parametrize("g", list(Grade))
def test_report_badge_is_valid_svg_with_readable_colours(g: Grade) -> None:
    root = ET.fromstring(render_badge(g))  # noqa: S314 - our own SVG
    assert root.tag == "{http://www.w3.org/2000/svg}svg"
    texts = [t.text for t in root.iter("{http://www.w3.org/2000/svg}text")]
    assert texts == ["FlawX", f"grade {g.value}"]
    assert GRADE_COLOURS[g] in render_badge(g)
    assert contrast_with_white(GRADE_COLOURS[g]) >= 4.5


def test_report_badge_value_counts_serious_findings(tmp_path: Path) -> None:
    findings = [
        make_finding("FX-JS-001", Severity.CRITICAL, line=1),
        make_finding("FX-JS-002", Severity.HIGH, line=2),
        make_finding("FX-JS-003", Severity.LOW, line=3),
    ]
    scan = Scan(
        started_at=NOW,
        finished_at=NOW,
        profile=Profile.STANDARD,
        targets=["."],
        findings=findings,
        coverage=[],
        grade=grade(findings),
        summary=summarize(findings),
    )
    assert badge_value(scan) == "grade F · 2 high+"
    text = write_badge(scan, tmp_path / "b" / "flawx-badge.svg").read_text(encoding="utf-8")
    assert "grade F · 2 high+" in text and "src/app.js" not in text


def test_report_badge_escapes_text() -> None:
    svg = render_badge(Grade.A, value="<x>&", label='a"b')
    ET.fromstring(svg)  # noqa: S314 - our own SVG; still well-formed
    assert "<x>" not in svg
