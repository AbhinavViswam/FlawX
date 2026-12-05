"""SVG grade badge for READMEs. Task: FX-072.

`flawx scan -f badge` writes `flawx-badge.svg`: a flat two-part badge ("FlawX" | "grade B"), made
locally (no badge service, ADR-007). It only contains the grade and, optionally, the number of
active critical/high findings, nothing about the code. Colours keep white text at a contrast
ratio of at least 4.5:1.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from flawx.models import Grade, Scan, Severity

GRADE_COLOURS: dict[Grade, str] = {
    Grade.A: "#1a7f37",
    Grade.B: "#4b7a20",
    Grade.C: "#8a5a00",
    Grade.D: "#b04500",
    Grade.E: "#b3300a",
    Grade.F: "#c0242c",
}
LABEL_COLOUR = "#454c55"
_CHAR_W = 7  # average glyph width of 11px Verdana/DejaVu Sans, close enough for short ASCII
_PAD = 6


def _width(text: str) -> int:
    return len(text) * _CHAR_W + 2 * _PAD


def badge_value(scan: Scan) -> str:
    serious = scan.summary.get(Severity.CRITICAL, 0) + scan.summary.get(Severity.HIGH, 0)
    suffix = f" · {serious} high+" if serious else ""
    return f"grade {scan.grade.value}{suffix}"


def render_badge(grade: Grade, value: str | None = None, label: str = "FlawX") -> str:
    """The badge as SVG text."""
    value = value or f"grade {grade.value}"
    lw, vw = _width(label), _width(value)
    total = lw + vw
    colour = GRADE_COLOURS[grade]
    title = escape(f"{label}: {value}", {'"': "&quot;"})  # also used inside an attribute
    lab, val = escape(label), escape(value)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" '
        f'role="img" aria-label="{title}">'
        f"<title>{title}</title>"
        f'<clipPath id="r"><rect width="{total}" height="20" rx="3"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{lw}" height="20" fill="{LABEL_COLOUR}"/>'
        f'<rect x="{lw}" width="{vw}" height="20" fill="{colour}"/>'
        f"</g>"
        f'<g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,DejaVu Sans,Geneva,sans-serif" font-size="11">'
        f'<text x="{lw / 2:g}" y="14">{lab}</text>'
        f'<text x="{lw + vw / 2:g}" y="14">{val}</text>'
        f"</g></svg>\n"
    )


def write_badge(scan: Scan, path: Path) -> Path:
    """Write the badge SVG (UTF-8), creating parent directories. Returns the path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_badge(scan.grade, badge_value(scan)), encoding="utf-8")
    return path
