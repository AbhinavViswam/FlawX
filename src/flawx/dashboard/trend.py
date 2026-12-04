"""Trend chart data for one project's scan history. Task: FX-033.

Pure geometry. The template draws it as inline SVG, so there's no JavaScript chart library and
no inline `style` attributes (the dashboard CSP blocks them); colours come from CSS classes.

The x axis is scan order (oldest left, newest right), not time, so scans on the same day stay
readable. The y axis is the number of active findings per severity, with a "nice" rounded maximum.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from flawx.models import Grade, Severity
from flawx.storage.db import ScanSummary

MAX_POINTS = 30
SERIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)

WIDTH = 760
HEIGHT = 260
PAD_LEFT = 44
PAD_RIGHT = 16
PAD_TOP = 40  # room for the grade badges
PAD_BOTTOM = 34


@dataclass(frozen=True)
class Point:
    x: float
    y: float
    value: int


@dataclass(frozen=True)
class Series:
    severity: Severity
    points: list[Point]

    @property
    def polyline(self) -> str:
        return " ".join(f"{p.x:.1f},{p.y:.1f}" for p in self.points)


@dataclass(frozen=True)
class Column:
    """One scan: its x position, grade badge and label."""

    x: float
    scan_id: str
    grade: Grade
    label: str
    total: int


@dataclass(frozen=True)
class Tick:
    y: float
    value: int


@dataclass(frozen=True)
class Trend:
    width: int
    height: int
    series: list[Series]
    columns: list[Column]
    ticks: list[Tick]
    plot_left: float
    plot_right: float
    plot_top: float
    plot_bottom: float


def nice_max(value: int) -> int:
    """Round up to 1, 2 or 5 x 10^n so the axis labels are friendly."""
    if value <= 4:
        return 4
    magnitude = 1
    while magnitude * 10 <= value:
        magnitude *= 10
    for step in (1, 2, 5, 10):
        if step * magnitude >= value:
            return step * magnitude
    return 10 * magnitude  # pragma: no cover - loop always returns


def build_trend(history: Sequence[ScanSummary]) -> Trend | None:
    """Chart for scans given newest first (as `Store.list_scans` returns). None if fewer than 2."""
    scans = list(reversed(list(history)[:MAX_POINTS]))
    if len(scans) < 2:
        return None
    top_value = nice_max(max(s.summary.get(sev, 0) for s in scans for sev in SERIES))
    left, right = PAD_LEFT, WIDTH - PAD_RIGHT
    top, bottom = PAD_TOP, HEIGHT - PAD_BOTTOM
    step = (right - left) / (len(scans) - 1)

    def x_at(index: int) -> float:
        return left + index * step

    def y_at(value: int) -> float:
        return bottom - (bottom - top) * value / top_value

    series = [
        Series(
            severity=sev,
            points=[
                Point(x_at(i), y_at(s.summary.get(sev, 0)), s.summary.get(sev, 0))
                for i, s in enumerate(scans)
            ],
        )
        for sev in SERIES
    ]
    columns = [
        Column(
            x=x_at(i),
            scan_id=s.id,
            grade=s.grade,
            label=s.started_at.strftime("%m-%d %H:%M"),
            total=sum(s.summary.values()),
        )
        for i, s in enumerate(scans)
    ]
    tick_values = sorted({0, top_value // 2, top_value})
    ticks = [Tick(y=y_at(v), value=v) for v in tick_values]
    return Trend(
        width=WIDTH,
        height=HEIGHT,
        series=series,
        columns=columns,
        ticks=ticks,
        plot_left=left,
        plot_right=right,
        plot_top=top,
        plot_bottom=bottom,
    )
