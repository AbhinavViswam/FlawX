"""Trend chart (FX-033): geometry and the history page. No network."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from flawx.dashboard.app import create_app
from flawx.dashboard.trend import MAX_POINTS, SERIES, build_trend, nice_max
from flawx.models import Grade, Profile, Scan, Severity
from flawx.storage.db import ScanSummary, Store

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
TARGET = "C:/work/app"


def summary(i: int, high: int, critical: int = 0, grade: Grade = Grade.C) -> ScanSummary:
    return ScanSummary(
        id=f"scan-{i}",
        started_at=T0 + timedelta(hours=i),
        finished_at=T0 + timedelta(hours=i, seconds=5),
        profile=Profile.STANDARD,
        grade=grade,
        summary={Severity.CRITICAL: critical, Severity.HIGH: high},
        targets=[TARGET],
        finding_count=high + critical,
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, 4), (1, 4), (4, 4), (5, 5), (7, 10), (10, 10), (11, 20), (23, 50), (51, 100), (240, 500)],
)
def test_dashboard_trend_nice_max(value: int, expected: int) -> None:
    assert nice_max(value) == expected


def test_dashboard_trend_needs_two_scans() -> None:
    assert build_trend([]) is None
    assert build_trend([summary(0, 3)]) is None


def test_dashboard_trend_oldest_left_and_values_scaled() -> None:
    newest_first = [summary(2, high=10, grade=Grade.F), summary(1, high=5), summary(0, high=0)]
    trend = build_trend(newest_first)
    assert trend is not None
    assert [c.scan_id for c in trend.columns] == ["scan-0", "scan-1", "scan-2"]
    assert trend.columns[0].x == trend.plot_left and trend.columns[-1].x == trend.plot_right
    high = next(s for s in trend.series if s.severity is Severity.HIGH)
    assert [p.value for p in high.points] == [0, 5, 10]
    assert high.points[0].y == trend.plot_bottom  # 0 at the bottom
    assert high.points[2].y == trend.plot_top  # max (10) at the top
    assert high.points[1].y == pytest.approx((trend.plot_top + trend.plot_bottom) / 2)
    assert [t.value for t in trend.ticks] == [0, 5, 10]
    assert [s.severity for s in trend.series] == list(SERIES)
    assert trend.columns[-1].grade is Grade.F and trend.columns[-1].total == 10
    assert high.polyline.count(",") == 3


def test_dashboard_trend_caps_points() -> None:
    history = [summary(i, high=i) for i in reversed(range(MAX_POINTS + 10))]
    trend = build_trend(history)
    assert trend is not None
    assert len(trend.columns) == MAX_POINTS
    assert trend.columns[-1].scan_id == f"scan-{MAX_POINTS + 9}"  # the newest are kept


# ---------------------------------------------------------------- page


def save(db: Path, i: int, grade: Grade, high: int, target: str = TARGET) -> Scan:
    scan = Scan(
        started_at=T0 + timedelta(hours=i),
        finished_at=T0 + timedelta(hours=i, seconds=5),
        profile=Profile.STANDARD,
        targets=[target],
        findings=[],
        coverage=[],
        grade=grade,
        summary={Severity.HIGH: high},
    )
    with Store(db) as store:
        store.save_scan(scan)
    return scan


def client(db: Path) -> TestClient:
    return TestClient(create_app(db_path=db, token="t"), base_url="http://127.0.0.1:7878")


def test_dashboard_trend_shown_for_one_project(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    scans = [
        save(db, i, g, h) for i, (g, h) in enumerate([(Grade.F, 9), (Grade.D, 4), (Grade.B, 0)])
    ]
    save(db, 5, Grade.A, 0, target="C:/work/other")
    text = client(db).get("/", params={"target": TARGET}).text
    assert '<svg class="trend-chart"' in text
    assert text.count('<rect class="badge') == 3  # only this project's scans
    for scan in scans:
        assert f'href="/scans/{scan.id}"' in text
    assert "Show as table" in text
    assert not re.search(r"\sstyle=", text)  # CSP: no inline styles


def test_dashboard_trend_hints_without_chart(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    save(db, 0, Grade.C, 2)
    c = client(db)
    assert "Click a project path below" in c.get("/").text
    one = c.get("/", params={"target": TARGET}).text
    assert "appears after the second scan" in one
    assert "<svg" not in one
