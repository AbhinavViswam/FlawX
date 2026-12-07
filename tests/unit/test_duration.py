"""Human-readable durations (`report/duration.py`)."""

from __future__ import annotations

import pytest

from flawx.report.duration import format_duration


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (0, "0 s"),
        (4.4, "4 s"),
        (59.4, "59 s"),
        (59.6, "1 min 0 s"),
        (60, "1 min 0 s"),
        (61, "1 min 1 s"),
        (125, "2 min 5 s"),
        (3599, "59 min 59 s"),
        (3600, "1 h 0 min 0 s"),
        (3725, "1 h 2 min 5 s"),
        (90061, "25 h 1 min 1 s"),
        (-3, "0 s"),
        (float("nan"), "0 s"),
    ],
)
def test_format_duration_whole_seconds(seconds: float, expected: str) -> None:
    assert format_duration(seconds) == expected


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(0.04, "0.0 s"), (0.4, "0.4 s"), (12.34, "12.3 s"), (59.96, "1 min 0 s"), (61.4, "1 min 1 s")],
)
def test_format_duration_with_decimals_under_a_minute(seconds: float, expected: str) -> None:
    assert format_duration(seconds, decimals=True) == expected
