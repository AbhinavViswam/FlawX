"""Human-readable durations: `45 s`, `1 min 5 s`, `1 h 2 min 5 s`.

Shared by the CLI summary, the HTML report and the dashboard (Jinja filter `duration`).
"""

from __future__ import annotations

import math


def format_duration(seconds: float, *, decimals: bool = False) -> str:
    """Format `seconds` for people.

    Under a minute it shows seconds (one decimal when `decimals`, useful for fast units such as
    `0.4 s`). From one minute on it shows whole minutes and seconds, and from one hour on hours,
    minutes and seconds.
    """
    value = seconds if math.isfinite(seconds) and seconds > 0 else 0.0
    if decimals and round(value, 1) < 60:
        return f"{value:.1f} s"
    total = round(value)
    if total < 60:
        return f"{total} s"
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes} min {secs} s"
    return f"{minutes} min {secs} s"
