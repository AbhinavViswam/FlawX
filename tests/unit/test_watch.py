"""Watch mode (FX-075): snapshots, debounce, diffs. Scripted snapshots; no real waiting."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from typer.testing import CliRunner

from flawx.cli import app
from flawx.core.scoring import grade, summarize
from flawx.core.watch import Delta, changed_files, diff, snapshot, watch
from flawx.models import Finding, FindingStatus, Profile, Scan, Severity

from .scan_fakes import make_finding

NOW = datetime(2026, 12, 5, tzinfo=UTC)
A = make_finding("FX-JS-001", Severity.HIGH, line=1)
B = make_finding("FX-JS-002", Severity.LOW, line=2)


def scan_of(*findings: Finding) -> Scan:
    items = list(findings)
    return Scan(
        started_at=NOW,
        finished_at=NOW,
        profile=Profile.QUICK,
        targets=["."],
        findings=items,
        coverage=[],
        grade=grade(items),
        summary=summarize(items),
    )


def test_watch_snapshot_skips_excluded(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_text("x", encoding="utf-8")
    (tmp_path / "node_modules" / "p").mkdir(parents=True)
    (tmp_path / "node_modules" / "p" / "i.js").write_text("x", encoding="utf-8")
    assert set(snapshot(tmp_path, ["node_modules"])) == {"src/a.js"}


def test_watch_changed_files() -> None:
    assert changed_files({"a": 1, "b": 1}, {"a": 2, "c": 1}) == ["a", "b", "c"]
    assert changed_files({"a": 1}, {"a": 1}) == []


def test_watch_diff() -> None:
    first = diff(None, scan_of(A))
    assert [f.rule_id for f in first.appeared] == ["FX-JS-001"] and first.resolved == []
    later = diff(scan_of(A), scan_of(B, A.model_copy(update={"status": FindingStatus.IGNORED})))
    assert [f.rule_id for f in later.appeared] == ["FX-JS-002"]
    assert [f.rule_id for f in later.resolved] == ["FX-JS-001"]  # ignored counts as gone


def test_watch_loop_debounces_and_reports_deltas() -> None:
    snapshots = iter(
        [
            {"a.js": 1.0},  # initial
            {"a.js": 1.0},  # quiet
            {"a.js": 2.0},  # change detected
            {"a.js": 2.0, "b.js": 1.0},  # still changing (debounce)
            {"a.js": 2.0, "b.js": 1.0},  # settled -> scan
        ]
    )
    results = iter([scan_of(A), scan_of(B)])
    reports: list[tuple[list[str], Delta]] = []
    sleeps: list[float] = []

    def take(root: Path, exclude: Sequence[str]) -> dict[str, float]:
        return next(snapshots)

    count = watch(
        Path("."),
        [],
        lambda: next(results),
        lambda changes, scan, delta: reports.append((changes, delta)),
        interval=1.5,
        sleep=sleeps.append,
        take_snapshot=take,
        max_scans=2,
    )
    assert count == 2
    assert reports[0][0] == [] and [f.rule_id for f in reports[0][1].appeared] == ["FX-JS-001"]
    changes, delta = reports[1]
    assert changes == ["a.js", "b.js"]
    assert [f.rule_id for f in delta.appeared] == ["FX-JS-002"]
    assert [f.rule_id for f in delta.resolved] == ["FX-JS-001"]
    assert sleeps == [1.5, 1.5, 1.5, 1.5]


def test_watch_cli_rejects_missing_folder(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["watch", str(tmp_path / "missing")])
    assert result.exit_code == 2
