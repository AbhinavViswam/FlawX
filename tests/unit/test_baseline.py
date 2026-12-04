"""Baseline + .flawxignore (FX-050, ADR-014)."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from flawx.cli import app
from flawx.config import Config
from flawx.core.baseline import (
    Baseline,
    apply_baseline,
    apply_ignore,
    load_baseline,
    parse_ignore,
    units_that_ran,
    write_baseline,
)
from flawx.core.pipeline import failing_findings, run_scan
from flawx.models import (
    CoverageEntry,
    CoverageStatus,
    FindingStatus,
    Location,
    LocationKind,
    Severity,
)

from .scan_fakes import make_finding, unit, units_factory

A = make_finding("FX-JS-001", Severity.HIGH, path="src/db.js")
B = make_finding("FX-JS-003", Severity.CRITICAL, path="src/tools.js", cwe=78)
C = make_finding("FX-JS-099", Severity.LOW, path="test/fixtures/x.js", cwe=200)
TODAY = date(2026, 12, 4)


def statuses(findings: list) -> dict[str, FindingStatus]:  # type: ignore[type-arg]
    return {f.rule_id: f.status for f in findings}


# ---------------------------------------------------------------- baseline


def test_baseline_round_trip_writes_only_active(tmp_path: Path) -> None:
    path = tmp_path / ".flawx" / "baseline.json"
    ignored = C.model_copy(update={"status": FindingStatus.IGNORED})
    assert write_baseline([A, B, ignored], path) == 2
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "1"
    loaded = load_baseline(path)
    assert loaded is not None
    assert loaded.fingerprints == {A.fingerprint, B.fingerprint}


def test_baseline_missing_or_broken_is_none(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert load_baseline(tmp_path / "nope.json") is None
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert load_baseline(bad) is None
    bad.write_text('{"findings": [{"oops": 1}]}', encoding="utf-8")
    assert load_baseline(bad) is None
    assert "unreadable baseline" in caplog.text


def test_baseline_marks_new_existing_and_fixed() -> None:
    baseline = Baseline(findings=[A, B])
    result = apply_baseline([A, C], baseline, ran={"fake"})
    assert statuses(result) == {
        "FX-JS-001": FindingStatus.EXISTING,
        "FX-JS-099": FindingStatus.NEW,
        "FX-JS-003": FindingStatus.FIXED,
    }


def test_baseline_not_fixed_when_its_tool_did_not_run() -> None:
    result = apply_baseline([A], Baseline(findings=[A, B]), ran={"other-tool"})
    assert statuses(result) == {"FX-JS-001": FindingStatus.EXISTING}


def test_baseline_units_that_ran_strips_target_labels() -> None:
    coverage = [
        CoverageEntry(unit="gitleaks [C:/a]", status=CoverageStatus.RAN),
        CoverageEntry(unit="trivy", status=CoverageStatus.SKIPPED),
        CoverageEntry(unit="opengrep", status=CoverageStatus.RAN),
    ]
    assert units_that_ran(coverage) == {"gitleaks", "opengrep"}


# ---------------------------------------------------------------- .flawxignore

IGNORE = f"""
# accepted risks
{A.fingerprint}   reason="known, fixed next sprint" expires=2027-01-31
FX-JS-099  test/**   reason="fake data in tests"
CVE-2020-8203        reason="not reachable"   # trailing comment
FX-JS-003            expires=2026-12-01
"""


def test_ignore_parse_rules() -> None:
    parsed = parse_ignore(IGNORE)
    assert parsed.errors == []
    assert [r.selector for r in parsed.rules] == [
        A.fingerprint,
        "FX-JS-099",
        "CVE-2020-8203",
        "FX-JS-003",
    ]
    assert parsed.rules[0].reason == "known, fixed next sprint"
    assert parsed.rules[0].expires == date(2027, 1, 31)
    assert parsed.rules[1].path_glob == "test/**"
    assert parsed.rules[1].line == 4


def test_ignore_bad_lines_are_skipped() -> None:
    parsed = parse_ignore(
        'FX-1 a b c\nFX-2 color=red\nFX-3 expires=31-12-2026\nFX-4 reason="open\nFX-5\n'
    )
    assert [r.selector for r in parsed.rules] == ["FX-5"]
    assert len(parsed.errors) == 4


def test_ignore_matching_and_expiry() -> None:
    dep = make_finding("FX-DEP-001", Severity.HIGH, cwe=1321).model_copy(
        update={
            "tool_rule_id": "CVE-2020-8203",
            "location": Location(kind=LocationKind.PACKAGE, package="lodash", version="4.17.15"),
        }
    )
    other_test = make_finding("FX-JS-099", Severity.LOW, path="src/app.js", cwe=200)
    result, expired = apply_ignore([A, B, C, dep, other_test], parse_ignore(IGNORE), TODAY)
    by = {(f.rule_id, f.location.path): f.status for f in result}
    assert by[("FX-JS-001", "src/db.js")] is FindingStatus.IGNORED  # fingerprint
    assert by[("FX-JS-099", "test/fixtures/x.js")] is FindingStatus.IGNORED  # rule + glob
    assert by[("FX-JS-099", "src/app.js")] is FindingStatus.NEW  # glob doesn't match
    assert by[("FX-DEP-001", None)] is FindingStatus.IGNORED  # tool rule id (CVE)
    assert by[("FX-JS-003", "src/tools.js")] is FindingStatus.NEW  # rule expired
    assert [r.selector for r in expired] == ["FX-JS-003"]
    ignored = next(f for f in result if f.rule_id == "FX-JS-001")
    assert ignored.extra["ignored_by"] == {
        "source": ".flawxignore",
        "line": 3,
        "reason": "known, fixed next sprint",
    }


def test_ignore_never_hides_fixed() -> None:
    fixed = A.model_copy(update={"status": FindingStatus.FIXED})
    result, _ = apply_ignore([fixed], parse_ignore(A.fingerprint), TODAY)
    assert result[0].status is FindingStatus.FIXED


# ---------------------------------------------------------------- pipeline + exit codes


def test_pipeline_baseline_and_ignore(tmp_path: Path) -> None:
    write_baseline([A, B], tmp_path / ".flawx" / "baseline.json")
    (tmp_path / ".flawxignore").write_text("FX-JS-099\n", encoding="utf-8")
    outcome = run_scan(tmp_path, Config(), units=[unit("fake", [A, C])])
    assert outcome.baseline_found
    assert statuses(outcome.scan.findings) == {
        "FX-JS-001": FindingStatus.EXISTING,
        "FX-JS-099": FindingStatus.IGNORED,
        "FX-JS-003": FindingStatus.FIXED,
    }
    assert failing_findings(outcome.scan, Severity.LOW, new_only=True) == []
    assert len(failing_findings(outcome.scan, Severity.LOW)) == 1  # the existing high
    assert outcome.scan.summary[Severity.CRITICAL] == 0  # fixed doesn't count


@pytest.fixture
def cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COLUMNS", "200")
    project = tmp_path / "project"
    project.mkdir()
    return project


def test_cli_baseline_flow(cli_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    monkeypatch.setattr("flawx.core.orchestrator.default_units", units_factory(unit("fake", [A])))
    first = runner.invoke(app, ["scan", str(cli_env), "--update-baseline", "--no-save"])
    assert first.exit_code == 0, first.output  # accepting the findings never fails
    assert "Baseline updated: 1 finding(s)" in first.output
    assert (cli_env / ".flawx" / "baseline.json").is_file()

    second = runner.invoke(app, ["scan", str(cli_env), "--no-save"])
    assert second.exit_code == 0, second.output  # only an existing high
    assert "1 existing" in second.output

    monkeypatch.setattr(
        "flawx.core.orchestrator.default_units", units_factory(unit("fake", [A, B]))
    )
    third = runner.invoke(app, ["scan", str(cli_env), "--no-save"])
    assert third.exit_code == 1
    assert "1 new finding(s) at or above 'high'" in third.output


def test_cli_warns_about_expired_and_bad_ignore_rules(
    cli_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("flawx.core.orchestrator.default_units", units_factory(unit("fake", [C])))
    (cli_env / ".flawxignore").write_text(
        "FX-JS-099 expires=2000-01-01\nFX-1 bad=opt\n", encoding="utf-8"
    )
    result = CliRunner().invoke(app, ["scan", str(cli_env), "--no-save"])
    assert "1 expired .flawxignore rule(s) (line 1)" in result.output
    assert "unknown option" in result.output
