"""Scan pipeline (FX-020): orchestrator -> dedupe -> triage -> grade -> store -> reports."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from flawx.config import Config
from flawx.core.pipeline import (
    REPORT_FILES,
    apply_triage,
    failing_findings,
    run_scan,
    write_reports,
)
from flawx.models import CoverageStatus, FindingStatus, Grade, Profile, Severity
from flawx.storage.db import Store

from .scan_fakes import make_finding, unit

CRIT = make_finding("FX-JS-003", Severity.CRITICAL, line=8, cwe=78)
HIGH = make_finding("FX-JS-001", Severity.HIGH, line=4)
DUP = HIGH.model_copy(update={"sources": ["other-tool"]})
LOW = make_finding("FX-JS-099", Severity.LOW, line=20, cwe=200)


def test_pipeline_runs_dedupes_grades_and_sorts(tmp_path: Path) -> None:
    units = [unit("a", [LOW, HIGH]), unit("b", [DUP, CRIT])]
    outcome = run_scan(tmp_path, Config(), units=units)
    scan = outcome.scan
    assert [f.rule_id for f in scan.findings] == ["FX-JS-003", "FX-JS-001", "FX-JS-099"]
    assert sorted(scan.findings[1].sources) == ["fake", "other-tool"]
    assert scan.grade is Grade.F
    assert scan.summary[Severity.CRITICAL] == 1 and scan.summary[Severity.HIGH] == 1
    assert scan.targets == [str(tmp_path.resolve())]
    assert scan.profile is Profile.STANDARD
    assert [c.unit for c in scan.coverage] == ["a", "b"]
    assert outcome.anything_ran


def test_pipeline_profile_override_and_url_targets(tmp_path: Path) -> None:
    config = Config.model_validate({"url": {"targets": ["http://localhost:3000"]}})
    scan = run_scan(tmp_path, config, units=[unit("a")], profile=Profile.QUICK).scan
    assert scan.profile is Profile.QUICK
    assert scan.targets == [str(tmp_path.resolve()), "http://localhost:3000"]


def test_pipeline_nothing_ran(tmp_path: Path) -> None:
    outcome = run_scan(tmp_path, Config(), units=[unit("a", status=CoverageStatus.SKIPPED)])
    assert not outcome.anything_ran
    assert outcome.scan.grade is Grade.A


def test_pipeline_saves_and_applies_triage(tmp_path: Path) -> None:
    with Store(tmp_path / "db" / "flawx.db") as store:
        store.set_triage(CRIT.fingerprint, reason="test fixture")
        outcome = run_scan(tmp_path, Config(), units=[unit("a", [CRIT, LOW])], store=store)
        saved = store.get_scan(outcome.scan.id)
    assert saved == outcome.scan
    status = {f.rule_id: f.status for f in outcome.scan.findings}
    assert status == {"FX-JS-003": FindingStatus.IGNORED, "FX-JS-099": FindingStatus.NEW}
    assert outcome.scan.grade is Grade.A  # the ignored critical doesn't count
    assert failing_findings(outcome.scan, Severity.LOW) == [
        f for f in outcome.scan.findings if f.rule_id == "FX-JS-099"
    ]


def test_pipeline_apply_triage_only_matching() -> None:
    result = apply_triage([CRIT, LOW], {LOW.fingerprint, "f" * 64})
    assert [f.status for f in result] == [FindingStatus.NEW, FindingStatus.IGNORED]


@pytest.mark.parametrize(
    ("fail_on", "count"),
    [(Severity.CRITICAL, 1), (Severity.HIGH, 2), (Severity.MEDIUM, 2), (Severity.INFO, 3)],
)
def test_pipeline_failing_findings(tmp_path: Path, fail_on: Severity, count: int) -> None:
    scan = run_scan(tmp_path, Config(), units=[unit("a", [CRIT, HIGH, LOW])]).scan
    assert len(failing_findings(scan, fail_on)) == count


def test_pipeline_write_reports(tmp_path: Path) -> None:
    scan = run_scan(tmp_path, Config(), units=[unit("a", [HIGH])]).scan
    out = tmp_path / "out"
    written = write_reports(scan, ["html", "json", "sarif", "markdown", "json"], out, tmp_path)
    assert set(written) == {"html", "json", "sarif", "markdown"}
    for fmt, path in written.items():
        assert path == out / REPORT_FILES[fmt]
        assert path.is_file()
    assert json.loads(written["json"].read_text(encoding="utf-8"))["id"] == scan.id
    sarif = json.loads(written["sarif"].read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["ruleId"] == "FX-JS-001"
    assert "FX-JS-001" in written["markdown"].read_text(encoding="utf-8")
