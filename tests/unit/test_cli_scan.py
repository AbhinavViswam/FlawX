"""`flawx scan` (FX-020) with fake units: exit codes, flags, summary. No real tools."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from flawx.cli import app
from flawx.models import CoverageStatus, Severity
from flawx.storage.db import Store

from .scan_fakes import make_finding, unit, units_factory

runner = CliRunner()
HIGH = make_finding("FX-JS-001", Severity.HIGH)
LOW = make_finding("FX-JS-099", Severity.LOW, line=9, cwe=200)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    flawx_home = tmp_path / "home"
    monkeypatch.setenv("FLAWX_HOME", str(flawx_home))
    monkeypatch.setenv("COLUMNS", "200")
    return flawx_home


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    return root


def use_units(monkeypatch: pytest.MonkeyPatch, *units: object) -> None:
    monkeypatch.setattr("flawx.core.orchestrator.default_units", units_factory(*units))  # type: ignore[arg-type]


def test_cli_scan_findings_exit_1_and_writes_default_reports(
    home: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_units(monkeypatch, unit("fake", [HIGH, LOW]))
    result = runner.invoke(app, ["scan", str(project)])
    assert result.exit_code == 1, result.output
    assert "Grade C" in result.output
    assert "FX-JS-001" in result.output
    assert "1 finding(s) at or above 'high'" in result.output
    assert (project / ".flawx" / "flawx-report.html").is_file()
    assert (project / ".flawx" / "flawx-results.json").is_file()
    assert not (project / ".flawx" / "flawx-results.sarif").exists()
    with Store(home / "flawx.db") as store:
        (saved,) = store.list_scans()
    assert saved.finding_count == 2


def test_cli_scan_clean_exit_0(home: Path, project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use_units(monkeypatch, unit("fake", [LOW]))
    result = runner.invoke(app, ["scan", str(project)])
    assert result.exit_code == 0, result.output
    assert "Grade A" in result.output


def test_cli_scan_fail_on_flag(home: Path, project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    use_units(monkeypatch, unit("fake", [HIGH]))
    assert runner.invoke(app, ["scan", str(project), "--fail-on", "critical"]).exit_code == 0
    assert runner.invoke(app, ["scan", str(project), "--fail-on", "low"]).exit_code == 1


def test_cli_scan_formats_output_and_no_save(
    home: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_units(monkeypatch, unit("fake", [LOW]))
    result = runner.invoke(
        app, ["scan", str(project), "-f", "sarif", "-o", "reports", "--no-save", "-p", "quick"]
    )
    assert result.exit_code == 0, result.output
    assert (project / "reports" / "flawx-results.sarif").is_file()
    assert not (project / "reports" / "flawx-report.html").exists()
    assert "quick profile" in result.output
    assert "Saved to history" not in result.output
    assert not (home / "flawx.db").exists()


def test_cli_scan_nothing_ran_exit_2(
    home: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_units(monkeypatch, unit("fake", status=CoverageStatus.SKIPPED))
    result = runner.invoke(app, ["scan", str(project)])
    assert result.exit_code == 2
    assert "Nothing was scanned" in result.output


def test_cli_scan_missing_path_exit_2(home: Path, tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "missing")])
    assert result.exit_code == 2
    assert "Not a directory" in result.output


def test_cli_scan_bad_config_exit_2(home: Path, project: Path) -> None:
    (project / "flawx.yml").write_text("profil: quick\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(project)])
    assert result.exit_code == 2
    assert "profil" in result.output


def test_cli_scan_unknown_format_exit_2(home: Path, project: Path) -> None:
    result = runner.invoke(app, ["scan", str(project), "-f", "pdf"])
    assert result.exit_code == 2
    assert "pdf" in result.output


def test_cli_scan_url_added_to_targets(
    home: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_units(monkeypatch, unit("fake"))
    result = runner.invoke(app, ["scan", str(project), "--url", "http://localhost:3000"])
    assert result.exit_code == 0, result.output
    with Store(home / "flawx.db") as store:
        (saved,) = store.list_scans()
    assert saved.targets == [str(project.resolve()), "http://localhost:3000"]


def test_cli_scan_lists_more_than_top_findings(
    home: Path, project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    many = [make_finding(f"FX-T-{i:03d}", Severity.LOW, line=i + 1, cwe=i + 1) for i in range(12)]
    use_units(monkeypatch, unit("fake", many))
    result = runner.invoke(app, ["scan", str(project)])
    assert "... and 2 more in the report." in result.output
