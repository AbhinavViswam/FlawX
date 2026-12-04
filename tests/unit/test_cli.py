"""CLI smoke tests (FX-001)."""

from __future__ import annotations

import subprocess
import sys

import pytest
from typer.testing import CliRunner

from flawx import __version__
from flawx.cli import app

runner = CliRunner()


def test_cli_version_prints_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"flawx {__version__}"


def test_cli_help_lists_all_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("scan", "ui", "doctor", "version"):
        assert command in result.stdout


def test_cli_verbose_flag_accepted() -> None:
    result = runner.invoke(app, ["-v", "version"])
    assert result.exit_code == 0


@pytest.mark.parametrize(
    ("args", "task_id"),
    [
        (["scan", "."], "FX-020"),
        (["scan", "--url", "http://localhost:3000"], "FX-020"),
        (["ui"], "FX-030"),
    ],
)
def test_cli_placeholders_exit_nonzero_with_task_id(args: list[str], task_id: str) -> None:
    result = runner.invoke(app, args)
    assert result.exit_code == 1
    assert task_id in result.output


def test_cli_python_dash_m_runs() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "flawx", "version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0
    assert __version__ in proc.stdout
