"""pre-commit hook definition (FX-054): valid YAML whose entry uses real `flawx scan` flags."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

import yaml
from typer.testing import CliRunner

from flawx.cli import app

HOOKS = Path(__file__).resolve().parents[2] / ".pre-commit-hooks.yaml"


def hooks() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = yaml.safe_load(HOOKS.read_text(encoding="utf-8"))
    return data


def test_precommit_hook_definition() -> None:
    (hook,) = hooks()
    assert hook["id"] == "flawx-quick"
    assert hook["language"] == "python"
    assert hook["pass_filenames"] is False  # FlawX scans the project, not single files
    argv = shlex.split(hook["entry"])
    assert argv[:2] == ["flawx", "scan"]
    assert "--no-save" in argv  # a commit hook must not fill the scan history
    assert argv[argv.index("--profile") + 1] == "quick"


def test_precommit_hook_flags_exist() -> None:
    (hook,) = hooks()
    help_text = CliRunner().invoke(app, ["scan", "--help"], terminal_width=200).output
    for arg in shlex.split(hook["entry"])[2:]:
        if arg.startswith("--"):
            assert arg in help_text, arg
