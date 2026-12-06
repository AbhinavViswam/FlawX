"""Structural and security checks for action/action.yml and CI docs (FX-052)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
ACTION_YML = REPO / "action" / "action.yml"
CI_DOC = REPO / "docs" / "CI.md"

_UNSAFE_INTERP = re.compile(r"\$\{\{\s*(?:inputs\.|github\.event\.)")


def _load_action() -> dict[str, Any]:
    data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_action_yml_structure_inputs_and_outputs() -> None:
    action = _load_action()
    assert action["name"]
    assert action["description"]
    assert action["runs"]["using"] == "composite"

    inputs = action["inputs"]
    for key in (
        "path",
        "profile",
        "fail-on",
        "config",
        "url",
        "i-own-this",
        "formats",
        "output-dir",
        "image",
        "upload-sarif",
        "pr-comment",
    ):
        assert key in inputs

    outputs = action["outputs"]
    for key in ("exit-code", "sarif-file", "html-file", "json-file", "markdown-file"):
        assert key in outputs


def test_action_yml_has_no_shell_interpolation_and_uploads_sarif() -> None:
    action = _load_action()
    steps = action["runs"]["steps"]
    for step in steps:
        run_script = step.get("run")
        if run_script:
            assert not _UNSAFE_INTERP.search(run_script), (
                f"step {step.get('name')!r} interpolates untrusted input directly into shell"
            )

    sarif_step = next(s for s in steps if "upload-sarif" in str(s.get("uses", "")))
    assert sarif_step["uses"].startswith("github/codeql-action/upload-sarif@")
    assert sarif_step["with"]["sarif_file"] == "${{ steps.scan.outputs.sarif_file }}"

    pr_step = next(s for s in steps if "github-script" in str(s.get("uses", "")))
    assert pr_step["env"]["MARKDOWN_FILE"] == "${{ steps.scan.outputs.markdown_file }}"


def test_ci_docs_cover_sarif_upload_and_permissions() -> None:
    text = CI_DOC.read_text(encoding="utf-8")
    assert "security-events: write" in text
    assert "pull-requests: write" in text
    assert "upload-sarif" in text
    assert "flawx-results.sarif" in text
