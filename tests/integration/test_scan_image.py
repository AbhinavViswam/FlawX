"""FX-076: `flawx scan --image` with the real trivy binary and a local image (never pulled)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from flawx.cli import app

IMAGE = "alpine:3.20"


def image_present() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    # Test harness only: library code runs subprocesses through runners/base.py (AGENTS.md 3.5).
    probe = subprocess.run(
        [docker, "image", "inspect", IMAGE], capture_output=True, timeout=30, check=False
    )
    return probe.returncode == 0


pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy not on PATH"),
    pytest.mark.skipif(not image_present(), reason=f"Docker not running or {IMAGE} not pulled"),
]


def test_scan_image_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    project = tmp_path / "empty"
    project.mkdir()
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            str(project),
            "--image",
            IMAGE,
            "-o",
            str(out),
            "-f",
            "json",
            "-f",
            "html",
            "--no-save",
        ],
    )
    assert result.exit_code in (0, 1), result.output
    scan = json.loads((out / "flawx-results.json").read_text(encoding="utf-8"))
    coverage = {c["unit"]: c for c in scan["coverage"]}
    assert coverage["trivy-image"]["status"] == "ran"
    assert IMAGE in scan["targets"]
    rules = {f["rule_id"] for f in scan["findings"]}
    assert rules & {"FX-CT-007", "FX-CT-008"}
    assert all(
        f["location"]["image"] == IMAGE
        for f in scan["findings"]
        if f["rule_id"].startswith("FX-CT-00") and f["location"]["kind"] == "image"
    )
