"""Structural and version-pin checks for docker/Dockerfile (FX-053)."""

from __future__ import annotations

import re
from pathlib import Path

from flawx.runners import gitleaks, nuclei, opengrep, trivy

REPO = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO / "docker" / "Dockerfile"


def _lines() -> list[str]:
    return DOCKERFILE.read_text(encoding="utf-8").splitlines()


def test_dockerfile_pins_base_images_and_runs_as_non_root() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    from_lines = [line.strip() for line in _lines() if line.strip().upper().startswith("FROM ")]
    assert from_lines
    for line in from_lines:
        image = line.split()[1]
        assert ":" in image and not image.endswith(":latest"), line

    assert not any(line.strip().upper().startswith("ADD ") for line in _lines())
    user_lines = [line.strip() for line in _lines() if line.strip().upper().startswith("USER ")]
    assert user_lines and user_lines[-1] != "USER root"
    assert 'ENTRYPOINT ["flawx"]' in text


def test_dockerfile_pins_match_runner_tested_versions() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert f"zricethezav/gitleaks:{gitleaks.IMAGE_TAG}" in text
    assert f"aquasec/trivy:{trivy.IMAGE_TAG}" in text
    assert re.search(rf"OPENGREP_VERSION={re.escape(opengrep.TESTED_VERSION)}\b", text)
    assert re.search(rf"NUCLEI_VERSION={re.escape(nuclei.TESTED_VERSION)}\b", text)
