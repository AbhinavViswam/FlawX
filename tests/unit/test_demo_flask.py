"""Python demo app consistency (FX-099): demo/vulnerable-flask.

The unit tests read only files (plus the native project-hygiene checks, which need no tool).
The integration tests run the real Opengrep rule pack and require exactly the expected findings,
in the default (all rules) and the quick profile.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from flawx.checks.code import project_hygiene
from flawx.models import CoverageStatus, Finding, Profile
from flawx.runners import opengrep

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-flask"
EXPECTED = DEMO / "expected-findings.json"
CHECKS_MD = REPO / "docs" / "CHECKS.md"
PYTHON_RULES = REPO / "rules" / "opengrep" / "python"
EXCLUDE = [".flawx", ".venv", "uploads"]
FAKE_SECRETS = (
    "flawx-demo-fake-flask-secret",
    "flawx-demo-fake-config-secret",
    "flawx-demo-fake-jwt-secret",
)


def expected() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(EXPECTED.read_text(encoding="utf-8"))
    return data


def entries(tool: str) -> list[dict[str, Any]]:
    return [e for e in expected()["expected"] if e["tool"] == tool]


def python_checks() -> dict[str, str]:
    """FX-PY-* check id -> profile (Q/S/D) from CHECKS.md."""
    rows = {}
    for line in CHECKS_MD.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and re.fullmatch(r"FX-PY-\d{3}", cells[0]):
            rows[cells[0]] = cells[4]
    return rows


def match_exactly(found: list[Finding], wanted: list[dict[str, Any]]) -> None:
    remaining = list(found)
    for entry in wanted:
        match = next(
            (
                f
                for f in remaining
                if f.rule_id == entry["rule_id"]
                and f.location.path == entry["path"]
                and entry["snippet"] in (f.evidence or "")
            ),
            None,
        )
        assert match is not None, f"not found: {entry}"
        remaining.remove(match)
    leftover = [(f.rule_id, f.location.path, f.location.line_start) for f in remaining]
    assert remaining == [], f"unexpected findings: {leftover}"


def test_demo_flask_covers_every_python_check() -> None:
    data = expected()
    planted = {e["rule_id"] for e in data["expected"]}
    excused = {e["rule_id"] for e in data["not_demonstrable"]}
    assert not planted & excused
    assert all(e["reason"] for e in data["not_demonstrable"])
    checks = python_checks()
    assert len(checks) == len(list(PYTHON_RULES.glob("*.yml")))
    missing = set(checks) - planted - excused
    assert not missing, f"FX-PY checks neither planted nor explained: {sorted(missing)}"
    quick = {cid for cid, profile in checks.items() if profile == "Q"}
    assert quick <= planted, "every quick-profile Python check must be planted"


@pytest.mark.parametrize(
    "entry", expected()["expected"], ids=lambda e: f"{e['rule_id']}:{e['path']}:{e['snippet'][:20]}"
)
def test_demo_flask_planted_snippet_exists(entry: dict[str, Any]) -> None:
    path = DEMO / entry["path"]
    assert path.is_file(), f"missing {entry['path']}"
    assert entry["snippet"] in path.read_text(encoding="utf-8")


def test_demo_flask_binds_to_localhost_only() -> None:
    app = (DEMO / "app.py").read_text(encoding="utf-8")
    assert 'app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000"))' in app
    assert "0.0.0.0" not in app  # noqa: S104 (checks the demo does NOT bind to all interfaces)
    assert "HOST" not in app


def test_demo_flask_secrets_are_obviously_fake() -> None:
    readme = (DEMO / "README.md").read_text(encoding="utf-8")
    sources = {p.name: p.read_text(encoding="utf-8") for p in DEMO.rglob("*.py")}
    for secret in FAKE_SECRETS:
        assert secret in readme, f"{secret} is not listed in the demo README"
        assert any(secret in text for text in sources.values()), secret
    for entry in entries("opengrep"):
        if entry["rule_id"] == "FX-PY-032":
            line = next(
                line
                for line in (DEMO / entry["path"]).read_text(encoding="utf-8").splitlines()
                if entry["snippet"] in line
            )
            assert any(secret in line for secret in FAKE_SECRETS), line


def test_demo_flask_project_hygiene_finds_exactly_the_expected_findings() -> None:
    result = project_hygiene.run(DEMO, exclude=EXCLUDE)
    assert result.status is CoverageStatus.RAN, result.errors
    match_exactly(list(result.findings), entries("project-hygiene"))


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep not on PATH")
def test_demo_flask_opengrep_finds_exactly_the_expected_findings() -> None:
    result = opengrep.run(DEMO, exclude=EXCLUDE)
    assert result.status is CoverageStatus.RAN, result.errors
    assert result.errors == []
    match_exactly(list(result.findings), entries("opengrep"))


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep not on PATH")
def test_demo_flask_quick_profile_finds_only_quick_checks() -> None:
    result = opengrep.run(DEMO, exclude=EXCLUDE, profile=Profile.QUICK)
    assert result.status is CoverageStatus.RAN, result.errors
    quick = {cid for cid, profile in python_checks().items() if profile == "Q"}
    match_exactly(list(result.findings), [e for e in entries("opengrep") if e["rule_id"] in quick])
