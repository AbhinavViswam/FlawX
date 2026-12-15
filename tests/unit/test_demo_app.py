"""Demo app consistency (FX-019).

The unit tests read only files. They check that every quick-profile check is either planted
(with the snippet really in the file) or explicitly listed as not demonstrable.
The integration test runs the real Opengrep rule pack and requires exactly the expected findings.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from flawx.models import CoverageStatus
from flawx.runners import opengrep

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-express"
EXPECTED = DEMO / "expected-findings.json"
CHECKS_MD = REPO / "docs" / "CHECKS.md"
FAKE_MARKERS = ("flawx-demo-fake", "FLAWXDEMO", "PRIVATE KEY")


def expected() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(EXPECTED.read_text(encoding="utf-8"))
    return data


def quick_checks() -> set[str]:
    """Quick-profile checks the Express demo should show. Python rules (FX-PY-*) need a Python
    app; they are covered by their rule tests and demo/vulnerable-flask (test_demo_flask.py)."""
    ids = set()
    for line in CHECKS_MD.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        is_check = bool(cells) and re.fullmatch(r"FX-[A-Z]+-\d{3}", cells[0]) is not None
        if is_check and "Q" in cells and not cells[0].startswith("FX-PY-"):
            ids.add(cells[0])
    return ids


def code_entries() -> list[dict[str, Any]]:
    return [e for e in expected()["expected"] if e["mode"] == "code"]


def test_demo_expected_findings_cover_every_quick_check() -> None:
    data = expected()
    planted = {e["rule_id"] for e in data["expected"]}
    excused = {e["rule_id"] for e in data["not_demonstrable"]}
    assert not planted & excused
    missing = quick_checks() - planted - excused
    assert not missing, f"Q checks neither planted nor explained: {sorted(missing)}"
    assert all(e["reason"] for e in data["not_demonstrable"])


@pytest.mark.parametrize(
    "entry",
    [e for e in code_entries() if "requires" not in e],
    ids=lambda e: f"{e['rule_id']}:{e['path']}",
)
def test_demo_planted_code_finding_exists(entry: dict[str, Any]) -> None:
    path = DEMO / entry["path"]
    assert path.is_file(), f"missing {entry['path']}"
    if "snippet" in entry:
        assert entry["snippet"] in path.read_text(encoding="utf-8")


def test_demo_url_entries_have_paths() -> None:
    for entry in expected()["expected"]:
        if entry["mode"] == "url":
            assert entry["url_path"].startswith("/")


def test_demo_binds_to_localhost_only() -> None:
    server = (DEMO / "server.js").read_text(encoding="utf-8")
    assert 'listen(port, "127.0.0.1"' in server  # the host is fixed; only PORT may change
    assert "Number(process.env.PORT) || 3000" in server
    assert "process.env.HOST" not in server


def test_demo_web_has_no_lockfile() -> None:
    assert not (DEMO / "web" / "package-lock.json").exists()


def test_demo_secrets_are_obviously_fake() -> None:
    readme = (DEMO / "README.md").read_text(encoding="utf-8")
    for entry in expected()["expected"]:
        if entry["rule_id"].startswith(("FX-SEC-", "FX-JS-032", "FX-CT-003", "FX-NX-003")):
            snippet = entry.get("snippet", "")
            if any(marker in snippet for marker in FAKE_MARKERS):
                continue
            text = (DEMO / entry["path"]).read_text(encoding="utf-8")
            assert any(marker in text for marker in FAKE_MARKERS), entry
    assert "AKIAFLAWXDEMOK3Y7Q2Z" in readme


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep not on PATH")
def test_demo_opengrep_finds_exactly_the_expected_findings() -> None:
    result = opengrep.run(DEMO, exclude=["node_modules"])
    assert result.status is CoverageStatus.RAN, result.errors
    assert result.errors == []

    wanted = [e for e in code_entries() if e["tool"] == "opengrep"]
    found = list(result.findings)
    for entry in wanted:
        match = next(
            (
                f
                for f in found
                if f.rule_id == entry["rule_id"]
                and f.location.path == entry["path"]
                and entry["snippet"] in (f.evidence or "")
            ),
            None,
        )
        assert match is not None, f"not found: {entry}"
        found.remove(match)
    assert found == [], f"unexpected findings: {[(f.rule_id, f.location.path) for f in found]}"
