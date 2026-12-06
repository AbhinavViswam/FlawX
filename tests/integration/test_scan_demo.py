"""M1 acceptance (FX-020): `flawx scan demo/vulnerable-express` with the real tools.

Needs opengrep, gitleaks and trivy on PATH (see AGENTS.md rule 10). Native code checks
(FX-021) are included; URL-mode entries belong to M3.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from flawx.cli import app

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-express"
TOOLS = ("opengrep", "gitleaks", "trivy")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        any(shutil.which(t) is None for t in TOOLS), reason="opengrep/gitleaks/trivy not on PATH"
    ),
]


def matches(finding: dict[str, Any], entry: dict[str, Any]) -> bool:
    loc = finding["location"]
    if finding["rule_id"] != entry["rule_id"] or loc.get("path") != entry["path"]:
        return False
    if "package" in entry:
        return bool(
            loc.get("package") == entry["package"] and loc.get("version") == entry["version"]
        )
    if entry["tool"] in ("opengrep", "native") and "snippet" in entry:
        return entry["snippet"] in (finding.get("evidence") or "")
    return True


def demo_state() -> dict[str, float]:
    """Files under the demo's .flawx folder with their modification times (may be empty)."""
    folder = DEMO / ".flawx"
    return {p.name: p.stat().st_mtime for p in folder.iterdir()} if folder.is_dir() else {}


def test_scan_demo_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    before = demo_state()
    out = tmp_path / "reports"
    result = CliRunner().invoke(
        app, ["scan", str(DEMO), "-o", str(out), "-f", "html", "-f", "json", "-f", "sarif"]
    )
    assert result.exit_code == 1, result.output  # the demo has high/critical findings
    for name in ("flawx-report.html", "flawx-results.json", "flawx-results.sarif"):
        assert (out / name).is_file()

    schema_path = REPO / "tests" / "fixtures" / "sarif" / "sarif-2.1.0.json"
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.Draft7Validator(json.loads(schema_path.read_text(encoding="utf-8")))
    sarif = json.loads((out / "flawx-results.sarif").read_text(encoding="utf-8"))
    assert list(validator.iter_errors(sarif)) == []  # M1 acceptance: valid SARIF 2.1.0

    scan = json.loads((out / "flawx-results.json").read_text(encoding="utf-8"))
    assert scan["grade"] == "F"
    coverage_map = {c["unit"]: c["status"] for c in scan["coverage"]}
    assert coverage_map.pop("osv") in ("ran", "skipped")  # Docker or binary optional
    assert coverage_map == {
        "gitleaks": "ran",
        "gitleaks-history": "ran",  # the demo is a subfolder of the FlawX repo (FX-026)
        "trivy": "ran",
        "opengrep": "ran",
        "project-hygiene": "ran",
        "web-passive": "skipped",  # no --url given
        "zap-baseline": "skipped",  # no --url given
        "nuclei": "skipped",  # no --url given
        "nuclei-intrusive": "skipped",  # deep profile + --url only
        "access-control": "skipped",  # deep profile + --url only
        "sqlmap": "skipped",  # deep profile + --url only
        "trivy-image": "skipped",  # no --image given
        "zap-active": "skipped",  # deep profile + --url only
    }
    expected = json.loads((DEMO / "expected-findings.json").read_text(encoding="utf-8"))
    missing = [
        e
        for e in expected["expected"]
        if e["mode"] == "code"
        and e["tool"] in (*TOOLS, "native")
        and not any(matches(f, e) for f in scan["findings"])
    ]
    assert missing == []
    raw = (out / "flawx-results.json").read_text(encoding="utf-8")
    assert "AKIAFLAWXDEMOK3Y7Q2Z" not in raw  # Gitleaks findings are redacted
    assert "flawx-demo-fake-npm-token" not in raw  # Trivy Dockerfile findings are redacted
    assert "flawx-demo-fake-stripe-secret" not in raw  # FX-NX-003 evidence is masked
    for secret in ("jwt", "session", "cookie"):  # Opengrep FX-JS-032 findings (FX-027)
        assert f"flawx-demo-fake-{secret}-secret" not in raw
    assert demo_state() == before  # -o was given: the scan wrote nothing into the demo
