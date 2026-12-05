"""Basic dependency reachability (FX-073)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.reachability import (
    IMPORTED,
    NOT_IMPORTED,
    apply_reachability,
    imported_packages,
    package_name,
)
from flawx.core.scoring import effective_severity
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

from .scan_fakes import make_finding


def dep(
    package: str, confidence: Confidence = Confidence.HIGH, path: str = "package-lock.json"
) -> Finding:
    loc = Location(
        kind=LocationKind.PACKAGE, path=path, package=package, version="1.0.0", ecosystem="npm"
    )
    return Finding(
        fingerprint=compute_fingerprint("FX-DEP-001", loc, f"CVE-1:{package}"),
        rule_id="FX-DEP-001",
        tool_rule_id="CVE-2020-0001",
        title=f"Vulnerable {package}",
        description="d",
        severity=Severity.HIGH,
        confidence=confidence,
        category=Category.DEPENDENCY,
        cwe=[1321],
        owasp=["A06:2021"],
        location=loc,
        remediation="Upgrade.",
        references=[],
        sources=["trivy"],
    )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    manifest = {
        "dependencies": {"express": "4", "lodash": "4", "@scope/ui": "1"},
        "devDependencies": {"left-pad": "1"},
    }
    (tmp_path / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.ts").write_text(
        "import express from \"express\";\nimport { Button } from '@scope/ui/button';\n"
        "const x = require('./local');\n",
        encoding="utf-8",
    )
    (tmp_path / "node_modules" / "lodash").mkdir(parents=True)
    (tmp_path / "node_modules" / "lodash" / "index.js").write_text(
        "require('lodash')", encoding="utf-8"
    )
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "bundle.js").write_text("require('left-pad')", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("spec", "name"),
    [
        ("lodash", "lodash"),
        ("lodash/fp", "lodash"),
        ("@scope/pkg/sub", "@scope/pkg"),
        ("./local", None),
        ("/abs", None),
        ("node:fs", None),
        ("@scope", None),
    ],
)
def test_reachability_package_name(spec: str, name: str | None) -> None:
    assert package_name(spec) == name


def test_reachability_imported_packages_skips_node_modules_and_excludes(project: Path) -> None:
    assert imported_packages(project, ["dist"]) == {"express", "@scope/ui"}
    assert "left-pad" in imported_packages(project)  # dist not excluded


def test_reachability_marks_direct_deps(project: Path) -> None:
    findings = [dep("express"), dep("lodash"), dep("@scope/ui"), dep("left-pad", Confidence.MEDIUM)]
    out = {f.location.package: f for f in apply_reachability(findings, [project], ["dist"])}
    assert out["express"].extra["reachability"] == IMPORTED
    assert out["express"].confidence is Confidence.HIGH
    assert out["@scope/ui"].extra["reachability"] == IMPORTED
    lodash = out["lodash"]
    assert lodash.extra["reachability"] == NOT_IMPORTED
    assert lodash.confidence is Confidence.MEDIUM and lodash.severity is Severity.HIGH
    assert out["left-pad"].confidence is Confidence.LOW
    assert effective_severity(out["left-pad"]) is Severity.MEDIUM  # counts one step lower


def test_reachability_leaves_transitive_and_other_findings_alone(project: Path) -> None:
    transitive = dep("qs")
    code = make_finding("FX-JS-001", Severity.HIGH)
    no_manifest = dep("lodash", path="elsewhere/package-lock.json")
    out = apply_reachability([transitive, code, no_manifest], [project])
    assert out == [transitive, code, no_manifest]


def test_reachability_bad_manifest_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text("{not json", encoding="utf-8")
    finding = dep("lodash")
    assert apply_reachability([finding], [tmp_path]) == [finding]
