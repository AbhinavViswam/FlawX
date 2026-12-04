"""Trivy parser + runner (FX-011). Fixtures are real Trivy 0.77.0 `fs` output (demo app)."""

from __future__ import annotations

import json
import os
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from flawx.core.dedupe import dedupe
from flawx.models import Category, Confidence, CoverageStatus, LocationKind, Severity
from flawx.parsers.trivy import parse
from flawx.runners import trivy as runner
from flawx.runners.base import ToolMode, ToolResolver

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "trivy"
DEMO = Path(__file__).resolve().parents[2] / "demo" / "vulnerable-express"
FAKE_SECRETS = ("flawx-demo-fake-jwt-secret", "flawx-demo-fake-npm-token")


def load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def demo_data() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(load("demo.json"))
    return data


# ---------------------------------------------------------------- parser


def test_parser_trivy_maps_vulnerabilities() -> None:
    result = parse(load("demo.json"))
    assert result.errors == []
    assert result.trivy_version == "0.77.0"
    vulns = [f for f in result.findings if f.rule_id == "FX-DEP-001"]
    assert len(vulns) == 27
    lodash = next(f for f in vulns if f.tool_rule_id == "CVE-2020-8203")
    assert lodash.location.kind is LocationKind.PACKAGE
    assert (lodash.location.package, lodash.location.version) == ("lodash", "4.17.15")
    assert lodash.location.fixed_version == "4.17.19"
    assert lodash.location.ecosystem == "npm"
    assert lodash.location.path == "package-lock.json"
    assert lodash.severity is Severity.HIGH
    assert lodash.confidence is Confidence.HIGH
    assert lodash.category is Category.DEPENDENCY
    assert lodash.owasp == ["A06:2021"]
    assert lodash.sources == ["trivy"]
    assert "Upgrade lodash to 4.17.19" in lodash.remediation
    assert lodash.title.startswith("lodash@4.17.15: ")
    assert all(r.startswith("https://") for r in lodash.references)
    assert len(lodash.references) <= 5


def test_parser_trivy_maps_dockerfile_misconfigurations() -> None:
    result = parse(load("demo.json"))
    misconfig = Counter(
        (f.rule_id, f.tool_rule_id, f.severity)
        for f in result.findings
        if f.location.kind is LocationKind.FILE
    )
    assert misconfig == Counter(
        {
            ("FX-CT-003", "DS-0031", Severity.HIGH): 2,
            ("FX-CT-001", "DS-0002", Severity.MEDIUM): 1,
            ("FX-CT-002", "DS-0001", Severity.LOW): 1,
            ("DS-0026", "DS-0026", Severity.LOW): 1,  # unmapped: kept under the Trivy ID
        }
    )
    ct3 = next(f for f in result.findings if f.rule_id == "FX-CT-003")
    assert ct3.category is Category.CONTAINER
    assert ct3.location.path == "Dockerfile"
    assert ct3.location.line_start == 7
    assert ct3.cwe == [798]


def test_parser_trivy_masks_secrets_in_dockerfile_evidence() -> None:
    findings = parse(load("demo.json")).findings
    dumped = " ".join(f.model_dump_json() for f in findings)
    for secret in FAKE_SECRETS:
        assert secret not in dumped
    evidence = {f.evidence for f in findings if f.rule_id == "FX-CT-003"}
    assert evidence == {"ENV JWT_SECRET=flaw****", "ARG NPM_TOKEN=flaw****"}


def test_parser_trivy_ignores_passed_misconfig_and_safe_licenses() -> None:
    data = demo_data()
    docker = next(r for r in data["Results"] if r["Target"] == "Dockerfile")
    docker["Misconfigurations"] = [dict(m, Status="PASS") for m in docker["Misconfigurations"]]
    findings = parse(json.dumps(data)).findings
    assert all(f.location.kind is LocationKind.PACKAGE for f in findings)
    assert not any(f.rule_id == "FX-DEP-008" for f in findings)  # demo licenses are all MIT


@pytest.mark.parametrize(
    ("category", "reported"),
    [
        ("forbidden", True),
        ("restricted", True),
        ("unknown", True),
        ("notice", False),
        ("reciprocal", False),
    ],
)
def test_parser_trivy_risky_licenses(category: str, reported: bool) -> None:
    data = demo_data()
    lic = next(r for r in data["Results"] if r.get("Class") == "license")
    lic["Licenses"] = [dict(lic["Licenses"][0], Name="AGPL-3.0", Category=category)]
    findings = [f for f in parse(json.dumps(data)).findings if f.rule_id == "FX-DEP-008"]
    assert len(findings) == (1 if reported else 0)
    if reported:
        (finding,) = findings
        assert finding.severity is Severity.INFO
        assert finding.category is Category.SUPPLY_CHAIN
        assert finding.location.package == "cookie-parser"
        assert "AGPL-3.0" in finding.title


def test_parser_trivy_fingerprints_are_unique_and_dedupe_keeps_advisories() -> None:
    findings = parse(load("demo.json")).findings
    assert len({f.fingerprint for f in findings}) == len(findings)
    assert len(dedupe(findings)) == len(findings)


def test_parser_trivy_unknown_severity_is_info() -> None:
    data = demo_data()
    lock = next(r for r in data["Results"] if r.get("Vulnerabilities"))
    lock["Vulnerabilities"] = [
        dict(lock["Vulnerabilities"][0], Severity="UNKNOWN", FixedVersion="")
    ]
    (finding,) = [f for f in parse(json.dumps(data)).findings if f.rule_id == "FX-DEP-001"]
    assert finding.severity is Severity.INFO
    assert finding.location.fixed_version is None
    assert "No fixed version" in finding.remediation


def test_parser_trivy_empty_scan() -> None:
    result = parse(load("empty.json"))
    assert result.findings == [] and result.errors == []


@pytest.mark.parametrize("bad", ["", "{oops", "[]", "42"])
def test_parser_trivy_bad_output_is_an_error_not_a_crash(bad: str) -> None:
    result = parse(bad)
    assert result.findings == []
    assert len(result.errors) == 1


def test_parser_trivy_skips_bad_records() -> None:
    data = demo_data()
    lock = next(r for r in data["Results"] if r.get("Vulnerabilities"))
    good = lock["Vulnerabilities"][0]
    lock["Vulnerabilities"] = [good, "nope", {"PkgName": "x"}, dict(good, PkgName="")]
    data["Results"].append("not an object")
    result = parse(json.dumps(data))
    assert len([f for f in result.findings if f.rule_id == "FX-DEP-001"]) == 1
    assert len(result.errors) == 4


# ---------------------------------------------------------------- runner


def make_fake_trivy(directory: Path, fixture: str, exit_code: int) -> None:
    """A fake `trivy` that prints a recorded fixture (stands in for the external tool)."""
    source = FIXTURES / fixture
    if os.name == "nt":
        script = f'@echo off\r\ntype "{source}"\r\nexit /b {exit_code}\r\n'
        (directory / "trivy.bat").write_text(script, encoding="utf-8")
    else:
        path = directory / "trivy"
        path.write_text(f"#!/bin/sh\ncat '{source}'\nexit {exit_code}\n", encoding="utf-8")
        path.chmod(0o755)


@pytest.fixture
def fake_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


def binary_only() -> ToolResolver:
    return ToolResolver(use_docker=False)


def test_runner_trivy_args_are_private_and_offline_friendly() -> None:
    args = runner.build_args(["node_modules", "dist/"])
    assert args[0] == "fs" and args[-1] == "."
    assert "--disable-telemetry" in args and "--skip-version-check" in args
    assert args[args.index("--scanners") + 1] == "vuln,misconfig,license"
    assert args[args.index("--exit-code") + 1] == "0"
    skips = [args[i + 1] for i, a in enumerate(args) if a == "--skip-dirs"]
    assert skips == ["node_modules", "**/node_modules", "dist", "**/dist"]
    quick = runner.build_args([], licenses=False)
    assert quick[quick.index("--scanners") + 1] == "vuln,misconfig"
    assert "secret" not in " ".join(args)  # secrets are Gitleaks' job


def test_runner_trivy_parses_fixture(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_trivy(fake_bin, "demo.json", 0)
    result = runner.run(tmp_path, resolver=binary_only())
    assert result.status is CoverageStatus.RAN
    assert len(result.findings) == 32
    assert result.coverage_note.startswith("trivy 0.77.0: 32 findings")


def test_runner_trivy_quick_profile_note(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_trivy(fake_bin, "empty.json", 0)
    result = runner.run(tmp_path, licenses=False, resolver=binary_only())
    assert "licenses not checked" in result.coverage_note


def test_runner_trivy_nonzero_exit_fails(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_trivy(fake_bin, "empty.json", 1)
    result = runner.run(tmp_path, resolver=binary_only())
    assert result.status is CoverageStatus.FAILED
    assert "exited with code 1" in result.errors[0]


def test_runner_trivy_missing_tool_is_skipped(tmp_path: Path) -> None:
    result = runner.run(tmp_path, resolver=ToolResolver(which=lambda _n: None, use_docker=False))
    assert result.status is CoverageStatus.SKIPPED
    assert "install" in result.coverage_note


def test_runner_trivy_target_must_be_directory(tmp_path: Path) -> None:
    assert runner.run(tmp_path / "missing").status is CoverageStatus.FAILED


def test_runner_trivy_pins_docker_image() -> None:
    assert runner.SPEC.image_ref == "aquasec/trivy:0.77.0"
    resolver = ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)
    assert resolver.resolve(runner.SPEC).mode is ToolMode.DOCKER


def test_runner_trivy_cache_dir_follows_flawx_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path))
    assert runner.cache_dir() == tmp_path / "cache" / "trivy"


# ---------------------------------------------------------------- integration


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("trivy") is None, reason="trivy not on PATH")
def test_demo_trivy_finds_the_expected_findings() -> None:
    expected = json.loads((DEMO / "expected-findings.json").read_text(encoding="utf-8"))
    result = runner.run(DEMO, exclude=["node_modules"], resolver=binary_only())
    assert result.status is CoverageStatus.RAN, result.errors
    for entry in (e for e in expected["expected"] if e.get("tool") == "trivy"):
        match = [
            f
            for f in result.findings
            if f.rule_id == entry["rule_id"]
            and (f.location.path == entry["path"])
            and ("package" not in entry or f.location.package == entry["package"])
            and ("version" not in entry or f.location.version == entry["version"])
        ]
        assert match, f"not found: {entry}"
    dumped = " ".join(f.model_dump_json() for f in result.findings)
    assert not any(secret in dumped for secret in FAKE_SECRETS)
