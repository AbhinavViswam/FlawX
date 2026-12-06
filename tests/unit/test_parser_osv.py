"""osv-scanner parser + runner (FX-074). Fixture is real osv-scanner 2.7.1 output (demo app)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from flawx.models import Category, Confidence, CoverageStatus, LocationKind, Severity
from flawx.parsers.osv import DEPRECATED_RULE, MALICIOUS_RULE, SOURCE, VULN_RULE, parse
from flawx.runners import osv as runner
from flawx.runners.base import ProcessResult, ToolMode, ToolResolver

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "osv" / "demo.json"


def load() -> str:
    return FIXTURE.read_text(encoding="utf-8")


# ---------------------------------------------------------------- parser


def test_parser_osv_parses_real_demo_fixture() -> None:
    result = parse(load())
    assert result.errors == []
    assert len(result.findings) >= 15
    assert all(f.rule_id == VULN_RULE for f in result.findings)
    assert all(f.sources == [SOURCE] for f in result.findings)
    assert all(f.location.kind is LocationKind.PACKAGE for f in result.findings)
    assert all(f.location.path == "package-lock.json" for f in result.findings)

    by_key = {(f.location.package, f.tool_rule_id): f for f in result.findings}
    bp = by_key[("body-parser", "GHSA-qwcr-r2fm-qrc7")]
    assert bp.severity is Severity.HIGH and bp.confidence is Confidence.HIGH
    assert bp.category is Category.DEPENDENCY
    assert bp.location.ecosystem == "npm" and bp.location.version == "1.19.0"
    assert "CVE-2024-45590" in bp.extra.get("osv_aliases", [])
    assert "Upgrade `body-parser`" in bp.remediation


def test_parser_osv_malicious_and_deprecated_packages() -> None:
    payload = {
        "results": [
            {
                "source": {"path": "/src/web/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {
                            "name": "evil-pkg",
                            "version": "1.0.1",
                            "ecosystem": "npm",
                            "deprecated": True,
                        },
                        "vulnerabilities": [
                            {
                                "id": "MAL-2025-1234",
                                "summary": "Malicious code in evil-pkg",
                                "details": "Exfiltrates env vars on install.",
                                "references": [
                                    {"url": "https://osv.dev/vulnerability/MAL-2025-1234"}
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    result = parse(json.dumps(payload))
    assert result.errors == []
    by_rule = {f.rule_id: f for f in result.findings}
    mal = by_rule[MALICIOUS_RULE]
    assert mal.severity is Severity.CRITICAL and mal.category is Category.SUPPLY_CHAIN
    assert mal.cwe == [506] and mal.location.path == "web/package-lock.json"
    dep = by_rule[DEPRECATED_RULE]
    assert dep.severity is Severity.LOW and dep.category is Category.SUPPLY_CHAIN
    assert dep.cwe == [1104]


def test_parser_osv_handles_bad_json_and_malformed_records() -> None:
    assert parse("").findings == []
    assert len(parse("{bad").errors) == 1
    assert len(parse("[]").errors) == 1
    broken = {
        "results": [
            "not-an-object",
            {
                "source": {"path": "package-lock.json"},
                "packages": [
                    {"package": {}},
                    {
                        "package": {"name": "ok", "version": "1.0.0", "ecosystem": "npm"},
                        "vulnerabilities": [{"bad": "record"}],
                    },
                ],
            },
        ]
    }
    res = parse(json.dumps(broken))
    assert res.findings == [] and len(res.errors) == 3


# ---------------------------------------------------------------- runner


def docker_resolver() -> ToolResolver:
    return ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)


def binary_resolver() -> ToolResolver:
    return ToolResolver(
        which=lambda n: "/bin/osv-scanner" if n == "osv-scanner" else None,
        use_docker=False,
        version_probe=lambda _p, _a: "2.7.1",
    )


def test_runner_osv_build_args_and_docker_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_docker(docker: str, image: str, args: list[str], **kw: Any) -> ProcessResult:
        calls.append({"image": image, "args": args, **kw})
        return ProcessResult([docker], 1, load(), "", 1.0)

    monkeypatch.setattr(runner, "run_docker", fake_docker)
    res = runner.run(tmp_path, exclude=["node_modules", ".git"], resolver=docker_resolver())
    assert res.status is CoverageStatus.RAN and len(res.findings) >= 15
    assert "via Docker" in res.coverage_note
    (call,) = calls
    assert call["image"] == f"ghcr.io/google/osv-scanner:{runner.IMAGE_TAG}"
    assert call["mounts"][0].read_only is True and call["network"] is True
    assert "--x-flag-deprecated-packages" in call["args"]
    assert call["args"][-1] == "/src"


def test_runner_osv_quick_profile_filters_cves_and_handles_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mal_json = json.dumps(
        {
            "results": [
                {
                    "source": {"path": "package-lock.json"},
                    "packages": [
                        {
                            "package": {"name": "a", "version": "1.0.0", "ecosystem": "npm"},
                            "vulnerabilities": [
                                {"id": "GHSA-1111-2222-3333"},
                                {"id": "MAL-2025-9999"},
                            ],
                        }
                    ],
                }
            ]
        }
    )
    monkeypatch.setattr(
        runner, "run_command", lambda argv, **kw: ProcessResult(argv, 1, mal_json, "", 0.5)
    )
    res = runner.run(tmp_path, include_cves=False, deprecated=False, resolver=binary_resolver())
    assert res.status is CoverageStatus.RAN
    assert [f.rule_id for f in res.findings] == [MALICIOUS_RULE]
    assert "CVEs skipped in quick profile" in res.coverage_note

    monkeypatch.setattr(
        runner, "run_command", lambda argv, **kw: ProcessResult(argv, 127, "", "boom", 0.5)
    )
    assert runner.run(tmp_path, resolver=binary_resolver()).status is CoverageStatus.FAILED
    assert (
        runner.run(tmp_path, resolver=ToolResolver(which=lambda _: None)).status
        is CoverageStatus.SKIPPED
    )
    assert runner.SPEC.docker_image == "ghcr.io/google/osv-scanner"
    assert binary_resolver().resolve(runner.SPEC).mode is ToolMode.BINARY
