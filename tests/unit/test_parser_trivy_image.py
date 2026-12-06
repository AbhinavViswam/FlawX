"""`trivy image` results (FX-076). Fixture: real Trivy 0.77.0 output for the local alpine:3.20."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flawx.models import CoverageStatus, LocationKind, Severity
from flawx.parsers.trivy import EOSL_RULE, IMAGE_VULN_RULE, parse
from flawx.runners import trivy as runner
from flawx.runners.base import ProcessResult, ToolMode, ToolResolver

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "trivy" / "image-alpine.json"


def load() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def test_parser_trivy_image_maps_os_packages() -> None:
    result = parse(load())
    assert result.errors == []
    vulns = [f for f in result.findings if f.rule_id == IMAGE_VULN_RULE]
    assert {f.location.package for f in vulns} == {"musl", "musl-utils"}
    musl = next(f for f in vulns if f.location.package == "musl")
    assert musl.location.kind is LocationKind.IMAGE and musl.location.image == "alpine:3.20"
    assert musl.location.fixed_version == "1.2.5-r4" and musl.location.ecosystem == "alpine"
    assert musl.severity is Severity.HIGH and musl.tool_rule_id
    assert "Rebuild the image" in musl.remediation and "apk upgrade" in musl.remediation


def test_parser_trivy_image_end_of_life_os() -> None:
    (eosl,) = [f for f in parse(load()).findings if f.rule_id == EOSL_RULE]
    assert eosl.title == "Base image OS is end of life: alpine 3.20.10"
    assert eosl.severity is Severity.MEDIUM and eosl.location.image == "alpine:3.20"
    data: dict[str, Any] = json.loads(load())
    data["Metadata"]["OS"]["EOSL"] = False
    assert not [f for f in parse(json.dumps(data)).findings if f.rule_id == EOSL_RULE]


def test_parser_trivy_image_fingerprints_differ_from_fs_scan() -> None:
    data: dict[str, Any] = json.loads(load())
    image_fps = {f.fingerprint for f in parse(json.dumps(data)).findings}
    del data["ArtifactType"]  # same records read as a filesystem scan
    fs = parse(json.dumps(data)).findings
    assert all(f.rule_id == "FX-DEP-001" for f in fs)
    assert not image_fps & {f.fingerprint for f in fs}


def resolver() -> ToolResolver:
    return ToolResolver(
        which=lambda n: "/bin/trivy" if n == "trivy" else None,
        use_docker=False,
        version_probe=lambda path, args: "0.77.0",
    )


def test_runner_trivy_image_args_are_local_only(monkeypatch: Any) -> None:
    calls: list[list[str]] = []

    def fake(argv: list[str], **kw: Any) -> ProcessResult:
        calls.append(list(argv))
        return ProcessResult(argv, 0, load(), "", 0.5)

    monkeypatch.setattr(runner, "run_command", fake)
    result = runner.run_image("alpine:3.20", resolver=resolver())
    assert result.status is CoverageStatus.RAN and len(result.findings) == 3
    argv = calls[0]
    assert argv[argv.index("--image-src") + 1] == "docker,podman,containerd"  # never "remote"
    assert "--disable-telemetry" in argv and argv[-1] == "alpine:3.20"


def test_runner_trivy_image_failures(monkeypatch: Any) -> None:
    assert runner.run_image("--help").status is CoverageStatus.FAILED  # no option injection
    monkeypatch.setattr(
        runner,
        "run_command",
        lambda argv, **kw: ProcessResult(
            argv, 1, "", 'FATAL unable to find the specified image "x:1"', 0.1
        ),
    )
    missing = runner.run_image("x:1", resolver=resolver())
    assert missing.status is CoverageStatus.FAILED and "docker pull x:1" in missing.errors[0]
    docker = ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)
    assert docker.resolve(runner.SPEC).mode is ToolMode.DOCKER
    assert runner.run_image("x:1", resolver=docker).status is CoverageStatus.SKIPPED
