"""ZAP active (full) scan, FX-060: args, auth env, umbrella rule, gating. No Docker needed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from flawx.config import Config
from flawx.core.orchestrator import default_units, plan
from flawx.models import CoverageStatus, Profile
from flawx.runners import zap as runner
from flawx.runners.base import ProcessResult, ToolResolver

BASELINE = Path(__file__).resolve().parents[1] / "fixtures" / "zap" / "baseline.json"


def docker_resolver() -> ToolResolver:
    return ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)


def test_runner_zap_active_args() -> None:
    args = runner.active_args("http://host.docker.internal:3000/")
    assert args[0] == "zap-full-scan.py"
    assert args[args.index("-z") + 1] == "-silent"
    assert args[args.index("-T") + 1] == str(runner.ACTIVE_MAX_MINUTES)
    assert "-a" not in args  # no alpha rules


def test_runner_zap_active_auth_env() -> None:
    env = runner.auth_env({"Authorization": "Bearer t", "X-Other": "1"}, {"sid": "c"}, "h")
    assert env == {
        "ZAP_AUTH_HEADER": "Authorization",
        "ZAP_AUTH_HEADER_VALUE": "Bearer t",
        "ZAP_AUTH_HEADER_SITE": "h",
    }
    cookies = runner.auth_env({}, {"sid": "c", "x": "y"}, "h")
    assert (
        cookies["ZAP_AUTH_HEADER"] == "Cookie" and cookies["ZAP_AUTH_HEADER_VALUE"] == "sid=c; x=y"
    )
    assert runner.auth_env({}, {}, "h") == {}


def test_runner_zap_active_sends_auth_via_env_file_only(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_docker(docker: str, image: str, args: list[str], **kw: Any) -> ProcessResult:
        calls.append({"args": args, **kw})
        (kw["mounts"][0].host / runner.REPORT_NAME).write_text(
            BASELINE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        return ProcessResult([docker], 2, "", "", 1.0)

    monkeypatch.setattr(runner, "run_docker", fake_docker)
    result = runner.run_active(
        "http://127.0.0.1:18093/",
        headers={"Authorization": "Bearer secret-token-value"},
        resolver=docker_resolver(),
    )
    assert result.status is CoverageStatus.RAN
    assert result.findings and all(f.sources == [runner.ACTIVE_UNIT_ID] for f in result.findings)
    assert (
        "full scan" in result.coverage_note
        and "authenticated as Authorization" in result.coverage_note
    )
    (call,) = calls
    assert call["env"]["ZAP_AUTH_HEADER_SITE"] == "host.docker.internal"
    assert "secret-token-value" not in json.dumps(call["args"])  # never on the command line
    assert call["args"][0] == "zap-full-scan.py"


def test_parser_zap_unmapped_alerts_use_the_active_umbrella() -> None:
    from flawx.parsers.zap import ZAP_TO_FLAWX, parse

    findings = parse(BASELINE.read_text(encoding="utf-8"), umbrella="FX-ACT-001").findings
    unmapped = [f for f in findings if f.tool_rule_id and f.tool_rule_id[4:] not in ZAP_TO_FLAWX]
    assert unmapped and all(f.rule_id == "FX-ACT-001" for f in unmapped)
    mapped = [f for f in findings if f.tool_rule_id and f.tool_rule_id[4:] in ZAP_TO_FLAWX]
    assert all(f.rule_id.startswith("FX-WEB-") for f in mapped)


def test_zap_active_unit_is_gated_and_deep_only() -> None:
    unit = next(u for u in default_units() if u.id == runner.ACTIVE_UNIT_ID)
    assert unit.gated and unit.profiles == frozenset({Profile.DEEP})
    public = plan(
        [unit],
        Config(),
        urls=["https://example.com"],
        profile=Profile.DEEP,
        resolve=lambda h: ["93.184.216.34"],
    )
    assert public.jobs == [] and "safety guard" in public.skipped[0].note
    standard = plan(
        [unit], Config(), urls=["http://127.0.0.1:3000"], resolve=lambda h: ["127.0.0.1"]
    )
    assert standard.jobs == []
    deep = plan(
        [unit],
        Config(),
        urls=["http://127.0.0.1:3000"],
        profile=Profile.DEEP,
        resolve=lambda h: ["127.0.0.1"],
    )
    assert len(deep.jobs) == 1


FULL = Path(__file__).resolve().parents[1] / "fixtures" / "zap" / "full-scan.json"


def test_parser_zap_full_scan_fixture() -> None:
    """Real ZAP 2.17.1 full scan of the demo app (127.0.0.1, reached as host.docker.internal)."""
    from flawx.parsers.zap import parse

    result = parse(
        FULL.read_text(encoding="utf-8"),
        scanned_url="http://host.docker.internal:18303",
        original_url="http://127.0.0.1:18303",
        umbrella="FX-ACT-001",
        source=runner.ACTIVE_UNIT_ID,
    )
    assert result.errors == []
    assert all(f.sources == ["zap-active"] for f in result.findings)
    by_tool = {f.tool_rule_id: f for f in result.findings}
    xss = by_tool["zap-40026"]
    assert xss.rule_id == "FX-ACT-001" and xss.severity.value == "high"
    assert xss.location.url is not None and xss.location.url.startswith("http://127.0.0.1:18303")
    env_leak = by_tool["zap-40034"]
    assert env_leak.rule_id == "FX-WEB-009" and 538 in env_leak.cwe  # merges with the native check
    assert env_leak.location.url == "http://127.0.0.1:18303/.env"
    assert not any("host.docker.internal" in (f.location.url or "") for f in result.findings)
