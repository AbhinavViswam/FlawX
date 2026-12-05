"""ZAP baseline parser + runner (FX-047). The fixture is a real ZAP 2.17.1 baseline report of a
local test server (reached as host.docker.internal:18093); its cookie value was replaced."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from flawx.core.dedupe import dedupe
from flawx.models import Category, Confidence, CoverageStatus, Severity
from flawx.parsers.zap import RULE_ID, ZAP_TO_FLAWX, parse, plain
from flawx.runners import zap as runner
from flawx.runners.base import ProcessResult, ToolMode, ToolResolver

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "zap" / "baseline.json"
SCANNED = "http://host.docker.internal:18093/"
ORIGINAL = "http://127.0.0.1:18093/"


def load() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def findings() -> list[Any]:
    return parse(load(), scanned_url=SCANNED, original_url=ORIGINAL).findings


# ---------------------------------------------------------------- parser


def test_parser_zap_one_finding_per_alert_mapped_to_flawx_rules() -> None:
    result = parse(load(), scanned_url=SCANNED, original_url=ORIGINAL)
    assert result.errors == []
    by_tool = {f.tool_rule_id: f for f in result.findings}
    assert len(result.findings) == 9  # 9 alerts, not one per URL
    assert by_tool["zap-10038"].rule_id == "FX-WEB-001"
    assert by_tool["zap-10020"].rule_id == "FX-WEB-003"
    assert by_tool["zap-10021"].rule_id == "FX-WEB-004"
    assert by_tool["zap-10037"].rule_id == "FX-WEB-012"
    assert by_tool["zap-10202"].rule_id == RULE_ID  # unmapped -> umbrella rule
    assert all(f.sources == ["zap-baseline"] for f in result.findings)


def test_parser_zap_maps_urls_back_and_prefers_the_scanned_page() -> None:
    for finding in findings():
        assert "host.docker.internal" not in finding.model_dump_json()
        assert finding.location.url == ORIGINAL  # every alert was also seen on the home page
    csp = next(f for f in findings() if f.tool_rule_id == "zap-10038")
    assert "seen on 5 URL(s)" in (csp.evidence or "")
    assert "http://127.0.0.1:18093/login" in (csp.evidence or "")


def test_parser_zap_severity_confidence_category_cwe() -> None:
    by_tool = {f.tool_rule_id: f for f in findings()}
    csp = by_tool["zap-10038"]
    assert (csp.severity, csp.confidence, csp.category) == (
        Severity.MEDIUM,
        Confidence.HIGH,
        Category.HEADERS,
    )
    assert 693 in csp.cwe
    assert by_tool["zap-10036"].cwe == [200, 497]  # native CWE added for merging
    assert by_tool["zap-10112"].severity is Severity.INFO
    assert "<p>" not in csp.description and "<p>" not in csp.remediation


def test_parser_zap_cookie_alerts_keep_the_cookie_name() -> None:
    cookie = next(f for f in findings() if f.tool_rule_id == "zap-10010")
    assert cookie.rule_id == "FX-WEB-005"
    assert cookie.location.parameter == "connect.sid"
    header = next(f for f in findings() if f.tool_rule_id == "zap-10021")
    assert header.location.parameter is None  # header name dropped for mapped header rules


def test_parser_zap_masks_cookie_values_in_evidence() -> None:
    data = json.loads(load())
    alert = next(a for s in data["site"] for a in s["alerts"] if a["pluginid"] == "10010")
    alert["instances"][0]["evidence"] = "Set-Cookie: connect.sid=s%3Averysecretvalue"
    (cookie,) = [
        f
        for f in parse(json.dumps(data), scanned_url=SCANNED, original_url=ORIGINAL).findings
        if f.tool_rule_id == "zap-10010"
    ]
    assert "verysecretvalue" not in cookie.model_dump_json()


def test_parser_zap_drops_false_positives_and_bad_alerts() -> None:
    data = json.loads(load())
    alerts = data["site"][0]["alerts"]
    alerts[0]["confidence"] = "0"  # ZAP: false positive
    alerts.append("junk")
    alerts.append({"name": "no plugin id", "confidence": "2"})
    result = parse(json.dumps(data), scanned_url=SCANNED, original_url=ORIGINAL)
    assert len(result.findings) == 8
    assert len(result.errors) == 2


def test_parser_zap_merges_with_native_findings() -> None:
    from flawx.core.fingerprint import compute_fingerprint
    from flawx.models import Finding, Location, LocationKind

    loc = Location(kind=LocationKind.URL, url=ORIGINAL, method="GET")
    native = Finding(
        fingerprint=compute_fingerprint("FX-WEB-001", loc, "csp:missing"),
        rule_id="FX-WEB-001",
        title="No Content-Security-Policy",
        description="d",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        category=Category.HEADERS,
        cwe=[693],
        owasp=["A05:2021"],
        location=loc,
        remediation="r",
        references=[],
        sources=["web-passive"],
    )
    merged = dedupe([native, *findings()])
    csp = next(f for f in merged if f.rule_id == "FX-WEB-001")
    assert sorted(csp.sources) == ["web-passive", "zap-baseline"]
    nosniff = next(f for f in merged if f.rule_id == "FX-WEB-004")
    assert nosniff.sources == ["zap-baseline"]  # CSP and nosniff stay separate (ADR-016)


@pytest.mark.parametrize("bad", ["", "{oops", "[]", '{"site": 3}'])
def test_parser_zap_bad_report_is_an_error(bad: str) -> None:
    result = parse(bad)
    assert result.findings == [] and len(result.errors) == 1


def test_parser_zap_plain_html() -> None:
    assert plain("<p>Hello &amp; <b>bye</b></p>") == "Hello & bye"


def test_parser_zap_mapping_only_uses_catalogue_rules() -> None:
    assert set(ZAP_TO_FLAWX.values()) <= {f"FX-WEB-{n:03d}" for n in range(1, 30)}


# ---------------------------------------------------------------- runner


def docker_resolver() -> ToolResolver:
    return ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)


def test_runner_zap_args_are_passive_and_silent() -> None:
    args = runner.baseline_args("http://host.docker.internal:3000/")
    assert args[0] == "zap-baseline.py"
    assert args[args.index("-z") + 1] == "-silent"  # no update checks / call-home
    assert "-J" in args and "-I" in args
    assert not any(a in args for a in ("zap-full-scan.py", "-a"))  # no active or alpha rules
    assert runner.SPEC.image_ref == f"zaproxy/zap-stable@{runner.IMAGE_DIGEST}"


def test_runner_zap_via_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_docker(docker: str, image: str, args: list[str], **kw: Any) -> ProcessResult:
        calls.append({"image": image, "args": args, **kw})
        (kw["mounts"][0].host / runner.REPORT_NAME).write_text(load(), encoding="utf-8")
        return ProcessResult([docker], 2, "WARN-NEW: 9", "", 1.0)

    monkeypatch.setattr(runner, "run_docker", fake_docker)
    result = runner.run("http://127.0.0.1:18093/", resolver=docker_resolver())
    assert result.status is CoverageStatus.RAN, result.errors
    assert len(result.findings) == 9
    assert "zap 2.17.1 baseline" in result.coverage_note
    (call,) = calls
    assert call["args"][call["args"].index("-t") + 1] == "http://host.docker.internal:18093/"
    assert call["network"] is True and call["mounts"][0].read_only is False


def test_runner_zap_error_exit_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        runner, "run_docker", lambda *a, **k: ProcessResult(["docker"], 3, "", "ZAP failed", 1.0)
    )
    result = runner.run("http://127.0.0.1:3000/", resolver=docker_resolver())
    assert result.status is CoverageStatus.FAILED
    assert "exited with code 3" in result.errors[0]


def test_runner_zap_skips_when_docker_daemon_is_down(monkeypatch: pytest.MonkeyPatch) -> None:
    stderr = (  # real Docker Desktop message (Windows, Docker Desktop not started)
        "docker: failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine;"
        " check if the path is correct and if the daemon is running"
    )
    monkeypatch.setattr(
        runner, "run_docker", lambda *a, **k: ProcessResult(["docker"], 1, "", stderr, 0.5)
    )
    result = runner.run("http://127.0.0.1:3000/", resolver=docker_resolver())
    assert result.status is CoverageStatus.SKIPPED
    assert "Docker isn't running" in result.coverage_note and result.errors == []


def test_runner_zap_skips_without_docker_or_with_binary() -> None:
    missing = runner.run("http://127.0.0.1/", resolver=ToolResolver(which=lambda _n: None))
    assert missing.status is CoverageStatus.SKIPPED
    binary = ToolResolver(which=lambda n: "/opt/zap/zap.sh" if n == "zap.sh" else None)
    assert binary.resolve(runner.SPEC).mode is ToolMode.BINARY
    local = runner.run("http://127.0.0.1/", resolver=binary)
    assert local.status is CoverageStatus.SKIPPED and "Docker" in local.coverage_note


def test_runner_zap_rejects_non_http() -> None:
    assert runner.run("ftp://x/").status is CoverageStatus.FAILED
