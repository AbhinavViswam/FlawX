"""Nuclei parser + runner (FX-046).

The fixture is real Nuclei 3.11.1 JSONL output from a FlawX test template against a local server
(template-path anonymised; the extracted key is a fake demo key)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from flawx.models import Category, Confidence, CoverageStatus, Severity
from flawx.parsers.nuclei import TAKEOVER_RULE, UMBRELLA_RULE, parse
from flawx.runners import nuclei as runner
from flawx.runners.base import ProcessResult, ToolMode, ToolResolver, parse_version

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "nuclei" / "results.jsonl"
FAKE_KEY = "sk_test_FLAWXDEMOFAKE00000000"


def load() -> str:
    return FIXTURE.read_text(encoding="utf-8")


def record() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(load().splitlines()[0])
    return data


# ---------------------------------------------------------------- parser


def test_parser_nuclei_maps_result() -> None:
    result = parse(load())
    assert result.errors == []
    (finding,) = result.findings
    assert finding.rule_id == UMBRELLA_RULE
    assert finding.tool_rule_id == "nuclei:flawx-test-env-exposure"
    assert finding.severity is Severity.HIGH and finding.confidence is Confidence.HIGH
    assert finding.category is Category.INFO_DISCLOSURE
    assert finding.cwe == [538]
    assert finding.location.url == "http://127.0.0.1:18095/.env"
    assert finding.location.parameter == "env-file" or finding.location.parameter is None
    assert finding.sources == ["nuclei"]
    assert finding.remediation == "Block access to dotfiles in the web server."
    assert all(r.startswith("https://") for r in finding.references)


def test_parser_nuclei_masks_extracted_values() -> None:
    (finding,) = parse(load()).findings
    assert FAKE_KEY not in finding.model_dump_json()
    assert "sk_t****" in (finding.evidence or "")
    assert FAKE_KEY in load()  # the fixture really has the value we must hide


def test_parser_nuclei_takeover_and_cve() -> None:
    takeover = dict(record(), **{"template-id": "aws-bucket-takeover"})
    takeover["info"] = dict(record()["info"], tags=["takeover", "aws"], severity="high")
    cve = dict(record(), **{"template-id": "CVE-2021-41773"})
    cve["info"] = dict(
        record()["info"],
        name="Apache 2.4.49 path traversal",
        tags="cve,cve2021,apache",
        severity="critical",
        classification={"cve-id": ["cve-2021-41773"], "cwe-id": ["cwe-22"]},
    )
    findings = parse("\n".join(json.dumps(r) for r in (takeover, cve))).findings
    by_tool = {f.tool_rule_id: f for f in findings}
    assert by_tool["nuclei:aws-bucket-takeover"].rule_id == TAKEOVER_RULE
    c = by_tool["nuclei:CVE-2021-41773"]
    assert c.rule_id == UMBRELLA_RULE and c.severity is Severity.CRITICAL
    assert c.title == "Apache 2.4.49 path traversal (CVE-2021-41773)"
    assert c.category is Category.DEPENDENCY and c.cwe == [22] and c.owasp == ["A06:2021"]


def test_parser_nuclei_skips_noise_and_bad_lines() -> None:
    good = load().splitlines()[0]
    text = "\n".join(["[INF] banner", good, good, "{not json", '{"info": {}}', ""])
    result = parse(text)
    assert len(result.findings) == 1  # duplicate line collapsed, banner ignored
    assert len(result.errors) == 2


def test_parser_nuclei_low_severity_is_medium_confidence() -> None:
    low = dict(record())
    low["info"] = dict(record()["info"], severity="low")
    (finding,) = parse(json.dumps(low)).findings
    assert finding.confidence is Confidence.MEDIUM


# ---------------------------------------------------------------- runner


def test_runner_nuclei_args_are_safe_and_private() -> None:
    args = runner.build_args("http://127.0.0.1:3000/", rate_limit=50)
    joined = " ".join(args)
    assert args[args.index("-tags") + 1] == ",".join(runner.SAFE_TAGS)
    excluded = args[args.index("-etags") + 1].split(",")
    for tag in ("intrusive", "dos", "fuzz", "bruteforce", "default-login"):
        assert tag in excluded
    for flag in ("-ni", "-duc", "-or", "-ot", "-jsonl", "-nc"):
        assert flag in args
    assert "-dashboard" not in joined and "-pd" not in args and "-dast" not in args
    assert args[args.index("-rl") + 1] == "50"
    assert args[args.index("-severity") + 1] == "low,medium,high,critical"
    custom = runner.build_args("http://x/", rate_limit=5, templates=[Path("t")])
    assert "-tags" not in custom and custom[custom.index("-t") + 1] == "t"


def make_resolver() -> ToolResolver:
    return ToolResolver(
        which=lambda n: "/bin/nuclei" if n == "nuclei" else None,
        use_docker=False,
        version_probe=lambda path, args: "3.11.1",
    )


def test_runner_nuclei_parses_output_and_rate_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake(argv: list[str], **kw: Any) -> ProcessResult:
        calls.append(list(argv))
        return ProcessResult(argv, 0, load(), "", 1.0)

    monkeypatch.setattr(runner, "run_command", fake)
    local = runner.run("http://127.0.0.1:18095/", resolver=make_resolver())
    assert local.status is CoverageStatus.RAN and len(local.findings) == 1
    assert "nuclei 3.11.1" in local.coverage_note and "local rate 50/s" in local.coverage_note
    assert calls[-1][calls[-1].index("-pt") + 1] == "http"  # no DNS templates for local targets
    public = runner.run(
        "https://app.example.test/",
        resolver=make_resolver(),
        resolve=lambda host: ["93.184.216.34"],
    )
    assert "public rate 5/s" in public.coverage_note
    assert calls[-1][calls[-1].index("-rl") + 1] == "5"
    assert calls[-1][calls[-1].index("-pt") + 1] == "http,dns"


def test_runner_nuclei_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        runner, "run_command", lambda argv, **kw: ProcessResult(argv, 1, "", "boom", 1.0)
    )
    failed = runner.run("http://127.0.0.1/", resolver=make_resolver())
    assert failed.status is CoverageStatus.FAILED and "exited with code 1" in failed.errors[0]
    monkeypatch.setattr(
        runner,
        "run_command",
        # real Nuclei 3.11.1 behaviour with no templates downloaded: exit 1 + [FTL]
        lambda argv, **kw: ProcessResult(
            argv, 1, "", "[FTL] Could not run nuclei: no templates provided for scan", 1.0
        ),
    )
    missing = runner.run("http://127.0.0.1/", resolver=make_resolver())
    assert missing.status is CoverageStatus.SKIPPED and "update-templates" in missing.coverage_note


def test_runner_nuclei_skips_without_binary_and_in_docker_mode() -> None:
    none = runner.run("http://127.0.0.1/", resolver=ToolResolver(which=lambda _n: None))
    assert none.status is CoverageStatus.SKIPPED
    docker = ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)
    assert docker.resolve(runner.SPEC).mode is ToolMode.DOCKER
    assert "Docker" in runner.run("http://127.0.0.1/", resolver=docker).coverage_note


def test_runner_nuclei_rejects_bad_targets() -> None:
    assert runner.run("ftp://x/").status is CoverageStatus.FAILED
    unresolved = runner.run(
        "https://nowhere.invalid/", resolver=make_resolver(), resolve=lambda host: []
    )
    assert unresolved.status is CoverageStatus.FAILED


def test_runner_nuclei_version_output_is_parsed() -> None:
    output = "[\x1b[34mINF\x1b[0m] Nuclei Engine Version: v3.11.1\n[INF] Nuclei Config Directory: x"
    assert parse_version(output) == "3.11.1"
