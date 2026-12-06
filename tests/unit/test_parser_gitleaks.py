"""Gitleaks parser + runner (FX-010). Fixtures are real Gitleaks 8.30.1 output (demo app).

The history fixture's Author/Email/Message were replaced with test values.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

import pytest

from flawx.config import DEFAULT_EXCLUDE
from flawx.core.redact import secret_digest
from flawx.models import Category, Confidence, CoverageStatus, Severity
from flawx.parsers.gitleaks import parse
from flawx.runners import gitleaks as runner
from flawx.runners.base import ProcessResult, ToolResolver

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "gitleaks"
REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-express"
FAKE_KEY = "AKIAFLAWXDEMOK3Y7Q2Z"


def load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- parser


def test_parser_gitleaks_maps_working_tree_findings() -> None:
    result = parse(load("demo.json"))
    assert result.errors == []
    by_path = {f.location.path: f for f in result.findings}
    assert len(result.findings) == 6
    aws = by_path["src/config.js"]
    assert aws.rule_id == "FX-SEC-001"
    assert aws.tool_rule_id == "aws-access-token"
    assert aws.severity is Severity.CRITICAL
    assert aws.confidence is Confidence.HIGH
    assert aws.category is Category.SECRETS
    assert aws.cwe == [798]
    assert aws.owasp == ["A07:2021"]
    assert aws.sources == ["gitleaks"]
    assert aws.location.line_start == 5
    assert aws.location.commit is None
    key = by_path["keys/server.key"]
    assert key.rule_id == "FX-SEC-005"
    assert key.severity is Severity.HIGH
    assert key.cwe == [321]
    assert (key.location.line_start, key.location.line_end) == (1, 21)


def test_parser_gitleaks_never_keeps_raw_secrets() -> None:
    raw = load("demo.json") + load("history.json")
    key_body = json.loads(load("demo.json"))[1]["Secret"].splitlines()[1]
    for fixture in ("demo.json", "history.json"):
        for finding in parse(load(fixture), history=fixture == "history.json").findings:
            dumped = finding.model_dump_json()
            assert FAKE_KEY not in dumped
            assert key_body not in dumped
    assert FAKE_KEY in raw  # the fixtures really contain the secrets we must hide


def test_parser_gitleaks_redacts_evidence() -> None:
    by_path = {f.location.path: f for f in parse(load("demo.json")).findings}
    assert by_path["src/config.js"].evidence == "AKIA****"
    pem = by_path["keys/server.key"].evidence or ""
    assert pem.startswith("-----BEGIN RSA PRIVATE KEY-----\n[REDACTED]")
    assert pem.endswith("-----END RSA PRIVATE KEY-----")


def test_parser_gitleaks_history_findings() -> None:
    result = parse(load("history.json"), history=True)
    by_rule = {f.tool_rule_id: f for f in result.findings}
    aws = by_rule["aws-access-token"]
    assert aws.rule_id == "FX-SEC-002"
    assert aws.severity is Severity.HIGH
    assert aws.location.commit and re.fullmatch(r"[0-9a-f]{40}", aws.location.commit)
    assert "commit_date" in aws.extra
    assert by_rule["private-key"].rule_id == "FX-SEC-005"
    dumped = " ".join(f.model_dump_json() for f in result.findings)
    for private in ("FlawX Test", "test@example.test", "test commit"):
        assert private not in dumped  # author, email and message are never kept


def test_parser_gitleaks_fingerprint_follows_secret_not_line() -> None:
    record = json.loads(load("demo.json"))[2]
    moved = dict(record, StartLine=50, EndLine=50)
    other = dict(record, Secret="AKIAFLAWXDEMOOTHER00", Match="AKIAFLAWXDEMOOTHER00")
    a, b, c = (parse(json.dumps([r])).findings[0] for r in (record, moved, other))
    assert a.fingerprint == b.fingerprint
    assert a.fingerprint != c.fingerprint
    assert secret_digest(FAKE_KEY) not in a.model_dump_json()


def test_parser_gitleaks_working_tree_and_history_fingerprints_differ() -> None:
    tree = parse(load("history.json"), history=False).findings
    hist = parse(load("history.json"), history=True).findings
    assert {f.fingerprint for f in tree}.isdisjoint(f.fingerprint for f in hist)


def test_parser_gitleaks_generic_rule_is_medium_confidence_high_severity() -> None:
    record = dict(json.loads(load("demo.json"))[2], RuleID="generic-api-key")
    (finding,) = parse(json.dumps([record])).findings
    assert finding.confidence is Confidence.MEDIUM
    assert finding.severity is Severity.HIGH


def test_parser_gitleaks_empty_output() -> None:
    assert parse(load("empty.json")).findings == []
    assert parse("").findings == []
    assert parse("  \n").errors == []


@pytest.mark.parametrize("bad", ["{not json", '{"a": 1}', "42"])
def test_parser_gitleaks_bad_output_is_an_error_not_a_crash(bad: str) -> None:
    result = parse(bad)
    assert result.findings == []
    assert len(result.errors) == 1


def test_parser_gitleaks_skips_bad_records() -> None:
    good = json.loads(load("demo.json"))[2]
    data = [good, "nope", {"RuleID": "x"}, dict(good, File=""), dict(good, StartLine="7")]
    result = parse(json.dumps(data))
    assert len(result.findings) == 2
    assert result.findings[1].location.line_start is None
    assert len(result.errors) == 3


# ---------------------------------------------------------------- runner


def make_fake_gitleaks(directory: Path, fixture: str, exit_code: int) -> None:
    """A fake `gitleaks` that prints a recorded fixture (stands in for the external tool)."""
    source = FIXTURES / fixture
    if os.name == "nt":
        script = f'@echo off\r\ntype "{source}"\r\nexit /b {exit_code}\r\n'
        (directory / "gitleaks.bat").write_text(script, encoding="utf-8")
    else:
        path = directory / "gitleaks"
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


def test_runner_gitleaks_parses_leaks_exit_code(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_gitleaks(fake_bin, "demo.json", runner.EXIT_LEAKS)
    result = runner.run(tmp_path, resolver=binary_only())
    assert result.status is CoverageStatus.RAN
    assert len(result.findings) == 6
    assert "working tree): 6 findings" in result.coverage_note


def test_runner_gitleaks_no_leaks(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_gitleaks(fake_bin, "empty.json", 0)
    result = runner.run(tmp_path, resolver=binary_only())
    assert result.status is CoverageStatus.RAN
    assert result.findings == []


def test_runner_gitleaks_error_exit_code_fails(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_gitleaks(fake_bin, "empty.json", 1)
    result = runner.run(tmp_path, resolver=binary_only())
    assert result.status is CoverageStatus.FAILED
    assert "exited with code 1" in result.errors[0]


def test_runner_gitleaks_missing_tool_is_skipped(tmp_path: Path) -> None:
    result = runner.run(tmp_path, resolver=ToolResolver(which=lambda _n: None, use_docker=False))
    assert result.status is CoverageStatus.SKIPPED
    assert "install" in result.coverage_note


def test_runner_gitleaks_history_needs_a_repository(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_gitleaks(fake_bin, "history.json", runner.EXIT_LEAKS)
    skipped = runner.run(tmp_path, history=True, resolver=binary_only())
    assert skipped.status is CoverageStatus.SKIPPED
    assert "not in a git repository" in skipped.coverage_note


def test_runner_gitleaks_history_of_a_subfolder(fake_bin: Path, tmp_path: Path) -> None:
    # history.json was recorded from the FlawX repo root, so its paths start with the demo folder.
    make_fake_gitleaks(fake_bin, "history.json", runner.EXIT_LEAKS)
    (tmp_path / ".git").mkdir()
    target = tmp_path / "demo" / "vulnerable-express"
    target.mkdir(parents=True)
    ran = runner.run(target, history=True, resolver=binary_only())
    assert ran.status is CoverageStatus.RAN
    assert sorted(f.location.path for f in ran.findings) == ["keys/server.key", "src/config.js"]
    assert "git history of demo/vulnerable-express/" in ran.coverage_note
    other = tmp_path / "other"
    other.mkdir()
    assert runner.run(other, history=True, resolver=binary_only()).findings == []


def test_runner_gitleaks_find_repo_and_log_opts(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "a" / "b").mkdir(parents=True)
    assert runner.find_repo(tmp_path) == (tmp_path.resolve(), "")
    assert runner.find_repo(tmp_path / "a" / "b") == (tmp_path.resolve(), "a/b")
    assert runner.history_log_opts("a/b") == ["--log-opts", "-- a/b"]
    assert runner.history_log_opts("") == []


def test_runner_gitleaks_rebase_history_paths() -> None:
    data = json.dumps(
        [
            {"File": "web/app/.env", "RuleID": "x"},
            {"File": "webapp/x.js", "RuleID": "y"},  # same prefix letters, different folder
            {"File": "other/y.js", "RuleID": "z"},
            "junk",
        ]
    )
    kept = json.loads(runner.rebase_history_paths(data, "web"))
    assert kept == [{"File": "app/.env", "RuleID": "x"}]
    assert runner.rebase_history_paths("{bad", "web") == "{bad"
    assert runner.rebase_history_paths(data, "") == data


def test_runner_gitleaks_history_via_docker_mounts_repo_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".git").mkdir()
    target = tmp_path / "web"
    target.mkdir()
    calls: list[dict[str, object]] = []

    def fake_docker(docker: str, image: str, args: list[str], **kw: object) -> ProcessResult:
        calls.append({"image": image, "args": args, **kw})
        return ProcessResult(argv=[], returncode=0, stdout="[]", stderr="", duration_s=0.0)

    monkeypatch.setattr(runner, "run_docker", fake_docker)
    resolver = ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)
    result = runner.run(target, history=True, resolver=resolver)
    assert result.status is CoverageStatus.RAN
    (call,) = calls
    assert call["image"] == "zricethezav/gitleaks:v8.30.1"
    assert call["args"][:2] == ["git", "."] and call["args"][-2:] == ["--log-opts", "-- web"]
    mounts = call["mounts"]
    assert mounts[0].host == tmp_path.resolve() and mounts[0].read_only  # type: ignore[index]
    assert call["env"] == runner.DOCKER_GIT_SAFE_ENV


def test_runner_gitleaks_target_must_be_directory(tmp_path: Path) -> None:
    result = runner.run(tmp_path / "missing")
    assert result.status is CoverageStatus.FAILED


def test_runner_gitleaks_pins_docker_image() -> None:
    assert runner.SPEC.image_ref == "zricethezav/gitleaks:v8.30.1"


def test_runner_gitleaks_report_args() -> None:
    args = runner.report_args("dir", "cfg.toml")
    assert args[:2] == ["dir", "."]
    assert args[args.index("--report-path") + 1] == "-"
    assert args[args.index("--exit-code") + 1] == "2"
    assert args[args.index("--config") + 1] == "cfg.toml"


def test_runner_gitleaks_build_config_extends_project_or_default() -> None:
    default = runner.build_config(["node_modules", "dist/"], None)
    assert "useDefault = true" in default
    assert "path =" not in default
    assert default.count("'''(^|") == 2
    project = runner.build_config([], "/src/.gitleaks.toml")
    assert "path = '''/src/.gitleaks.toml'''" in project
    assert "useDefault" not in project and "[allowlist]" not in project


@pytest.mark.parametrize(
    ("pattern", "matches", "misses"),
    [
        (
            "node_modules",
            ["node_modules/a.js", "web/node_modules/x/y.js", "node_modules"],
            ["node_modules_old/a.js", "src/my_node_modules.js"],
        ),
        (".next", [".next/static/a.js", "web\\.next\\b.js"], ["anext/a.js"]),
        ("*.min.js", ["public/app.min.js"], ["public/app.js"]),
    ],
)
def test_runner_gitleaks_exclude_regex(pattern: str, matches: list[str], misses: list[str]) -> None:
    regex = re.compile(runner.exclude_regex(pattern))
    assert all(regex.search(p) for p in matches)
    assert not any(regex.search(p) for p in misses)


# ---------------------------------------------------------------- integration


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not on PATH")
def test_demo_gitleaks_finds_exactly_the_expected_findings() -> None:
    expected = json.loads((DEMO / "expected-findings.json").read_text(encoding="utf-8"))
    wanted = sorted(
        (e["rule_id"], e["path"]) for e in expected["expected"] if e.get("tool") == "gitleaks"
    )
    result = runner.run(DEMO, exclude=list(DEFAULT_EXCLUDE), resolver=binary_only())
    assert result.status is CoverageStatus.RAN, result.errors
    assert sorted((f.rule_id, f.location.path) for f in result.findings) == wanted
    assert all(FAKE_KEY not in f.model_dump_json() for f in result.findings)
