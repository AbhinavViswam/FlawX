"""Opengrep parser + runner tests (FX-012). Uses real Opengrep 2.1.0 output; no network."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

from flawx.models import Category, Confidence, CoverageStatus, LocationKind, Profile, Severity
from flawx.parsers.opengrep import count_languages, language_summary, parse
from flawx.runners import opengrep as runner
from flawx.runners.base import ToolResolver

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "opengrep"
RULES = FIXTURES / "rules"


def load(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- parser


def test_parser_opengrep_maps_findings() -> None:
    result = parse(load("findings.json"))
    assert result.version == "2.1.0"
    assert result.files_scanned == 2
    assert result.errors == []
    assert [f.rule_id for f in result.findings] == ["FX-JS-001", "FX-JS-001", "FX-JS-003",
                                                    "unmapped-eval"]  # fmt: skip

    sqli = result.findings[0]
    assert sqli.tool_rule_id == "flawx-js-001-sql-concat"
    assert sqli.title == "SQL query built with string concatenation from user input."
    assert sqli.severity is Severity.HIGH
    assert sqli.confidence is Confidence.HIGH
    assert sqli.category is Category.INJECTION
    assert sqli.cwe == [89]
    assert sqli.owasp == ["A03:2021"]
    assert sqli.references[0].startswith("https://cheatsheetseries.owasp.org/")
    assert sqli.sources == ["opengrep"]
    assert sqli.location.kind is LocationKind.FILE
    assert sqli.location.path == "src/db.js"
    assert (sqli.location.line_start, sqli.location.line_end) == (4, 4)
    assert sqli.evidence is not None
    assert "req.params.id" in sqli.evidence
    assert sqli.extra["check_id"] == "rules.flawx-js-001-sql-concat"


def test_parser_opengrep_metadata_overrides_and_string_cwe() -> None:
    exec_finding = parse(load("findings.json")).findings[2]
    assert exec_finding.severity is Severity.CRITICAL  # flawx-severity wins over ERROR
    assert exec_finding.confidence is Confidence.MEDIUM
    assert exec_finding.cwe == [78]  # cwe given as a plain string
    assert exec_finding.location.path == "src/run.js"


def test_parser_opengrep_unmapped_rule_still_reported() -> None:
    unmapped = parse(load("findings.json")).findings[3]
    assert unmapped.rule_id == "unmapped-eval"
    assert unmapped.severity is Severity.MEDIUM  # WARNING
    assert unmapped.confidence is Confidence.MEDIUM
    assert unmapped.category is Category.OTHER
    assert unmapped.cwe == []
    assert unmapped.remediation  # default text, never empty


def test_parser_opengrep_fingerprints_unique_and_stable() -> None:
    first = [f.fingerprint for f in parse(load("findings.json")).findings]
    second = [f.fingerprint for f in parse(load("findings.json")).findings]
    assert first == second
    assert len(set(first)) == len(first)


def test_parser_opengrep_empty_output() -> None:
    result = parse(load("empty.json"))
    assert result.findings == []
    assert result.errors == []
    assert result.files_scanned == 1


def test_parser_opengrep_partial_parse_error_keeps_findings() -> None:
    result = parse(load("partial-parse-error.json"))
    assert [f.location.path for f in result.findings] == ["src/ok.js"]
    assert len(result.errors) == 1
    assert "PartialParsing" in result.errors[0]
    assert "src/broken.js" in result.errors[0]


def test_parser_opengrep_invalid_rule_error() -> None:
    result = parse(load("invalid-rule.json"))
    assert result.findings == []
    assert "Rule parse error" in result.errors[0]


@pytest.mark.parametrize("output", ["", "not json", "[]", "null", "{}"])
def test_parser_opengrep_never_crashes_on_garbage(output: str) -> None:
    result = parse(output)
    assert result.findings == []


def test_parser_opengrep_skips_bad_records_and_ignored_results() -> None:
    import json

    data = json.loads(load("findings.json"))
    good = data["results"][0]
    ignored = json.loads(json.dumps(good))
    ignored["extra"]["is_ignored"] = True
    data["results"] = [{"check_id": "x"}, "garbage", ignored, good]
    result = parse(json.dumps(data))
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "FX-JS-001"


def test_parser_opengrep_relativizes_absolute_paths(tmp_path: Path) -> None:
    import json

    data = json.loads(load("findings.json"))
    data["results"] = data["results"][:1]
    data["results"][0]["path"] = str(tmp_path / "src" / "db.js")
    result = parse(json.dumps(data), root=tmp_path)
    assert result.findings[0].location.path == "src/db.js"


# ---------------------------------------------------------------- runner


def make_fake_opengrep(directory: Path, fixture: str, exit_code: int = 0) -> None:
    """A fake `opengrep` that prints a recorded fixture (stands in for the external tool)."""
    source = FIXTURES / fixture
    if os.name == "nt":
        script = f'@echo off\r\ntype "{source}"\r\nexit /b {exit_code}\r\n'
        (directory / "opengrep.bat").write_text(script, encoding="utf-8")
    else:
        path = directory / "opengrep"
        path.write_text(f"#!/bin/sh\ncat '{source}'\nexit {exit_code}\n", encoding="utf-8")
        path.chmod(0o755)


@pytest.fixture
def fake_bin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    return bin_dir


def test_runner_opengrep_build_argv_uses_local_rules_and_excludes(tmp_path: Path) -> None:
    argv = runner.build_argv("opengrep", tmp_path, ["node_modules", "dist"])
    assert argv[:2] == ["opengrep", "scan"]
    assert argv[argv.index("--config") + 1] == str(tmp_path.resolve())
    assert "--json" in argv
    assert argv.count("--exclude") == 2
    assert argv[-1] == "."
    assert "auto" not in argv


def test_runner_opengrep_skipped_when_missing() -> None:
    result = runner.run(FIXTURES / "project", resolver=ToolResolver(which=lambda _n: None))
    assert result.status is CoverageStatus.SKIPPED
    assert "install" in result.coverage_note


def test_runner_opengrep_skipped_without_rules(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_opengrep(fake_bin, "findings.json")
    empty_rules = tmp_path / "rules"
    (empty_rules / "tests").mkdir(parents=True)
    (empty_rules / "tests" / "x.yml").write_text("rules: []\n", encoding="utf-8")
    result = runner.run(FIXTURES / "project", rules_dir=empty_rules)
    assert result.status is CoverageStatus.SKIPPED
    assert "FX-013" in result.coverage_note


def test_runner_opengrep_runs_fake_binary(fake_bin: Path) -> None:
    make_fake_opengrep(fake_bin, "findings.json")
    result = runner.run(FIXTURES / "project", rules_dir=RULES, exclude=["node_modules"])
    assert result.status is CoverageStatus.RAN
    assert len(result.findings) == 4
    assert result.errors == []
    assert "2 files scanned (JavaScript/TypeScript 2), 4 findings" in result.coverage_note


def test_runner_opengrep_bad_exit_code_marks_failed(fake_bin: Path) -> None:
    make_fake_opengrep(fake_bin, "invalid-rule.json", exit_code=2)
    result = runner.run(FIXTURES / "clean", rules_dir=RULES)
    assert result.status is CoverageStatus.FAILED
    assert any("exited with code 2" in e for e in result.errors)
    assert any("Rule parse error" in e for e in result.errors)


def test_runner_opengrep_missing_target_fails(fake_bin: Path, tmp_path: Path) -> None:
    make_fake_opengrep(fake_bin, "empty.json")
    result = runner.run(tmp_path / "nope", rules_dir=RULES)
    assert result.status is CoverageStatus.FAILED


def test_runner_opengrep_default_rules_dir_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(runner.RULES_ENV_VAR, str(tmp_path))
    assert runner.default_rules_dir() == tmp_path
    monkeypatch.delenv(runner.RULES_ENV_VAR)
    assert runner.default_rules_dir().parts[-2:] == ("rules", "opengrep")


# ---------------------------------------------------------------- integration (real tool)


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep not on PATH")
def test_runner_opengrep_real_tool_matches_fixture() -> None:
    result = runner.run(FIXTURES / "project", rules_dir=RULES, exclude=["node_modules"])
    expected = parse(load("findings.json")).findings
    assert result.status is CoverageStatus.RAN
    assert [f.fingerprint for f in result.findings] == [f.fingerprint for f in expected]


# ---------------------------------------------------------------- secret redaction (FX-027)


def secret_result(lines: str, metavars: dict[str, object] | None) -> str:
    """One Opengrep result of a `secrets` rule, as real Opengrep 2.1.0 reports it."""
    return json.dumps(
        {
            "version": "2.1.0",
            "results": [
                {
                    "check_id": "rules.fx-js-032-hardcoded-secret",
                    "path": "src/auth.js",
                    "start": {"line": 9, "col": 3, "offset": 0},
                    "end": {"line": 9, "col": 80, "offset": 80},
                    "extra": {
                        "message": "Hard-coded secret.",
                        "lines": lines,
                        "metavars": metavars or {},
                        "severity": "ERROR",
                        "metadata": {
                            "flawx-check-id": "FX-JS-032",
                            "flawx-category": "secrets",
                            "cwe": ["CWE-798"],
                            "owasp": ["A07:2021"],
                            "confidence": "HIGH",
                            "remediation": "Use an env var.",
                        },
                    },
                }
            ],
            "errors": [],
        }
    )


JWT_LINE = '  const token = jwt.sign(user, "flawx-demo-fake-jwt-secret", { expiresIn: "1h" });'


def test_parser_opengrep_masks_captured_secret() -> None:
    metavars = {
        "$JWT": {"abstract_content": "jwt"},
        "$SECRET": {"abstract_content": "flawx-demo-fake-jwt-secret"},
    }
    (finding,) = parse(secret_result(JWT_LINE, metavars)).findings
    assert finding.category is Category.SECRETS
    assert finding.evidence == 'const token = jwt.sign(user, "flaw****", { expiresIn: "1h" });'
    assert "flawx-demo-fake-jwt-secret" not in finding.model_dump_json()


def test_parser_opengrep_masks_all_long_literals_without_metavar() -> None:
    (finding,) = parse(secret_result(JWT_LINE, None)).findings
    assert finding.evidence == 'const token = jwt.sign(user, "flaw****", { expiresIn: "1h" });'
    line = r"key = 'abc\'defghijk' + `template-secret-1`"  # escaped quote inside a literal
    (other,) = parse(secret_result(line, None)).findings
    assert other.evidence == r"key = 'abc\****' + `temp****`"  # mask keeps 4 chars


def test_parser_opengrep_secret_fingerprint_depends_on_secret_not_raw_text() -> None:
    def fingerprint(secret: str) -> str:
        line = JWT_LINE.replace("flawx-demo-fake-jwt-secret", secret)
        meta = {"$SECRET": {"abstract_content": secret}}
        return parse(secret_result(line, meta)).findings[0].fingerprint

    a = fingerprint("flawx-demo-fake-jwt-secret")
    assert a == fingerprint("flawx-demo-fake-jwt-secret")
    assert a != fingerprint("flawx-demo-other-secret-1")  # same masked text, other secret


def test_parser_opengrep_non_secret_rules_keep_evidence() -> None:
    data = json.loads(secret_result(JWT_LINE, None))
    data["results"][0]["extra"]["metadata"]["flawx-category"] = "injection"
    (finding,) = parse(json.dumps(data)).findings
    assert "flawx-demo-fake-jwt-secret" in (finding.evidence or "")


# ---------------------------------------------------------------- profiles (FX-025, ADR-015)


def make_rules(root: Path) -> Path:
    rules = root / "rules"
    rules.mkdir()
    for name, profile in [("q", "Q"), ("s", "S"), ("d", "D"), ("none", None)]:
        meta = f"\n      flawx-profile: {profile}" if profile else ""
        (rules / f"{name}.yml").write_text(
            f"rules:\n  - id: {name}\n    metadata:\n      flawx-check-id: FX-T-001{meta}\n",
            encoding="utf-8",
        )
    (rules / "broken.yml").write_text("rules: [", encoding="utf-8")
    return rules


def test_runner_opengrep_select_rules_by_profile(tmp_path: Path) -> None:
    rules = make_rules(tmp_path)

    def names(profile: Profile) -> list[str]:
        return sorted(p.stem for p in runner.select_rule_files(rules, profile))

    assert names(Profile.QUICK) == ["q"]
    assert names(Profile.STANDARD) == ["broken", "none", "q", "s"]  # missing tag -> S
    assert names(Profile.DEEP) == ["broken", "d", "none", "q", "s"]


def test_runner_opengrep_build_argv_with_rule_files(tmp_path: Path) -> None:
    files = [tmp_path / "a.yml", tmp_path / "b.yml"]
    argv = runner.build_argv("opengrep", files, [])
    assert argv.count("--config") == 2
    assert argv[argv.index("--config") + 1] == str(files[0].resolve())


def test_runner_opengrep_quick_profile_note(tmp_path: Path, fake_bin: Path) -> None:
    make_fake_opengrep(fake_bin, "findings.json")
    rules = make_rules(tmp_path)
    result = runner.run(
        FIXTURES / "project",
        rules_dir=rules,
        profile=Profile.QUICK,
        resolver=ToolResolver(use_docker=False),
    )
    assert result.status is CoverageStatus.RAN
    assert "1 of 5 rules (quick profile)" in result.coverage_note
    full = runner.run(
        FIXTURES / "project",
        rules_dir=rules,
        profile=Profile.DEEP,
        resolver=ToolResolver(use_docker=False),
    )
    assert "profile" not in full.coverage_note  # all rules: no note


# ---------------------------------------------------------------- packaged rules (FX-024)


def test_runner_opengrep_default_rules_dir_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(runner.RULES_ENV_VAR, raising=False)
    packaged = tmp_path / "pkg" / "rules" / "opengrep"
    monkeypatch.setattr(runner, "PACKAGED_RULES_DIR", packaged)
    assert runner.default_rules_dir() == runner.SOURCE_RULES_DIR  # source tree (dev install)
    packaged.mkdir(parents=True)
    assert runner.default_rules_dir() == packaged  # installed wheel
    monkeypatch.setenv(runner.RULES_ENV_VAR, str(tmp_path / "custom"))
    assert runner.default_rules_dir() == tmp_path / "custom"


def test_runner_opengrep_wheel_includes_rules() -> None:
    import tomllib

    repo = Path(__file__).resolve().parents[2]
    config = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    include = config["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    assert include["rules/opengrep"] == "flawx/rules/opengrep"
    assert repo / "rules" / "opengrep" == runner.SOURCE_RULES_DIR
    assert runner.PACKAGED_RULES_DIR.parts[-3:] == ("flawx", "rules", "opengrep")


def test_parser_opengrep_masks_secrets_in_any_category() -> None:
    line = 'app.use(session({ secret: "flawx-demo-fake-session-secret", resave: false }));'
    data = json.loads(secret_result(line, None))
    data["results"][0]["extra"]["metadata"]["flawx-category"] = "session"
    (finding,) = parse(json.dumps(data)).findings
    assert finding.evidence == 'app.use(session({ secret: "flaw****", resave: false }));'
    assert "flawx-demo-fake-session-secret" not in finding.model_dump_json()


@pytest.mark.parametrize(
    ("line", "masked"),
    [
        ('const cfg = { password: "hunter2hunter2" };', 'const cfg = { password: "hunt****" };'),
        ("apiKey = 'abcd1234efgh'", "apiKey = 'abcd****'"),
        ('{"client_secret": "s3cr3t-value-1"}', '{"client_secret": "s3cr****"}'),
        ('res.cookie("token", token)', 'res.cookie("token", token)'),  # no literal value: unchanged
        ('const name = "not sensitive";', 'const name = "not sensitive";'),
    ],
)
def test_parser_opengrep_mask_sensitive_assignments(line: str, masked: str) -> None:
    from flawx.parsers.opengrep import mask_sensitive_assignments

    assert mask_sensitive_assignments(line) == masked


def test_parser_opengrep_counts_languages_of_scanned_files() -> None:
    result = parse((FIXTURES / "findings.json").read_text(encoding="utf-8"))
    assert result.languages == {"JavaScript/TypeScript": 2}


def test_count_languages_groups_extensions_and_skips_unknown() -> None:
    paths: list[object] = [
        "app.py",
        "pkg\\models.PY",
        "web/index.tsx",
        "a.mjs",
        "b.py",
        "README.md",
        "Dockerfile",
        42,
    ]
    counts = count_languages(paths)
    assert counts == {"Python": 3, "JavaScript/TypeScript": 2}
    assert list(counts) == ["Python", "JavaScript/TypeScript"]
    assert language_summary(counts) == "Python 3, JavaScript/TypeScript 2"
    assert language_summary({}) == ""
