"""FlawX Opengrep rule pack checks (FX-013, FX-097).

One folder per language under rules/opengrep/ (ADR-027). The unit tests only read the YAML, so
they need no tools. The integration test runs `opengrep test` per language folder, which checks
every `ruleid:` / `ok:` annotation (`//` comments for JS/TS, `#` for Python) in
rules/opengrep/tests/.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from flawx.models import Category, Confidence, Severity
from flawx.runners.base import run_command

REPO = Path(__file__).resolve().parents[2]
RULES_DIR = REPO / "rules" / "opengrep"
# language folder -> (allowed `languages:` values, comment marker in test files, check-ID prefixes)
LANGUAGE_PACKS: dict[str, tuple[frozenset[str], str, tuple[str, ...]]] = {
    "javascript": (
        frozenset({"javascript", "typescript", "js", "ts"}),
        "//",
        ("FX-JS-", "FX-NX-"),
    ),
    "python": (frozenset({"python", "py"}), "#", ("FX-PY-",)),
}
TESTS_DIR = RULES_DIR / "tests"
CHECKS_MD = REPO / "docs" / "CHECKS.md"

REQUIRED_METADATA = ("flawx-check-id", "cwe", "owasp", "confidence", "remediation")
# Q-profile code checks that are native checks, not Opengrep rules (see docs/TASKS.md FX-021).
NATIVE_CHECKS = {"FX-NX-003"}


def rule_files() -> list[Path]:
    return sorted(p for pack in LANGUAGE_PACKS for p in (RULES_DIR / pack).glob("*.yml"))


def pack_of(path: Path) -> tuple[frozenset[str], str, tuple[str, ...]]:
    return LANGUAGE_PACKS[path.parent.name]


def load_rules(path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    rules = data["rules"]
    assert isinstance(rules, list)
    return rules


def checks_catalogue() -> dict[str, dict[str, str]]:
    """CHECKS.md rows: id -> {severity, profile, cwe}."""
    rows: dict[str, dict[str, str]] = {}
    for line in CHECKS_MD.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and re.fullmatch(r"FX-[A-Z]+-\d{3}", cells[0]):
            rows[cells[0]] = {"cwe": cells[2], "severity": cells[3], "profile": cells[4]}
    return rows


def all_rules() -> list[tuple[Path, dict[str, Any]]]:
    return [(path, rule) for path in rule_files() for rule in load_rules(path)]


@pytest.mark.parametrize("pack", sorted(LANGUAGE_PACKS))
def test_rules_opengrep_pack_is_not_empty(pack: str) -> None:
    assert len(list((RULES_DIR / pack).glob("*.yml"))) >= 11


def test_rules_opengrep_every_language_folder_is_known() -> None:
    folders = {p.name for p in RULES_DIR.iterdir() if p.is_dir() and p.name != "tests"}
    assert folders == set(LANGUAGE_PACKS)


@pytest.mark.parametrize("path", rule_files(), ids=lambda p: p.stem)
def test_rules_opengrep_one_rule_per_file_named_after_it(path: Path) -> None:
    rules = load_rules(path)
    assert len(rules) == 1
    assert rules[0]["id"] == path.stem


@pytest.mark.parametrize(("path", "rule"), all_rules(), ids=lambda v: getattr(v, "stem", ""))
def test_rules_opengrep_metadata_complete_and_valid(path: Path, rule: dict[str, Any]) -> None:
    meta = rule.get("metadata", {})
    missing = [key for key in REQUIRED_METADATA if not meta.get(key)]
    assert not missing, f"{path.name} lacks metadata: {missing}"
    assert rule["severity"] in {"ERROR", "WARNING", "INFO"}
    assert set(rule["languages"]) <= pack_of(path)[0]
    Confidence(str(meta["confidence"]).lower())
    if "flawx-severity" in meta:
        Severity(meta["flawx-severity"])
    if "flawx-category" in meta:
        Category(meta["flawx-category"])
    for cwe in meta["cwe"] if isinstance(meta["cwe"], list) else [meta["cwe"]]:
        assert re.match(r"CWE-\d+", cwe)
    for item in meta["owasp"]:
        assert re.match(r"A\d{2}:2021", item)
    for ref in meta.get("references", []):
        assert ref.startswith("https://")


@pytest.mark.parametrize(("path", "rule"), all_rules(), ids=lambda v: getattr(v, "stem", ""))
def test_rules_opengrep_match_checks_catalogue(path: Path, rule: dict[str, Any]) -> None:
    meta = rule["metadata"]
    catalogue = checks_catalogue()
    check_id = meta["flawx-check-id"]
    assert check_id in catalogue, f"{check_id} is not in docs/CHECKS.md"
    row = catalogue[check_id]
    assert meta.get("flawx-severity", "") == row["severity"]
    assert meta.get("flawx-profile") == row["profile"], "flawx-profile must match CHECKS.md"
    cwe_numbers = {int(n) for n in re.findall(r"CWE-(\d+)", str(meta["cwe"]))}
    assert int(row["cwe"]) in cwe_numbers
    assert path.stem.startswith(check_id.lower())
    assert check_id.startswith(pack_of(path)[2]), "check ID prefix must match the language"


@pytest.mark.parametrize("path", rule_files(), ids=lambda p: p.stem)
def test_rules_opengrep_have_annotated_test_file(path: Path) -> None:
    tests = [p for p in TESTS_DIR.glob(f"{path.stem}.*") if p.suffix != ".yml"]
    assert len(tests) == 1, f"expected one test file for {path.stem}"
    text = tests[0].read_text(encoding="utf-8")
    comment = pack_of(path)[1]
    assert f"{comment} ruleid: {path.stem}" in text
    assert f"{comment} ok: {path.stem}" in text


def test_rules_opengrep_cover_every_quick_profile_code_check() -> None:
    implemented = {rule["metadata"]["flawx-check-id"] for _, rule in all_rules()}
    quick = {
        check_id
        for check_id, row in checks_catalogue().items()
        if check_id.startswith(("FX-JS-", "FX-NX-", "FX-PY-")) and row["profile"] == "Q"
    }
    assert quick - NATIVE_CHECKS <= implemented


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("opengrep") is None, reason="opengrep not on PATH")
@pytest.mark.parametrize("pack", sorted(LANGUAGE_PACKS))
def test_rules_opengrep_annotations_pass_opengrep_test(pack: str) -> None:
    opengrep = shutil.which("opengrep")
    assert opengrep is not None
    config = RULES_DIR / pack
    result = run_command([opengrep, "test", "--config", str(config), str(TESTS_DIR)], timeout=600)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "All tests passed" in output
