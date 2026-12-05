"""JSON and SARIF output tests (FX-017)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from flawx.core.fingerprint import compute_fingerprint
from flawx.models import (
    Category,
    Confidence,
    CoverageEntry,
    CoverageStatus,
    Finding,
    FindingStatus,
    Grade,
    Location,
    LocationKind,
    Profile,
    Scan,
    Severity,
)
from flawx.report.json_out import load_json, scan_to_json, write_json
from flawx.report.sarif import FINGERPRINT_KEY, SARIF_VERSION, scan_to_sarif, write_sarif


def finding(
    rule_id: str,
    location: Location,
    severity: Severity = Severity.HIGH,
    status: FindingStatus = FindingStatus.NEW,
    **extra: Any,
) -> Finding:
    data: dict[str, Any] = {
        "fingerprint": compute_fingerprint(rule_id, location, rule_id),
        "rule_id": rule_id,
        "title": f"Title {rule_id}",
        "description": "Why it matters.",
        "severity": severity,
        "confidence": Confidence.HIGH,
        "category": Category.INJECTION,
        "cwe": [89],
        "owasp": ["A03:2021"],
        "location": location,
        "remediation": "Fix it like this.",
        "references": ["https://owasp.org/Top10/"],
        "sources": ["opengrep"],
        "status": status,
    }
    data.update(extra)
    return Finding(**data)


@pytest.fixture
def scan() -> Scan:
    file_loc = Location(kind=LocationKind.FILE, path="src/db.js", line_start=4, line_end=6)
    findings = [
        finding("FX-JS-001", file_loc, evidence="db.query(sql)", tool_rule_id="fx.sqli"),
        finding("FX-JS-001", file_loc.model_copy(update={"path": "src/b.js"}),
                status=FindingStatus.EXISTING),
        finding("FX-DEP-001", Location(kind=LocationKind.PACKAGE, package="lodash",
                version="4.17.15", ecosystem="npm", path="package-lock.json"),
                severity=Severity.CRITICAL),
        finding("FX-DEP-002", Location(kind=LocationKind.PACKAGE, package="evil", ecosystem="npm"),
                severity=Severity.MEDIUM, status=FindingStatus.FIXED),
        finding("FX-WEB-001", Location(kind=LocationKind.URL, url="http://localhost:3000/",
                method="GET"), severity=Severity.LOW, status=FindingStatus.IGNORED),
        finding("FX-WEB-021", Location(kind=LocationKind.DOMAIN, domain="example.com"),
                severity=Severity.INFO),
        finding("FX-CT-007", Location(kind=LocationKind.IMAGE, image="node:18")),
    ]  # fmt: skip
    return Scan(
        started_at=datetime(2026, 12, 4, 10, 0, tzinfo=UTC),
        finished_at=datetime(2026, 12, 4, 10, 2, tzinfo=UTC),
        profile=Profile.STANDARD,
        targets=["."],
        findings=findings,
        coverage=[CoverageEntry(unit="zap", status=CoverageStatus.SKIPPED, note="no Docker")],
        grade=Grade.D,
        summary={Severity.CRITICAL: 1, Severity.HIGH: 3},
    )


def sarif_run(scan: Scan, **kwargs: Any) -> dict[str, Any]:
    log = scan_to_sarif(scan, **kwargs)
    return dict(log["runs"][0])


def test_json_round_trips_through_file(scan: Scan, tmp_path: Path) -> None:
    path = write_json(scan, tmp_path / "out" / "flawx-results.json")
    assert load_json(path) == scan


def test_json_contains_schema_version_and_all_fields(scan: Scan) -> None:
    data = json.loads(scan_to_json(scan))
    assert data["schema_version"] == "1"
    assert data["findings"][0]["location"]["kind"] == "file"
    assert "evidence" in data["findings"][1]  # always present, even when null


def test_sarif_top_level_shape(scan: Scan) -> None:
    log = scan_to_sarif(scan)
    assert log["version"] == SARIF_VERSION
    assert log["$schema"].endswith("sarif-2.1.0.json")
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "FlawX"
    assert len(run["results"]) == len(scan.findings)
    assert run["invocations"][0]["startTimeUtc"].endswith("Z")
    assert run["properties"]["grade"] == "D"


def test_sarif_rules_are_unique_and_indexed(scan: Scan) -> None:
    run = sarif_run(scan)
    rules = run["tool"]["driver"]["rules"]
    ids = [rule["id"] for rule in rules]
    assert len(ids) == len(set(ids)) == 6
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_sarif_rule_metadata(scan: Scan) -> None:
    rule = sarif_run(scan)["tool"]["driver"]["rules"][0]
    assert rule["id"] == "FX-JS-001"
    assert rule["helpUri"] == "https://owasp.org/Top10/"
    assert rule["help"]["text"] == "Fix it like this."
    assert rule["properties"]["security-severity"] == "8.0"
    assert rule["properties"]["precision"] == "high"
    assert {"security", "injection", "CWE-89", "OWASP-A03:2021"} <= set(rule["properties"]["tags"])


@pytest.mark.parametrize(
    ("index", "level"),
    [(0, "error"), (2, "error"), (3, "warning"), (4, "note"), (5, "note")],
)
def test_sarif_levels_follow_severity(scan: Scan, index: int, level: str) -> None:
    assert sarif_run(scan)["results"][index]["level"] == level


def test_sarif_file_location_has_region_and_fingerprint(scan: Scan) -> None:
    result = sarif_run(scan)["results"][0]
    physical = result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {"uri": "src/db.js", "uriBaseId": "%SRCROOT%"}
    assert physical["region"] == {"startLine": 4, "endLine": 6}
    assert result["partialFingerprints"][FINGERPRINT_KEY] == scan.findings[0].fingerprint
    assert result["properties"]["evidence"] == "db.query(sql)"
    assert result["properties"]["toolRuleId"] == "fx.sqli"


def test_sarif_package_with_manifest_is_physical_and_logical(scan: Scan) -> None:
    location = sarif_run(scan)["results"][2]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "package-lock.json"
    assert "region" not in location["physicalLocation"]
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "npm:lodash@4.17.15"


@pytest.mark.parametrize(
    ("index", "name"),
    [(3, "evil"), (4, "GET http://localhost:3000/"), (5, "example.com"), (6, "node:18")],
)
def test_sarif_non_file_locations_are_logical(scan: Scan, index: int, name: str) -> None:
    location = sarif_run(scan)["results"][index]["locations"][0]
    assert "physicalLocation" not in location
    assert location["logicalLocations"][0]["name"] == name


def test_sarif_baseline_state_and_suppression(scan: Scan) -> None:
    results = sarif_run(scan)["results"]
    assert results[0]["baselineState"] == "new"
    assert results[1]["baselineState"] == "unchanged"
    assert results[3]["baselineState"] == "absent"
    assert "baselineState" not in results[4]
    assert results[4]["suppressions"] == [{"kind": "external", "status": "accepted"}]


def test_sarif_source_root_sets_base_uri(scan: Scan, tmp_path: Path) -> None:
    run = sarif_run(scan, source_root=tmp_path)
    uri = run["originalUriBaseIds"]["%SRCROOT%"]["uri"]
    assert uri.startswith("file:///")
    assert uri.endswith("/")
    assert "originalUriBaseIds" not in sarif_run(scan)


def test_sarif_written_file_is_valid_utf8_json(scan: Scan, tmp_path: Path) -> None:
    path = write_sarif(scan, tmp_path / "flawx.sarif")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["runs"][0]["results"][0]["ruleId"] == "FX-JS-001"


def test_sarif_empty_scan(scan: Scan) -> None:
    empty = scan.model_copy(update={"findings": []})
    run = sarif_run(empty)
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []


# ---------------------------------------------------------------- schema validation (FX-023)

SARIF_SCHEMA = Path(__file__).resolve().parents[1] / "fixtures" / "sarif" / "sarif-2.1.0.json"


def sarif_validator() -> Any:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
    jsonschema.Draft7Validator.check_schema(schema)
    return jsonschema.Draft7Validator(schema)


def schema_errors(document: dict[str, Any]) -> list[str]:
    validator = sarif_validator()
    return [
        f"{'/'.join(str(p) for p in error.absolute_path)}: {error.message}"
        for error in validator.iter_errors(document)
    ]


def test_sarif_validates_against_official_schema(scan: Scan) -> None:
    assert schema_errors(scan_to_sarif(scan)) == []


def test_sarif_with_source_root_validates(scan: Scan, tmp_path: Path) -> None:
    assert schema_errors(scan_to_sarif(scan, source_root=tmp_path)) == []


def test_sarif_empty_scan_validates(scan: Scan) -> None:
    empty = scan.model_copy(update={"findings": [], "coverage": []})
    assert schema_errors(scan_to_sarif(empty)) == []


def test_sarif_schema_catches_a_broken_document(scan: Scan) -> None:
    document = scan_to_sarif(scan)
    document["runs"][0]["results"][0]["level"] = "catastrophic"  # not a SARIF level
    del document["version"]
    errors = schema_errors(document)
    assert any("level" in e for e in errors)
    assert any("version" in e for e in errors)
