"""SARIF 2.1.0 output for GitHub code scanning and other SARIF viewers. Task: FX-017.

Mapping (the SARIF output is a CONTRACT):
- one run, `tool.driver.name = "FlawX"`, one `reportingDescriptor` per distinct `rule_id`;
- level: critical/high -> error, medium -> warning, low/info -> note;
- rule `properties.security-severity` (GitHub's 0-10 score): critical 9.5, high 8.0, medium 5.5,
  low 3.0, info 0.0; `precision` = confidence; tags = security, category, CWE-n, OWASP id;
- `partialFingerprints["flawx/v1"]` = the FlawX fingerprint;
- `baselineState`: new -> new, existing -> unchanged, fixed -> absent; ignored findings get an
  external, accepted `suppression`;
- file and package (with manifest path) locations become `physicalLocation` relative to
  `%SRCROOT%`; url, domain, image and path-less package locations become `logicalLocations`
  (kind "resource" / "module").
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from flawx import __version__
from flawx.models import Finding, FindingStatus, Location, LocationKind, Scan, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SRCROOT = "%SRCROOT%"
FINGERPRINT_KEY = "flawx/v1"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
_BASELINE_STATE = {
    FindingStatus.NEW: "new",
    FindingStatus.EXISTING: "unchanged",
    FindingStatus.FIXED: "absent",
}


def scan_to_sarif(scan: Scan, source_root: Path | None = None) -> dict[str, Any]:
    """Build the SARIF log as a dict. `source_root` fills `originalUriBaseIds` if given."""
    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for finding in scan.findings:
        if finding.rule_id not in rule_index:
            rule_index[finding.rule_id] = len(rules)
            rules.append(_rule(finding))
        results.append(_result(finding, rule_index[finding.rule_id]))

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "FlawX",
                "version": scan.flawx_version or __version__,
                "semanticVersion": scan.flawx_version or __version__,
                "rules": rules,
            }
        },
        "automationDetails": {"id": f"flawx/{scan.profile.value}/{scan.id}"},
        "invocations": [
            {
                "executionSuccessful": True,
                "startTimeUtc": _utc(scan.started_at.isoformat()),
                "endTimeUtc": _utc(scan.finished_at.isoformat()),
            }
        ],
        "results": results,
        "properties": {
            "flawxScanId": scan.id,
            "profile": scan.profile.value,
            "grade": scan.grade.value,
            "targets": scan.targets,
            "coverage": [entry.model_dump(mode="json") for entry in scan.coverage],
        },
    }
    if source_root is not None:
        run["originalUriBaseIds"] = {SRCROOT: {"uri": _dir_uri(source_root)}}
    return {"$schema": SARIF_SCHEMA_URI, "version": SARIF_VERSION, "runs": [run]}


def scan_to_sarif_json(scan: Scan, source_root: Path | None = None) -> str:
    return json.dumps(scan_to_sarif(scan, source_root), indent=2, ensure_ascii=False) + "\n"


def write_sarif(scan: Scan, path: Path, source_root: Path | None = None) -> Path:
    """Write the SARIF report (UTF-8), creating parent directories. Returns the path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(scan_to_sarif_json(scan, source_root), encoding="utf-8")
    return path


def _rule(finding: Finding) -> dict[str, Any]:
    tags = ["security", finding.category.value]
    tags += [f"CWE-{cwe}" for cwe in finding.cwe]
    tags += [f"OWASP-{item}" for item in finding.owasp]
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": finding.rule_id.replace("-", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description or finding.title},
        "help": {"text": finding.remediation, "markdown": finding.remediation},
        "defaultConfiguration": {"level": _LEVEL[finding.severity]},
        "properties": {
            "tags": tags,
            "precision": finding.confidence.value,
            "security-severity": _SECURITY_SEVERITY[finding.severity],
        },
    }
    if finding.references:
        rule["helpUri"] = finding.references[0]
    return rule


def _result(finding: Finding, index: int) -> dict[str, Any]:
    message = finding.title
    if finding.description:
        message = f"{finding.title}: {finding.description}"
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": index,
        "level": _LEVEL[finding.severity],
        "message": {"text": message},
        "locations": [_location(finding.location)],
        "partialFingerprints": {FINGERPRINT_KEY: finding.fingerprint},
        "properties": {
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "category": finding.category.value,
            "cwe": finding.cwe,
            "owasp": finding.owasp,
            "sources": finding.sources,
            "status": finding.status.value,
        },
    }
    if finding.tool_rule_id:
        result["properties"]["toolRuleId"] = finding.tool_rule_id
    if finding.evidence:
        result["properties"]["evidence"] = finding.evidence
    if finding.status in _BASELINE_STATE:
        result["baselineState"] = _BASELINE_STATE[finding.status]
    else:  # ignored
        result["suppressions"] = [{"kind": "external", "status": "accepted"}]
    return result


def _location(location: Location) -> dict[str, Any]:
    kind = location.kind
    if kind is LocationKind.FILE or (kind is LocationKind.PACKAGE and location.path):
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": location.path, "uriBaseId": SRCROOT}
        }
        if kind is LocationKind.FILE and location.line_start:
            region: dict[str, Any] = {"startLine": location.line_start}
            if location.line_end:
                region["endLine"] = location.line_end
            physical["region"] = region
        result: dict[str, Any] = {"physicalLocation": physical}
        if kind is LocationKind.PACKAGE:
            result["logicalLocations"] = [_package_logical(location)]
        return result
    if kind is LocationKind.PACKAGE:
        return {"logicalLocations": [_package_logical(location)]}
    if kind is LocationKind.URL:
        name = f"{location.method} {location.url}" if location.method else location.url
        return {
            "logicalLocations": [
                {"name": name, "fullyQualifiedName": location.url, "kind": "resource"}
            ]
        }
    value = location.image if kind is LocationKind.IMAGE else location.domain
    return {"logicalLocations": [{"name": value, "fullyQualifiedName": value, "kind": "resource"}]}


def _package_logical(location: Location) -> dict[str, Any]:
    name = location.package or ""
    if location.version:
        name = f"{name}@{location.version}"
    qualified = f"{location.ecosystem}:{name}" if location.ecosystem else name
    return {"name": name, "fullyQualifiedName": qualified, "kind": "module"}


def _utc(iso: str) -> str:
    return iso.replace("+00:00", "Z")


def _dir_uri(path: Path) -> str:
    uri = path.resolve().as_uri()
    return uri if uri.endswith("/") else uri + "/"
