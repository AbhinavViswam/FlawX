"""Finding/Location/Scan contract tests (FX-002)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from flawx.core.fingerprint import compute_fingerprint
from flawx.models import (
    EVIDENCE_MAX_BYTES,
    SCHEMA_VERSION,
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

LOCATIONS: dict[LocationKind, dict[str, Any]] = {
    LocationKind.FILE: {"path": "src/app.js", "line_start": 3, "line_end": 4, "commit": "abc123"},
    LocationKind.URL: {"url": "http://localhost:3000/a?x=1", "method": "post", "parameter": "x"},
    LocationKind.PACKAGE: {
        "package": "lodash",
        "version": "4.17.15",
        "fixed_version": "4.17.21",
        "ecosystem": "npm",
        "path": "package-lock.json",
    },
    LocationKind.IMAGE: {"image": "node:18"},
    LocationKind.DOMAIN: {"domain": "example.com"},
}


def make_finding(location: Location, **overrides: Any) -> Finding:
    data: dict[str, Any] = {
        "fingerprint": compute_fingerprint("FX-JS-001", location, "db.query(sql)"),
        "rule_id": "FX-JS-001",
        "title": "SQL injection",
        "description": "User input reaches a SQL query.",
        "severity": Severity.HIGH,
        "confidence": Confidence.MEDIUM,
        "category": Category.INJECTION,
        "cwe": [89],
        "owasp": ["A03:2021"],
        "location": location,
        "remediation": "Use parameterized queries.",
        "references": [],
        "sources": ["opengrep"],
    }
    data.update(overrides)
    return Finding(**data)


@pytest.mark.parametrize("kind", list(LocationKind))
def test_location_every_kind_round_trips_json(kind: LocationKind) -> None:
    location = Location(kind=kind, **LOCATIONS[kind])
    finding = make_finding(location)
    restored = Finding.model_validate_json(finding.model_dump_json())
    assert restored == finding
    assert restored.location.kind is kind


@pytest.mark.parametrize("kind", list(LocationKind))
def test_location_missing_required_field_rejected(kind: LocationKind) -> None:
    with pytest.raises(ValidationError, match="requires"):
        Location(kind=kind)


def test_location_path_normalized_to_forward_slashes() -> None:
    location = Location(kind=LocationKind.FILE, path=".\\src\\routes\\user.js")
    assert location.path == "src/routes/user.js"


def test_location_line_end_before_start_rejected() -> None:
    with pytest.raises(ValidationError):
        Location(kind=LocationKind.FILE, path="a.js", line_start=5, line_end=2)


def test_location_method_uppercased() -> None:
    assert Location(kind=LocationKind.URL, url="http://x", method="get").method == "GET"


def test_finding_defaults_status_new_and_empty_extra() -> None:
    finding = make_finding(Location(kind=LocationKind.DOMAIN, domain="example.com"))
    assert finding.status is FindingStatus.NEW
    assert finding.extra == {}
    assert finding.tool_rule_id is None


def test_finding_evidence_truncated_to_limit() -> None:
    finding = make_finding(
        Location(kind=LocationKind.FILE, path="a.js"), evidence="é" * EVIDENCE_MAX_BYTES
    )
    assert finding.evidence is not None
    assert len(finding.evidence.encode("utf-8")) <= EVIDENCE_MAX_BYTES
    assert finding.evidence.endswith("[truncated]")


def test_finding_rejects_unknown_severity() -> None:
    with pytest.raises(ValidationError):
        make_finding(Location(kind=LocationKind.FILE, path="a.js"), severity="urgent")


def test_finding_rejects_bad_fingerprint() -> None:
    with pytest.raises(ValidationError):
        make_finding(Location(kind=LocationKind.FILE, path="a.js"), fingerprint="nope")


def test_category_enum_matches_schema() -> None:
    expected = {
        "injection", "xss", "ssrf", "path-traversal", "auth", "access-control", "session",
        "crypto", "secrets", "dependency", "supply-chain", "config", "headers", "tls", "cors",
        "info-disclosure", "container", "iac", "other",
    }  # fmt: skip
    assert {c.value for c in Category} == expected


def test_severity_rank_orders_worst_highest() -> None:
    ranks = [s.rank for s in (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH)]
    assert ranks == sorted(ranks)
    assert Severity.CRITICAL.rank > Severity.HIGH.rank


def test_scan_round_trips_and_normalizes_to_utc() -> None:
    plus_two = timezone(timedelta(hours=2))
    scan = Scan(
        started_at=datetime(2026, 12, 4, 12, 0, tzinfo=plus_two),
        finished_at=datetime(2026, 12, 4, 12, 1, tzinfo=plus_two),
        profile=Profile.QUICK,
        targets=["."],
        findings=[make_finding(Location(kind=LocationKind.FILE, path="a.js"))],
        coverage=[CoverageEntry(unit="gitleaks", status=CoverageStatus.SKIPPED, note="missing")],
        grade=Grade.C,
        summary={Severity.HIGH: 1},
    )
    assert scan.schema_version == SCHEMA_VERSION
    assert scan.started_at.tzinfo == UTC
    assert scan.started_at.hour == 10
    restored = Scan.model_validate_json(scan.model_dump_json())
    assert restored == scan


def test_scan_rejects_naive_datetime() -> None:
    with pytest.raises(ValidationError):
        Scan(
            started_at=datetime(2026, 12, 4),  # deliberately naive
            finished_at=datetime(2026, 12, 4, tzinfo=UTC),
            profile=Profile.QUICK,
            targets=[],
            findings=[],
            coverage=[],
            grade=Grade.A,
            summary={},
        )
