"""Dashboard finding filters (FX-031)."""

from __future__ import annotations

from flawx.dashboard.filters import FindingFilter, options_for
from flawx.models import Category, FindingStatus, Location, LocationKind, Severity

from .scan_fakes import make_finding

SQL = make_finding("FX-JS-001", Severity.HIGH, path="src/db.js")
CMD = make_finding("FX-JS-003", Severity.CRITICAL, path="src/tools.js", cwe=78)
XSS = make_finding("FX-JS-020", Severity.MEDIUM, path="web/Comment.jsx", cwe=79).model_copy(
    update={"category": Category.XSS, "sources": ["opengrep", "zap"]}
)
DEP = make_finding("FX-DEP-001", Severity.LOW, cwe=1321).model_copy(
    update={
        "category": Category.DEPENDENCY,
        "sources": ["trivy"],
        "tool_rule_id": "CVE-2020-8203",
        "status": FindingStatus.IGNORED,
        "location": Location(kind=LocationKind.PACKAGE, package="lodash", version="4.17.15"),
    }
)
ALL = [SQL, CMD, XSS, DEP]


def ids(filter_: FindingFilter) -> list[str]:
    return [f.rule_id for f in filter_.apply(ALL)]


def test_dashboard_filters_empty_matches_everything() -> None:
    empty = FindingFilter.from_params()
    assert not empty.active
    assert ids(empty) == ["FX-JS-001", "FX-JS-003", "FX-JS-020", "FX-DEP-001"]


def test_dashboard_filters_or_within_field_and_across_fields() -> None:
    assert ids(FindingFilter.from_params(severity=["high", "critical"])) == [
        "FX-JS-001",
        "FX-JS-003",
    ]
    both = FindingFilter.from_params(severity=["high", "medium"], category=["xss"])
    assert ids(both) == ["FX-JS-020"]


def test_dashboard_filters_source_status_and_search() -> None:
    assert ids(FindingFilter.from_params(source=["zap"])) == ["FX-JS-020"]
    assert ids(FindingFilter.from_params(status=["ignored"])) == ["FX-DEP-001"]
    assert ids(FindingFilter.from_params(query="LODASH")) == ["FX-DEP-001"]  # case-insensitive
    assert ids(FindingFilter.from_params(query="cve-2020-8203")) == ["FX-DEP-001"]
    assert ids(FindingFilter.from_params(query="tools.js")) == ["FX-JS-003"]
    assert FindingFilter.from_params(query="   ").active is False


def test_dashboard_filters_ignore_unknown_values() -> None:
    weird = FindingFilter.from_params(severity=["nope"], category=["?"], status=["x"], source=[""])
    assert not weird.active
    assert len(FindingFilter.from_params(query="x" * 500).query) == 200


def test_dashboard_filters_options_only_present_values() -> None:
    options = options_for(ALL)
    assert options.severities == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
    assert options.categories == [Category.DEPENDENCY, Category.INJECTION, Category.XSS]
    assert options.sources == ["fake", "opengrep", "trivy", "zap"]
    assert options.statuses == [FindingStatus.NEW, FindingStatus.IGNORED]
    assert options_for([]).severities == []
