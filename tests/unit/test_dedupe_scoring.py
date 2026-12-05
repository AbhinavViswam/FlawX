"""Dedupe, risk score, summary and grade (FX-015)."""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from flawx.core.dedupe import dedupe, group_key, merge_group
from flawx.core.fingerprint import compute_fingerprint
from flawx.core.scoring import effective_severity, grade, risk_score, sort_findings, summarize
from flawx.models import (
    Category,
    Confidence,
    Finding,
    FindingStatus,
    Grade,
    Location,
    LocationKind,
    Severity,
)

SECRET_LOC = Location(kind=LocationKind.FILE, path="src/config.js", line_start=3, line_end=3)
LODASH = Location(
    kind=LocationKind.PACKAGE,
    path="package-lock.json",
    package="lodash",
    version="4.17.15",
    ecosystem="npm",
)


def finding(
    rule_id: str = "FX-JS-001",
    location: Location | None = None,
    *,
    severity: Severity = Severity.HIGH,
    confidence: Confidence = Confidence.HIGH,
    category: Category = Category.INJECTION,
    cwe: list[int] | None = None,
    sources: list[str] | None = None,
    evidence: str | None = None,
    status: FindingStatus = FindingStatus.NEW,
    **fields: Any,
) -> Finding:
    loc = location or Location(kind=LocationKind.FILE, path="src/db.js", line_start=4)
    data: dict[str, Any] = {
        "fingerprint": compute_fingerprint(rule_id, loc, evidence or fields.get("tool_rule_id")),
        "rule_id": rule_id,
        "title": f"Title {rule_id}",
        "description": "Why it matters.",
        "severity": severity,
        "confidence": confidence,
        "category": category,
        "cwe": [89] if cwe is None else cwe,
        "owasp": ["A03:2021"],
        "location": loc,
        "evidence": evidence,
        "remediation": "Fix it.",
        "references": [f"https://example.test/{rule_id}"],
        "sources": sources or ["opengrep"],
        "status": status,
    }
    data.update(fields)
    return Finding(**data)


def gitleaks_secret() -> Finding:
    return finding(
        "FX-SEC-001",
        SECRET_LOC,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        cwe=[798],
        sources=["gitleaks"],
        tool_rule_id="aws-access-token",
        evidence="AKIA****",
    )


def opengrep_secret() -> Finding:
    return finding(
        "FX-JS-032",
        SECRET_LOC,
        severity=Severity.CRITICAL,
        confidence=Confidence.MEDIUM,
        category=Category.SECRETS,
        cwe=[798, 259],
        sources=["opengrep"],
        evidence='const key = "AKIA..."',
    )


# --- dedupe ---------------------------------------------------------------------------------


def test_dedupe_merges_same_issue_reported_by_two_tools() -> None:
    merged = dedupe([gitleaks_secret(), opengrep_secret()])
    assert len(merged) == 1
    result = merged[0]
    assert result.rule_id == "FX-JS-032"  # highest severity wins
    assert result.severity is Severity.CRITICAL
    assert result.confidence is Confidence.HIGH  # highest of the group
    assert result.sources == ["opengrep", "gitleaks"]
    assert result.cwe == [259, 798]
    assert len(result.references) == 2
    assert result.extra["merged"][0]["rule_id"] == "FX-SEC-001"
    assert result.extra["merged"][0]["tool_rule_id"] == "aws-access-token"


def test_dedupe_result_does_not_depend_on_tool_order() -> None:
    items = [gitleaks_secret(), opengrep_secret(), finding()]
    results = {
        tuple(f.model_dump_json() for f in sorted(dedupe(p), key=lambda f: f.fingerprint))
        for p in itertools.permutations(items)
    }
    assert len(results) == 1


def test_dedupe_collapses_identical_fingerprints() -> None:
    first = finding(sources=["opengrep"])
    merged = dedupe([first, first.model_copy()])
    assert merged == [first]
    assert "merged" not in merged[0].extra


def test_dedupe_identical_fingerprint_from_other_tool_adds_source() -> None:
    first = finding(sources=["gitleaks"])
    second = first.model_copy(update={"sources": ["gitleaks-history"]})
    (merged,) = dedupe([first, second])
    assert sorted(merged.sources) == ["gitleaks", "gitleaks-history"]


def test_dedupe_keeps_different_lines_apart() -> None:
    other_line = Location(kind=LocationKind.FILE, path="src/db.js", line_start=9)
    assert len(dedupe([finding(), finding(location=other_line)])) == 2


def test_dedupe_keeps_different_categories_and_cwes_apart() -> None:
    xss = finding("FX-JS-020", category=Category.XSS, cwe=[79])
    other_cwe = finding("FX-JS-003", cwe=[78])
    assert len(dedupe([finding(), xss, other_cwe])) == 3


def test_dedupe_without_cwe_requires_same_rule() -> None:
    a = finding("FX-NX-006", cwe=[], category=Category.INFO_DISCLOSURE)
    b = finding("FX-NX-009", cwe=[], category=Category.INFO_DISCLOSURE)
    assert len(dedupe([a, b])) == 2
    assert group_key(a) != group_key(b)


def test_dedupe_keeps_two_advisories_for_one_package_apart() -> None:
    cve_a = finding(
        "FX-DEP-001",
        LODASH,
        category=Category.DEPENDENCY,
        cwe=[1321],
        sources=["trivy"],
        tool_rule_id="CVE-2020-8203",
    )
    cve_b = cve_a.model_copy(
        update={
            "tool_rule_id": "CVE-2021-23337",
            "fingerprint": compute_fingerprint("FX-DEP-001", LODASH, "CVE-2021-23337"),
        }
    )
    osv_same = cve_a.model_copy(update={"sources": ["osv-scanner"]})
    merged = dedupe([cve_a, cve_b, osv_same])
    assert len(merged) == 2
    assert sorted(merged[0].sources) == ["osv-scanner", "trivy"]
    assert merged[1].tool_rule_id == "CVE-2021-23337"


def test_dedupe_package_name_and_ecosystem_case_insensitive() -> None:
    upper = LODASH.model_copy(update={"package": "LoDash", "ecosystem": "NPM"})
    a = finding("FX-DEP-001", LODASH, category=Category.DEPENDENCY, tool_rule_id="CVE-1")
    b = finding("FX-DEP-001", upper, category=Category.DEPENDENCY, tool_rule_id="CVE-1")
    assert len(dedupe([a, b])) == 1


def test_dedupe_url_trailing_slash_and_case() -> None:
    a = finding(
        "FX-WEB-001",
        Location(kind=LocationKind.URL, url="http://localhost:3000/", method="get"),
        category=Category.HEADERS,
        cwe=[693],
        sources=["native"],
    )
    b = finding(
        "FX-WEB-001",
        Location(kind=LocationKind.URL, url="http://LOCALHOST:3000", method="GET"),
        category=Category.HEADERS,
        cwe=[693],
        sources=["zap"],
    )
    (merged,) = dedupe([a, b])
    assert sorted(merged.sources) == ["native", "zap"]


def test_dedupe_keeps_first_appearance_order_and_empty_input() -> None:
    xss = finding("FX-JS-020", category=Category.XSS, cwe=[79])
    assert [f.rule_id for f in dedupe([xss, finding()])] == ["FX-JS-020", "FX-JS-001"]
    assert dedupe([]) == []


def test_dedupe_takes_evidence_from_other_finding_when_primary_has_none() -> None:
    primary = finding(severity=Severity.CRITICAL, sources=["a"])
    other = finding("FX-JS-099", severity=Severity.LOW, sources=["b"], evidence="db.query(x)")
    merged = merge_group([other, primary])
    assert merged.rule_id == "FX-JS-001"
    assert merged.evidence == "db.query(x)"


def test_dedupe_merge_group_rejects_empty() -> None:
    with pytest.raises(ValueError):
        merge_group([])


# --- scoring --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "confidence", "expected"),
    [
        (Severity.CRITICAL, Confidence.HIGH, 10.0),
        (Severity.HIGH, Confidence.MEDIUM, 4.9),
        (Severity.MEDIUM, Confidence.LOW, 1.6),
        (Severity.LOW, Confidence.HIGH, 1.0),
        (Severity.INFO, Confidence.HIGH, 0.0),
    ],
)
def test_scoring_risk_score(severity: Severity, confidence: Confidence, expected: float) -> None:
    assert risk_score(finding(severity=severity, confidence=confidence)) == expected


def test_scoring_low_confidence_counts_one_step_lower() -> None:
    assert effective_severity(finding(severity=Severity.CRITICAL, confidence=Confidence.LOW)) is (
        Severity.HIGH
    )
    assert effective_severity(finding(severity=Severity.INFO, confidence=Confidence.LOW)) is (
        Severity.INFO
    )
    assert effective_severity(finding(severity=Severity.HIGH, confidence=Confidence.MEDIUM)) is (
        Severity.HIGH
    )


def many(severity: Severity, count: int, confidence: Confidence = Confidence.HIGH) -> list[Finding]:
    return [
        finding(
            f"FX-T-{i:03d}",
            Location(kind=LocationKind.FILE, path=f"f{i}.js", line_start=1),
            severity=severity,
            confidence=confidence,
        )
        for i in range(count)
    ]


@pytest.mark.parametrize(
    ("findings", "expected"),
    [
        ([], Grade.A),
        (many(Severity.LOW, 10) + many(Severity.INFO, 3), Grade.A),
        (many(Severity.MEDIUM, 1), Grade.B),
        (many(Severity.HIGH, 1), Grade.C),
        (many(Severity.HIGH, 2), Grade.C),
        (many(Severity.HIGH, 3), Grade.D),
        (many(Severity.HIGH, 4), Grade.D),
        (many(Severity.HIGH, 5), Grade.F),
        (many(Severity.CRITICAL, 1), Grade.F),
        (many(Severity.CRITICAL, 1, Confidence.LOW), Grade.C),
        (many(Severity.HIGH, 1, Confidence.LOW), Grade.B),
    ],
)
def test_scoring_grade(findings: list[Finding], expected: Grade) -> None:
    assert grade(findings) is expected


def test_scoring_grade_and_summary_ignore_fixed_and_ignored() -> None:
    findings = [
        finding(severity=Severity.CRITICAL, status=FindingStatus.FIXED),
        finding("FX-JS-002", severity=Severity.CRITICAL, status=FindingStatus.IGNORED),
        finding("FX-JS-003", severity=Severity.MEDIUM, status=FindingStatus.EXISTING),
    ]
    assert grade(findings) is Grade.B
    assert summarize(findings) == {
        Severity.CRITICAL: 0,
        Severity.HIGH: 0,
        Severity.MEDIUM: 1,
        Severity.LOW: 0,
        Severity.INFO: 0,
    }


def test_scoring_summary_lists_every_severity_worst_first() -> None:
    summary = summarize(many(Severity.HIGH, 2) + many(Severity.INFO, 1))
    assert list(summary) == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]
    assert summary[Severity.HIGH] == 2
    assert summary[Severity.INFO] == 1


def test_scoring_sort_findings_worst_first_and_stable() -> None:
    low = finding("FX-JS-010", severity=Severity.LOW)
    crit = finding("FX-JS-011", severity=Severity.CRITICAL, confidence=Confidence.MEDIUM)
    high = finding("FX-JS-012", severity=Severity.HIGH)
    ordered = sort_findings([low, high, crit])
    # critical x medium (7.0) ties with high x high (7.0); the higher severity goes first.
    assert [f.rule_id for f in ordered] == ["FX-JS-011", "FX-JS-012", "FX-JS-010"]
    assert sort_findings(reversed(ordered)) == ordered


def test_dedupe_cwe_overlap_is_transitive_but_disjoint_cwes_stay_apart() -> None:
    a = finding("FX-A-001", cwe=[1, 2], sources=["a"])
    b = finding("FX-B-001", cwe=[2, 3], sources=["b"])
    c = finding("FX-C-001", cwe=[3], sources=["c"])
    d = finding("FX-D-001", cwe=[4], sources=["d"])
    merged = dedupe([a, d, c, b])
    assert len(merged) == 2
    assert sorted(merged[0].sources) == ["a", "b", "c"]
    assert merged[0].cwe == [1, 2, 3]
    assert merged[1].sources == ["d"]


def test_dedupe_keeps_merge_history_across_both_passes() -> None:
    first = finding(
        "FX-SEC-001", SECRET_LOC, category=Category.SECRETS, cwe=[798], sources=["gitleaks"]
    )
    twin = first.model_copy(update={"sources": ["gitleaks-history"]})
    opengrep = opengrep_secret()
    (merged,) = dedupe([first, twin, opengrep])
    assert merged.rule_id == "FX-JS-032"
    assert sorted(merged.sources) == ["gitleaks", "gitleaks-history", "opengrep"]
    absorbed_sources = sorted(s for m in merged.extra["merged"] for s in m["sources"])
    assert absorbed_sources == ["gitleaks", "gitleaks-history"]


# ---------------------------------------------------------------- URL findings (ADR-016)


def url_finding(rule_id: str, cwe: int, source: str, tool_rule: str | None = None) -> Finding:
    loc = Location(kind=LocationKind.URL, url="http://127.0.0.1:3000/", method="GET")
    return finding(
        rule_id,
        loc,
        category=Category.HEADERS,
        cwe=[cwe],
        sources=[source],
        tool_rule_id=tool_rule,
        evidence=f"{rule_id}-{tool_rule}",
    )


def test_dedupe_url_findings_need_the_same_rule() -> None:
    csp = url_finding("FX-WEB-001", 693, "web-passive")
    nosniff = url_finding("FX-WEB-004", 693, "web-passive")
    assert len(dedupe([csp, nosniff])) == 2  # same URL + CWE, different issues


def test_dedupe_url_same_rule_across_tools_merges() -> None:
    native = url_finding("FX-WEB-001", 693, "web-passive")
    zap = url_finding("FX-WEB-001", 693, "zap-baseline", "zap-10038")
    (merged,) = dedupe([native, zap])
    assert sorted(merged.sources) == ["web-passive", "zap-baseline"]


def test_dedupe_umbrella_rule_needs_same_tool_rule() -> None:
    a = url_finding("FX-WEB-026", 497, "zap-baseline", "zap-10036")
    b = url_finding("FX-WEB-026", 497, "zap-baseline", "zap-10037")
    assert len(dedupe([a, b])) == 2
