"""Merges duplicate findings across tools. Task: FX-015.

Two passes, both order-independent so the result (and its fingerprints, which baselines rely
on) does not depend on which tool finished first:

1. **Same fingerprint**: the same rule at the same normalized location with the same evidence
   (e.g. one issue reported twice, or history and working-tree secret scans overlapping).
2. **Same issue, different tools**: findings with the same category and location (see
   `group_key`) whose CWE sets **overlap** (e.g. Gitleaks `[798]` and an Opengrep rule
   `[798, 259]`). Overlap is transitive within a group. To stay conservative:
   - findings **without** CWEs only merge with findings of the same `rule_id`;
   - package findings must also share the advisory (`tool_rule_id`), so two CVEs in one package
     version stay separate. Matching CVE vs GHSA aliases across tools is future work.
   File locations match on path + `line_start` (+ commit); URLs use `normalize_url`.

The kept ("primary") finding is the one with the highest severity, then confidence, then the
smallest fingerprint. It keeps its own fingerprint, rule_id, title and texts. The merged finding
gets the highest severity and confidence of the group, the union of `sources`, `cwe`, `owasp`
and `references`, and `extra["merged"]` lists the other findings it absorbed.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Sequence
from typing import Any

from flawx.core.fingerprint import normalize_url
from flawx.models import Confidence, Finding, Location, LocationKind

_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}

GroupKey = tuple[Hashable, ...]
# Catch-all rules for a tool's unmapped results (Nuclei templates, ZAP alerts): FX-WEB-025/026.
UMBRELLA_RULES = frozenset({"FX-WEB-025", "FX-WEB-026", "FX-ACT-001"})  # +ZAP active (FX-060)


def location_key(location: Location) -> GroupKey:
    """The part of a location that identifies "the same place" across tools."""
    kind = location.kind
    if kind is LocationKind.FILE:
        return (kind, location.path, location.line_start, location.commit)
    if kind is LocationKind.URL:
        return (kind, normalize_url(location.url or ""), location.method, location.parameter)
    if kind is LocationKind.PACKAGE:
        return (
            kind,
            (location.ecosystem or "").lower(),
            (location.package or "").lower(),
            location.version,
            location.path,
        )
    if kind is LocationKind.IMAGE:
        return (kind, location.image)
    return (kind, (location.domain or "").lower().rstrip("."))


def group_key(finding: Finding) -> GroupKey:
    """Findings can only merge (pass 2) when their keys are equal and their CWEs overlap."""
    key: GroupKey = (finding.category, *location_key(finding.location))
    if not finding.cwe:
        key += ("rule", finding.rule_id)
    if finding.location.kind is LocationKind.PACKAGE:
        key += ("advisory", finding.tool_rule_id or finding.rule_id)
    if finding.location.kind is LocationKind.URL:
        # ADR-016: many different web issues share a CWE (e.g. 693 for CSP *and* nosniff), so URL
        # findings only merge with the same FlawX rule. Tools map their alerts to FlawX rules;
        # catch-all rules (a tool's unmapped alerts) also need the same tool rule.
        key += ("rule", finding.rule_id)
        if finding.rule_id in UMBRELLA_RULES:
            key += ("tool-rule", finding.tool_rule_id)
    return key


def _primary_order(finding: Finding) -> tuple[int, int, str, tuple[str, ...]]:
    """Sort key: the first element of a sorted group is the primary finding."""
    return (
        -finding.severity.rank,
        -_CONFIDENCE_RANK[finding.confidence],
        finding.fingerprint,
        tuple(finding.sources),
    )


def _union(lists: Iterable[Sequence[Any]]) -> list[Any]:
    seen: dict[Any, None] = {}
    for items in lists:
        for item in items:
            seen.setdefault(item, None)
    return list(seen)


def _history(finding: Finding) -> list[dict[str, Any]]:
    """`extra["merged"]` entries for an absorbed finding, including what it absorbed earlier.

    Its own entry lists only the sources that are not already credited in that earlier history.
    """
    earlier: list[dict[str, Any]] = list(finding.extra.get("merged", []))
    credited = {source for entry in earlier for source in entry.get("sources", [])}
    own = {
        "fingerprint": finding.fingerprint,
        "rule_id": finding.rule_id,
        "tool_rule_id": finding.tool_rule_id,
        "sources": [s for s in finding.sources if s not in credited],
    }
    return [own, *earlier]


def merge_group(group: Sequence[Finding]) -> Finding:
    """Merge findings that describe the same issue into one."""
    if not group:
        raise ValueError("cannot merge an empty group")
    ordered = sorted(group, key=_primary_order)
    primary = ordered[0]
    if len(ordered) == 1:
        return primary

    others = ordered[1:]
    extra = dict(primary.extra)
    absorbed = [
        entry
        for f in others
        if f.fingerprint != primary.fingerprint or f.sources != primary.sources
        for entry in _history(f)
    ]
    if absorbed:
        extra["merged"] = [*extra.get("merged", []), *absorbed]

    return primary.model_copy(
        update={
            "confidence": max((f.confidence for f in ordered), key=lambda c: _CONFIDENCE_RANK[c]),
            "cwe": sorted(set(_union(f.cwe for f in ordered))),
            "owasp": sorted(set(_union(f.owasp for f in ordered))),
            "references": _union(f.references for f in ordered),
            "sources": _union(f.sources for f in ordered),
            "evidence": primary.evidence or next((f.evidence for f in others if f.evidence), None),
            "extra": extra,
        }
    )


def _group_by(
    findings: Iterable[Finding], key: Callable[[Finding], Hashable]
) -> list[list[Finding]]:
    groups: dict[Hashable, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(key(finding), []).append(finding)
    return list(groups.values())


def _split_by_cwe_overlap(group: Sequence[Finding]) -> list[list[Finding]]:
    """Connected components of `group` where an edge means "share at least one CWE".

    Findings without CWEs (same rule, see `group_key`) form one component together.
    Components keep the order in which their first member appeared.
    """
    parent = list(range(len(group)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[int | None, int] = {}
    for index, finding in enumerate(group):
        cwes: list[int | None] = list(finding.cwe) or [None]
        for cwe in cwes:
            if cwe in owner:
                parent[find(index)] = find(owner[cwe])
            else:
                owner[cwe] = index

    components: dict[int, list[Finding]] = {}
    for index, finding in enumerate(group):
        components.setdefault(find(index), []).append(finding)
    return sorted(components.values(), key=lambda c: group.index(c[0]))


def dedupe(findings: Iterable[Finding]) -> list[Finding]:
    """Merge duplicates. Merged findings keep the order in which they first appeared."""
    by_fingerprint = [merge_group(g) for g in _group_by(findings, lambda f: f.fingerprint)]
    return [
        merge_group(component)
        for group in _group_by(by_fingerprint, group_key)
        for component in _split_by_cwe_overlap(group)
    ]
