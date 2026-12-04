"""Finding filters for the dashboard's scan page. Task: FX-031.

Pure functions, so they're easy to test and reuse. Within one field the selected values are OR-ed
(e.g. severity high OR critical); different fields are AND-ed. An empty selection means "all".
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import TypeVar

from flawx.models import Category, Finding, FindingStatus, Severity
from flawx.report.html import format_location

E = TypeVar("E", Severity, Category, FindingStatus)


@dataclass(frozen=True)
class FindingFilter:
    severity: frozenset[Severity] = frozenset()
    category: frozenset[Category] = frozenset()
    source: frozenset[str] = frozenset()
    status: frozenset[FindingStatus] = frozenset()
    query: str = ""

    @property
    def active(self) -> bool:
        return bool(self.severity or self.category or self.source or self.status or self.query)

    @classmethod
    def from_params(
        cls,
        severity: Iterable[str] = (),
        category: Iterable[str] = (),
        source: Iterable[str] = (),
        status: Iterable[str] = (),
        query: str | None = None,
    ) -> FindingFilter:
        """Build from query-string values. Unknown values are ignored, never an error."""
        return cls(
            severity=frozenset(_enum_values(Severity, severity)),
            category=frozenset(_enum_values(Category, category)),
            source=frozenset(s for s in source if s),
            status=frozenset(_enum_values(FindingStatus, status)),
            query=(query or "").strip()[:200],
        )

    def matches(self, finding: Finding) -> bool:
        if self.severity and finding.severity not in self.severity:
            return False
        if self.category and finding.category not in self.category:
            return False
        if self.source and not self.source.intersection(finding.sources):
            return False
        if self.status and finding.status not in self.status:
            return False
        if self.query:
            haystack = " ".join(
                [
                    finding.rule_id,
                    finding.tool_rule_id or "",
                    finding.title,
                    format_location(finding.location),
                ]
            ).lower()
            if self.query.lower() not in haystack:
                return False
        return True

    def apply(self, findings: Iterable[Finding]) -> list[Finding]:
        return [f for f in findings if self.matches(f)]


@dataclass(frozen=True)
class FilterOptions:
    """The values present in a scan, so the filter form only offers useful choices."""

    severities: list[Severity] = field(default_factory=list)
    categories: list[Category] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    statuses: list[FindingStatus] = field(default_factory=list)


def options_for(findings: Sequence[Finding]) -> FilterOptions:
    return FilterOptions(
        severities=[s for s in Severity if any(f.severity is s for f in findings)],
        categories=sorted({f.category for f in findings}, key=lambda c: c.value),
        sources=sorted({s for f in findings for s in f.sources}),
        statuses=[s for s in FindingStatus if any(f.status is s for f in findings)],
    )


def _enum_values(enum: type[E], values: Iterable[str]) -> list[E]:
    found: list[E] = []
    for value in values:
        try:
            found.append(enum(value))
        except ValueError:
            continue
    return found
