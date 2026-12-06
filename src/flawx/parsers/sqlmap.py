"""sqlmap CSV results (`--results-file`) -> Findings (FX-ACT-003). Task: FX-061.

sqlmap's `--results-file` writes a CSV with columns:
`Target URL,Place,Parameter,Technique(s),Note(s)`

Each row is one injectable parameter -> `FX-ACT-003` (critical, CWE-89, OWASP A03:2021).
Never raises: malformed rows are skipped with a warning.
"""

from __future__ import annotations

import csv
import io
import logging
from dataclasses import dataclass, field

from flawx.core.fingerprint import compute_fingerprint
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

logger = logging.getLogger(__name__)

SOURCE = "sqlmap"
RULE_ID = "FX-ACT-003"
_TECHNIQUES = {
    "B": "boolean-based blind",
    "E": "error-based",
    "U": "UNION query",
    "S": "stacked queries",
    "T": "time-based blind",
    "Q": "inline queries",
}
_HTTP_PLACES = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
REF = "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"


@dataclass
class SqlmapParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _describe_techniques(codes: str) -> str:
    names = [_TECHNIQUES[c] for c in codes.upper() if c in _TECHNIQUES]
    if not names:
        return codes.strip() or "unknown"
    return f"{', '.join(names)} ({codes.strip().upper()})"


def parse(output: str) -> SqlmapParseResult:
    """Parse sqlmap `--results-file` CSV text into `Finding` objects. Never raises."""
    result = SqlmapParseResult()
    text = output.lstrip("\ufeff").strip()
    if not text:
        return result
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None or not {"Target URL", "Place", "Parameter"} <= set(
        reader.fieldnames
    ):
        result.errors.append("sqlmap results CSV is missing required headers")
        return result

    seen: set[str] = set()
    for index, row in enumerate(reader, start=1):
        url = (row.get("Target URL") or "").strip()
        place = (row.get("Place") or "").strip()
        param = (row.get("Parameter") or "").strip()
        techniques = (row.get("Technique(s)") or "").strip()
        note = (row.get("Note(s)") or "").strip()
        if not url or not param:
            result.errors.append(f"skipped sqlmap row {index}: missing Target URL or Parameter")
            continue
        method = place.upper() if place.upper() in _HTTP_PLACES else "GET"
        location = Location(kind=LocationKind.URL, url=url, method=method, parameter=param)
        fp = compute_fingerprint(RULE_ID, location, f"sqlmap:{place}:{param}")
        if fp in seen:
            continue
        seen.add(fp)
        tech_desc = _describe_techniques(techniques)
        evidence = f"Place: {place or 'GET'}; Parameter: {param}; Techniques: {tech_desc}"
        if note:
            evidence += f"; Note: {note}"
        result.findings.append(
            Finding(
                fingerprint=fp,
                rule_id=RULE_ID,
                tool_rule_id=f"sqlmap-{techniques.lower() or 'sqli'}",
                title=f"SQL injection in `{param}` ({place or 'GET'})",
                description=(
                    f"sqlmap confirmed SQL injection on `{param}` ({place or 'GET'}) using "
                    f"{tech_desc}. Attackers can read, modify or delete database records."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                category=Category.INJECTION,
                cwe=[89],
                owasp=["A03:2021"],
                location=location,
                evidence=evidence,
                remediation=(
                    "Use parameterized queries / prepared statements (e.g. `$1`, `?` placeholders, "
                    "or an ORM query builder) instead of string concatenation or template literals."
                ),
                references=[REF],
                sources=[SOURCE],
            )
        )
    return result
