"""Nuclei JSONL (`-jsonl -or -ot`) -> Findings. Task: FX-046.

Each line is one result: `template-id`, `info` (name, severity, description, reference,
remediation, tags, classification.cwe-id/cve-id), `type`, `host`, `matched-at`, `matcher-name`,
`extracted-results`. Tested with Nuclei 3.11.1.

Mapping:
- Subdomain-takeover templates (tag `takeover`) -> FX-WEB-023, everything else -> FX-WEB-025
  (umbrella rule; `tool_rule_id` = `nuclei:<template-id>`, so dedupe never merges two different
  templates, ADR-016).
- Severity from `info.severity` (unknown -> info). Confidence: high for critical/high/medium
  results, medium for low/info.
- Category from the template's tags (exposure/config/panel/cve/takeover...).
- `extracted-results` may contain secrets (exposed keys, tokens), so every value is masked.

Never raises: bad lines are skipped with a warning.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.redact import mask
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

logger = logging.getLogger(__name__)

SOURCE = "nuclei"
TAKEOVER_RULE = "FX-WEB-023"
UMBRELLA_RULE = "FX-WEB-025"
MAX_EXTRACTED = 5
_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}
_CATEGORY_BY_TAG = (
    ("takeover", Category.CONFIG),
    ("cve", Category.DEPENDENCY),
    ("panel", Category.ACCESS_CONTROL),
    ("exposure", Category.INFO_DISCLOSURE),
    ("disclosure", Category.INFO_DISCLOSURE),
    ("misconfig", Category.CONFIG),
    ("config", Category.CONFIG),
    ("ssl", Category.TLS),
    ("tls", Category.TLS),
)
_URL = re.compile(r"https?://\S+")


@dataclass
class NucleiParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v is not None]
    return [s.strip() for s in str(value).split(",") if s.strip()]


def _cwes(classification: Mapping[str, Any]) -> list[int]:
    found = set()
    for item in _as_list(classification.get("cwe-id")):
        match = re.search(r"(\d+)", item)
        if match:
            found.add(int(match.group(1)))
    return sorted(found)


def _map_back(url: str, scanned_url: str | None, original_url: str | None) -> str:
    if not scanned_url or not original_url:
        return url
    scanned, original, parts = urlsplit(scanned_url), urlsplit(original_url), urlsplit(url)
    if parts.netloc.lower() == scanned.netloc.lower() and scanned.netloc != original.netloc:
        return urlunsplit((parts.scheme, original.netloc, parts.path, parts.query, parts.fragment))
    return url


def parse(
    output: str,
    *,
    scanned_url: str | None = None,
    original_url: str | None = None,
    umbrella: str = UMBRELLA_RULE,
    source: str = SOURCE,
) -> NucleiParseResult:
    result = NucleiParseResult()
    seen: set[str] = set()
    for number, line in enumerate(output.splitlines(), start=1):
        text = line.strip()
        if not text or not text.startswith("{"):
            continue  # nuclei may print banners/progress on other lines
        try:
            record = json.loads(text)
            finding = _finding(record, scanned_url, original_url, umbrella, source)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            logger.warning("skipping nuclei line %d: %s", number, exc)
            result.errors.append(f"skipped nuclei line {number}: {exc}")
            continue
        if finding.fingerprint not in seen:  # same template + URL reported twice
            seen.add(finding.fingerprint)
            result.findings.append(finding)
    return result


def _finding(
    record: Mapping[str, Any],
    scanned_url: str | None = None,
    original_url: str | None = None,
    umbrella: str = UMBRELLA_RULE,
    source: str = SOURCE,
) -> Finding:
    if not isinstance(record, Mapping):
        raise TypeError("line is not an object")
    template = str(record["template-id"])
    info = record.get("info") or {}
    if not isinstance(info, Mapping):
        raise TypeError("info is not an object")
    tags = [t.lower() for t in _as_list(info.get("tags"))]
    classification = info.get("classification") or {}
    if not isinstance(classification, Mapping):
        classification = {}
    url = str(record.get("matched-at") or record.get("url") or record.get("host") or "")
    if not url:
        raise ValueError("no matched-at/host")
    if "://" not in url:
        url = f"https://{url}" if record.get("type") != "dns" else f"dns://{url}"
    url = _map_back(url, scanned_url, original_url)

    rule_id = TAKEOVER_RULE if "takeover" in tags and umbrella == UMBRELLA_RULE else umbrella
    severity = _SEVERITY.get(str(info.get("severity", "")).lower(), Severity.INFO)
    confidence = (
        Confidence.HIGH
        if severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
        else Confidence.MEDIUM
    )
    category = next((c for tag, c in _CATEGORY_BY_TAG if tag in tags), Category.OTHER)
    matcher = str(record.get("matcher-name") or "")
    extracted = [mask(v) for v in _as_list(record.get("extracted-results"))[:MAX_EXTRACTED]]
    evidence_parts = [f"template {template}"]
    if matcher:
        evidence_parts.append(f"matcher {matcher}")
    if extracted:
        evidence_parts.append("extracted: " + ", ".join(extracted))
    references = [
        u.rstrip(".,)") for ref in _as_list(info.get("reference")) for u in _URL.findall(ref)
    ]
    cve = _as_list(classification.get("cve-id"))
    name = str(info.get("name") or template)
    title = f"{name} ({', '.join(c.upper() for c in cve)})" if cve else name
    location = Location(kind=LocationKind.URL, url=url, method="GET", parameter=matcher or None)
    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, f"nuclei:{template}"),
        rule_id=rule_id,
        tool_rule_id=f"nuclei:{template}",
        title=title,
        description=str(info.get("description") or name).strip()[:1500],
        severity=severity,
        confidence=confidence,
        category=category,
        cwe=_cwes(classification),
        owasp=["A06:2021"] if cve else ["A05:2021"],
        location=location,
        evidence="; ".join(evidence_parts),
        remediation=str(
            info.get("remediation")
            or "Remove or restrict access to this resource, or update the affected software."
        ).strip()[:1500],
        references=[r for r in references if r.startswith("https://")][:5],
        sources=[source],
        extra={"nuclei_tags": tags[:20], **({"cve": cve} if cve else {})},
    )
