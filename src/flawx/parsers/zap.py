"""ZAP JSON report (`zap-baseline.py -J`) -> Findings. Task: FX-047.

Report shape (ZAP 2.17.1): `{"site": [{"@name": ..., "alerts": [{"pluginid", "alertRef", "name",
"riskcode", "confidence", "desc", "solution", "reference", "cweid", "instances": [{"uri",
"method", "param", "evidence", "otherinfo"}], "count"}]}]}`.

Mapping (ADR-016): one finding per alert (per cookie for cookie alerts), located on the scanned
page when ZAP saw it there; the other URLs (up to `MAX_INSTANCES`) are listed in the evidence.
Common passive rules map to FlawX's native rules (`ZAP_TO_FLAWX`), so dedupe merges them with
FlawX's own findings; everything else is FX-WEB-026.
- riskcode 3/2/1/0 -> high/medium/low/info; confidence 3-4/2/1 -> high/medium/low.
  Confidence 0 means ZAP marked the alert as a false positive, so it's dropped.
- `tool_rule_id` = `zap-<pluginid>`. The category comes from the CWE, so dedupe can merge ZAP's
  header/cookie alerts with FlawX's own native checks on the same URL.
- `host.docker.internal` (how the container reached a local app) is mapped back to the URL the
  user scanned. HTML in `desc`/`solution` becomes plain text. Cookie values in evidence are masked.

Never raises: bad JSON gives an error, bad alerts are skipped with a warning.
"""

from __future__ import annotations

import html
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

SOURCE = "zap-baseline"
RULE_ID = "FX-WEB-026"
MAX_INSTANCES = 5
_SEVERITY = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}
_CONFIDENCE = {
    "4": Confidence.HIGH,
    "3": Confidence.HIGH,
    "2": Confidence.MEDIUM,
    "1": Confidence.LOW,
}
_CATEGORY_BY_CWE = {
    693: Category.HEADERS,
    1021: Category.HEADERS,
    16: Category.CONFIG,
    614: Category.SESSION,
    1004: Category.SESSION,
    1275: Category.SESSION,
    352: Category.SESSION,
    319: Category.TLS,
    311: Category.TLS,
    942: Category.CORS,
    346: Category.CORS,
    264: Category.CORS,
    79: Category.XSS,
    89: Category.INJECTION,
    200: Category.INFO_DISCLOSURE,
    209: Category.INFO_DISCLOSURE,
    497: Category.INFO_DISCLOSURE,
    538: Category.INFO_DISCLOSURE,
    540: Category.INFO_DISCLOSURE,
    615: Category.INFO_DISCLOSURE,
    829: Category.SUPPLY_CHAIN,
    1104: Category.DEPENDENCY,
}
_TAG = re.compile(r"<[^>]+>")
_COOKIE_VALUE = re.compile(r"((?:set-)?cookie:\s*[^=;\s]+=)([^;\s]+)", re.I)
_URL = re.compile(r"https?://\S+")


@dataclass
class ZapParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    urls_seen: int = 0


def plain(text: Any) -> str:
    """ZAP's HTML snippets (`<p>...</p>`) -> plain text."""
    value = html.unescape(_TAG.sub(" ", str(text or "")))
    return " ".join(value.split())


def _map_back(url: str, scanned_url: str | None, original_url: str | None) -> str:
    if not scanned_url or not original_url:
        return url
    scanned, original, parts = urlsplit(scanned_url), urlsplit(original_url), urlsplit(url)
    if parts.netloc.lower() == scanned.netloc.lower() and scanned.netloc != original.netloc:
        return urlunsplit((parts.scheme, original.netloc, parts.path, parts.query, parts.fragment))
    return url


def _mask_evidence(evidence: str) -> str | None:
    text = evidence.strip()
    if not text:
        return None
    return _COOKIE_VALUE.sub(lambda m: m.group(1) + mask(m.group(2)), text)[:500]


def _cwe(alert: Mapping[str, Any]) -> list[int]:
    try:
        value = int(str(alert.get("cweid", "")).strip() or "0")
    except ValueError:
        return []
    return [value] if value > 0 else []


def parse(
    output: str,
    *,
    scanned_url: str | None = None,
    original_url: str | None = None,
    umbrella: str = RULE_ID,
    source: str = SOURCE,
) -> ZapParseResult:
    """`umbrella`: rule for alerts FlawX has no own check for (FX-WEB-026 baseline,
    FX-ACT-001 active scan, FX-060)."""
    result = ZapParseResult()
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        result.errors.append(f"zap report is not valid JSON: {exc}")
        return result
    sites = data.get("site") if isinstance(data, Mapping) else None
    if not isinstance(sites, list):
        result.errors.append("zap report has no 'site' list")
        return result
    urls: set[str] = set()
    for site in sites:
        if not isinstance(site, Mapping):
            continue
        for index, alert in enumerate(site.get("alerts") or []):
            try:
                found = _alert_findings(alert, scanned_url, original_url, umbrella, source)
            except (KeyError, TypeError, ValueError) as exc:
                logger.warning("skipping zap alert %d: %s", index, exc)
                result.errors.append(f"skipped zap alert {index}: {exc}")
                continue
            result.findings += found
            urls.update(f.location.url or "" for f in found)
    result.urls_seen = len(urls)
    return result


# ZAP passive rules that FlawX's native checks also implement -> the same FlawX rule (ADR-016),
# so dedupe merges ZAP's alert with the native finding on the same URL.
ZAP_TO_FLAWX: dict[str, str] = {
    "10038": "FX-WEB-001",  # CSP header not set
    "10055": "FX-WEB-001",  # CSP weaknesses
    "10035": "FX-WEB-002",  # Strict-Transport-Security not set
    "10020": "FX-WEB-003",  # anti-clickjacking header missing
    "10021": "FX-WEB-004",  # X-Content-Type-Options missing
    "10063": "FX-WEB-004",  # Permissions-Policy not set
    "10010": "FX-WEB-005",  # cookie without HttpOnly
    "10011": "FX-WEB-005",  # cookie without Secure
    "10054": "FX-WEB-005",  # cookie without SameSite
    "10098": "FX-WEB-008",  # cross-domain misconfiguration (CORS)
    "10036": "FX-WEB-012",  # Server header version leak
    "10037": "FX-WEB-012",  # X-Powered-By leak
    "40034": "FX-WEB-009",  # .env information leak (active scan, FX-060)
}
# The CWEs FlawX's native checks use for those rules; mapped ZAP findings get them too, so the
# CWE-overlap rule in dedupe always holds (e.g. ZAP tags version leaks CWE-497, FlawX CWE-200).
NATIVE_CWE: dict[str, tuple[int, ...]] = {
    "FX-WEB-001": (693,),
    "FX-WEB-002": (319,),
    "FX-WEB-003": (1021,),
    "FX-WEB-004": (693,),
    "FX-WEB-005": (614, 1004, 1275),
    "FX-WEB-008": (942,),
    "FX-WEB-009": (538, 552),
    "FX-WEB-012": (200,),
}
_PARAM_MATTERS = {"FX-WEB-005", RULE_ID}  # cookie name / unmapped alerts keep ZAP's parameter


def _alert_findings(
    alert: Mapping[str, Any],
    scanned_url: str | None,
    original_url: str | None,
    umbrella: str = RULE_ID,
    source: str = SOURCE,
) -> list[Finding]:
    """One finding per alert (per parameter for cookies/unmapped alerts), not one per URL."""
    if not isinstance(alert, Mapping):
        raise TypeError("alert is not an object")
    confidence = _CONFIDENCE.get(str(alert.get("confidence", "")))
    if confidence is None:
        return []  # "0" = ZAP marked it as a false positive
    plugin = str(alert["pluginid"])
    rule_id = ZAP_TO_FLAWX.get(plugin, umbrella)
    name = str(alert.get("name") or alert.get("alert") or f"ZAP alert {plugin}")
    cwe = sorted({*_cwe(alert), *NATIVE_CWE.get(rule_id, ())})
    category = next((_CATEGORY_BY_CWE[c] for c in cwe if c in _CATEGORY_BY_CWE), Category.CONFIG)
    severity = _SEVERITY.get(str(alert.get("riskcode", "")), Severity.INFO)
    references = [u.rstrip(".,)") for u in _URL.findall(plain(alert.get("reference")))]
    references = [u for u in references if u.startswith("https://")][:5]
    description = plain(alert.get("desc")) or name
    remediation = plain(alert.get("solution")) or "See the references."
    home = _map_back(original_url or "", scanned_url, original_url)

    groups: dict[str | None, list[tuple[str, str, str]]] = {}
    for instance in alert.get("instances") or []:
        if not isinstance(instance, Mapping):
            continue
        url = _map_back(str(instance.get("uri") or ""), scanned_url, original_url)
        if not url:
            continue
        param = str(instance.get("param") or "") or None
        if rule_id not in _PARAM_MATTERS and rule_id != umbrella:
            param = None
        method = str(instance.get("method") or "GET").upper()
        evidence = str(instance.get("evidence") or "")
        groups.setdefault(param, []).append((url, method, evidence))

    findings: list[Finding] = []
    for param, hits in groups.items():
        unique = list(dict.fromkeys((u, m) for u, m, _ in hits))
        primary = next((h for h in hits if h[0] == home and h[1] == "GET"), hits[0])
        url, method, evidence = primary
        location = Location(kind=LocationKind.URL, url=url, method=method, parameter=param)
        others = [u for u, _ in unique if u != url][:MAX_INSTANCES]
        seen = f"seen on {len(unique)} URL(s)" + (f": {', '.join(others)}" if others else "")
        shown = _mask_evidence(evidence)
        findings.append(
            Finding(
                fingerprint=compute_fingerprint(rule_id, location, f"zap-{plugin}:{param}"),
                rule_id=rule_id,
                tool_rule_id=f"zap-{plugin}",
                title=name,
                description=description[:1500],
                severity=severity,
                confidence=confidence,
                category=category,
                cwe=cwe,
                owasp=["A05:2021"],
                location=location,
                evidence=f"{shown}; {seen}" if shown else seen,
                remediation=remediation[:1500],
                references=references,
                sources=[source],
                extra={
                    "zap_alert_ref": str(alert.get("alertRef", plugin)),
                    "zap_urls": len(unique),
                },
            )
        )
    return findings
