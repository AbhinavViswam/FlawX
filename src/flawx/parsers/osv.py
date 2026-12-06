"""osv-scanner JSON output -> Findings (FX-DEP-002, FX-DEP-003, FX-DEP-007). Task: FX-074.

Input: `osv-scanner scan source --format json ...` (tested with osv-scanner 2.7.1).
`results` holds `{source: {path, type}, packages: [{package, groups, vulnerabilities}]}`.

- **Malicious packages** (id or alias starts with `MAL-`) -> `FX-DEP-003` (critical,
  `supply-chain`, CWE-506, OWASP A08:2021/A06:2021).
- **CVEs / advisories** -> `FX-DEP-002` (second CVE source, `dependency`, OWASP A06:2021),
  severity from `database_specific.severity` else CVSS `groups[].max_severity`.
- **Deprecated packages** (`package.deprecated: true` from `--x-flag-deprecated-packages`) ->
  `FX-DEP-007` (low, `supply-chain`, CWE-1104).

Never raises: bad JSON gives an error, bad records are skipped with a warning.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from flawx.core.fingerprint import compute_fingerprint
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

logger = logging.getLogger(__name__)

SOURCE = "osv"
VULN_RULE = "FX-DEP-002"
MALICIOUS_RULE = "FX-DEP-003"
DEPRECATED_RULE = "FX-DEP-007"
MAX_DESCRIPTION = 1000
MAX_REFERENCES = 5

_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "MODERATE": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}
_CWE_RE = re.compile(r"CWE-(\d+)", re.I)


@dataclass
class OsvParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _str(value: Any) -> str | None:
    return str(value) if value is not None and str(value) else None


def _normalize_path(raw: str | None) -> str:
    if not raw:
        return ""
    path = raw.replace("\\", "/")
    if path.startswith("/src/"):
        path = path[len("/src/") :]
    return path.lstrip("./")


def _cwes(vuln: Mapping[str, Any]) -> list[int]:
    db = vuln.get("database_specific")
    if not isinstance(db, Mapping):
        return []
    found: set[int] = set()
    for item in db.get("cwe_ids") or []:
        m = _CWE_RE.search(str(item))
        if m:
            found.add(int(m.group(1)))
    return sorted(found)


def _severity(vuln: Mapping[str, Any], groups: SequenceLike) -> Severity:
    db = vuln.get("database_specific")
    if isinstance(db, Mapping):
        label = _str(db.get("severity"))
        if label and label.upper() in _SEVERITY:
            return _SEVERITY[label.upper()]
    vuln_id = str(vuln.get("id") or "")
    for group in groups:
        if not isinstance(group, Mapping):
            continue
        ids = {str(i) for i in (group.get("ids") or [])}
        if vuln_id not in ids:
            continue
        raw_score = group.get("max_severity")
        if raw_score is None:
            continue
        try:
            score = float(raw_score)
        except (TypeError, ValueError):
            continue
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        if score > 0.0:
            return Severity.LOW
    return Severity.INFO


SequenceLike = list[Any] | tuple[Any, ...]


def _fixed_version(vuln: Mapping[str, Any], package_name: str) -> str | None:
    fixed: list[str] = []
    for entry in vuln.get("affected") or []:
        if not isinstance(entry, Mapping):
            continue
        pkg = entry.get("package")
        if isinstance(pkg, Mapping) and pkg.get("name") and pkg.get("name") != package_name:
            continue
        for rng in entry.get("ranges") or []:
            if not isinstance(rng, Mapping):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, Mapping) and ev.get("fixed"):
                    val = str(ev["fixed"])
                    if val not in fixed:
                        fixed.append(val)
    return ", ".join(fixed[:3]) if fixed else None


def _references(vuln: Mapping[str, Any], vuln_id: str) -> list[str]:
    refs: list[str] = []
    for ref in vuln.get("references") or []:
        if isinstance(ref, Mapping) and ref.get("url"):
            url = str(ref["url"])
            if url.startswith(("https://", "http://")) and url not in refs:
                refs.append(url)
    if not refs and vuln_id:
        refs.append(f"https://osv.dev/vulnerability/{vuln_id}")
    return refs[:MAX_REFERENCES]


def _deprecated_finding(location: Location, name: str, version: str | None) -> Finding:
    return Finding(
        fingerprint=compute_fingerprint(DEPRECATED_RULE, location, f"deprecated:{name}"),
        rule_id=DEPRECATED_RULE,
        tool_rule_id="osv-deprecated",
        title=f"{name}@{version or '?'} is deprecated",
        description=(
            f"Package `{name}` version `{version or '?'}` is marked deprecated in the package "
            "registry. Deprecated packages no longer receive bug or security fixes."
        ),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        category=Category.SUPPLY_CHAIN,
        cwe=[1104],
        owasp=["A06:2021"],
        location=location,
        evidence=f"{name}@{version or '?'} in {location.path}: deprecated",
        remediation=(
            f"Replace `{name}` with its recommended successor or a maintained alternative."
        ),
        references=[f"https://www.npmjs.com/package/{name}"]
        if (location.ecosystem or "").lower() == "npm"
        else [],
        sources=[SOURCE],
    )


def _vuln_finding(
    vuln: Mapping[str, Any],
    groups: SequenceLike,
    location: Location,
    name: str,
    version: str | None,
) -> Finding:
    vuln_id = str(vuln["id"])
    aliases = [str(a) for a in (vuln.get("aliases") or []) if a]
    malicious = vuln_id.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases)
    fixed = _fixed_version(vuln, name)
    summary = _str(vuln.get("summary")) or _str(vuln.get("details")) or vuln_id
    details = _str(vuln.get("details")) or summary

    if malicious:
        rule_id = MALICIOUS_RULE
        severity = Severity.CRITICAL
        category = Category.SUPPLY_CHAIN
        cwes = _cwes(vuln) or [506]
        owasp = ["A08:2021", "A06:2021"]
        title = f"Malicious package: {name}@{version or '?'} ({vuln_id})"
        remediation = (
            f"Remove `{name}` immediately, clear lockfiles/node_modules, rotate any credentials "
            "or tokens exposed on machines that installed it, and audit recent activity."
        )
    else:
        rule_id = VULN_RULE
        severity = _severity(vuln, groups)
        category = Category.DEPENDENCY
        cwes = _cwes(vuln)
        owasp = ["A06:2021"]
        fix_part = f" (fixed in {fixed})" if fixed else ""
        title = f"{name}@{version or '?'}: {summary[:120]}{fix_part}"
        remediation = (
            f"Upgrade `{name}` to {fixed} or later in {location.path}."
            if fixed
            else f"No fixed version is listed yet for `{name}`; check the advisory for workarounds."
        )

    evidence = f"{name}@{version or '?'} in {location.path}: {vuln_id}"
    if aliases:
        evidence += f" ({', '.join(aliases[:3])})"
    if fixed:
        evidence += f"; fixed in {fixed}"

    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, vuln_id),
        rule_id=rule_id,
        tool_rule_id=vuln_id,
        title=title,
        description=details[:MAX_DESCRIPTION],
        severity=severity,
        confidence=Confidence.HIGH,
        category=category,
        cwe=cwes,
        owasp=owasp,
        location=location,
        evidence=evidence,
        remediation=remediation,
        references=_references(vuln, vuln_id),
        sources=[SOURCE],
        extra={"osv_aliases": aliases} if aliases else {},
    )


def parse(output: str) -> OsvParseResult:
    """Parse `osv-scanner --format json` output into `Finding` objects. Never raises."""
    result = OsvParseResult()
    if not output.strip():
        return result
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        result.errors.append(f"osv-scanner output is not valid JSON: {exc}")
        return result
    if not isinstance(data, Mapping):
        result.errors.append("osv-scanner output is not a JSON object")
        return result

    seen: set[str] = set()
    for r_idx, entry in enumerate(data.get("results") or []):
        if not isinstance(entry, Mapping):
            result.errors.append(f"skipped osv result {r_idx}: not an object")
            continue
        source_info = entry.get("source")
        manifest = _normalize_path(
            _str(source_info.get("path")) if isinstance(source_info, Mapping) else None
        )
        for p_idx, pkg_entry in enumerate(entry.get("packages") or []):
            if not isinstance(pkg_entry, Mapping):
                result.errors.append(f"skipped osv package {p_idx} in {manifest}: not an object")
                continue
            pkg = pkg_entry.get("package")
            if not isinstance(pkg, Mapping) or not pkg.get("name"):
                result.errors.append(f"skipped osv package {p_idx} in {manifest}: missing package")
                continue
            name = str(pkg["name"])
            version = _str(pkg.get("version"))
            ecosystem = (_str(pkg.get("ecosystem")) or "unknown").lower()
            location = Location(
                kind=LocationKind.PACKAGE,
                ecosystem=ecosystem,
                package=name,
                version=version,
                path=manifest or None,
            )
            if pkg.get("deprecated") is True or pkg_entry.get("deprecated") is True:
                dep_finding = _deprecated_finding(location, name, version)
                if dep_finding.fingerprint not in seen:
                    seen.add(dep_finding.fingerprint)
                    result.findings.append(dep_finding)

            raw_groups = pkg_entry.get("groups")
            groups: SequenceLike = raw_groups if isinstance(raw_groups, (list, tuple)) else ()
            for v_idx, vuln in enumerate(pkg_entry.get("vulnerabilities") or []):
                if not isinstance(vuln, Mapping) or not vuln.get("id"):
                    result.errors.append(f"skipped osv vuln {v_idx} on {name}: invalid record")
                    continue
                try:
                    finding = _vuln_finding(vuln, groups, location, name, version)
                except (KeyError, TypeError, ValueError) as exc:
                    logger.warning("skipping osv vuln %d on %s: %s", v_idx, name, exc)
                    result.errors.append(f"skipped osv vuln {v_idx} on {name}: {exc}")
                    continue
                if finding.fingerprint not in seen:
                    seen.add(finding.fingerprint)
                    result.findings.append(finding)

    return result
