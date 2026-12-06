"""Trivy JSON report -> Findings. Task: FX-011.

Input: `trivy fs --format json` (SchemaVersion 2, tested with Trivy 0.77.0). Each entry in
`Results` holds `Vulnerabilities`, `Misconfigurations` and/or `Licenses` for one target file.

- **Vulnerabilities** -> FX-DEP-001 (category `dependency`, OWASP A06:2021), one finding per
  advisory and package version. Severity comes from Trivy (UNKNOWN -> info), confidence `high`
  (versions come from the lockfile). Fingerprint key evidence = the advisory ID.
- **Misconfigurations** (only `Status: FAIL`) -> mapped FX-CT checks in `MISCONFIG_MAP` with the
  catalogue severity; other Trivy checks keep their Trivy ID (e.g. `DS-0026`) and Trivy's severity,
  so a missing mapping never hides an issue. Evidence = the cause lines, with values of
  secret-looking `ENV`/`ARG` lines masked.
- **Licenses** -> FX-DEP-008 (info) only for risky categories (`RISKY_LICENSE_CATEGORIES`).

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
from flawx.core.redact import mask
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

logger = logging.getLogger(__name__)

SOURCE = "trivy"
VULN_RULE = "FX-DEP-001"
IMAGE_VULN_RULE = "FX-CT-007"  # FX-076: packages inside a container image
EOSL_RULE = "FX-CT-008"  # FX-076: the image's OS no longer gets security fixes
LICENSE_RULE = "FX-DEP-008"
MAX_DESCRIPTION = 1000
MAX_REFERENCES = 5

_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


@dataclass(frozen=True)
class MisconfigCheck:
    rule_id: str
    severity: Severity
    cwe: tuple[int, ...]
    owasp: tuple[str, ...]


# Trivy check ID -> FlawX check (docs/CHECKS.md).
MISCONFIG_MAP: dict[str, MisconfigCheck] = {
    "DS-0002": MisconfigCheck("FX-CT-001", Severity.MEDIUM, (250,), ("A05:2021",)),
    "DS-0001": MisconfigCheck("FX-CT-002", Severity.LOW, (1357,), ("A06:2021",)),
    "DS-0031": MisconfigCheck("FX-CT-003", Severity.HIGH, (798,), ("A05:2021", "A07:2021")),
}
RISKY_LICENSE_CATEGORIES = frozenset({"forbidden", "restricted", "unknown"})
_IAC_TYPES = {"dockerfile": Category.CONTAINER, "docker-compose": Category.CONTAINER}
_SECRET_ASSIGNMENT = re.compile(r"^(\s*(?:ENV|ARG)\s+[A-Za-z0-9_.-]+\s*[= ]\s*)(\S.*)$", re.I)


@dataclass
class TrivyParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    trivy_version: str | None = None
    db_updated_at: str | None = None


def parse(output: str) -> TrivyParseResult:
    result = TrivyParseResult()
    try:
        data = json.loads(output)
    except json.JSONDecodeError as exc:
        result.errors.append(f"trivy output is not valid JSON: {exc}")
        return result
    if not isinstance(data, Mapping):
        result.errors.append("trivy output is not a JSON object")
        return result
    meta = data.get("Trivy")
    if isinstance(meta, Mapping):
        result.trivy_version = _str(meta.get("Version"))
        db = meta.get("VulnerabilityDB") or meta.get("DB")
        if isinstance(db, Mapping):
            result.db_updated_at = _str(db.get("UpdatedAt"))

    image = (
        _str(data.get("ArtifactName")) if data.get("ArtifactType") == "container_image" else None
    )
    if image is not None:
        eosl = _eosl_finding(data, image)
        if eosl is not None:
            result.findings.append(eosl)

    for r_index, entry in enumerate(data.get("Results") or []):
        if not isinstance(entry, Mapping):
            result.errors.append(f"skipped trivy result {r_index}: not an object")
            continue
        target = _str(entry.get("Target")) or ""
        kinds = (
            ("Vulnerabilities", _image_vulnerability(image) if image else _vulnerability),
            ("Misconfigurations", _misconfiguration),
            ("Licenses", _license),
        )
        for key, build in kinds:
            for index, record in enumerate(entry.get(key) or []):
                try:
                    finding = build(record, entry, target)
                except (KeyError, TypeError, ValueError) as exc:
                    logger.warning("skipping trivy %s %d in %s: %s", key, index, target, exc)
                    result.errors.append(f"skipped trivy {key} {index} in {target}: {exc}")
                    continue
                if finding is not None:
                    result.findings.append(finding)
    return result


def _str(value: Any) -> str | None:
    return str(value) if value not in (None, "") else None


def _cwes(values: Any) -> list[int]:
    found: set[int] = set()
    for value in values or []:
        match = re.search(r"(\d+)", str(value))
        if match:
            found.add(int(match.group(1)))
    return sorted(found)


def _links(*candidates: Any) -> list[str]:
    links: list[str] = []
    for candidate in candidates:
        items = candidate if isinstance(candidate, list) else [candidate]
        for item in items:
            url = str(item or "")
            if url.startswith("https://") and url not in links:
                links.append(url)
    return links[:MAX_REFERENCES]


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MAX_DESCRIPTION else text[: MAX_DESCRIPTION - 3] + "..."


def _vulnerability(record: Mapping[str, Any], entry: Mapping[str, Any], target: str) -> Finding:
    advisory = str(record["VulnerabilityID"])
    package = str(record["PkgName"])
    version = str(record["InstalledVersion"])
    if not advisory or not package:
        raise ValueError("missing VulnerabilityID or PkgName")
    fixed = _str(record.get("FixedVersion"))
    location = Location(
        kind=LocationKind.PACKAGE,
        path=target or None,
        package=package,
        version=version or None,
        fixed_version=fixed,
        ecosystem=_str(entry.get("Type")),
    )
    summary = _str(record.get("Title")) or advisory
    remediation = (
        f"Upgrade {package} to {fixed} or later (update package.json if needed and regenerate "
        "the lockfile)."
        if fixed
        else f"No fixed version of {package} is available yet. Check whether the vulnerable code "
        "is used, look for an alternative package, or accept the risk until a fix is released."
    )
    extra: dict[str, Any] = {"vulnerability_status": _str(record.get("Status"))}
    if record.get("PublishedDate"):
        extra["published"] = str(record["PublishedDate"])
    return Finding(
        fingerprint=compute_fingerprint(VULN_RULE, location, advisory),
        rule_id=VULN_RULE,
        tool_rule_id=advisory,
        title=f"{package}@{version}: {summary}",
        description=_short(_str(record.get("Description")) or summary),
        severity=_SEVERITY.get(str(record.get("Severity", "")).upper(), Severity.INFO),
        confidence=Confidence.HIGH,
        category=Category.DEPENDENCY,
        cwe=_cwes(record.get("CweIDs")),
        owasp=["A06:2021"],
        location=location,
        evidence=f"{package}@{version} ({advisory})",
        remediation=remediation,
        references=_links(record.get("PrimaryURL"), record.get("References")),
        sources=[SOURCE],
        extra={k: v for k, v in extra.items() if v is not None},
    )


def _image_vulnerability(image: str) -> Any:
    """`_vulnerability` for `trivy image` results: FX-CT-007 on an image location."""

    def build(record: Mapping[str, Any], entry: Mapping[str, Any], target: str) -> Finding:
        base = _vulnerability(record, entry, target)
        location = Location(
            kind=LocationKind.IMAGE,
            image=image,
            path=target or None,
            package=base.location.package,
            version=base.location.version,
            fixed_version=base.location.fixed_version,
            ecosystem=base.location.ecosystem,
        )
        package, fixed = base.location.package, base.location.fixed_version
        os_pkg = str(entry.get("Class", "")) == "os-pkgs"
        remediation = (
            (
                f"Rebuild the image on an updated base image, or upgrade {package} to {fixed} "
                "in the Dockerfile (e.g. `apk upgrade` / `apt-get upgrade`)."
                if os_pkg
                else f"Upgrade {package} to {fixed} in the application and rebuild the image."
            )
            if fixed
            else f"No fixed version of {package} is available yet. Use a smaller base image "
            "(distroless/alpine) without it, or accept the risk until a fix is released."
        )
        return base.model_copy(
            update={
                "rule_id": IMAGE_VULN_RULE,
                "fingerprint": compute_fingerprint(
                    IMAGE_VULN_RULE, location, str(base.tool_rule_id)
                ),
                "location": location,
                "remediation": remediation,
            }
        )

    return build


def _eosl_finding(data: Mapping[str, Any], image: str) -> Finding | None:
    metadata = data.get("Metadata")
    os_info = metadata.get("OS") if isinstance(metadata, Mapping) else None
    if not isinstance(os_info, Mapping) or not os_info.get("EOSL"):
        return None
    name = f"{_str(os_info.get('Family')) or 'OS'} {_str(os_info.get('Name')) or ''}".strip()
    location = Location(kind=LocationKind.IMAGE, image=image)
    return Finding(
        fingerprint=compute_fingerprint(EOSL_RULE, location, name),
        rule_id=EOSL_RULE,
        title=f"Base image OS is end of life: {name}",
        description=(
            f"{name} no longer receives security updates, so new vulnerabilities in its packages "
            "will never be fixed and may not even be reported."
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        category=Category.DEPENDENCY,
        cwe=[1104],
        owasp=["A06:2021"],
        location=location,
        evidence=f"{image}: {name} (end of support)",
        remediation="Move the Dockerfile's FROM line to a supported release of the base image.",
        references=["https://endoflife.date/"],
        sources=[SOURCE],
    )


def _redact_config_line(content: str, secret_check: bool) -> str:
    if not secret_check:
        return content
    match = _SECRET_ASSIGNMENT.match(content)
    return f"{match.group(1)}{mask(match.group(2))}" if match else content


def _misconfiguration(
    record: Mapping[str, Any], entry: Mapping[str, Any], target: str
) -> Finding | None:
    if str(record.get("Status", "FAIL")).upper() != "FAIL":
        return None
    tool_id = str(record["ID"])
    if not tool_id or not target:
        raise ValueError("missing ID or Target")
    mapped = MISCONFIG_MAP.get(tool_id)
    cause = record.get("CauseMetadata") or {}
    start = cause.get("StartLine") if isinstance(cause.get("StartLine"), int) else None
    end = cause.get("EndLine") if isinstance(cause.get("EndLine"), int) else None
    if start is not None and start < 1:
        start = None
    if end is not None and (start is None or end < start):
        end = start
    location = Location(kind=LocationKind.FILE, path=target, line_start=start, line_end=end)

    secret_check = mapped is not None and mapped.rule_id == "FX-CT-003"
    lines = ((cause.get("Code") or {}).get("Lines")) or []
    evidence = (
        "\n".join(
            _redact_config_line(str(line.get("Content", "")), secret_check)
            for line in lines
            if isinstance(line, Mapping) and line.get("IsCause", True)
        )
        or None
    )
    message = _str(record.get("Message")) or ""
    if secret_check:
        message = _SECRET_ASSIGNMENT.sub(lambda m: m.group(1) + mask(m.group(2)), message)

    rule_id = mapped.rule_id if mapped else tool_id
    title = _str(record.get("Title")) or tool_id
    description = _str(record.get("Description")) or title
    if message:
        description = f"{description} {message}"
    file_type = str(entry.get("Type") or "").lower()
    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, evidence or f"{tool_id}:{start}"),
        rule_id=rule_id,
        tool_rule_id=tool_id,
        title=title,
        description=_short(description),
        severity=mapped.severity
        if mapped
        else _SEVERITY.get(str(record.get("Severity", "")).upper(), Severity.INFO),
        confidence=Confidence.HIGH,
        category=_IAC_TYPES.get(file_type, Category.IAC),
        cwe=list(mapped.cwe) if mapped else [],
        owasp=list(mapped.owasp) if mapped else ["A05:2021"],
        location=location,
        evidence=evidence,
        remediation=_str(record.get("Resolution")) or "See the references for how to fix this.",
        references=_links(record.get("PrimaryURL"), record.get("References")),
        sources=[SOURCE],
        extra={"trivy_type": file_type} if file_type else {},
    )


def _license(record: Mapping[str, Any], entry: Mapping[str, Any], target: str) -> Finding | None:
    category = str(record.get("Category", "")).lower()
    if category not in RISKY_LICENSE_CATEGORIES:
        return None
    name = str(record["Name"]) or "unknown"
    package = _str(record.get("PkgName"))
    path = _str(record.get("FilePath")) or target
    if package:
        location = Location(kind=LocationKind.PACKAGE, path=path or None, package=package)
    elif path:
        location = Location(kind=LocationKind.FILE, path=path)
    else:
        raise ValueError("license record without package or file")
    subject = package or path
    return Finding(
        fingerprint=compute_fingerprint(LICENSE_RULE, location, f"{name}:{category}"),
        rule_id=LICENSE_RULE,
        tool_rule_id=f"license:{name}",
        title=f"{subject} uses a {category} license ({name})",
        description=(
            f"The license '{name}' is classified as {category}. Copyleft or unknown licenses can "
            "impose obligations (e.g. publishing your source code) or legal risk."
        ),
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM if category == "unknown" else Confidence.HIGH,
        category=Category.SUPPLY_CHAIN,
        cwe=[],
        owasp=[],
        location=location,
        evidence=f"{subject}: {name}",
        remediation=(
            "Check whether the license is acceptable for how you distribute your software, or "
            "replace the package."
        ),
        references=_links(record.get("Link")),
        sources=[SOURCE],
        extra={"license": name, "license_category": category},
    )
