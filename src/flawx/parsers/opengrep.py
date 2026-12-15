"""Opengrep JSON output -> list[Finding]. Pure: no I/O, never raises. Task: FX-012.

Recorded against Opengrep 2.1.0 (`tests/fixtures/opengrep/`).

Rule metadata read by this parser (FlawX rules in `rules/opengrep/`):

| key | required | meaning |
|---|---|---|
| `flawx-check-id` | yes | `rule_id` (CHECKS.md ID, e.g. `FX-JS-001`) |
| `cwe` | yes | str or list, e.g. `"CWE-89: ..."` -> `[89]` |
| `owasp` | yes | str or list, e.g. `"A03:2021 - Injection"` -> `["A03:2021"]` |
| `confidence` | yes | HIGH / MEDIUM / LOW |
| `remediation` | yes | fix steps |
| `references` | no | str or list of URLs |
| `flawx-category` | no | Finding category; otherwise derived from the CWE, else `other` |
| `flawx-severity` | no | critical..info; otherwise from rule severity ERROR/WARNING/INFO |

Results without `flawx-check-id` still become findings (rule_id = the Opengrep rule id), with a
warning, so a missing mapping never hides a real issue. Results suppressed inline
(`is_ignored`, e.g. a `nosemgrep` comment) are dropped.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePath
from typing import Any

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.redact import mask, redact, secret_digest
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

logger = logging.getLogger(__name__)

SOURCE = "opengrep"
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_OWASP_RE = re.compile(r"\bA\d{2}:\d{4}\b")
_TITLE_MAX = 120
_DEFAULT_REMEDIATION = "Review the flagged code and apply the fix described in the rule references."

_SEVERITY_FROM_TOOL = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "INVENTORY": Severity.INFO,
    "EXPERIMENT": Severity.INFO,
}
_CATEGORY_FROM_CWE = {
    89: Category.INJECTION,
    943: Category.INJECTION,
    78: Category.INJECTION,
    77: Category.INJECTION,
    94: Category.INJECTION,
    95: Category.INJECTION,
    1321: Category.INJECTION,
    79: Category.XSS,
    918: Category.SSRF,
    22: Category.PATH_TRAVERSAL,
    287: Category.AUTH,
    306: Category.AUTH,
    347: Category.AUTH,
    285: Category.ACCESS_CONTROL,
    639: Category.ACCESS_CONTROL,
    862: Category.ACCESS_CONTROL,
    384: Category.SESSION,
    614: Category.SESSION,
    1004: Category.SESSION,
    327: Category.CRYPTO,
    328: Category.CRYPTO,
    330: Category.CRYPTO,
    798: Category.SECRETS,
    942: Category.CORS,
    200: Category.INFO_DISCLOSURE,
    209: Category.INFO_DISCLOSURE,
    540: Category.INFO_DISCLOSURE,
}


@dataclass
class OpengrepParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    version: str | None = None
    files_scanned: int = 0
    languages: dict[str, int] = field(default_factory=dict)


# File extension -> language label for the coverage note (FX-105). Opengrep picks the rules
# for each file by its extension, so this is also what "auto-detected" means.
_LANGUAGE_BY_SUFFIX: dict[str, str] = {
    ".js": "JavaScript/TypeScript",
    ".jsx": "JavaScript/TypeScript",
    ".mjs": "JavaScript/TypeScript",
    ".cjs": "JavaScript/TypeScript",
    ".ts": "JavaScript/TypeScript",
    ".tsx": "JavaScript/TypeScript",
    ".mts": "JavaScript/TypeScript",
    ".cts": "JavaScript/TypeScript",
    ".py": "Python",
    ".pyi": "Python",
}


def count_languages(paths: list[object]) -> dict[str, int]:
    """Scanned files per language, most files first; unknown extensions are left out."""
    counts: dict[str, int] = {}
    for raw in paths:
        if not isinstance(raw, str):
            continue
        language = _LANGUAGE_BY_SUFFIX.get(Path(raw).suffix.lower())
        if language:
            counts[language] = counts.get(language, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def language_summary(languages: dict[str, int]) -> str:
    """`Python 4, JavaScript/TypeScript 2`, or an empty string."""
    return ", ".join(f"{name} {count}" for name, count in languages.items())


def parse(output: str, root: Path | None = None) -> OpengrepParseResult:
    """Parse `opengrep scan --json` stdout. `root` relativizes absolute result paths."""
    result = OpengrepParseResult()
    try:
        data = json.loads(output)
    except (json.JSONDecodeError, TypeError):
        result.errors.append("opengrep output was not valid JSON")
        logger.warning("opengrep output was not valid JSON")
        return result
    if not isinstance(data, dict):
        result.errors.append("opengrep output was not a JSON object")
        return result

    version = data.get("version")
    result.version = version if isinstance(version, str) else None
    paths = data.get("paths")
    if isinstance(paths, dict) and isinstance(paths.get("scanned"), list):
        result.files_scanned = len(paths["scanned"])
        result.languages = count_languages(paths["scanned"])

    for raw_error in _as_list(data.get("errors")):
        result.errors.append(_format_error(raw_error))

    for index, raw in enumerate(_as_list(data.get("results"))):
        try:
            finding = _to_finding(raw, root)
        except Exception as exc:  # parsers never crash (AGENTS.md 3.6)
            logger.warning("skipping opengrep result #%d: %s", index, exc)
            continue
        if finding is not None:
            result.findings.append(finding)
    return result


def _to_finding(raw: Any, root: Path | None) -> Finding | None:
    if not isinstance(raw, dict):
        raise ValueError("result is not an object")
    extra = raw.get("extra") or {}
    if extra.get("is_ignored"):
        return None
    metadata = extra.get("metadata") or {}
    check_id = str(raw["check_id"])
    short_id = check_id.rsplit(".", 1)[-1]

    rule_id = metadata.get("flawx-check-id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        logger.warning("opengrep rule %s has no flawx-check-id metadata", check_id)
        rule_id = short_id
    rule_id = rule_id.strip()

    cwe = _cwes(metadata.get("cwe"))
    message = str(extra.get("message") or short_id).strip()
    location = Location(
        kind=LocationKind.FILE,
        path=_relative_path(str(raw["path"]), root),
        line_start=int(raw["start"]["line"]),
        line_end=int(raw["end"]["line"]),
    )
    category = _category(metadata.get("flawx-category"), cwe)
    evidence = _evidence(extra.get("lines"))
    key_evidence = evidence
    if category is Category.SECRETS:
        evidence, key_evidence = _redact_secret_evidence(evidence, extra.get("metavars"))
    else:
        # Safety net for every other rule: a matched line can still contain a secret,
        # e.g. `session({ secret: "..." })` reported for its cookie settings (FX-JS-037).
        masked = mask_sensitive_assignments(evidence)
        if masked != evidence:
            digests = ",".join(sorted(secret_digest(v) for v in _sensitive_values(evidence)))
            evidence, key_evidence = masked, f"{masked}\x1f{digests}"
    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, key_evidence),
        rule_id=rule_id,
        tool_rule_id=short_id,
        title=_title(message),
        description=message,
        severity=_severity(metadata.get("flawx-severity"), extra.get("severity")),
        confidence=_confidence(metadata.get("confidence")),
        category=category,
        cwe=cwe,
        owasp=_owasp(metadata.get("owasp")),
        location=location,
        evidence=evidence,
        remediation=str(metadata.get("remediation") or _DEFAULT_REMEDIATION).strip(),
        references=[str(ref) for ref in _as_list(metadata.get("references"))],
        sources=[SOURCE],
        extra={"check_id": check_id},
    )


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _cwes(value: Any) -> list[int]:
    found: list[int] = []
    for item in _as_list(value):
        for match in _CWE_RE.findall(str(item)):
            number = int(match)
            if number not in found:
                found.append(number)
    return found


def _owasp(value: Any) -> list[str]:
    found: list[str] = []
    for item in _as_list(value):
        for match in _OWASP_RE.findall(str(item)):
            if match not in found:
                found.append(match)
    return found


def _severity(override: Any, tool_severity: Any) -> Severity:
    if isinstance(override, str):
        try:
            return Severity(override.strip().lower())
        except ValueError:
            logger.warning("unknown flawx-severity %r", override)
    return _SEVERITY_FROM_TOOL.get(str(tool_severity).upper(), Severity.MEDIUM)


def _confidence(value: Any) -> Confidence:
    try:
        return Confidence(str(value).strip().lower())
    except ValueError:
        return Confidence.MEDIUM


def _category(override: Any, cwe: list[int]) -> Category:
    if isinstance(override, str):
        try:
            return Category(override.strip().lower())
        except ValueError:
            logger.warning("unknown flawx-category %r", override)
    for number in cwe:
        if number in _CATEGORY_FROM_CWE:
            return _CATEGORY_FROM_CWE[number]
    return Category.OTHER


def _title(message: str) -> str:
    first_line = message.splitlines()[0] if message else ""
    if len(first_line) <= _TITLE_MAX:
        return first_line
    return first_line[: _TITLE_MAX - 3].rstrip() + "..."


def _evidence(lines: Any) -> str | None:
    if not isinstance(lines, str):
        return None
    text = lines.strip()
    if not text or text == "requires login":
        return None
    return text


def _relative_path(path: str, root: Path | None) -> str:
    candidate = PurePath(path)
    if root is not None and candidate.is_absolute():
        try:
            return Path(path).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass
    return path.replace("\\", "/")


def _format_error(raw: Any) -> str:
    if not isinstance(raw, dict):
        return f"opengrep error: {raw}"
    kind = raw.get("type")
    if isinstance(kind, list) and kind:
        kind = kind[0]
    level = raw.get("level", "error")
    message = str(raw.get("message", "")).strip().splitlines()
    first = message[0] if message else ""
    where = raw.get("path") or raw.get("rule_id") or ""
    text = f"opengrep {level}: {kind}: {first}"
    return f"{text} ({str(where).replace(chr(92), '/')})" if where else text


# Metavariables whose value is the secret itself (rule convention: capture it as `$SECRET`).
_SECRET_METAVAR = re.compile(r"SECRET|TOKEN|PASSW|PASSWD|API_?KEY|PRIVATE|^\$KEY$", re.I)
# Fallback when a secrets rule captures nothing: mask every string literal this long or longer.
_STRING_LITERAL = re.compile(r"""(['"`])((?:(?!\1)[^\\\n]|\\.){8,})\1""")
# `secret: "..."`, `password = '...'`, `"apiKey": "..."` etc. in any finding's evidence.
_SENSITIVE_ASSIGNMENT = re.compile(
    r"""((?:secret|passw(?:or)?d|pwd|token|api_?key|private_?key|client_?secret|auth)"""
    r"""['"]?\s*[:=]\s*)(['"`])((?:(?!\2)[^\\\n]|\\.){4,})\2""",
    re.IGNORECASE,
)


def _sensitive_values(evidence: str | None) -> list[str]:
    return [m.group(3) for m in _SENSITIVE_ASSIGNMENT.finditer(evidence or "")]


def mask_sensitive_assignments(evidence: str | None) -> str | None:
    """Mask string values assigned to secret-like keys (works for any rule category)."""
    if not evidence:
        return evidence
    return _SENSITIVE_ASSIGNMENT.sub(
        lambda m: m.group(1) + m.group(2) + mask(m.group(3)) + m.group(2), evidence
    )


def _secret_values(metavars: Any) -> list[str]:
    if not isinstance(metavars, dict):
        return []
    values = []
    for name, info in metavars.items():
        if isinstance(info, dict) and _SECRET_METAVAR.search(str(name)):
            value = str(info.get("abstract_content") or "").strip().strip("\"'`")
            if value:
                values.append(value)
    return values


def _redact_secret_evidence(evidence: str | None, metavars: Any) -> tuple[str | None, str | None]:
    """Mask the secret in a `secrets` finding. Returns (evidence, fingerprint key evidence).

    The key evidence is the masked line plus a digest of each secret, so two different secrets
    on one line keep different fingerprints without the raw value ever being stored.
    """
    if evidence is None:
        return None, None
    secrets = _secret_values(metavars)
    if secrets:
        masked = redact(evidence, secrets) or ""
    else:
        secrets = [m.group(2) for m in _STRING_LITERAL.finditer(evidence)]
        masked = _STRING_LITERAL.sub(lambda m: m.group(1) + mask(m.group(2)) + m.group(1), evidence)
        masked = redact(masked) or ""
    digests = ",".join(sorted(secret_digest(s) for s in secrets))
    return masked, f"{masked}\x1f{digests}"
