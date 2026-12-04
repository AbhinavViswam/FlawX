"""Gitleaks JSON report -> Findings. Task: FX-010.

Input: the array written by `gitleaks dir|git --report-format json --report-path -` (tested
with Gitleaks 8.30.1). Each record has RuleID, Description, File, StartLine, EndLine, Match,
Secret, Commit, Date, Entropy and so on.

Mapping:
- `private-key` -> FX-SEC-005 (CWE-321), other rules -> FX-SEC-001 (working tree) or
  FX-SEC-002 (git history), CWE-798. Category `secrets`, OWASP A07:2021.
- Severity: FX-SEC-002 and FX-SEC-005 are `high`; FX-SEC-001 is `critical` for cloud/SCM/payment
  provider credentials (`CRITICAL_RULE_PREFIXES`), otherwise `high`.
- Confidence: `medium` for the entropy-based `generic-api-key` rule, otherwise `high`.
- **Redaction**: the raw `Secret` is used only for `secret_digest` (fingerprint key evidence)
  and to mask `Match` (evidence). Author, email and commit message are dropped (privacy).

Never raises: bad JSON gives an error, bad records are skipped with a warning.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.redact import redact, secret_digest
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

logger = logging.getLogger(__name__)

SOURCE = "gitleaks"
WORKING_TREE_RULE = "FX-SEC-001"
HISTORY_RULE = "FX-SEC-002"
PRIVATE_KEY_RULE = "FX-SEC-005"
PRIVATE_KEY_TOOL_RULES = frozenset({"private-key"})
LOW_CONFIDENCE_TOOL_RULES = frozenset({"generic-api-key"})
CRITICAL_RULE_PREFIXES = (
    "aws-",
    "gcp-",
    "azure-",
    "github-",
    "gitlab-",
    "stripe-",
    "slack-",
    "twilio-",
    "sendgrid-",
    "openai-",
    "anthropic-",
    "digitalocean-",
    "heroku-",
    "npm-access-token",
    "pypi-upload-token",
)
OWASP = ["A07:2021"]
REFERENCES = [
    "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
]


@dataclass
class GitleaksParseResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def parse(output: str, *, history: bool = False) -> GitleaksParseResult:
    """Parse a Gitleaks JSON report. `history=True` for `gitleaks git` output."""
    result = GitleaksParseResult()
    text = output.strip()
    if not text:
        return result  # no report at all = nothing found
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        result.errors.append(f"gitleaks output is not valid JSON: {exc}")
        return result
    if not isinstance(data, list):
        result.errors.append("gitleaks output is not a JSON array")
        return result
    for index, record in enumerate(data):
        try:
            result.findings.append(_finding(record, history=history))
        except (KeyError, TypeError, ValueError) as exc:
            logger.warning("skipping gitleaks record %d: %s", index, exc)
            result.errors.append(f"skipped gitleaks record {index}: {exc}")
    return result


def _severity(rule_id: str, tool_rule: str) -> Severity:
    if rule_id == WORKING_TREE_RULE and tool_rule.startswith(CRITICAL_RULE_PREFIXES):
        return Severity.CRITICAL
    return Severity.HIGH


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and value >= 1 else None


def _finding(record: Mapping[str, Any], *, history: bool) -> Finding:
    if not isinstance(record, Mapping):
        raise TypeError("record is not an object")
    tool_rule = str(record["RuleID"])
    path = str(record["File"])
    if not tool_rule or not path:
        raise ValueError("missing RuleID or File")
    secret = str(record.get("Secret") or "")
    commit = str(record.get("Commit") or "") if history else ""

    if tool_rule in PRIVATE_KEY_TOOL_RULES:
        rule_id, cwe = PRIVATE_KEY_RULE, [321]
        title = "Private key committed to the repository"
    elif history:
        rule_id, cwe = HISTORY_RULE, [798]
        title = f"Secret in git history ({tool_rule})"
    else:
        rule_id, cwe = WORKING_TREE_RULE, [798]
        title = f"Hard-coded secret ({tool_rule})"

    start = _int(record.get("StartLine"))
    end = _int(record.get("EndLine"))
    if start is not None and end is not None and end < start:
        end = start
    location = Location(
        kind=LocationKind.FILE,
        path=path,
        line_start=start,
        line_end=end,
        commit=commit or None,
    )
    key_evidence = f"{tool_rule}:{secret_digest(secret)}" if secret else None
    evidence = redact(str(record.get("Match") or "") or None, [secret])

    if history:
        description = (
            "A secret was committed to git history. Even if it is gone from the current code, "
            "anyone with a clone of the repository can still read it."
        )
        remediation = (
            "Revoke and rotate the secret first. Then remove it from history (git filter-repo "
            "or BFG) if the repository is shared, and keep secrets in environment variables or "
            "a secret manager."
        )
    else:
        description = (
            "A credential is stored in the source code. Anyone who can read the code, a build "
            "artifact or a leaked copy of the repository can use it."
        )
        remediation = (
            "Revoke and rotate the secret, remove it from the code, and load it at runtime from "
            "an environment variable or a secret manager. Add the file to .gitignore if it "
            "only holds local configuration."
        )

    extra: dict[str, Any] = {"gitleaks_rule": tool_rule}
    if record.get("Description"):
        extra["gitleaks_description"] = str(record["Description"])
    if isinstance(record.get("Entropy"), int | float):
        extra["entropy"] = round(float(record["Entropy"]), 2)
    if history and record.get("Date"):
        extra["commit_date"] = str(record["Date"])
    if record.get("Tags"):
        extra["tags"] = [str(t) for t in record["Tags"]]

    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, key_evidence),
        rule_id=rule_id,
        tool_rule_id=tool_rule,
        title=title,
        description=description,
        severity=_severity(rule_id, tool_rule),
        confidence=Confidence.MEDIUM if tool_rule in LOW_CONFIDENCE_TOOL_RULES else Confidence.HIGH,
        category=Category.SECRETS,
        cwe=cwe,
        owasp=list(OWASP),
        location=location,
        evidence=evidence,
        remediation=remediation,
        references=list(REFERENCES),
        sources=[SOURCE],
        extra=extra,
    )
