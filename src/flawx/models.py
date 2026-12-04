"""Pydantic models: Finding, Location, Scan, enums. Task: FX-002.

THIS IS A CONTRACT - it must match docs/FINDING_SCHEMA.md exactly (schema_version "1").
Additive optional fields are allowed; renames and removals need an ADR (AGENTS.md 3.1).
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, field_validator, model_validator

from flawx import __version__

SCHEMA_VERSION: Literal["1"] = "1"
EVIDENCE_MAX_BYTES = 2048
_TRUNCATION_MARKER = "...[truncated]"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is worse: info=0 ... critical=4. Use for `fail_on` comparisons."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(StrEnum):
    INJECTION = "injection"
    XSS = "xss"
    SSRF = "ssrf"
    PATH_TRAVERSAL = "path-traversal"
    AUTH = "auth"
    ACCESS_CONTROL = "access-control"
    SESSION = "session"
    CRYPTO = "crypto"
    SECRETS = "secrets"
    DEPENDENCY = "dependency"
    SUPPLY_CHAIN = "supply-chain"
    CONFIG = "config"
    HEADERS = "headers"
    TLS = "tls"
    CORS = "cors"
    INFO_DISCLOSURE = "info-disclosure"
    CONTAINER = "container"
    IAC = "iac"
    OTHER = "other"


class FindingStatus(StrEnum):
    NEW = "new"
    EXISTING = "existing"
    FIXED = "fixed"
    IGNORED = "ignored"


class LocationKind(StrEnum):
    FILE = "file"
    URL = "url"
    PACKAGE = "package"
    IMAGE = "image"
    DOMAIN = "domain"


class Profile(StrEnum):
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"


class CoverageStatus(StrEnum):
    RAN = "ran"
    SKIPPED = "skipped"
    FAILED = "failed"


class Grade(StrEnum):
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    E = "E"
    F = "F"


# Field that must be set for each location kind.
_REQUIRED_BY_KIND: dict[LocationKind, str] = {
    LocationKind.FILE: "path",
    LocationKind.URL: "url",
    LocationKind.PACKAGE: "package",
    LocationKind.IMAGE: "image",
    LocationKind.DOMAIN: "domain",
}


class Location(BaseModel):
    """Where a finding is. One flat model; `kind` decides which fields are meaningful."""

    kind: LocationKind
    path: str | None = None
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    commit: str | None = None
    url: str | None = None
    method: str | None = None
    parameter: str | None = None
    package: str | None = None
    version: str | None = None
    fixed_version: str | None = None
    ecosystem: str | None = None
    image: str | None = None
    domain: str | None = None

    @field_validator("path")
    @classmethod
    def _normalize_path(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.replace("\\", "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        return normalized

    @field_validator("method")
    @classmethod
    def _upper_method(cls, value: str | None) -> str | None:
        return value.upper() if value else value

    @model_validator(mode="after")
    def _check_kind_fields(self) -> Location:
        required = _REQUIRED_BY_KIND[self.kind]
        if not getattr(self, required):
            raise ValueError(f"location of kind '{self.kind}' requires '{required}'")
        if (
            self.line_start is not None
            and self.line_end is not None
            and self.line_end < self.line_start
        ):
            raise ValueError("line_end must be >= line_start")
        return self


class Finding(BaseModel):
    """One normalized security finding. See docs/FINDING_SCHEMA.md."""

    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    rule_id: str = Field(min_length=1)
    tool_rule_id: str | None = None
    title: str = Field(min_length=1)
    description: str
    severity: Severity
    confidence: Confidence
    category: Category
    cwe: list[int]
    owasp: list[str]
    location: Location
    evidence: str | None = None
    remediation: str
    references: list[str]
    sources: list[str]
    status: FindingStatus = FindingStatus.NEW
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence")
    @classmethod
    def _truncate_evidence(cls, value: str | None) -> str | None:
        return truncate_evidence(value)


class CoverageEntry(BaseModel):
    """What one unit did during a scan (shown in the report's coverage section)."""

    unit: str
    status: CoverageStatus
    note: str = ""
    duration_s: float = Field(default=0.0, ge=0)


class Scan(BaseModel):
    """One scan run and its results."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: Literal["1"] = SCHEMA_VERSION
    flawx_version: str = __version__
    started_at: AwareDatetime
    finished_at: AwareDatetime
    profile: Profile
    targets: list[str]
    findings: list[Finding]
    coverage: list[CoverageEntry]
    grade: Grade
    summary: dict[Severity, int]

    @field_validator("started_at", "finished_at")
    @classmethod
    def _to_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


def truncate_evidence(value: str | None, max_bytes: int = EVIDENCE_MAX_BYTES) -> str | None:
    """Cut evidence to `max_bytes` UTF-8 bytes (marker included), never splitting a char."""
    if value is None:
        return None
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    budget = max_bytes - len(_TRUNCATION_MARKER.encode("utf-8"))
    return encoded[:budget].decode("utf-8", errors="ignore") + _TRUNCATION_MARKER
