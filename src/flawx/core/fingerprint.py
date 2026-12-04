"""Stable finding fingerprints (survive line shifts). Task: FX-002.

fingerprint = sha256(rule_id + normalized location + hash of normalized key evidence)

- Line numbers are never part of the normalized location, so a finding keeps its fingerprint
  when unrelated lines move. Exception (ADR-009): a *file* finding without key evidence falls
  back to `line_start`, otherwise every such finding of one rule in one file would collide.
- URLs: lowercase scheme and host, default port dropped, fragment dropped, query reduced to the
  sorted set of parameter *names* (values change between requests).
- Evidence: whitespace collapsed, so reformatting does not change the fingerprint.
"""

from __future__ import annotations

import hashlib
from urllib.parse import parse_qsl, urlsplit

from flawx.models import Location, LocationKind

_SEP = "\x1f"
_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_url(url: str) -> str:
    """Normalize a URL for fingerprinting (see module docstring)."""
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = "&".join(names)
    return f"{scheme}://{netloc}{path}" + (f"?{query}" if query else "")


def normalize_evidence(evidence: str | None) -> str:
    return " ".join(evidence.split()) if evidence else ""


def normalize_location(location: Location, *, has_evidence: bool = True) -> str:
    """Kind-specific location key without line numbers (except the ADR-009 fallback)."""
    kind = location.kind
    if kind is LocationKind.FILE:
        parts = ["file", location.path or "", location.commit or ""]
        if not has_evidence:
            parts.append(str(location.line_start or ""))
    elif kind is LocationKind.URL:
        parts = [
            "url",
            normalize_url(location.url or ""),
            (location.method or "").upper(),
            location.parameter or "",
        ]
    elif kind is LocationKind.PACKAGE:
        parts = [
            "package",
            (location.ecosystem or "").lower(),
            location.package or "",
            location.version or "",
            location.path or "",
        ]
    elif kind is LocationKind.IMAGE:
        parts = ["image", location.image or ""]
    else:
        parts = ["domain", (location.domain or "").lower().rstrip(".")]
    return _SEP.join(parts)


def compute_fingerprint(rule_id: str, location: Location, key_evidence: str | None = None) -> str:
    """Return the sha256 hex fingerprint for a finding."""
    evidence = normalize_evidence(key_evidence)
    evidence_hash = hashlib.sha256(evidence.encode("utf-8")).hexdigest() if evidence else ""
    material = _SEP.join(
        [rule_id, normalize_location(location, has_evidence=bool(evidence)), evidence_hash]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
