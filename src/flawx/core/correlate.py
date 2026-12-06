"""Code↔runtime correlation: link URL findings to the route handler in code. Task: FX-065.

PLAN.md differentiator 3. Runs in the pipeline after dedupe when a scan has both URL findings and
project folders:

- Every URL finding whose path (and method) matches a route from the code route map (FX-064)
  gets `extra["handler"] = "<file>:<line>"` (file relative to the scanned folder) and
  `extra["route"] = "<METHOD> <route path>"`.
- If an active **code** finding in that handler file shares a CWE with the URL finding, the
  two agree: the URL finding's confidence goes up one step (low → medium → high) and
  `extra["confirmed_by"]` lists the code finding rule ids. The code finding gets
  `extra["confirmed_at"]` with the URL. Severity is never changed.

Pure: no requests (the route map is a static read of the source files).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from flawx.checks.code.routes import Route, route_map
from flawx.models import Confidence, Finding, FindingStatus, LocationKind

_RAISE = {Confidence.LOW: Confidence.MEDIUM, Confidence.MEDIUM: Confidence.HIGH}
_ACTIVE = (FindingStatus.NEW, FindingStatus.EXISTING)


@lru_cache(maxsize=512)
def route_regex(path: str) -> re.Pattern[str]:
    """`/users/:id` -> ^/users/[^/]+/?$ ; `/files/:p*` -> ^/files(?:/.*)?$ ; `*` -> anything."""
    if path in ("*", "/*"):
        return re.compile(r"^/.*$")
    parts = []
    for segment in path.strip("/").split("/"):
        if not segment:
            continue
        if segment.startswith(":") and segment.endswith("*"):
            parts.append(r"(?:/.*)?")
        elif segment.startswith(":"):
            parts.append(r"/[^/]+" if not segment.endswith("?") else r"(?:/[^/]+)?")
        elif segment == "*":
            parts.append(r"/.*")
        else:
            parts.append("/" + re.escape(segment))
    return re.compile("^" + ("".join(parts) or "/") + "/?$")


def match_route(routes: Sequence[Route], method: str, path: str) -> Route | None:
    """The most specific route for this request (fewest parameters, longest literal path)."""
    hits = [
        r for r in routes if r.method in (method, "ANY") and route_regex(r.path).match(path or "/")
    ]
    if not hits:
        return None
    return min(hits, key=lambda r: (r.path.count(":") + r.path.count("*"), -len(r.path)))


def correlate(
    findings: Sequence[Finding], targets: Sequence[Path], exclude: Sequence[str] = ()
) -> list[Finding]:
    url_findings = [f for f in findings if f.location.kind is LocationKind.URL and f.location.url]
    if not url_findings or not targets:
        return list(findings)
    routes = [r for target in targets for r in route_map(target, exclude)]
    if not routes:
        return list(findings)
    code_by_file: dict[str, list[Finding]] = {}
    for f in findings:
        if f.location.kind is LocationKind.FILE and f.location.path and f.status in _ACTIVE:
            code_by_file.setdefault(f.location.path, []).append(f)

    confirmed_at: dict[str, list[str]] = {}
    out: list[Finding] = []
    for f in findings:
        if f.location.kind is not LocationKind.URL or not f.location.url:
            out.append(f)
            continue
        method = (f.location.method or "GET").upper()
        route = match_route(routes, method, urlsplit(f.location.url).path)
        if route is None:
            out.append(f)
            continue
        extra = {
            **f.extra,
            "handler": f"{route.file}:{route.line}",
            "route": f"{route.method} {route.path}",
        }
        agreeing = [c for c in code_by_file.get(route.file, []) if set(c.cwe) & set(f.cwe)]
        update: dict[str, object] = {"extra": extra}
        if agreeing and f.status in _ACTIVE:
            extra["confirmed_by"] = sorted({c.rule_id for c in agreeing})
            update["confidence"] = _RAISE.get(f.confidence, f.confidence)
            for c in agreeing:
                confirmed_at.setdefault(c.fingerprint, []).append(f.location.url)
        out.append(f.model_copy(update=update))

    if not confirmed_at:
        return out
    return [
        f.model_copy(
            update={"extra": {**f.extra, "confirmed_at": sorted(set(confirmed_at[f.fingerprint]))}}
        )
        if f.fingerprint in confirmed_at
        else f
        for f in out
    ]
