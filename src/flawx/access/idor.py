"""IDOR/BOLA two-session replay (FX-AC-001..003). Task: FX-062.

Part of the gated `access-control` unit (ADR-006, ADR-018). User A = `url.auth`, user B =
`url.auth_b` (a different, normal user). Requests to replay, GET only (replaying writes could
change or delete data):

1. a HAR recording of user A browsing the app (`url.har`): GET entries on the target host that
   answered 2xx, query strings kept; or
2. protected GET routes from the code route map (`:param` → `1`).

At most `MAX_REQUESTS` requests are replayed. For each one, FlawX fetches it as A (must be 2xx),
anonymously, and as B (when configured):

- **FX-AC-002 broken authentication** (critical): the anonymous response is the same as A's.
  Only for requests that should need a login (from the HAR, or a route with an auth check in
  code); routes without one are FX-AC-006's job.
- **FX-AC-001 IDOR/BOLA** (critical, medium confidence): B gets the same data as A, anonymous
  does not, and the URL addresses an object (a numeric/UUID path segment or an `id`-like query
  parameter). Shared, non-personal resources would also match, hence medium confidence.
- **FX-AC-003 vertical privilege escalation** (critical, medium confidence): same, on an
  admin-looking path (`/admin`, `/internal`, `/manage`...), where B is a normal user.

"Same" = identical bodies after JSON normalisation, or JSON whose leaf values overlap by
≥ `SIMILARITY` (ignoring timestamps and similar volatile keys). Evidence lists status codes and
sizes only, never bodies.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from flawx.checks.code.routes import Route
from flawx.checks.web.base import Page, url_finding
from flawx.checks.web.routes import concrete_path
from flawx.config import AuthConfig
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

MAX_REQUESTS = 30
SIMILARITY = 0.9
ADMIN_PATH = re.compile(r"(?i)/(admin|administrator|internal|manage|management|staff|backoffice)\b")
OBJECT_SEGMENT = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24})$", re.I
)
ID_PARAM = re.compile(r"(?i)(^id$|_id$|Id$|^uid$|^user$|^account$|^order$)")
VOLATILE_KEYS = re.compile(r"(?i)(time|date|_at$|At$|nonce|csrf|token|expires|request_?id|trace)")
OWASP_BOLA = (
    "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
)
OWASP_BFLA = (
    "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"
)


SAFE_HAR_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
UNSAFE_HAR_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@dataclass(frozen=True)
class Replay:
    path: str  # path + query, starting with "/"
    source: str  # "har" | "code:<file>:<line>"
    needs_auth: bool  # the source says a login is expected


@dataclass(frozen=True)
class HarRequest:
    """One HTTP request extracted from a HAR recording (for ZAP spider seeding, FX-080)."""

    method: str
    path: str  # path + query, starting with "/"
    body: str | None = None
    content_type: str | None = None


def _read_har_entries(
    path: Path, host: str, methods: frozenset[str]
) -> tuple[list[tuple[str, str, dict[str, Any]]], list[str]]:
    """Read `(method, path, raw_request)` entries on `host` answering 2xx. Never raises."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = data["log"]["entries"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [], [f"cannot read HAR {path.name}: {exc}"]
    matched: list[tuple[str, str, dict[str, Any]]] = []
    errors: list[str] = []
    for entry in entries if isinstance(entries, list) else []:
        try:
            request, response = entry["request"], entry["response"]
            url = urlsplit(str(request["url"]))
            status = int(response["status"])
        except (KeyError, TypeError, ValueError):
            errors.append("skipped a malformed HAR entry")
            continue
        method = str(request.get("method", "GET")).upper()
        if method not in methods or not 200 <= status < 300:
            continue
        if (url.hostname or "").lower() != host.lower():
            continue
        target = (url.path or "/") + (f"?{url.query}" if url.query else "")
        matched.append((method, target, request))
    return matched, errors[:3]


def _har_body(request: dict[str, Any]) -> tuple[str | None, str | None]:
    post_data = request.get("postData")
    if not isinstance(post_data, dict):
        return None, None
    mime = str(post_data.get("mimeType") or "").split(";")[0].strip().lower() or None
    text = post_data.get("text")
    if isinstance(text, str) and text:
        if mime is None and text.lstrip().startswith(("{", "[")):
            mime = "application/json"
        return text, mime
    params = post_data.get("params")
    if isinstance(params, list) and params:
        pairs = [
            (str(p["name"]), str(p.get("value", "")))
            for p in params
            if isinstance(p, dict) and p.get("name")
        ]
        if pairs:
            return urlencode(pairs), mime or "application/x-www-form-urlencoded"
    return None, None


def load_har(path: Path, host: str) -> tuple[list[Replay], list[str]]:
    """GET requests on `host` that answered 2xx in a HAR file. Never raises."""
    entries, errors = _read_har_entries(path, host, frozenset({"GET"}))
    replays = [Replay(target, "har", needs_auth=True) for _, target, _ in entries]
    return list(dict.fromkeys(replays)), errors


def load_har_requests(
    path: Path, host: str, *, include_unsafe: bool = False
) -> tuple[list[HarRequest], list[str]]:
    """HTTP requests on `host` answering 2xx in a HAR file, keeping query and body (FX-080)."""
    methods = SAFE_HAR_METHODS | UNSAFE_HAR_METHODS if include_unsafe else SAFE_HAR_METHODS
    entries, errors = _read_har_entries(path, host, methods)
    requests: list[HarRequest] = []
    for method, target, raw_request in entries:
        body, content_type = (
            _har_body(raw_request) if method in UNSAFE_HAR_METHODS else (None, None)
        )
        requests.append(HarRequest(method, target, body=body, content_type=content_type))
    return list(dict.fromkeys(requests)), errors


def route_replays(routes: Iterable[Route]) -> list[Replay]:
    replays = []
    for route in routes:
        if route.method != "GET" or route.auth is not True:
            continue
        path = concrete_path(route.path)
        if path:
            replays.append(Replay(path, f"code:{route.file}:{route.line}", needs_auth=True))
    return list(dict.fromkeys(replays))


def _leaves(value: Any, key: str = "") -> set[str]:
    if isinstance(value, dict):
        return {leaf for k, v in value.items() for leaf in _leaves(v, str(k))}
    if isinstance(value, list):
        return {leaf for v in value for leaf in _leaves(v, key)}
    if VOLATILE_KEYS.search(key) or isinstance(value, bool) or value is None:
        return set()
    return {f"{key}={value}"}


def same_data(a: Page, b: Page) -> bool:
    if a.body == b.body:
        return True
    try:
        ja, jb = json.loads(a.body), json.loads(b.body)
    except ValueError:
        return False
    if ja == jb:
        return True
    la, lb = _leaves(ja), _leaves(jb)
    if not la or not lb:
        return False
    return len(la & lb) / len(la | lb) >= SIMILARITY


def addresses_object(path: str) -> bool:
    parts = urlsplit(path)
    if any(OBJECT_SEGMENT.match(seg) for seg in parts.path.split("/") if seg):
        return True
    return any(ID_PARAM.search(k) for k, _ in parse_qsl(parts.query))


def identity_headers(auth: AuthConfig) -> dict[str, str]:
    headers = dict(auth.headers)
    if auth.cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in auth.cookies.items())
    return headers


Fetch = Callable[[str, bool, dict[str, str] | None], Page | None]


def _ok(page: Page | None) -> bool:
    return page is not None and 200 <= page.status < 300


def idor_findings(
    fetch: Fetch,
    absolute: Callable[[str], str],
    replays: Sequence[Replay],
    auth_b: AuthConfig,
) -> tuple[list[Finding], str]:
    """`fetch(path, anonymous, headers)`; anonymous=False means "as user A"."""
    has_b = bool(auth_b.headers or auth_b.cookies)
    b_headers = identity_headers(auth_b)
    findings: list[Finding] = []
    tested = 0
    for replay in replays[:MAX_REQUESTS]:
        as_a = fetch(replay.path, False, None)
        if as_a is None or not _ok(as_a):
            continue
        tested += 1
        anon = fetch(replay.path, True, None)
        anon_same = _ok(anon) and anon is not None and same_data(as_a, anon)
        size = len(as_a.body)
        if anon_same:
            if replay.needs_auth:
                findings.append(
                    _finding(
                        "FX-AC-002",
                        absolute(replay.path),
                        replay,
                        "Authenticated data returned without a session",
                        "A request that needs a login (it was made by a logged-in user) returned "
                        "the same data with no session, cookie or token at all.",
                        Confidence.HIGH,
                        [306, 287],
                        "Put the auth middleware on this route (or its router) and make it reject "
                        "requests without a valid session.",
                        f"GET {replay.path}: user A HTTP {as_a.status} ({size} bytes); anonymous "
                        f"HTTP {anon.status if anon else '?'} with the same data",
                    )
                )
            continue
        if not has_b:
            continue
        as_b = fetch(replay.path, True, b_headers)
        if not (_ok(as_b) and as_b is not None and same_data(as_a, as_b)):
            continue
        evidence = (
            f"GET {replay.path}: user A HTTP {as_a.status} ({size} bytes); user B HTTP "
            f"{as_b.status} with the same data; anonymous HTTP {anon.status if anon else '?'}"
        )
        if ADMIN_PATH.search(urlsplit(replay.path).path):
            findings.append(
                _finding(
                    "FX-AC-003",
                    absolute(replay.path),
                    replay,
                    "Admin route reachable by a normal user",
                    "User B (a normal user) got the same response from this admin route as user "
                    "A. Role checks seem to be missing.",
                    Confidence.MEDIUM,
                    [285, 269],
                    "Check the user's role on the server for every admin route (e.g. a "
                    "`requireRole('admin')` middleware), not only in the UI.",
                    evidence,
                    reference=OWASP_BFLA,
                )
            )
        elif addresses_object(replay.path):
            findings.append(
                _finding(
                    "FX-AC-001",
                    absolute(replay.path),
                    replay,
                    "IDOR/BOLA: another user can read this object",
                    "User B got the same object as user A by requesting A's URL. The server "
                    "doesn't check that the object belongs to the caller.",
                    Confidence.MEDIUM,
                    [639, 284],
                    "Load objects through the current user (e.g. `WHERE id = ? AND owner_id = "
                    "?`) or check ownership before returning them; return 404 otherwise.",
                    evidence,
                    reference=OWASP_BOLA,
                )
            )
    note = f"IDOR/auth replay: {tested} request(s) as user A" + (
        "" if has_b else " (no url.auth_b, so only the anonymous replay ran)"
    )
    return findings, note


def _finding(
    rule_id: str,
    url: str,
    replay: Replay,
    title: str,
    description: str,
    confidence: Confidence,
    cwe: list[int],
    remediation: str,
    evidence: str,
    reference: str = OWASP_BOLA,
) -> Finding:
    source = {"har": "a HAR recording", "openapi": "the OpenAPI spec"}.get(
        replay.source, replay.source.removeprefix("code:")
    )
    return url_finding(
        rule_id,
        url,
        f"GET {urlsplit(replay.path).path}",
        title=title,
        description=description,
        severity=Severity.CRITICAL,
        confidence=confidence,
        category=Category.ACCESS_CONTROL,
        cwe=cwe,
        owasp=["A01:2021"],
        remediation=remediation,
        evidence=f"{evidence} (request from {source})",
        references=[reference],
    )
