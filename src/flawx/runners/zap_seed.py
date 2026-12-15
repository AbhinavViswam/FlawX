"""Seed ZAP's spider and active scanner from the code map, OpenAPI and HAR. Task: FX-080.

ZAP's packaged scripts (`zap-baseline.py`, `zap-full-scan.py`) crawl from the home page, which
misses unlinked API routes, query parameters and JSON POST endpoints. This module collects those
endpoints from three local sources and writes a `--hook` script (`/zap/wrk/zap-hooks.py`) plus
`/zap/wrk/zap-seeds.json` into ZAP's mounted work directory:

1. `url.har` (recorded browser traffic, keeping query strings and POST bodies)
2. `url.openapi` (OpenAPI 3.x / Swagger 2.0 operations)
3. The static code route map (`checks/code/routes.py`: Express, Fastify, Koa, NestJS,
   Next.js, Flask, FastAPI, Django, aiohttp, Tornado), extracting `req.query.*`, `req.body.*`,
   `ctx.query.*`, `searchParams.get(...)` and NestJS `@Query()`/`@Body()` hints from JS/TS
   handlers, and `request.args/form/get_json()`, `request.GET/POST`, aiohttp `request.query` /
   `await request.post()`, Tornado `self.get_*argument()` and FastAPI parameters from Python
   handlers (FX-106, FX-108, FX-109; form fields are sent form-encoded).

Safety (ADR-006): `include_unsafe=False` (baseline) emits only safe methods (GET/HEAD/OPTIONS).
`POST`/`PUT`/`PATCH`/`DELETE` seeds are emitted only when `include_unsafe=True` (gated active scan).
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from flawx.access.idor import SAFE_HAR_METHODS, load_har_requests
from flawx.access.openapi import load_spec, openapi_requests
from flawx.checks.code.routes import Route, route_map
from flawx.checks.code.routes_nest import decorators_end
from flawx.checks.code.routes_python import handler_params
from flawx.checks.web.routes import concrete_path
from flawx.config import Config

log = logging.getLogger(__name__)

MAX_SEEDS = 100
SEEDS_FILENAME = "zap-seeds.json"
HOOK_FILENAME = "zap-hooks.py"

_SAFE_METHODS = SAFE_HAR_METHODS
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
_UNSAFE_METHODS = _BODY_METHODS | frozenset({"DELETE"})

# `req.query`, `request.query` (Fastify), `ctx.query` / `ctx.request.query` (Koa)
_QUERY_DOT = re.compile(r"\b(?:req(?:uest)?|ctx)\.query\.([A-Za-z_]\w*)")
_QUERY_BRACKET = re.compile(r"""\b(?:req(?:uest)?|ctx)\.query\[\s*(['"])([A-Za-z0-9_-]+)\1\s*\]""")
_QUERY_DESTRUCT = re.compile(r"\{([^{}]{1,200})\}\s*=\s*(?:req(?:uest)?|ctx)\.query\b")
_SEARCH_PARAM_GET = re.compile(r"""\bsearchParams\.get\(\s*(['"])([A-Za-z0-9_-]+)\1\s*\)""")

_BODY_DOT = re.compile(r"\breq(?:uest)?\.body\.([A-Za-z_]\w*)")
_BODY_BRACKET = re.compile(r"""\breq(?:uest)?\.body\[\s*(['"])([A-Za-z0-9_-]+)\1\s*\]""")
_BODY_DESTRUCT = re.compile(r"\{([^{}]{1,200})\}\s*=\s*req(?:uest)?\.body\b")

# NestJS: `@Query("page") page`, `@Query() q` (then `q.term`), same for `@Body`.
_NEST_NAMED = re.compile(r"""@(Query|Body)\(\s*(['"])([A-Za-z0-9_-]+)\2\s*\)""")
_NEST_WHOLE = re.compile(r"@(Query|Body)\(\s*\)\s*([A-Za-z_]\w*)")
_IDENT_NAME = re.compile(r"^[A-Za-z_]\w*$")
_DESTRUCT_KEY = re.compile(r"^\s*([A-Za-z_]\w*)")

_HOOK_SOURCE = '''\
"""FlawX runtime ZAP hook: seeds the Sites tree before spidering (FX-080)."""

import json
from pathlib import Path
from urllib.parse import urlsplit

SEEDS_FILE = Path("/zap/wrk/zap-seeds.json")


def _raw_request(seed):
    url = seed["url"]
    parts = urlsplit(url)
    method = seed.get("method", "GET")
    body = seed.get("body") or ""
    body_bytes = body.encode("utf-8")
    lines = [
        "{} {} HTTP/1.1".format(method, url),
        "Host: {}".format(parts.netloc),
    ]
    if seed.get("content_type"):
        lines.append("Content-Type: {}".format(seed["content_type"]))
    if body_bytes or method in ("POST", "PUT", "PATCH"):
        lines.append("Content-Length: {}".format(len(body_bytes)))
    lines.append("Connection: close")
    return "\\r\\n".join(lines) + "\\r\\n\\r\\n" + body


def zap_started(zap, target):
    if not SEEDS_FILE.is_file():
        return
    try:
        seeds = json.loads(SEEDS_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        print("-- FlawX zap-hooks: could not read seeds: {}".format(exc))
        return
    for seed in seeds:
        try:
            if seed.get("method", "GET") == "GET":
                zap.core.access_url(url=seed["url"], followredirects=True)
            else:
                zap.core.send_request(request=_raw_request(seed), followredirects=False)
        except Exception as exc:
            print(
                "-- FlawX zap-hooks: seed {} {} failed: {}".format(
                    seed.get("method"), seed.get("url"), exc
                )
            )
'''


@dataclass(frozen=True)
class ZapSeed:
    """One HTTP request to feed into ZAP before spidering."""

    method: str
    path: str  # path + optional query string, starting with "/"
    body: str | None = None
    content_type: str | None = None


def _line_offset(text: str, line: int) -> int:
    if line <= 1:
        return 0
    pos = 0
    for _ in range(line - 1):
        idx = text.find("\n", pos)
        if idx == -1:
            return len(text)
        pos = idx + 1
    return pos


def _balanced_span(text: str, start: int, opener: str, closer: str) -> str:
    """Return the substring from `start` (at `opener`) through its matching `closer`."""
    depth = 0
    quote: str | None = None
    i = start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return text[start : start + 2000]


def _handler_snippet(text: str, route: Route) -> str:
    """Best-effort slice of `text` covering only the handler for `route`."""
    offset = _line_offset(text, route.line)
    if route.framework == "next-pages":
        return text
    if route.framework == "next-app":
        brace = text.find("{", offset)
        if brace == -1:
            return text[offset : offset + 1500]
        return _balanced_span(text, brace, "{", "}")
    if route.framework == "nestjs":  # decorators + signature + method body
        at = text.find("@", offset)
        cursor = decorators_end(text, at) if at != -1 else offset  # skip the decorator stack
        paren = text.find("(", cursor)  # the method's parameter list
        if paren == -1:
            return text[offset : offset + 1500]
        signature = _balanced_span(text, paren, "(", ")")
        brace = text.find("{", paren + len(signature))
        body = _balanced_span(text, brace, "{", "}") if brace != -1 else ""
        return text[offset:paren] + signature + body
    # Express: the route registration call contains its inline handler(s).
    paren = text.find("(", offset)
    if paren == -1:
        return text[offset : offset + 1500]
    span = _balanced_span(text, paren, "(", ")")
    if "req" in span or "request" in span or "ctx" in span:
        return span
    # Check if the last argument is a local function defined in the same file.
    tail = span.rsplit(",", 1)[-1].strip(") \t\r\n")
    if _IDENT_NAME.match(tail):
        fn = re.search(rf"\bfunction\s+{re.escape(tail)}\b", text)
        if fn is not None:
            brace = text.find("{", fn.end())
            if brace != -1:
                return _balanced_span(text, brace, "{", "}")
    return span


def _extract_params(snippet: str) -> tuple[list[str], list[str]]:
    """Extract `(query_params, body_params)` names from a JS/TS handler snippet."""
    query: list[str] = []
    body: list[str] = []
    for pattern in (_QUERY_DOT, _QUERY_BRACKET, _SEARCH_PARAM_GET):
        for m in pattern.finditer(snippet):
            query.append(m.group(m.lastindex or 1))
    for m in _QUERY_DESTRUCT.finditer(snippet):
        for part in m.group(1).split(","):
            km = _DESTRUCT_KEY.match(part)
            if km:
                query.append(km.group(1))
    for pattern in (_BODY_DOT, _BODY_BRACKET):
        for m in pattern.finditer(snippet):
            body.append(m.group(m.lastindex or 1))
    for m in _BODY_DESTRUCT.finditer(snippet):
        for part in m.group(1).split(","):
            km = _DESTRUCT_KEY.match(part)
            if km:
                body.append(km.group(1))
    for m in _NEST_NAMED.finditer(snippet):
        (query if m.group(1) == "Query" else body).append(m.group(3))
    for m in _NEST_WHOLE.finditer(snippet):  # fields read from the whole query/body object
        fields = re.findall(rf"\b{re.escape(m.group(2))}\.([A-Za-z_]\w*)", snippet)
        (query if m.group(1) == "Query" else body).extend(fields)
    return list(dict.fromkeys(query)), list(dict.fromkeys(body))


_PYTHON_FRAMEWORKS = frozenset({"flask", "fastapi", "django", "aiohttp", "tornado"})
_JSON = "application/json"
_FORM = "application/x-www-form-urlencoded"


def _route_params(text: str, route: Route) -> tuple[list[str], str | None, str]:
    """(query param names, request body or None, body content type) for one route."""
    if route.framework in _PYTHON_FRAMEWORKS:
        found = handler_params(text, route.line, route.framework, route.path)
        query = found.query
        if found.form_body and not found.json_body:
            return query, urlencode([(p, "1") for p in found.form_body]), _FORM
        body_params = [*found.json_body, *found.form_body]
    else:
        query, body_params = _extract_params(_handler_snippet(text, route))
    body = json.dumps(dict.fromkeys(body_params, "1")) if body_params else None
    return query, body, _JSON


def route_seeds(
    code_roots: Sequence[Path],
    exclude: Sequence[str] = (),
    *,
    include_unsafe: bool = False,
) -> list[ZapSeed]:
    """Build ZAP seeds from the code routes under `code_roots`."""
    file_cache: dict[Path, str] = {}
    seeds: list[ZapSeed] = []
    for root in code_roots:
        for route in route_map(root, exclude):
            base_path = concrete_path(route.path)
            if base_path is None:
                continue
            file_path = root / route.file
            if file_path not in file_cache:
                try:
                    file_cache[file_path] = file_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    file_cache[file_path] = ""
            query_params, body, content_type = _route_params(file_cache[file_path], route)
            full_path = (
                f"{base_path}?{urlencode([(p, '1') for p in query_params])}"
                if query_params
                else base_path
            )
            if route.method == "ANY":
                seeds.append(ZapSeed("GET", full_path))
                if include_unsafe and body is not None:
                    seeds.append(ZapSeed("POST", full_path, body=body, content_type=content_type))
                continue
            if route.method in _SAFE_METHODS:
                seeds.append(ZapSeed(route.method, full_path))
            elif include_unsafe and route.method in _UNSAFE_METHODS:
                if route.method in _BODY_METHODS:
                    seeds.append(
                        ZapSeed(
                            route.method,
                            full_path,
                            body=body if body is not None else "{}",
                            content_type=content_type,
                        )
                    )
                else:
                    seeds.append(ZapSeed(route.method, full_path))
    return list(dict.fromkeys(seeds))


def collect_seeds(
    target: str,
    config: Config,
    code_roots: Sequence[Path] = (),
    *,
    include_unsafe: bool = False,
) -> tuple[list[ZapSeed], list[str]]:
    """Collect deduplicated ZAP seeds from HAR, OpenAPI and code map. Never raises."""
    seeds: list[ZapSeed] = []
    errors: list[str] = []
    root = code_roots[0] if code_roots else Path.cwd()

    if config.url.har is not None:
        har_path = config.url.har if config.url.har.is_absolute() else root / config.url.har
        host = urlsplit(target).hostname or ""
        har_reqs, har_errors = load_har_requests(har_path, host, include_unsafe=include_unsafe)
        errors.extend(har_errors)
        seeds.extend(
            ZapSeed(r.method, r.path, body=r.body, content_type=r.content_type) for r in har_reqs
        )

    if config.url.openapi is not None:
        spec_path = (
            config.url.openapi if config.url.openapi.is_absolute() else root / config.url.openapi
        )
        spec, spec_err = load_spec(spec_path)
        if spec_err:
            errors.append(spec_err)
        if spec is not None:
            seeds.extend(
                ZapSeed(r.method, r.path, body=r.body, content_type=r.content_type)
                for r in openapi_requests(spec, include_unsafe=include_unsafe)
            )

    if code_roots:
        seeds.extend(route_seeds(code_roots, config.code.exclude, include_unsafe=include_unsafe))

    deduped = list(dict.fromkeys(seeds))[:MAX_SEEDS]
    return deduped, errors


def write_zap_hook(
    work_dir: Path, scan_url: str, seeds: Sequence[ZapSeed], container_wrk: str = "/zap/wrk"
) -> str:
    """Write `zap-seeds.json` and `zap-hooks.py` into `work_dir` and return hook path."""
    parts = urlsplit(scan_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    payload = [
        {
            "method": seed.method,
            "url": origin + (seed.path if seed.path.startswith("/") else f"/{seed.path}"),
            "body": seed.body,
            "content_type": seed.content_type,
        }
        for seed in seeds
    ]
    (work_dir / SEEDS_FILENAME).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (work_dir / HOOK_FILENAME).write_text(_HOOK_SOURCE, encoding="utf-8")
    return f"{container_wrk.rstrip('/')}/{HOOK_FILENAME}"
