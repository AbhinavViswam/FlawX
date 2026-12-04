"""FlawX local dashboard: FastAPI app factory. Task: FX-030.

Security model (ADR-013). The dashboard runs on the user's machine next to their browser, so it
must not become a way in:
- It is served on 127.0.0.1 only (`flawx ui` has no host option).
- **Host check**: requests whose `Host` header isn't `127.0.0.1:<port>` / `localhost:<port>`
  get 400. This blocks DNS-rebinding attacks from web pages the user visits.
- **CSRF**: every non-GET request needs the per-run token (header `X-FlawX-Token` or form field
  `csrf_token`), and a foreign `Origin` is refused (403).
- Strict security headers on every response. Jinja2 autoescaping everywhere; no JavaScript yet.

The SQLite store is opened per request, because sync endpoints run in a thread pool.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from flawx import __version__
from flawx.models import Severity
from flawx.report.html import CSP as REPORT_CSP
from flawx.report.html import render_html
from flawx.storage.db import Store, default_db_path

DEFAULT_PORT = 7878
TOKEN_HEADER = "X-FlawX-Token"  # noqa: S105 (header name, not a secret)
TOKEN_FIELD = "csrf_token"  # noqa: S105 (form field name, not a secret)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
PAGE_CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none'; "
    "form-action 'self'; base-uri 'none'"
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}
HISTORY_LIMIT = 200

_templates = Environment(
    loader=PackageLoader("flawx.dashboard", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)

NextFn = Callable[[Request], Awaitable[Response]]


def local_hosts(port: int) -> frozenset[str]:
    return frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})


def create_app(
    *,
    db_path: Path | None = None,
    port: int = DEFAULT_PORT,
    token: str | None = None,
    allowed_hosts: Iterable[str] | None = None,
) -> FastAPI:
    """Build the dashboard. `allowed_hosts` defaults to 127.0.0.1/localhost on `port`."""
    hosts = frozenset(allowed_hosts) if allowed_hosts is not None else local_hosts(port)
    origins = frozenset(f"http://{h}" for h in hosts)
    csrf_token = token or secrets.token_urlsafe(32)
    database = db_path or default_db_path()

    app = FastAPI(
        title="FlawX", version=__version__, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.csrf_token = csrf_token
    app.state.db_path = database
    app.mount("/static", StaticFiles(packages=[("flawx.dashboard", "static")]), name="static")

    @app.middleware("http")
    async def guard(request: Request, call_next: NextFn) -> Response:
        host = request.headers.get("host", "")
        if host not in hosts:
            return _secure(PlainTextResponse("Invalid Host header", status_code=400))
        if request.method not in SAFE_METHODS:
            origin = request.headers.get("origin")
            if origin is not None and origin not in origins:
                return _secure(PlainTextResponse("Cross-origin request refused", status_code=403))
            if not hmac.compare_digest(await _request_token(request), csrf_token):
                return _secure(PlainTextResponse("Missing or invalid CSRF token", status_code=403))
        response = await call_next(request)
        return _secure(response)

    @contextmanager
    def store() -> Iterator[Store]:
        with Store(database) as opened:
            yield opened

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz() -> str:
        return "ok"

    @app.get("/", response_class=HTMLResponse)
    def index(target: str | None = None) -> HTMLResponse:
        with store() as db:
            scans = db.list_scans(target=target, limit=HISTORY_LIMIT)
        html = _templates.get_template("index.html.j2").render(
            scans=scans,
            target=target,
            severities=list(Severity),
            version=__version__,
            db_path=str(database),
            csrf_token=csrf_token,
        )
        return HTMLResponse(html)

    @app.get("/scans/{scan_id}/report", response_class=HTMLResponse)
    def report(scan_id: str) -> HTMLResponse:
        with store() as db:
            scan = db.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        response = HTMLResponse(render_html(scan))
        response.headers["Content-Security-Policy"] = REPORT_CSP
        return response

    return app


async def _request_token(request: Request) -> str:
    header = request.headers.get(TOKEN_HEADER)
    if header:
        return header
    if request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
        body = (await request.body()).decode("utf-8", errors="replace")
        values = parse_qs(body).get(TOKEN_FIELD)
        if values:
            return values[0]
    return ""


def _secure(response: Response) -> Response:
    response.headers.setdefault("Content-Security-Policy", PAGE_CSP)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response
