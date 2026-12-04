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
import logging
import secrets
from collections.abc import Awaitable, Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from flawx import __version__
from flawx.core.baseline import append_ignore_rule, format_ignore_rule, load_ignore
from flawx.core.scoring import risk_score
from flawx.dashboard.filters import FindingFilter, options_for
from flawx.dashboard.jobs import JobState, ScanBusyError, ScanJob, ScanManager, UnitsFactory
from flawx.dashboard.trend import build_trend
from flawx.models import Finding, Profile, Scan, Severity
from flawx.report.html import CSP as REPORT_CSP
from flawx.report.html import format_location, is_safe_link, render_html
from flawx.storage.db import Store, default_db_path

log = logging.getLogger(__name__)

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
    units: UnitsFactory | None = None,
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
    scans = ScanManager(database, units)
    app.state.scans = scans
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

    def history_page(
        target: str | None = None,
        error: str | None = None,
        form_path: str = "",
        form_profile: str = "",
        status_code: int = 200,
    ) -> HTMLResponse:
        with store() as db:
            history = db.list_scans(target=target, limit=HISTORY_LIMIT)
        html = _templates.get_template("index.html.j2").render(
            scans=history,
            trend=build_trend(history) if target else None,
            target=target,
            severities=list(Severity),
            profiles=list(Profile),
            active_job=scans.active(),
            error=error,
            form_path=form_path,
            form_profile=form_profile,
            version=__version__,
            db_path=str(database),
            csrf_token=csrf_token,
        )
        return HTMLResponse(html, status_code=status_code)

    @app.get("/", response_class=HTMLResponse)
    def index(target: str | None = None) -> HTMLResponse:
        return history_page(target=target)

    @app.post("/scans/new", response_class=HTMLResponse)
    async def start_scan(request: Request) -> Response:
        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        raw_path = (form.get("path") or [""])[0].strip().strip('"')
        raw_profile = (form.get("profile") or [""])[0]
        profile = Profile(raw_profile) if raw_profile in {p.value for p in Profile} else None
        try:
            job = scans.start(Path(raw_path), profile) if raw_path else None
            if job is None:
                raise ValueError("Enter the folder to scan.")
        except (ValueError, ScanBusyError) as exc:
            return history_page(
                error=str(exc), form_path=raw_path, form_profile=raw_profile, status_code=400
            )
        return RedirectResponse(f"/jobs/{job.id}", status_code=303)

    def job_or_404(job_id: str) -> ScanJob:
        job = scans.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        return job

    @app.get("/jobs/{job_id}", response_class=HTMLResponse)
    def job_page(job_id: str) -> HTMLResponse:
        return render("job.html.j2", job=job_or_404(job_id), now=datetime.now(UTC))

    @app.get("/jobs/{job_id}/status", response_class=HTMLResponse)
    def job_status(job_id: str) -> HTMLResponse:
        job = job_or_404(job_id)
        html = _templates.get_template("job_status.html.j2").render(job=job, now=datetime.now(UTC))
        response = HTMLResponse(html)
        if job.state is JobState.DONE and job.scan_id:
            response.headers["HX-Redirect"] = f"/scans/{job.scan_id}"
        return response

    def render(template: str, **context: object) -> HTMLResponse:
        html = _templates.get_template(template).render(
            version=__version__, db_path=str(database), csrf_token=csrf_token, **context
        )
        return HTMLResponse(html)

    def load_scan(scan_id: str) -> Scan:
        with store() as db:
            scan = db.get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return scan

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def scan_detail(
        scan_id: str,
        severity: Annotated[list[str], Query()] = [],  # noqa: B006 (FastAPI query default)
        category: Annotated[list[str], Query()] = [],  # noqa: B006
        source: Annotated[list[str], Query()] = [],  # noqa: B006
        status: Annotated[list[str], Query()] = [],  # noqa: B006
        q: str | None = None,
    ) -> HTMLResponse:
        scan = load_scan(scan_id)
        selected = FindingFilter.from_params(severity, category, source, status, q)
        shown = selected.apply(scan.findings)
        return render(
            "scan.html.j2",
            scan=scan,
            findings=[(f, format_location(f.location), risk_score(f)) for f in shown],
            options=options_for(scan.findings),
            selected=selected,
            severities=list(Severity),
            duration_s=(scan.finished_at - scan.started_at).total_seconds(),
        )

    @app.get("/scans/{scan_id}/findings/{fingerprint}", response_class=HTMLResponse)
    def finding_detail(scan_id: str, fingerprint: str, ignored: int | None = None) -> HTMLResponse:
        scan = load_scan(scan_id)
        finding = next((f for f in scan.findings if f.fingerprint == fingerprint), None)
        if finding is None:
            raise HTTPException(status_code=404, detail="Finding not found in this scan")
        with store() as db:
            history = db.finding_history(fingerprint)
        notice = (
            f"Added to .flawxignore (line {ignored}). It applies from the next scan."
            if ignored
            else None
        )
        return finding_page(scan, finding, history, notice=notice)

    def finding_page(
        scan: Scan,
        finding: Finding,
        history: object,
        error: str | None = None,
        notice: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        root = project_root_of(scan)
        rule = None
        if root is not None:
            today = datetime.now(UTC).date()
            live = [r for r in load_ignore(root).rules if not r.is_expired(today)]
            rule = next((r for r in live if r.matches(finding)), None)
        response = render(
            "finding.html.j2",
            scan=scan,
            f=finding,
            location=format_location(finding.location),
            risk=risk_score(finding),
            links=[(ref, is_safe_link(ref)) for ref in finding.references],
            history=history,
            project_root=str(root) if root else None,
            ignore_rule=rule,
            scopes=ignore_scopes(finding),
            error=error,
            notice=notice,
            min_expiry=(datetime.now(UTC).date() + timedelta(days=1)).isoformat(),
        )
        response.status_code = status_code
        return response

    @app.post("/scans/{scan_id}/findings/{fingerprint}/ignore", response_class=HTMLResponse)
    async def ignore_finding(request: Request, scan_id: str, fingerprint: str) -> Response:
        scan = load_scan(scan_id)
        finding = next((f for f in scan.findings if f.fingerprint == fingerprint), None)
        if finding is None:
            raise HTTPException(status_code=404, detail="Finding not found in this scan")
        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))

        def field(name: str) -> str:
            return (form.get(name) or [""])[0].strip()

        try:
            root = project_root_of(scan)
            if root is None:
                raise ValueError("The scanned folder no longer exists, so there's no .flawxignore.")
            scopes = dict(ignore_scopes(finding))
            scope = field("scope") or "finding"
            if scope not in scopes:
                raise ValueError("Choose what to ignore.")
            reason = field("reason")
            if not reason:
                raise ValueError("Give a reason, so others know why this is ignored.")
            if field("kind") == "false-positive":
                reason = f"False positive: {reason}"
            expires = None
            if field("expires"):
                expires = date.fromisoformat(field("expires"))
                if expires <= datetime.now(UTC).date():
                    raise ValueError("The expiry date must be in the future.")
            selector, glob = scope_selector(finding, scope)
            line = format_ignore_rule(selector, path_glob=glob, reason=reason, expires=expires)
            number = append_ignore_rule(
                root, line, f"added by the FlawX dashboard on {datetime.now(UTC).date()}"
            )
        except ValueError as exc:
            with store() as db:
                history = db.finding_history(fingerprint)
            message = str(exc)
            if message.startswith("Invalid isoformat"):
                message = "The expiry date must look like 2027-01-31."
            return finding_page(scan, finding, history, error=message, status_code=400)
        log.info("added .flawxignore rule at line %d in %s", number, root)
        return RedirectResponse(
            f"/scans/{scan_id}/findings/{fingerprint}?ignored={number}", status_code=303
        )

    @app.get("/scans/{scan_id}/report", response_class=HTMLResponse)
    def report(scan_id: str) -> HTMLResponse:
        response = HTMLResponse(render_html(load_scan(scan_id)))
        response.headers["Content-Security-Policy"] = REPORT_CSP
        return response

    return app


def project_root_of(scan: Scan) -> Path | None:
    """The scanned project folder (first target) if it still exists."""
    for target in scan.targets:
        path = Path(target)
        if path.is_absolute() and path.is_dir():
            return path
    return None


def ignore_scopes(finding: Finding) -> list[tuple[str, str]]:
    """(value, label) choices for what an ignore rule should cover."""
    scopes = [("finding", "Only this finding (by its fingerprint)")]
    if finding.location.path and finding.location.kind.value == "file":
        scopes.append(("rule-file", f"Rule {finding.rule_id} in {finding.location.path}"))
    if finding.tool_rule_id and finding.location.kind.value == "package":
        scopes.append(("advisory", f"Advisory {finding.tool_rule_id} everywhere"))
    return scopes


def scope_selector(finding: Finding, scope: str) -> tuple[str, str | None]:
    if scope == "rule-file":
        return finding.rule_id, finding.location.path
    if scope == "advisory" and finding.tool_rule_id:
        return finding.tool_rule_id, None
    return finding.fingerprint, None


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
