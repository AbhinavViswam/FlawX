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
import re
import secrets
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator, Sequence
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Annotated, cast
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from flawx import __version__
from flawx.core.baseline import append_ignore_rule, format_ignore_rule, load_ignore
from flawx.core.scoring import risk_score
from flawx.dashboard.filters import FindingFilter, options_for
from flawx.dashboard.fsbrowse import is_folder, list_folders
from flawx.dashboard.jobs import JobState, ScanBusyError, ScanJob, ScanManager, UnitsFactory
from flawx.dashboard.trend import build_trend
from flawx.dashboard.watcher import WatchManager
from flawx.models import Finding, Profile, Scan, Severity
from flawx.report.badge import badge_value
from flawx.report.duration import format_duration
from flawx.report.html import CSP as REPORT_CSP
from flawx.report.html import format_location, is_safe_link, render_html
from flawx.storage.db import Store, default_db_path

log = logging.getLogger(__name__)

DEFAULT_PORT = 7878
TOKEN_HEADER = "X-FlawX-Token"  # noqa: S105 (header name, not a secret)
_PICKER_ID = re.compile(r"[a-z][a-z0-9_-]{0,39}")  # folder-picker field id / input name
TOKEN_FIELD = "csrf_token"  # noqa: S105 (form field name, not a secret)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
PAGE_CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none'; "
    "form-action 'self'; base-uri 'none'"
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}
HISTORY_LIMIT = 200
INDEX_LIMIT = 10
PAGE_SIZE = 50
_DOWNLOAD_MEDIA: dict[str, str] = {
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "sarif": "application/sarif+json",
    "markdown": "text/markdown; charset=utf-8",
    "badge": "image/svg+xml",
}
_DOWNLOAD_LABELS: tuple[tuple[str, str], ...] = (
    ("html", "HTML report (.html)"),
    ("json", "JSON results (.json)"),
    ("sarif", "SARIF 2.1.0 (.sarif)"),
    ("markdown", "Markdown summary (.md)"),
    ("badge", "SVG badge (.svg)"),
)

_templates = Environment(
    loader=PackageLoader("flawx.dashboard", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_templates.filters["duration"] = format_duration

NextFn = Callable[[Request], Awaitable[Response]]


# Bundled deliberately vulnerable demo apps (folder name, label), one per supported language.
DEMO_APPS: tuple[tuple[str, str], ...] = (
    ("vulnerable-express", "Express demo (JavaScript)"),
    ("vulnerable-flask", "Flask demo (Python)"),
)


def _find_demo_apps() -> list[dict[str, str]]:
    """Demo apps found next to the source tree or in the working directory (FX-105)."""
    repo_root = Path(__file__).resolve().parents[3]
    found: list[dict[str, str]] = []
    for folder, label in DEMO_APPS:
        for base in (repo_root, Path.cwd()):
            candidate = base / "demo" / folder
            if candidate.is_dir():
                found.append({"folder": folder, "label": label, "path": str(candidate)})
                break
    return found


def local_hosts(port: int) -> frozenset[str]:
    return frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})


def create_app(
    *,
    db_path: Path | None = None,
    port: int = DEFAULT_PORT,
    token: str | None = None,
    allowed_hosts: Iterable[str] | None = None,
    units: UnitsFactory | None = None,
    tools_resolver: Callable[[], object] | None = None,
) -> FastAPI:
    """Build the dashboard. `allowed_hosts` defaults to 127.0.0.1/localhost on `port`."""
    hosts = frozenset(allowed_hosts) if allowed_hosts is not None else local_hosts(port)
    origins = frozenset(f"http://{h}" for h in hosts)
    csrf_token = token or secrets.token_urlsafe(32)
    database = db_path or default_db_path()
    scans = ScanManager(database, units)
    watcher = WatchManager(units)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        watcher.stop()

    app = FastAPI(
        title="FlawX",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.csrf_token = csrf_token
    app.state.db_path = database
    app.state.scans = scans
    app.state.watcher = watcher
    app.state.tools_status = None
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

    def render(template: str, **context: object) -> HTMLResponse:
        defaults: dict[str, object] = {
            "version": __version__,
            "db_path": str(database),
            "port": port,
            "csrf_token": csrf_token,
            "active_job": scans.active(),
            "active_watch": watcher.status(),
            "active_nav": "",
        }
        defaults.update(context)
        html = _templates.get_template(template).render(**defaults)
        return HTMLResponse(html)

    def history_page(
        target: str | None = None,
        error: str | None = None,
        form_path: str = "",
        form_profile: str = "",
        status_code: int = 200,
        wizard_requested: bool = False,
    ) -> HTMLResponse:
        with store() as db:
            history = db.list_scans(target=target, limit=HISTORY_LIMIT)
            all_scans = db.list_scans(limit=HISTORY_LIMIT) if target else history
        recent = history if target else history[:INDEX_LIMIT]
        latest = history[0] if history else None
        latest_serious = (
            latest.summary.get(Severity.CRITICAL, 0) + latest.summary.get(Severity.HIGH, 0)
            if latest
            else 0
        )
        latest_total = sum(latest.summary.values()) if latest else 0
        latest_delta: int | None = None
        if latest and latest.targets:
            primary = latest.targets[0]
            prev = next((s for s in history[1:] if primary in s.targets), None)
            if prev is not None:
                latest_delta = latest.finding_count - prev.finding_count
        seen_targets: list[tuple[str, str]] = []
        seen_set: set[str] = set()
        for s in all_scans:
            for t in s.targets:
                if t not in seen_set:
                    seen_set.add(t)
                    seen_targets.append((t, _target_label(t)))
        show_wizard = wizard_requested or (not target and not history)
        wizard_context: dict[str, object] = {}
        if show_wizard:
            from flawx.tools_manifest import MANIFEST

            wizard_context = {
                "demo_apps": _find_demo_apps(),
                "wizard_tools": app.state.tools_status,
                "wizard_installable": frozenset(MANIFEST),
                "wizard_manifest": MANIFEST,
                "wizard_docker_url": "https://www.docker.com/products/docker-desktop/",
            }
        rescan_roots = _rescan_roots(recent)
        response = render(
            "index.html.j2",
            scans=recent,
            rescan_roots=rescan_roots,
            total_scans=len(history),
            latest=latest,
            latest_serious=latest_serious,
            latest_total=latest_total,
            latest_delta=latest_delta,
            project_count=len(seen_targets),
            project_chips=seen_targets[:8],
            trend=build_trend(history) if target else None,
            target=target,
            severities=list(Severity),
            profiles=list(Profile),
            profile_options=[(p.value, p.value) for p in Profile],
            error=error,
            form_path=form_path,
            form_profile=form_profile,
            show_wizard=show_wizard,
            wizard_requested=wizard_requested,
            active_nav="dashboard",
            **wizard_context,
        )
        response.status_code = status_code
        return response

    @app.get("/", response_class=HTMLResponse)
    def index(target: str | None = None, wizard: int | None = None) -> HTMLResponse:
        return history_page(target=target, wizard_requested=wizard == 1)

    @app.get("/scans", response_class=HTMLResponse)
    def scan_list(target: str | None = None) -> HTMLResponse:
        with store() as db:
            history = db.list_scans(target=target, limit=HISTORY_LIMIT)
        return render(
            "scans.html.j2",
            scans=history,
            rescan_roots=_rescan_roots(history),
            target=target,
            severities=list(Severity),
            active_nav="scans",
        )

    def new_scan_page(
        *,
        error: str | None = None,
        form_path: str = "",
        form_urls: str = "",
        form_images: str = "",
        form_profile: str = "",
        form_formats: Sequence[str] | None = None,
        form_own: bool = False,
        form_config_file: str = "",
        status_code: int = 200,
    ) -> HTMLResponse:
        from flawx.config import REPORT_FORMATS

        if form_urls and not form_path:
            default_tab = "url"
        elif form_images and not form_path:
            default_tab = "image"
        else:
            default_tab = "folder"
        response = render(
            "new_scan.html.j2",
            error=error,
            form_path=form_path,
            form_urls=form_urls,
            form_images=form_images,
            form_profile=form_profile,
            form_formats=list(form_formats) if form_formats is not None else ["html", "json"],
            form_own=form_own,
            form_config_file=form_config_file,
            default_tab=default_tab,
            available_formats=REPORT_FORMATS,
            profile_options=[(p.value, p.value) for p in Profile],
            active_nav="new-scan",
        )
        response.status_code = status_code
        return response

    @app.get("/scan", response_class=HTMLResponse)
    def new_scan(path: str = "", profile: str = "") -> HTMLResponse:
        valid_profile = profile if profile in {p.value for p in Profile} else ""
        return new_scan_page(form_path=path, form_profile=valid_profile)

    @app.post("/scans/new", response_class=HTMLResponse)
    async def start_scan(request: Request) -> Response:
        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        origin_form = (form.get("origin_form") or [""])[0]
        raw_path = (form.get("path") or [""])[0].strip().strip('"')
        raw_urls = (form.get("urls") or [""])[0].strip()
        raw_images = (form.get("images") or [""])[0].strip()
        raw_profile = (form.get("profile") or [""])[0]
        raw_formats = form.get("formats") or []
        raw_own = bool((form.get("i_own_this") or [""])[0])
        raw_cfg = (form.get("config_file") or [""])[0].strip().strip('"')

        urls = _split_targets(raw_urls)
        images = _split_targets(raw_images)
        profile = Profile(raw_profile) if raw_profile in {p.value for p in Profile} else None
        try:
            if not raw_path and not urls and not images:
                msg = (
                    "Enter a folder, URL, or container image to scan."
                    if origin_form == "full"
                    else "Enter the folder to scan."
                )
                raise ValueError(msg)
            watcher.stop()
            job = scans.start(
                Path(raw_path) if raw_path else None,
                profile,
                urls=urls,
                images=images,
                i_own_this=raw_own,
                formats=raw_formats or None,
                config_file=Path(raw_cfg) if raw_cfg else None,
            )
        except (ValueError, ScanBusyError) as exc:
            if origin_form == "full":
                return new_scan_page(
                    error=str(exc),
                    form_path=raw_path,
                    form_urls=raw_urls,
                    form_images=raw_images,
                    form_profile=raw_profile,
                    form_formats=raw_formats or ["html", "json"],
                    form_own=raw_own,
                    form_config_file=raw_cfg,
                    status_code=400,
                )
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
        job = job_or_404(job_id)
        return render(
            "job.html.j2",
            job=job,
            now=datetime.now(UTC),
            active_nav="tools" if job.is_task else "scans",
        )

    @app.post("/jobs/{job_id}/cancel", response_class=HTMLResponse)
    def job_cancel(request: Request, job_id: str) -> Response:
        job = scans.cancel(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Scan job not found")
        if request.headers.get("hx-request"):
            html = _templates.get_template("job_status.html.j2").render(
                job=job, now=datetime.now(UTC), csrf_token=csrf_token
            )
            return HTMLResponse(html)
        return RedirectResponse(f"/jobs/{job_id}", status_code=303)

    @app.get("/jobs/{job_id}/status", response_class=HTMLResponse)
    def job_status(job_id: str) -> HTMLResponse:
        job = job_or_404(job_id)
        html = _templates.get_template("job_status.html.j2").render(
            job=job, now=datetime.now(UTC), csrf_token=csrf_token
        )
        response = HTMLResponse(html)
        if job.state is JobState.DONE:
            if job.scan_id:
                response.headers["HX-Redirect"] = f"/scans/{job.scan_id}"
            elif job.redirect_to:
                response.headers["HX-Redirect"] = job.redirect_to
        return response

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
        page: Annotated[int, Query(ge=1)] = 1,
    ) -> HTMLResponse:
        scan = load_scan(scan_id)
        selected = FindingFilter.from_params(severity, category, source, status, q)
        shown = selected.apply(scan.findings)
        total_matched = len(shown)
        total_pages = max(1, (total_matched + PAGE_SIZE - 1) // PAGE_SIZE)
        current_page = min(page, total_pages)
        start = (current_page - 1) * PAGE_SIZE
        paged = shown[start : start + PAGE_SIZE]
        filter_params: list[tuple[str, str]] = [
            *[("severity", s.value) for s in sorted(selected.severity, key=lambda x: x.value)],
            *[("category", c.value) for c in sorted(selected.category, key=lambda x: x.value)],
            *[("source", s) for s in sorted(selected.source)],
            *[("status", s.value) for s in sorted(selected.status, key=lambda x: x.value)],
            *([("q", selected.query)] if selected.query else []),
        ]
        filter_qs = urlencode(filter_params)
        rescan_root = project_root_of(scan)
        return render(
            "scan.html.j2",
            scan=scan,
            findings=[
                (f, format_location(f.location), score, _risk_tier(score))
                for f in paged
                for score in (risk_score(f),)
            ],
            sev_bar=_severity_bar(scan),
            badge_markdown=f"![FlawX: {badge_value(scan)}](flawx-badge.svg)",
            download_formats=_DOWNLOAD_LABELS,
            rescan_root=str(rescan_root) if rescan_root else None,
            total_matched=total_matched,
            page=current_page,
            total_pages=total_pages,
            page_size=PAGE_SIZE,
            filter_qs=filter_qs,
            options=options_for(scan.findings),
            selected=selected,
            severities=list(Severity),
            duration_s=(scan.finished_at - scan.started_at).total_seconds(),
            active_nav="scans",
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
            active_nav="scans",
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

    @app.get("/scans/{scan_id}/download/{fmt}")
    def download_report(scan_id: str, fmt: str) -> Response:
        media_type = _DOWNLOAD_MEDIA.get(fmt)
        if media_type is None:
            raise HTTPException(status_code=404, detail="Unknown report format")
        scan = load_scan(scan_id)
        from flawx.config import ReportFormat
        from flawx.core.pipeline import write_reports

        source_root = project_root_of(scan) or Path(".")
        with tempfile.TemporaryDirectory(prefix="flawx-dl-") as tmp_dir:
            written = write_reports(scan, [cast(ReportFormat, fmt)], Path(tmp_dir), source_root)
            path = written.get(fmt)
            if path is None or not path.is_file():  # pragma: no cover
                raise HTTPException(status_code=500, detail="Report generation failed")
            payload = path.read_bytes()
        response = Response(
            content=payload,
            media_type=media_type,
            headers={"Content-Disposition": f'attachment; filename="{path.name}"'},
        )
        if fmt == "html":
            response.headers["Content-Security-Policy"] = REPORT_CSP
        return response

    def _get_tools_status() -> object:
        from flawx.core.tools_status import check_tools_status
        from flawx.runners.base import ToolResolver

        if app.state.tools_status is None:
            resolver = (
                cast(ToolResolver, tools_resolver())
                if tools_resolver is not None
                else ToolResolver()
            )
            app.state.tools_status = check_tools_status(resolver)
        return app.state.tools_status

    def _render_tools(error: str | None = None, status_code: int = 200) -> HTMLResponse:
        from flawx.core.tools_status import DOCKER_DESKTOP_URL
        from flawx.tools_manifest import MANIFEST

        resp = render(
            "tools.html.j2",
            status=_get_tools_status(),
            docker_desktop_url=DOCKER_DESKTOP_URL,
            installable=frozenset(MANIFEST),
            manifest=MANIFEST,
            error=error,
            active_nav="tools",
        )
        resp.status_code = status_code
        return resp

    def _picker_ctx(field: str, name: str, req: str, ph: str) -> dict[str, str]:
        if not _PICKER_ID.fullmatch(field) or not _PICKER_ID.fullmatch(name):
            raise HTTPException(status_code=400, detail="bad field")
        return {"field": field, "name": name, "req": "1" if req == "1" else "", "ph": ph[:80]}

    @app.get("/fs/browse", response_class=HTMLResponse)
    def fs_browse(
        field: str, name: str = "path", req: str = "", ph: str = "", path: str = ""
    ) -> HTMLResponse:
        """Folder picker panel (FX-095, ADR-026): folder names only, read-only."""
        ctx = _picker_ctx(field, name, req, ph)
        return render(
            "_folder_browser.html.j2", listing=list_folders(path), home=str(Path.home()), **ctx
        )

    @app.get("/fs/pick", response_class=HTMLResponse)
    def fs_pick(
        field: str, name: str = "path", req: str = "", ph: str = "", path: str = ""
    ) -> HTMLResponse:
        ctx = _picker_ctx(field, name, req, ph)
        picked = is_folder(path)
        return render("_folder_pick.html.j2", picked=str(picked) if picked else "", **ctx)

    @app.get("/guide", response_class=HTMLResponse)
    def guide_page() -> HTMLResponse:
        return render("guide.html.j2", demo_apps=_find_demo_apps(), active_nav="guide")

    @app.get("/tools", response_class=HTMLResponse)
    def tools_page() -> HTMLResponse:
        return _render_tools()

    @app.post("/tools/recheck", response_class=HTMLResponse)
    async def tools_recheck(request: Request) -> RedirectResponse:
        app.state.tools_status = None
        _get_tools_status()
        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        next_target = (form.get("next") or [""])[0].strip()
        dest = next_target if next_target in {"/", "/?wizard=1", "/tools"} else "/tools"
        return RedirectResponse(dest, status_code=303)

    def _clear_tools_cache() -> None:
        app.state.tools_status = None

    @app.post("/tools/{name}/install", response_class=HTMLResponse)
    def tools_install(name: str) -> Response:
        from flawx.core.installer import install_tool, pull_zap_image
        from flawx.runners.base import ToolResolver
        from flawx.tools_manifest import MANIFEST

        if name not in MANIFEST and name != "zap":
            raise HTTPException(status_code=404, detail=f"Unknown installable tool: {name}")

        def task() -> str:
            if name == "zap":
                resolver = (
                    cast(ToolResolver, tools_resolver())
                    if tools_resolver is not None
                    else ToolResolver()
                )
                pull_zap_image(resolver)
                return "Pulled pinned ZAP Docker image"
            dest = install_tool(name)
            return f"Installed to {dest}"

        try:
            job = scans.start_task(
                f"install-{name}", task, redirect_to="/tools", on_done=_clear_tools_cache
            )
        except ScanBusyError as exc:
            return _render_tools(error=f"Busy: {exc}", status_code=400)
        return RedirectResponse(f"/jobs/{job.id}", status_code=303)

    @app.post("/tools/{name}/update", response_class=HTMLResponse)
    def tools_update(name: str) -> Response:
        from flawx.core.installer import update_nuclei_templates, update_trivy_db
        from flawx.runners.base import ToolResolver

        if name in {"nuclei", "nuclei-templates"}:
            label = "update-nuclei-templates"
            fn_name = "nuclei"
        elif name in {"trivy", "trivy-db"}:
            label = "update-trivy-db"
            fn_name = "trivy"
        else:
            raise HTTPException(status_code=404, detail=f"Unknown updatable resource: {name}")

        def task() -> str:
            resolver = (
                cast(ToolResolver, tools_resolver())
                if tools_resolver is not None
                else ToolResolver()
            )
            if fn_name == "nuclei":
                update_nuclei_templates(resolver)
                return "Updated Nuclei templates"
            update_trivy_db(resolver)
            return "Updated Trivy vulnerability DB"

        try:
            job = scans.start_task(label, task, redirect_to="/tools", on_done=_clear_tools_cache)
        except ScanBusyError as exc:
            return _render_tools(error=f"Busy: {exc}", status_code=400)
        return RedirectResponse(f"/jobs/{job.id}", status_code=303)

    def history_projects() -> list[tuple[str, str]]:
        with store() as db:
            history = db.list_scans(limit=HISTORY_LIMIT)
        seen: set[str] = set()
        items: list[tuple[str, str]] = []
        for s in history:
            for t in s.targets:
                if t in seen:
                    continue
                p = Path(t)
                if p.is_absolute() and p.is_dir():
                    resolved = str(p.resolve())
                    if resolved not in seen:
                        seen.add(resolved)
                        items.append((resolved, _target_label(resolved)))
                seen.add(t)
        return items

    def render_settings(
        *,
        form_path: str = "",
        project_root: Path | None = None,
        file_exists: bool = False,
        form_data: dict[str, object] | None = None,
        raw_yaml: str = "",
        preview: object = None,
        active_tab: str = "form",
        notice: str | None = None,
        error: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        from flawx.config import REPORT_FORMATS

        response = render(
            "settings.html.j2",
            project_choices=history_projects()[:12],
            form_path=form_path,
            project_root=str(project_root) if project_root else None,
            file_exists=file_exists,
            form=form_data or {},
            raw_yaml=raw_yaml,
            preview=preview,
            active_tab=active_tab,
            available_formats=REPORT_FORMATS,
            profile_options=[(p.value, p.value) for p in Profile],
            severity_options=[(s.value, s.value) for s in Severity],
            notice=notice,
            error=error,
            active_nav="settings",
        )
        response.status_code = status_code
        return response

    def _form_from_config(cfg: object) -> dict[str, object]:
        from flawx.config import Config
        from flawx.core.settings_editor import format_header_lines

        c = cast(Config, cfg)
        return {
            "profile": c.profile.value,
            "fail_on": c.fail_on.value,
            "formats": list(c.report.formats),
            "code_exclude": "\n".join(c.code.exclude),
            "url_targets": "\n".join(c.url.targets),
            "image_targets": "\n".join(c.image.targets),
            "auth_headers": format_header_lines(c.url.auth.headers),
            "auth_b_headers": format_header_lines(c.url.auth_b.headers),
            "url_har": str(c.url.har) if c.url.har else "",
            "url_openapi": str(c.url.openapi) if c.url.openapi else "",
        }

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(path: str | None = None, saved: int | None = None) -> HTMLResponse:
        from flawx.core.settings_editor import load_settings, require_project_dir

        if not path:
            return render_settings()
        try:
            root = require_project_dir(path)
        except ValueError as exc:
            return render_settings(form_path=path, error=str(exc), status_code=400)
        state = load_settings(root)
        notice = "Saved flawx.yml." if saved else None
        return render_settings(
            form_path=str(root),
            project_root=root,
            file_exists=state.exists,
            form_data=_form_from_config(state.config),
            raw_yaml=state.raw_yaml,
            active_tab="raw" if state.load_error else "form",
            notice=notice,
            error=state.load_error,
        )

    async def _settings_action(request: Request, *, save: bool) -> Response:
        from flawx.config import ConfigError
        from flawx.core.settings_editor import (
            build_yaml_from_form,
            load_settings,
            parse_header_lines,
            parse_list_lines,
            preview_settings,
            require_project_dir,
            save_settings,
        )

        body = (await request.body()).decode("utf-8", errors="replace")
        form = parse_qs(body, keep_blank_values=True)
        raw_project = (form.get("project_path") or [""])[0]
        mode = (form.get("mode") or ["form"])[0]
        tab = "raw" if mode == "raw" else "form"

        try:
            root = require_project_dir(raw_project)
        except ValueError as exc:
            return render_settings(form_path=raw_project, error=str(exc), status_code=400)

        state = load_settings(root)
        if mode == "raw":
            proposed = (form.get("raw_yaml") or [""])[0].replace("\r\n", "\n")
            submitted_form = _form_from_config(state.config)
        else:
            submitted_form = {
                "profile": (form.get("profile") or ["standard"])[0],
                "fail_on": (form.get("fail_on") or ["high"])[0],
                "formats": form.get("formats") or [],
                "code_exclude": (form.get("code_exclude") or [""])[0],
                "url_targets": (form.get("url_targets") or [""])[0],
                "image_targets": (form.get("image_targets") or [""])[0],
                "auth_headers": (form.get("auth_headers") or [""])[0],
                "auth_b_headers": (form.get("auth_b_headers") or [""])[0],
                "url_har": (form.get("url_har") or [""])[0].strip(),
                "url_openapi": (form.get("url_openapi") or [""])[0].strip(),
            }
            proposed = state.raw_yaml

        try:
            if mode != "raw":
                proposed = build_yaml_from_form(
                    root,
                    profile=str(submitted_form["profile"]),
                    fail_on=str(submitted_form["fail_on"]),
                    formats=cast(Sequence[str], submitted_form["formats"]),
                    code_exclude=parse_list_lines(str(submitted_form["code_exclude"])),
                    url_targets=parse_list_lines(str(submitted_form["url_targets"])),
                    auth_headers=parse_header_lines(str(submitted_form["auth_headers"])),
                    auth_b_headers=parse_header_lines(str(submitted_form["auth_b_headers"])),
                    url_har=str(submitted_form["url_har"]) or None,
                    url_openapi=str(submitted_form["url_openapi"]) or None,
                    image_targets=parse_list_lines(str(submitted_form["image_targets"])),
                )
            if save:
                save_settings(root, proposed)
                return RedirectResponse(
                    f"/settings?path={urlencode({'p': str(root)})[2:]}&saved=1", status_code=303
                )
            preview = preview_settings(root, proposed)
        except ConfigError as exc:
            return render_settings(
                form_path=str(root),
                project_root=root,
                file_exists=state.exists,
                form_data=submitted_form,
                raw_yaml=proposed,
                active_tab=tab,
                error=str(exc),
                status_code=400,
            )

        return render_settings(
            form_path=str(root),
            project_root=root,
            file_exists=state.exists,
            form_data=submitted_form,
            raw_yaml=preview.proposed_yaml,
            preview=preview,
            active_tab=tab,
        )

    @app.post("/settings/preview", response_class=HTMLResponse)
    async def settings_preview(request: Request) -> Response:
        return await _settings_action(request, save=False)

    @app.post("/settings/save", response_class=HTMLResponse)
    async def settings_save(request: Request) -> Response:
        return await _settings_action(request, save=True)

    # ---------------------------------------------------------------- FX-090 projects

    def _project_context(
        root: Path,
        *,
        active_tab: str = "routes",
        unauthenticated: bool = False,
        generate_fix: bool = False,
        notice: str | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        from flawx.checks.code.routes import route_map
        from flawx.config import Config, ConfigError, load_config
        from flawx.core.baseline import load_baseline
        from flawx.core.fix import plan_fixes
        from flawx.core.pipeline import baseline_path

        try:
            cfg = load_config(root)
        except ConfigError as exc:
            cfg = Config()
            error = error or str(exc)

        routes = route_map(root, cfg.code.exclude)
        if unauthenticated:
            routes = [r for r in routes if r.auth is False]

        today = datetime.now(UTC).date()
        soon = today + timedelta(days=14)
        ignore = load_ignore(root)
        ignore_rules = [
            (r, r.is_expired(today), r.expires is not None and today < r.expires <= soon)
            for r in ignore.rules
        ]

        bpath = baseline_path(root, cfg)
        baseline = load_baseline(bpath)
        with store() as db:
            latest_scan = db.latest_scan(target=str(root))

        fix_patch = ""
        fix_changes: list[object] = []
        fix_notes: list[str] = []
        if generate_fix:
            findings = latest_scan.findings if latest_scan is not None else []
            plan = plan_fixes(root, findings, cfg.code.exclude)
            fix_patch = plan.patch()
            fix_changes = list(plan.changes)
            fix_notes = list(plan.notes)

        return {
            "project_root": str(root),
            "label": _target_label(str(root)),
            "active_tab": active_tab
            if active_tab in {"routes", "ignores", "baseline", "fix"}
            else "routes",
            "routes": routes,
            "unauthenticated": unauthenticated,
            "ignore_rules": ignore_rules,
            "ignore_errors": ignore.errors,
            "baseline_file": str(bpath),
            "baseline": baseline,
            "latest_scan": latest_scan,
            "fix_generated": generate_fix,
            "fix_patch": fix_patch,
            "fix_lines": _diff_lines(fix_patch) if fix_patch else [],
            "fix_changes": fix_changes,
            "fix_notes": fix_notes,
            "watch": watcher.status(),
            "notice": notice,
            "error": error,
            "active_nav": "projects",
        }

    @app.get("/projects", response_class=HTMLResponse)
    def projects_page() -> HTMLResponse:
        project_dirs = history_projects()
        cards: list[dict[str, object]] = []
        with store() as db:
            for full_path, label in project_dirs:
                proj_scans = db.list_scans(target=full_path, limit=30)
                if not proj_scans:
                    continue
                cards.append(
                    {
                        "path": full_path,
                        "label": label,
                        "latest": proj_scans[0],
                        "scan_count": len(proj_scans),
                        "trend": build_trend(proj_scans),
                    }
                )
        return render("projects.html.j2", projects=cards, active_nav="projects")

    @app.get("/projects/detail", response_class=HTMLResponse)
    def project_detail(
        path: str,
        tab: str = "routes",
        unauthenticated: bool = False,
        generate: bool = False,
        notice: str | None = None,
    ) -> HTMLResponse:
        from flawx.core.settings_editor import require_project_dir

        try:
            root = require_project_dir(path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ctx = _project_context(
            root,
            active_tab=tab,
            unauthenticated=unauthenticated,
            generate_fix=generate,
            notice=notice,
        )
        return render("project.html.j2", **ctx)

    @app.post("/projects/ignores/remove", response_class=HTMLResponse)
    async def project_ignore_remove(request: Request) -> RedirectResponse:
        from flawx.core.baseline import remove_ignore_line
        from flawx.core.settings_editor import require_project_dir

        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        raw_path = (form.get("path") or [""])[0]
        raw_line = (form.get("line") or ["0"])[0]
        try:
            root = require_project_dir(raw_path)
            line_num = int(raw_line)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        removed = remove_ignore_line(root, line_num)
        msg = (
            f"Removed rule at line {line_num} from .flawxignore." if removed else "Rule not found."
        )
        qs = urlencode({"path": str(root), "tab": "ignores", "notice": msg})
        return RedirectResponse(f"/projects/detail?{qs}", status_code=303)

    @app.post("/projects/baseline/update", response_class=HTMLResponse)
    async def project_baseline_update(request: Request) -> RedirectResponse:
        from flawx.config import ConfigError, load_config
        from flawx.core.baseline import write_baseline
        from flawx.core.pipeline import baseline_path
        from flawx.core.settings_editor import require_project_dir

        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        raw_path = (form.get("path") or [""])[0]
        try:
            root = require_project_dir(raw_path)
            cfg = load_config(root)
        except (ValueError, ConfigError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        with store() as db:
            latest = db.latest_scan(target=str(root))
        if latest is None:
            raise HTTPException(status_code=400, detail="No scan found for this project.")
        count = write_baseline(latest.findings, baseline_path(root, cfg))
        qs = urlencode(
            {
                "path": str(root),
                "tab": "baseline",
                "notice": f"Baseline updated ({count} findings).",
            }
        )
        return RedirectResponse(f"/projects/detail?{qs}", status_code=303)

    @app.get("/projects/fix/download")
    def project_fix_download(path: str) -> Response:
        from flawx.config import ConfigError, load_config
        from flawx.core.fix import plan_fixes
        from flawx.core.settings_editor import require_project_dir

        try:
            root = require_project_dir(path)
            cfg = load_config(root)
        except (ValueError, ConfigError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        with store() as db:
            latest = db.latest_scan(target=str(root))
        findings = latest.findings if latest is not None else []
        patch = plan_fixes(root, findings, cfg.code.exclude).patch()
        return Response(
            content=patch.encode("utf-8"),
            media_type="text/x-diff; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="flawx-fix.patch"'},
        )

    # ---------------------------------------------------------------- FX-091 watch

    @app.get("/watch/status", response_class=HTMLResponse)
    def watch_status(path: str = "") -> HTMLResponse:
        html = _templates.get_template("_watch_status.html.j2").render(
            watch=watcher.status(),
            project_root=path,
            csrf_token=csrf_token,
        )
        return HTMLResponse(html)

    @app.post("/watch/start", response_class=HTMLResponse)
    async def watch_start(request: Request) -> Response:
        from flawx.core.settings_editor import require_project_dir

        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        raw_path = (form.get("path") or [""])[0]
        try:
            if scans.active() is not None:
                raise ValueError("Cannot start watching while a scan is running.")
            root = require_project_dir(raw_path)
            watcher.start(root)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        qs = urlencode({"path": str(root)})
        return RedirectResponse(f"/projects/detail?{qs}", status_code=303)

    @app.post("/watch/stop", response_class=HTMLResponse)
    async def watch_stop(request: Request) -> Response:
        form = parse_qs((await request.body()).decode("utf-8", errors="replace"))
        raw_path = (form.get("path") or [""])[0].strip()
        watcher.stop()
        if request.headers.get("hx-request") and raw_path:
            html = _templates.get_template("_watch_status.html.j2").render(
                watch=watcher.status(),
                project_root=raw_path,
                csrf_token=csrf_token,
            )
            return HTMLResponse(html)
        if raw_path and Path(raw_path).is_dir():
            return RedirectResponse(
                f"/projects/detail?{urlencode({'path': raw_path})}", status_code=303
            )
        return RedirectResponse("/projects", status_code=303)

    return app


def _rescan_roots(scans: Sequence[object]) -> dict[str, str]:
    checked: dict[str, str | None] = {}
    out: dict[str, str] = {}
    for summary in scans:
        scan_id = getattr(summary, "id", "")
        targets = getattr(summary, "targets", ())
        for target in targets:
            if target not in checked:
                path = Path(target)
                checked[target] = target if path.is_absolute() and path.is_dir() else None
            resolved = checked[target]
            if resolved is not None and scan_id:
                out[scan_id] = resolved
                break
    return out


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


def _diff_lines(patch: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for line in patch.splitlines():
        if line.startswith(("+++", "---", "diff ")):
            cls = "diff-head"
        elif line.startswith("@@"):
            cls = "diff-hunk"
        elif line.startswith("+"):
            cls = "diff-add"
        elif line.startswith("-"):
            cls = "diff-del"
        else:
            cls = ""
        out.append((cls, line))
    return out


def _split_targets(raw: str) -> list[str]:
    return [part.strip() for line in raw.splitlines() for part in line.split(",") if part.strip()]


def _secure(response: Response) -> Response:
    response.headers.setdefault("Content-Security-Policy", PAGE_CSP)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


def _target_label(target: str) -> str:
    clean = target.rstrip("\\/")
    if not clean:
        return target
    name = clean.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return name or target


def _risk_tier(score: float) -> str:
    if score >= 8.0:
        return "critical"
    if score >= 5.0:
        return "high"
    if score >= 2.5:
        return "medium"
    return "low"


def _severity_bar(scan: Scan, width: float = 400.0) -> list[tuple[str, float, float, int]]:
    total = sum(scan.summary.values())
    if total <= 0:
        return []
    segments: list[tuple[str, float, float, int]] = []
    x = 0.0
    for sev in Severity:
        count = scan.summary.get(sev, 0)
        if count <= 0:
            continue
        seg_w = width * count / total
        segments.append((sev.value, round(x, 2), round(seg_w, 2), count))
        x += seg_w
    return segments
