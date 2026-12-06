"""Design system, sidebar layout, macros, CSP hygiene and /scans route (FX-084)."""

from __future__ import annotations

import re
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from flawx import __version__
from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.dashboard.app import INDEX_LIMIT, PAGE_SIZE, create_app
from flawx.models import Grade, Profile, Scan, Severity
from flawx.report.badge import GRADE_COLOURS
from flawx.runners.base import UnitResult
from flawx.storage.db import Store

from .scan_fakes import make_finding

TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "src" / "flawx" / "dashboard" / "templates"
STATIC_DIR = Path(__file__).resolve().parents[2] / "src" / "flawx" / "dashboard" / "static"
T0 = datetime(2026, 12, 6, 10, 0, tzinfo=UTC)
HOST = "127.0.0.1:7878"
TOKEN = "fx084-token"


def _make_scan(idx: int, target: str = "C:/work/app", findings_count: int = 1) -> Scan:
    findings = [
        make_finding(f"FX-JS-{i + 1:03d}", Severity.HIGH, path=f"src/f{i}.js").model_copy(
            update={"evidence": f"line {i + 1}: riskyCall(req.query.q)"}
        )
        for i in range(findings_count)
    ]
    return Scan(
        started_at=T0 + timedelta(minutes=idx),
        finished_at=T0 + timedelta(minutes=idx, seconds=4),
        profile=Profile.STANDARD,
        targets=[target],
        findings=findings,
        coverage=[],
        grade=Grade.C,
        summary={Severity.HIGH: findings_count} if findings_count else {},
    )


def _client(db: Path, units: object = None) -> TestClient:
    app = create_app(db_path=db, token=TOKEN, units=units)  # type: ignore[arg-type]
    return TestClient(app, base_url=f"http://{HOST}")


def test_dashboard_templates_have_no_inline_scripts_handlers_or_styles() -> None:
    templates = list(TEMPLATES_DIR.glob("*.j2"))
    assert len(templates) >= 8
    for path in templates:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", text, re.IGNORECASE), path.name
        assert not re.search(r"\son[a-z]+\s*=", text, re.IGNORECASE), path.name
        assert not re.search(r"\sstyle\s*=", text, re.IGNORECASE), path.name


def test_dashboard_static_assets_within_budget_and_served(tmp_path: Path) -> None:
    files = [p for p in STATIC_DIR.iterdir() if p.is_file()]
    total_bytes = sum(p.stat().st_size for p in files)
    assert total_bytes <= 150 * 1024

    c = _client(tmp_path / "flawx.db")
    for name in ("flawx.css", "flawx.js", "htmx.min.js", "alpine-csp.min.js", "logo.svg"):
        resp = c.get(f"/static/{name}")
        assert resp.status_code == 200, name

    js = c.get("/static/flawx.js").text
    for component in ("themeToggle", "navDrawer", "tabs", "modal", "copy"):
        assert f'Alpine.data("{component}"' in js

    css = c.get("/static/flawx.css").text
    assert '[data-theme="dark"]' in css
    assert "prefers-color-scheme: dark" in css
    assert css.count("--sb-bg:") >= 2
    for colour in GRADE_COLOURS.values():
        assert colour in css


def test_dashboard_sidebar_about_theme_and_csp_on_rendered_pages(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    scan = _make_scan(0, findings_count=2)
    with Store(db) as store:
        store.save_scan(scan)

    c = _client(db)
    fp = scan.findings[0].fingerprint
    pages = [
        "/",
        "/scans",
        f"/scans/{scan.id}",
        f"/scans/{scan.id}/findings/{fp}",
    ]
    for url in pages:
        text = c.get(url).text
        for item in ("Dashboard", "New scan", "Scans", "Projects", "Tools", "Settings", "About"):
            assert item in text
        assert "127.0.0.1:7878" in text
        assert f"/static/flawx.css?v={__version__}" in text
        assert f"/static/alpine-csp.min.js?v={__version__}" in text
        assert f"/static/flawx.js?v={__version__}" in text
        assert f"/static/logo.svg?v={__version__}" in text
        assert 'x-data="themeToggle"' in text
        assert "set('system')" in text and "set('dark')" in text and "set('light')" in text
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", text, re.IGNORECASE), url
        assert not re.search(r"\son[a-z]+\s*=", text, re.IGNORECASE), url
        assert not re.search(r"\sstyle\s*=", text, re.IGNORECASE), url

    home = c.get("/").text
    assert "$ flawx scan" in home
    scan_html = c.get(f"/scans/{scan.id}").text
    assert 'class="sev-bar"' in scan_html
    assert 'class="risk-pill risk-high"' in scan_html
    assert '<select name="category"' not in scan_html
    finding_html = c.get(f"/scans/{scan.id}/findings/{fp}").text
    assert 'class="triage-grid"' in finding_html
    assert 'class="term-block"' in finding_html


def test_dashboard_home_is_summary_and_scans_lists_all(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    scans = [
        _make_scan(i, target="C:/work/a" if i % 2 == 0 else "C:/work/b")
        for i in range(INDEX_LIMIT + 5)
    ]
    with Store(db) as store:
        for s in scans:
            store.save_scan(s)

    c = _client(db)
    home = c.get("/").text
    assert f"View all scans ({INDEX_LIMIT + 5})" in home
    assert f"/scans/{scans[-1].id}" in home
    assert f"/scans/{scans[0].id}" not in home

    full = c.get("/scans").text
    assert f"({INDEX_LIMIT + 5})" in full
    for s in scans:
        assert f"/scans/{s.id}" in full

    filtered = c.get("/scans", params={"target": "C:/work/a"}).text
    assert "Show all projects" in filtered
    assert f"/scans/{scans[0].id}" in filtered
    assert f"/scans/{scans[1].id}" not in filtered


def test_dashboard_scan_findings_paginated_at_50(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    scan = _make_scan(0, findings_count=PAGE_SIZE + 7)
    with Store(db) as store:
        store.save_scan(scan)

    c = _client(db)
    p1 = c.get(f"/scans/{scan.id}").text
    assert f"({PAGE_SIZE + 7})" in p1
    assert "Page 1 of 2" in p1
    assert p1.count("/findings/") == PAGE_SIZE

    p2 = c.get(f"/scans/{scan.id}", params={"page": 2}).text
    assert "Page 2 of 2" in p2
    assert p2.count("/findings/") == 7
    assert "Previous" in p2


def test_dashboard_header_job_strip_shown_on_all_pages(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    existing = _make_scan(0)
    with Store(db) as store:
        store.save_scan(existing)

    project = tmp_path / "proj"
    project.mkdir()
    release = threading.Event()

    def slow(ctx: UnitContext) -> UnitResult:
        release.wait(10)
        return UnitResult()

    c = _client(db, units=lambda: [Unit(id="slow", run=slow, target_kind=TargetKind.PATH)])
    resp = c.post(
        "/scans/new",
        content=f"csrf_token={TOKEN}&path={project}",
        headers={"content-type": "application/x-www-form-urlencoded"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    job_url = resp.headers["location"]
    try:
        for page_url in ("/", "/scans", f"/scans/{existing.id}"):
            text = c.get(page_url).text
            assert "A scan is running" in text
            assert f'href="{job_url}"' in text
    finally:
        release.set()

    manager = c.app.state.scans  # type: ignore[attr-defined]
    job_id = job_url.rsplit("/", 1)[1]
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        job = manager.get(job_id)
        if job is not None and job.state.value != "running":
            break
        time.sleep(0.02)
