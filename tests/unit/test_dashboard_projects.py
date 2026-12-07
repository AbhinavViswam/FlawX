"""Projects page (/projects, /projects/detail): routes, ignores, baseline, fix patch (FX-090)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from flawx.cli import app as cli_app
from flawx.core.baseline import load_baseline
from flawx.dashboard.app import create_app
from flawx.models import Grade, Profile, Scan, Severity
from flawx.storage.db import Store

from .scan_fakes import make_finding

HOST = "127.0.0.1:7878"
TOKEN = "fx090-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}
DEMO = Path(__file__).resolve().parents[2] / "demo" / "vulnerable-express"
T0 = datetime(2026, 12, 6, 10, 0, tzinfo=UTC)


def _save_scan(db: Path, project: Path, idx: int = 0) -> Scan:
    scan = Scan(
        started_at=T0 + timedelta(hours=idx),
        finished_at=T0 + timedelta(hours=idx, seconds=4),
        profile=Profile.STANDARD,
        targets=[str(project.resolve())],
        findings=[make_finding("FX-JS-001", Severity.HIGH, path="src/app.js")],
        coverage=[],
        grade=Grade.C,
        summary={Severity.HIGH: 1},
    )
    with Store(db) as store:
        store.save_scan(scan)
    return scan


def _client(db: Path) -> TestClient:
    return TestClient(create_app(db_path=db, token=TOKEN), base_url=f"http://{HOST}")


def test_projects_list_and_routes_parity_with_cli(tmp_path: Path) -> None:
    db = tmp_path / "flawx.db"
    _save_scan(db, DEMO, 0)
    _save_scan(db, DEMO, 1)
    c = _client(db)

    projects_html = c.get("/projects").text
    assert "vulnerable-express" in projects_html
    assert '<svg class="trend-chart"' in projects_html

    cli_res = CliRunner().invoke(cli_app, ["routes", str(DEMO), "--json"])
    assert cli_res.exit_code == 0
    expected_routes = json.loads(cli_res.stdout)
    assert expected_routes

    detail_html = c.get("/projects/detail", params={"path": str(DEMO), "tab": "routes"}).text
    for route in expected_routes:
        assert route["path"] in detail_html
        assert route["method"] in detail_html

    unauth_html = c.get(
        "/projects/detail",
        params={"path": str(DEMO), "tab": "routes", "unauthenticated": "true"},
    ).text
    open_routes = [r for r in expected_routes if r["auth"] is False]
    assert open_routes
    for route in open_routes:
        assert route["path"] in unauth_html


def test_project_ignores_remove_rewrites_only_target_line(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    db = tmp_path / "flawx.db"
    _save_scan(db, project)

    ignore_content = (
        "# keep top comment\n"
        'FX-JS-001  reason="keep me"\n'
        'FX-JS-002  reason="remove me" expires=2020-01-01\n'
        "# keep bottom comment\n"
    )
    (project / ".flawxignore").write_text(ignore_content, encoding="utf-8")
    c = _client(db)

    html = c.get("/projects/detail", params={"path": str(project), "tab": "ignores"}).text
    assert "FX-JS-001" in html and "FX-JS-002" in html
    assert "expired" in html

    # CSRF check
    assert (
        c.post(
            "/projects/ignores/remove",
            content=urlencode([("path", str(project)), ("line", "3")]),
            headers=FORM,
        ).status_code
        == 403
    )

    resp = c.post(
        "/projects/ignores/remove",
        content=urlencode([("csrf_token", TOKEN), ("path", str(project)), ("line", "3")]),
        headers=FORM,
        follow_redirects=False,
    )
    assert resp.status_code == 303
    updated = (project / ".flawxignore").read_text(encoding="utf-8")
    assert updated == '# keep top comment\nFX-JS-001  reason="keep me"\n# keep bottom comment\n'


def test_project_baseline_update_and_fix_patch_parity(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    app_js = project / "app.js"
    original_code = (
        'const express = require("express");\nconst app = express();\nres.cookie("sid", "1");\n'
    )
    app_js.write_text(original_code, encoding="utf-8")
    db = tmp_path / "flawx.db"
    _save_scan(db, project)
    c = _client(db)

    # Update baseline from latest scan
    assert (
        c.post(
            "/projects/baseline/update",
            content=urlencode([("path", str(project))]),
            headers=FORM,
        ).status_code
        == 403
    )
    upd = c.post(
        "/projects/baseline/update",
        content=urlencode([("csrf_token", TOKEN), ("path", str(project))]),
        headers=FORM,
        follow_redirects=False,
    )
    assert upd.status_code == 303
    baseline = load_baseline(project / ".flawx" / "baseline.json")
    assert baseline is not None and len(baseline.findings) == 1

    # Fix patch preview + download matches `flawx fix` and never modifies app.js
    cli_fix = CliRunner().invoke(cli_app, ["fix", str(project)])
    assert cli_fix.exit_code == 0
    cli_patch = (project / ".flawx" / "flawx-fix.patch").read_bytes().decode("utf-8")

    fix_html = c.get(
        "/projects/detail", params={"path": str(project), "tab": "fix", "generate": "true"}
    ).text
    assert "diff-add" in fix_html and "httpOnly: true" in fix_html

    dl = c.get("/projects/fix/download", params={"path": str(project)})
    assert dl.status_code == 200
    assert dl.headers["content-disposition"] == 'attachment; filename="flawx-fix.patch"'
    assert dl.text == cli_patch
    assert app_js.read_text(encoding="utf-8") == original_code


def test_rescan_button_on_scan_and_project_pages_and_prefill(tmp_path: Path) -> None:
    project = tmp_path / "repo"
    project.mkdir()
    db = tmp_path / "flawx.db"
    scan = _save_scan(db, project)
    c = _client(db)

    for url in (
        "/",
        "/scans",
        f"/scans/{scan.id}",
        "/projects",
        f"/projects/detail?path={project.resolve()}",
    ):
        html = c.get(url).text
        assert 'action="/scans/new"' in html
        assert str(project.resolve()) in html
        assert ">Rescan<" in html

    home_html = c.get("/").text
    assert "Projects:" in home_html
    assert "Show project history" in home_html

    prefill = c.get("/scan", params={"path": str(project), "profile": "deep"}).text
    assert str(project) in prefill
    assert 'value="deep" selected' in prefill
