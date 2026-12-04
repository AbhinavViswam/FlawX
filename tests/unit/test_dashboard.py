"""Local dashboard (FX-030): pages, Host check, CSRF, security headers. No network."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from flawx import cli
from flawx.dashboard.app import TOKEN_HEADER, create_app
from flawx.models import Grade, Profile, Scan, Severity
from flawx.storage.db import Store

from .scan_fakes import make_finding

PORT = 7878
HOST = f"127.0.0.1:{PORT}"
TOKEN = "test-token-123"
T0 = datetime(2026, 12, 4, 10, 0, tzinfo=UTC)


def make_scan(started: datetime, target: str, grade: Grade, title: str = "Title") -> Scan:
    finding = make_finding("FX-JS-001", Severity.HIGH).model_copy(update={"title": title})
    return Scan(
        started_at=started,
        finished_at=started + timedelta(seconds=3),
        profile=Profile.STANDARD,
        targets=[target],
        findings=[finding],
        coverage=[],
        grade=grade,
        summary={Severity.HIGH: 1},
    )


@pytest.fixture
def db(tmp_path: Path) -> Path:
    return tmp_path / "flawx.db"


def client_for(db: Path, extra_routes: bool = False) -> TestClient:
    app = create_app(db_path=db, port=PORT, token=TOKEN)
    if extra_routes:
        add_test_post_route(app)
    return TestClient(app, base_url=f"http://{HOST}")


def add_test_post_route(app: FastAPI) -> None:
    @app.post("/test-only/echo")
    def echo() -> dict[str, str]:
        return {"ok": "yes"}


def test_dashboard_empty_history(db: Path) -> None:
    response = client_for(db).get("/")
    assert response.status_code == 200
    assert "No scans yet" in response.text
    assert "flawx scan" in response.text


def test_dashboard_lists_scans_newest_first(db: Path) -> None:
    old = make_scan(T0, "C:/work/app", Grade.C)
    new = make_scan(T0 + timedelta(days=1), "C:/work/other", Grade.F)
    with Store(db) as store:
        store.save_scan(old)
        store.save_scan(new)
    text = client_for(db).get("/").text
    assert text.index(f"/scans/{new.id}/report") < text.index(f"/scans/{old.id}/report")
    assert 'class="grade grade-F"' in text and 'class="grade grade-C"' in text
    assert "1 high" in text
    assert "2026-12-05 10:00" in text


def test_dashboard_filters_by_target(db: Path) -> None:
    a = make_scan(T0, "C:/work/app", Grade.C)
    b = make_scan(T0, "C:/work/other", Grade.F)
    with Store(db) as store:
        store.save_scan(a)
        store.save_scan(b)
    text = client_for(db).get("/", params={"target": "C:/work/app"}).text
    assert a.id in text and b.id not in text
    assert "Show all projects" in text


def test_dashboard_report_page(db: Path) -> None:
    scan = make_scan(T0, "C:/work/app", Grade.C)
    with Store(db) as store:
        store.save_scan(scan)
    client = client_for(db)
    response = client.get(f"/scans/{scan.id}/report")
    assert response.status_code == 200
    assert "FlawX security report" in response.text
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert client.get("/scans/nope/report").status_code == 404


def test_dashboard_escapes_stored_content(db: Path) -> None:
    evil = '<script>alert("x")</script>'
    scan = make_scan(T0, evil, Grade.C, title=evil)
    with Store(db) as store:
        store.save_scan(scan)
    client = client_for(db)
    for path in ("/", f"/scans/{scan.id}/report"):
        text = client.get(path).text
        assert "<script>" not in text
        assert "&lt;script&gt;" in text


def test_dashboard_security_headers(db: Path) -> None:
    response = client_for(db).get("/")
    headers = response.headers
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"


def test_dashboard_static_css(db: Path) -> None:
    response = client_for(db).get("/static/flawx.css")
    assert response.status_code == 200
    assert ".grade-F" in response.text


@pytest.mark.parametrize("host", ["evil.example:7878", "127.0.0.1:9999", "192.168.1.5:7878", ""])
def test_dashboard_rejects_foreign_host(db: Path, host: str) -> None:
    response = client_for(db).get("/healthz", headers={"host": host})
    assert response.status_code == 400


@pytest.mark.parametrize("host", ["127.0.0.1:7878", "localhost:7878"])
def test_dashboard_accepts_local_hosts(db: Path, host: str) -> None:
    response = client_for(db).get("/healthz", headers={"host": host})
    assert response.status_code == 200
    assert response.text == "ok"


def test_dashboard_post_requires_csrf_token(db: Path) -> None:
    client = client_for(db, extra_routes=True)
    assert client.post("/test-only/echo").status_code == 403
    assert client.post("/test-only/echo", headers={TOKEN_HEADER: "wrong"}).status_code == 403
    assert client.post("/test-only/echo", headers={TOKEN_HEADER: TOKEN}).status_code == 200
    form = client.post(
        "/test-only/echo",
        content=f"csrf_token={TOKEN}&x=1",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert form.status_code == 200


def test_dashboard_post_rejects_foreign_origin(db: Path) -> None:
    client = client_for(db, extra_routes=True)
    evil = client.post(
        "/test-only/echo", headers={TOKEN_HEADER: TOKEN, "origin": "https://evil.example"}
    )
    assert evil.status_code == 403
    same = client.post("/test-only/echo", headers={TOKEN_HEADER: TOKEN, "origin": f"http://{HOST}"})
    assert same.status_code == 200


def test_dashboard_token_is_random_per_run(db: Path) -> None:
    a = create_app(db_path=db).state.csrf_token
    b = create_app(db_path=db).state.csrf_token
    assert a != b and len(a) >= 32


def test_dashboard_no_api_docs(db: Path) -> None:
    client = client_for(db)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_cli_ui_starts_server_on_localhost(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path))
    calls: list[tuple[object, int]] = []
    opened: list[str] = []
    monkeypatch.setattr(cli, "serve", lambda app, port: calls.append((app, port)))
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    result = CliRunner().invoke(cli.app, ["ui", "--port", "8123"])
    assert result.exit_code == 0, result.output
    assert "http://127.0.0.1:8123/" in result.output
    assert calls and calls[0][1] == 8123
    assert opened == ["http://127.0.0.1:8123/"]
    result = CliRunner().invoke(cli.app, ["ui", "--no-browser"])
    assert result.exit_code == 0
    assert len(opened) == 1


def test_cli_ui_help_lists_options() -> None:
    result = CliRunner().invoke(cli.app, ["ui", "--help"])
    assert "--port" in result.output and "--no-browser" in result.output
