"""First-run onboarding wizard (FX-092, UI_PLAN §FX-092). Fake units only."""

from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.dashboard.app import create_app
from flawx.dashboard.jobs import JobState, ScanManager
from flawx.models import CoverageStatus, Severity
from flawx.runners.base import ToolResolver, UnitResult

from .scan_fakes import make_finding

HOST = "127.0.0.1:7878"
TOKEN = "fx092-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _wait_done(manager: ScanManager, job_id: str, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = manager.get(job_id)
        if job is not None and job.state is not JobState.RUNNING:
            return
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def test_wizard_shown_on_empty_history_without_spawning_tools(tmp_path: Path) -> None:
    calls = 0

    def resolver() -> ToolResolver:
        nonlocal calls
        calls += 1
        return ToolResolver(use_docker=False, which=lambda _name: None)

    app = create_app(db_path=tmp_path / "flawx.db", token=TOKEN, tools_resolver=resolver)
    client = TestClient(app, base_url=f"http://{HOST}")
    resp = client.get("/")
    assert resp.status_code == 200
    assert calls == 0
    for marker in (
        "Get started with FlawX",
        "1 · External tools",
        "2 · Try it",
        "3 · Read the result",
        "Scan the Express demo (JavaScript)",
        "Scan the Flask demo (Python)",
        "Dismiss",
        "No scans yet",
        "flawx scan",
        "Open first-run wizard",
        "First-run wizard was dismissed.",
    ):
        assert marker in resp.text
    assert 'data-force="0"' in resp.text
    assert "<svg" not in resp.text


def test_wizard_demo_scan_runs_with_fake_units_and_hides_after_first_scan(
    tmp_path: Path,
) -> None:
    seen_profiles: list[str] = []

    def fake_unit(ctx: UnitContext) -> UnitResult:
        seen_profiles.append(ctx.config.profile.value)
        return UnitResult(findings=[make_finding("FX-JS-001", Severity.HIGH)])

    def make_units() -> list[Unit]:
        return [Unit(id="fake-path", run=fake_unit, target_kind=TargetKind.PATH)]

    app = create_app(db_path=tmp_path / "flawx.db", token=TOKEN, units=make_units)
    client = TestClient(app, base_url=f"http://{HOST}")

    demo_dir = Path(__file__).resolve().parents[2] / "demo" / "vulnerable-express"
    assert demo_dir.is_dir()

    post = client.post(
        "/scans/new",
        content=urlencode(
            {
                "csrf_token": TOKEN,
                "origin_form": "quick",
                "path": str(demo_dir),
                "profile": "quick",
            }
        ),
        headers={**FORM, "Origin": f"http://{HOST}"},
        follow_redirects=False,
    )
    assert post.status_code == 303
    location = post.headers["location"]
    assert location.startswith("/jobs/")
    job_id = location.removeprefix("/jobs/")
    _wait_done(app.state.scans, job_id)

    status_resp = client.get(f"/jobs/{job_id}/status")
    assert status_resp.status_code == 200
    assert status_resp.headers.get("HX-Redirect", "").startswith("/scans/")
    scan_url = status_resp.headers["HX-Redirect"]

    assert seen_profiles == ["quick"]

    scan_page = client.get(scan_url)
    assert scan_page.status_code == 200
    assert "How to read this report" in scan_page.text

    home_after = client.get("/")
    assert home_after.status_code == 200
    assert "Get started with FlawX" not in home_after.text

    reopened = client.get("/?wizard=1")
    assert reopened.status_code == 200
    assert "Get started with FlawX" in reopened.text
    assert 'data-force="1"' in reopened.text
    assert "Open latest scan" in reopened.text


def test_wizard_recheck_populates_install_buttons_and_open_redirect_blocked(
    tmp_path: Path,
) -> None:
    app = create_app(
        db_path=tmp_path / "flawx.db",
        token=TOKEN,
        tools_resolver=lambda: ToolResolver(use_docker=False, which=lambda _name: None),
    )
    client = TestClient(app, base_url=f"http://{HOST}")

    resp = client.post(
        "/tools/recheck",
        content=urlencode({"csrf_token": TOKEN, "next": "/?wizard=1"}),
        headers={**FORM, "Origin": f"http://{HOST}"},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert resp.headers["location"] == "/?wizard=1"

    wizard_html = client.get("/?wizard=1").text
    assert 'action="/tools/opengrep/install"' in wizard_html
    assert "Get Docker Desktop" in wizard_html

    evil = client.post(
        "/tools/recheck",
        content=urlencode({"csrf_token": TOKEN, "next": "https://evil.example/"}),
        headers={**FORM, "Origin": f"http://{HOST}"},
        follow_redirects=False,
    )
    assert evil.status_code == 303
    assert evil.headers["location"] == "/tools"

    bad_csrf = client.post(
        "/tools/recheck",
        content=urlencode({"csrf_token": "wrong", "next": "/"}),
        headers={**FORM, "Origin": f"http://{HOST}"},
    )
    assert bad_csrf.status_code == 403


def test_wizard_falls_back_to_scan_a_folder_without_demo_app(
    tmp_path: Path, monkeypatch: object
) -> None:
    import flawx.dashboard.app as app_mod

    mp = monkeypatch
    assert hasattr(mp, "setattr")
    mp.setattr(app_mod, "_find_demo_apps", list)
    app = create_app(db_path=tmp_path / "flawx.db", token=TOKEN)
    client = TestClient(app, base_url=f"http://{HOST}")
    html = client.get("/").text
    assert "Get started with FlawX" in html
    assert "Scan a folder" in html
    assert "Scan the Express demo" not in html
    assert "Scan the Flask demo" not in html


def test_wizard_dismiss_persists_in_local_storage_js() -> None:
    js = (
        Path(__file__).resolve().parents[2] / "src" / "flawx" / "dashboard" / "static" / "flawx.js"
    ).read_text(encoding="utf-8")
    assert "flawx-wizard-dismissed" in js
    assert 'Alpine.data("wizard"' in js
    assert CoverageStatus.RAN.value == "ran"


def test_find_demo_apps_finds_express_and_flask_demos() -> None:
    import flawx.dashboard.app as app_mod

    demos = app_mod._find_demo_apps()
    assert [d["folder"] for d in demos] == ["vulnerable-express", "vulnerable-flask"]
    assert all(Path(d["path"]).is_dir() for d in demos)
