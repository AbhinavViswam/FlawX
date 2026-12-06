"""Start scans from the dashboard with live progress (FX-034). Fake units, no real tools."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.dashboard.app import create_app
from flawx.dashboard.jobs import JobState, ScanBusyError, ScanManager
from flawx.models import CoverageStatus, Profile, Severity
from flawx.runners.base import UnitResult
from flawx.storage.db import Store

from .scan_fakes import make_finding, unit

HOST = "127.0.0.1:7878"
TOKEN = "tok-123"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def wait_done(manager: ScanManager, job_id: str, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = manager.get(job_id)
        if job is not None and job.state is not JobState.RUNNING:
            return
        time.sleep(0.02)
    raise AssertionError("scan did not finish")


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    return root


def fake_units() -> list[Unit]:
    return [
        unit("fake-a", [make_finding("FX-JS-001", Severity.HIGH)]),
        unit("fake-b", status=CoverageStatus.SKIPPED),
    ]


def client(tmp_path: Path, units: object = fake_units) -> TestClient:
    app = create_app(db_path=tmp_path / "flawx.db", token=TOKEN, units=units)  # type: ignore[arg-type]
    return TestClient(app, base_url=f"http://{HOST}")


def post_scan(c: TestClient, path: str, profile: str = "", token: str = TOKEN) -> object:
    body = f"csrf_token={token}&path={path}&profile={profile}"
    return c.post("/scans/new", content=body, headers=FORM, follow_redirects=False)


# ---------------------------------------------------------------- manager


def test_dashboard_scan_manager_runs_and_saves(tmp_path: Path, project: Path) -> None:
    manager = ScanManager(tmp_path / "flawx.db", fake_units)
    job = manager.start(project, Profile.QUICK)
    wait_done(manager, job.id)
    done = manager.get(job.id)
    assert done is not None and done.state is JobState.DONE
    assert done.planned == ["fake-a", "fake-b"]
    assert sorted(e.unit for e in done.done) == ["fake-a", "fake-b"]
    with Store(tmp_path / "flawx.db") as store:
        scan = store.get_scan(done.scan_id or "")
    assert scan is not None and scan.profile is Profile.QUICK
    assert scan.targets == [str(project.resolve())]
    assert not (project / ".flawx").exists()  # UI scans never write into the project


@pytest.mark.parametrize("bad", ["relative/path", "C:/definitely/missing/folder-xyz"])
def test_dashboard_scan_manager_rejects_bad_paths(tmp_path: Path, bad: str) -> None:
    manager = ScanManager(tmp_path / "flawx.db", fake_units)
    with pytest.raises(ValueError):
        manager.start(Path(bad))


def test_dashboard_scan_manager_rejects_bad_config(tmp_path: Path, project: Path) -> None:
    (project / "flawx.yml").write_text("profil: quick\n", encoding="utf-8")
    with pytest.raises(ValueError, match="profil"):
        ScanManager(tmp_path / "flawx.db", fake_units).start(project)


def test_dashboard_scan_manager_one_scan_at_a_time(tmp_path: Path, project: Path) -> None:
    release = threading.Event()

    def slow(ctx: UnitContext) -> UnitResult:
        release.wait(10)
        return UnitResult()

    manager = ScanManager(
        tmp_path / "flawx.db", lambda: [Unit(id="slow", run=slow, target_kind=TargetKind.PATH)]
    )
    job = manager.start(project)
    try:
        with pytest.raises(ScanBusyError):
            manager.start(project)
        running = manager.get(job.id)
        assert running is not None and running.state is JobState.RUNNING
        assert manager.active() is not None
    finally:
        release.set()
    wait_done(manager, job.id)
    assert manager.active() is None


def test_dashboard_scan_manager_reports_crash(tmp_path: Path, project: Path) -> None:
    def broken_factory() -> list[Unit]:
        raise RuntimeError("factory exploded")

    manager = ScanManager(tmp_path / "flawx.db", broken_factory)
    job = manager.start(project)
    wait_done(manager, job.id)
    failed = manager.get(job.id)
    assert failed is not None and failed.state is JobState.FAILED
    assert "factory exploded" in (failed.error or "")


# ---------------------------------------------------------------- routes


def test_dashboard_index_has_scan_form_with_token_and_htmx(tmp_path: Path) -> None:
    text = client(tmp_path).get("/").text
    assert 'action="/scans/new"' in text
    assert f'name="csrf_token" value="{TOKEN}"' in text
    assert '<script src="/static/htmx.min.js?v=' in text
    assert '<script src="/static/alpine-csp.min.js?v=' in text
    assert '<script src="/static/flawx.js?v=' in text
    assert '"allowEval": false' in text and '"selfRequestsOnly": true' in text


def test_dashboard_htmx_is_served_locally(tmp_path: Path) -> None:
    response = client(tmp_path).get("/static/htmx.min.js")
    assert response.status_code == 200
    assert 'version:"2.0.11"' in response.text


def test_dashboard_start_scan_flow(tmp_path: Path, project: Path) -> None:
    c = client(tmp_path)
    response = post_scan(c, str(project), "quick")
    assert response.status_code == 303  # type: ignore[attr-defined]
    location = response.headers["location"]  # type: ignore[attr-defined]
    assert location.startswith("/jobs/")
    job_id = location.rsplit("/", 1)[1]
    page = c.get(location)
    assert page.status_code == 200 and str(project) in page.text
    wait_done(c.app.state.scans, job_id)  # type: ignore[attr-defined]
    status = c.get(f"{location}/status")
    assert "Done in" in status.text
    scan_id = c.app.state.scans.get(job_id).scan_id  # type: ignore[attr-defined]
    assert status.headers["hx-redirect"] == f"/scans/{scan_id}"
    assert "hx-trigger" not in status.text  # polling stops when done
    assert "fake-b" in status.text and "skipped" in status.text
    assert c.get(f"/scans/{scan_id}").status_code == 200


def test_dashboard_running_status_polls(tmp_path: Path, project: Path) -> None:
    release = threading.Event()

    def slow(ctx: UnitContext) -> UnitResult:
        release.wait(10)
        return UnitResult()

    c = client(tmp_path, lambda: [Unit(id="slow", run=slow, target_kind=TargetKind.PATH)])
    location = post_scan(c, str(project)).headers["location"]  # type: ignore[attr-defined]
    try:
        status = c.get(f"{location}/status").text
        assert 'hx-trigger="every 1s"' in status
        assert "Running" in status
        assert "A scan is running" in c.get("/").text
        busy = post_scan(c, str(project))
        assert busy.status_code == 400  # type: ignore[attr-defined]
        assert "already running" in busy.text  # type: ignore[attr-defined]
    finally:
        release.set()
    wait_done(c.app.state.scans, location.rsplit("/", 1)[1])  # type: ignore[attr-defined]


def test_dashboard_start_scan_requires_csrf(tmp_path: Path, project: Path) -> None:
    c = client(tmp_path)
    assert post_scan(c, str(project), token="wrong").status_code == 403  # type: ignore[attr-defined]
    cross = c.post(
        "/scans/new",
        content=f"csrf_token={TOKEN}&path={project}",
        headers={**FORM, "origin": "https://evil.example"},
    )
    assert cross.status_code == 403
    assert c.app.state.scans.active() is None  # type: ignore[attr-defined]


def test_dashboard_start_scan_shows_input_errors(tmp_path: Path) -> None:
    c = client(tmp_path)
    missing = post_scan(c, "C:/no/such/folder-xyz")
    assert missing.status_code == 400  # type: ignore[attr-defined]
    assert "Folder not found" in missing.text  # type: ignore[attr-defined]
    assert "C:/no/such/folder-xyz" in missing.text  # the form keeps what was typed
    empty = post_scan(c, "")
    assert "Enter the folder to scan." in empty.text  # type: ignore[attr-defined]


def test_dashboard_unknown_job_404(tmp_path: Path) -> None:
    c = client(tmp_path)
    assert c.get("/jobs/nope").status_code == 404
    assert c.get("/jobs/nope/status").status_code == 404
