"""Dashboard watch toggle (/watch/start, /watch/stop, /watch/status) and lifespan (FX-091)."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.dashboard.app import create_app
from flawx.dashboard.jobs import JobState, ScanManager
from flawx.dashboard.watcher import WatchManager
from flawx.models import Profile, Severity
from flawx.runners.base import UnitResult
from flawx.storage.db import Store

from .scan_fakes import make_finding

HOST = "127.0.0.1:7878"
TOKEN = "fx091-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _watch_threads() -> list[threading.Thread]:
    return [
        t for t in threading.enumerate() if t.name.startswith("flawx-ui-watch-") and t.is_alive()
    ]


def _wait_runs(watcher: WatchManager, min_runs: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if watcher.status().run_count >= min_runs:
            return
        time.sleep(0.02)
    raise AssertionError("watcher did not run in time")


def _wait_job(scans: ScanManager, job_id: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = scans.get(job_id)
        if job is not None and job.state is not JobState.RUNNING:
            return
        time.sleep(0.02)
    raise AssertionError("scan did not finish")


def test_watch_start_poll_replace_stop_and_csrf(tmp_path: Path) -> None:
    proj_a = tmp_path / "proj-a"
    proj_b = tmp_path / "proj-b"
    proj_a.mkdir()
    proj_b.mkdir()
    (proj_a / "flawx.yml").write_text(
        "url:\n  targets: ['http://localhost:3000']\n", encoding="utf-8"
    )

    profiles_seen: list[Profile] = []
    url_ran = False

    def path_unit(ctx: UnitContext) -> UnitResult:
        profiles_seen.append(ctx.profile)
        return UnitResult(findings=[make_finding("FX-JS-001", Severity.HIGH, path="a.js")])

    def url_unit(ctx: UnitContext) -> UnitResult:
        nonlocal url_ran
        url_ran = True
        return UnitResult()

    app = create_app(
        db_path=tmp_path / "flawx.db",
        token=TOKEN,
        units=lambda: [
            Unit(id="code-check", run=path_unit, target_kind=TargetKind.PATH),
            Unit(id="url-check", run=url_unit, target_kind=TargetKind.URL),
        ],
    )
    c = TestClient(app, base_url=f"http://{HOST}")
    watcher: WatchManager = app.state.watcher

    try:
        # Idle project page does not poll
        idle_frag = c.get("/watch/status", params={"path": str(proj_a)}).text
        assert "hx-trigger" not in idle_frag

        # CSRF & origin checks
        assert (
            c.post(
                "/watch/start", content=urlencode([("path", str(proj_a))]), headers=FORM
            ).status_code
            == 403
        )
        assert (
            c.post(
                "/watch/start",
                content=urlencode([("csrf_token", TOKEN), ("path", str(proj_a))]),
                headers={**FORM, "origin": "https://evil.example"},
            ).status_code
            == 403
        )
        assert (
            c.post(
                "/watch/stop", content=urlencode([("path", str(proj_a))]), headers=FORM
            ).status_code
            == 403
        )

        # Start watching proj_a
        resp = c.post(
            "/watch/start",
            content=urlencode([("csrf_token", TOKEN), ("path", str(proj_a))]),
            headers=FORM,
            follow_redirects=False,
        )
        assert resp.status_code == 303
        _wait_runs(watcher, 1)
        assert len(_watch_threads()) == 1
        assert profiles_seen == [Profile.QUICK]
        assert url_ran is False  # watch stays code-only
        with Store(tmp_path / "flawx.db") as store:
            assert store.list_scans() == []  # watch never writes to history

        # Header strip & polled fragment show watching state
        home = c.get("/").text
        assert "Watching" in home and str(proj_a.resolve()) in home
        frag = c.get("/watch/status", params={"path": str(proj_a)}).text
        assert 'hx-trigger="every 2s"' in frag
        assert "FX-JS-001" in frag

        # Starting on proj_b replaces proj_a (still only 1 thread)
        c.post(
            "/watch/start",
            content=urlencode([("csrf_token", TOKEN), ("path", str(proj_b))]),
            headers=FORM,
            follow_redirects=False,
        )
        _wait_runs(watcher, 1)
        assert len(_watch_threads()) == 1
        assert watcher.status().project_root == proj_b.resolve()

        # Stop leaves zero watcher threads alive and stops polling
        stop = c.post(
            "/watch/stop",
            content=urlencode([("csrf_token", TOKEN), ("path", str(proj_b))]),
            headers=FORM,
            follow_redirects=False,
        )
        assert stop.status_code == 303
        assert watcher.is_running() is False
        assert _watch_threads() == []
        stopped_frag = c.get("/watch/status", params={"path": str(proj_b)}).text
        assert "hx-trigger" not in stopped_frag
    finally:
        watcher.stop()


def test_full_scan_stops_active_watcher_and_lifespan_shutdown_stops_watcher(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    app = create_app(
        db_path=tmp_path / "flawx.db",
        token=TOKEN,
        units=lambda: [Unit(id="fake", run=lambda _c: UnitResult(), target_kind=TargetKind.PATH)],
    )
    watcher: WatchManager = app.state.watcher

    # Lifespan shutdown stops watcher
    with TestClient(app, base_url=f"http://{HOST}") as client:
        client.post(
            "/watch/start",
            content=urlencode([("csrf_token", TOKEN), ("path", str(project))]),
            headers=FORM,
            follow_redirects=False,
        )
        _wait_runs(watcher, 1)
        assert watcher.is_running() is True
    assert watcher.is_running() is False
    assert _watch_threads() == []

    # Starting a full scan stops an active watcher
    c = TestClient(app, base_url=f"http://{HOST}")
    try:
        c.post(
            "/watch/start",
            content=urlencode([("csrf_token", TOKEN), ("path", str(project))]),
            headers=FORM,
            follow_redirects=False,
        )
        _wait_runs(watcher, 1)
        assert watcher.is_running() is True

        scan_resp = c.post(
            "/scans/new",
            content=urlencode([("csrf_token", TOKEN), ("path", str(project))]),
            headers=FORM,
            follow_redirects=False,
        )
        assert scan_resp.status_code == 303
        assert watcher.is_running() is False
        assert _watch_threads() == []
        _wait_job(app.state.scans, scan_resp.headers["location"].rsplit("/", 1)[1])
    finally:
        watcher.stop()


def test_watch_manager_tracks_appeared_and_resolved_findings(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    run_no = 0

    def changing_unit(ctx: UnitContext) -> UnitResult:
        nonlocal run_no
        run_no += 1
        if run_no == 1:
            return UnitResult(findings=[make_finding("FX-JS-001", Severity.HIGH, path="a.js")])
        return UnitResult(findings=[make_finding("FX-JS-002", Severity.MEDIUM, path="b.js")])

    snap_calls = 0

    def fake_snapshot(_root: Path, _exc: object) -> dict[str, float]:
        nonlocal snap_calls
        snap_calls += 1
        # call 1: initial; call 2: change detected; call 3: settled debounce
        return {"a.js": 2.0 if snap_calls >= 2 else 1.0}

    manager = WatchManager(
        units=lambda: [Unit(id="fake", run=changing_unit, target_kind=TargetKind.PATH)],
        interval=2.0,
        take_snapshot=fake_snapshot,
    )
    assert manager._interval >= 2.0
    try:
        manager.start(project)
        _wait_runs(manager, 2, timeout=8.0)
        st = manager.status()
        assert st.changed == ["a.js"]
        assert [f.rule_id for f in st.appeared] == ["FX-JS-002"]
        assert [f.rule_id for f in st.resolved] == ["FX-JS-001"]
    finally:
        manager.stop()
    assert _watch_threads() == []
