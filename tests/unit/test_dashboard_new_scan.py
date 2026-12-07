"""Full New scan form (/scan), URL/image targets, gating and cancel (FX-085). Fake units."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.dashboard.app import create_app
from flawx.dashboard.jobs import JobState, ScanManager
from flawx.models import CoverageStatus, Profile, Severity
from flawx.runners.base import UnitResult
from flawx.storage.db import Store

from .scan_fakes import make_finding

HOST = "127.0.0.1:7878"
TOKEN = "fx085-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _wait_done(manager: ScanManager, job_id: str, timeout: float = 10) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = manager.get(job_id)
        if job is not None and job.state is not JobState.RUNNING:
            return
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def _client(tmp_path: Path, units: object) -> TestClient:
    app = create_app(db_path=tmp_path / "flawx.db", token=TOKEN, units=units)  # type: ignore[arg-type]
    return TestClient(app, base_url=f"http://{HOST}")


def test_new_scan_page_renders_tabs_formats_and_ownership(tmp_path: Path) -> None:
    text = _client(tmp_path, list).get("/scan").text
    for label in (
        "Folder",
        "URL",
        "Image",
        "I own this target",
        "ADR-006",
        "Advanced",
        "no running app needed",
        "app or site must be reachable",
    ):
        assert label in text
    for fmt in ("html", "json", "sarif", "markdown", "badge"):
        assert f'value="{fmt}"' in text
    assert f'name="csrf_token" value="{TOKEN}"' in text


def test_new_scan_folder_url_and_image_reach_orchestrator(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    seen: list[tuple[str, str, list[str], list[str]]] = []

    def path_unit(ctx: UnitContext) -> UnitResult:
        seen.append(
            ("path", ctx.target, list(ctx.config.report.formats), list(ctx.config.url.targets))
        )
        return UnitResult(findings=[make_finding("FX-JS-001", Severity.HIGH)])

    def url_unit(ctx: UnitContext) -> UnitResult:
        seen.append(
            ("url", ctx.target, list(ctx.config.report.formats), list(ctx.config.url.targets))
        )
        return UnitResult(findings=[make_finding("FX-WEB-001", Severity.MEDIUM)])

    def img_unit(ctx: UnitContext) -> UnitResult:
        seen.append(
            ("image", ctx.target, list(ctx.config.report.formats), list(ctx.config.image.targets))
        )
        return UnitResult(findings=[make_finding("FX-CT-007", Severity.HIGH)])

    units = lambda: [  # noqa: E731
        Unit(id="fake-path", run=path_unit, target_kind=TargetKind.PATH),
        Unit(id="fake-url", run=url_unit, target_kind=TargetKind.URL),
        Unit(id="fake-image", run=img_unit, target_kind=TargetKind.IMAGE),
    ]
    c = _client(tmp_path, units)
    body = urlencode(
        [
            ("csrf_token", TOKEN),
            ("origin_form", "full"),
            ("path", str(project)),
            ("urls", "http://localhost:3000"),
            ("images", "demo:1.0"),
            ("profile", "deep"),
            ("formats", "sarif"),
            ("formats", "badge"),
        ]
    )
    resp = c.post("/scans/new", content=body, headers=FORM, follow_redirects=False)
    assert resp.status_code == 303
    job_id = resp.headers["location"].rsplit("/", 1)[1]
    _wait_done(c.app.state.scans, job_id)  # type: ignore[attr-defined]
    job = c.app.state.scans.get(job_id)  # type: ignore[attr-defined]
    assert job is not None and job.state is JobState.DONE

    with Store(tmp_path / "flawx.db") as store:
        scan = store.get_scan(job.scan_id or "")
    assert scan is not None
    assert scan.profile is Profile.DEEP
    assert str(project.resolve()) in scan.targets
    assert "http://localhost:3000" in scan.targets
    assert "demo:1.0" in scan.targets
    assert {entry[0] for entry in seen} == {"path", "url", "image"}
    assert all(entry[2] == ["sarif", "badge"] for entry in seen)


def test_new_scan_url_only_and_image_only(tmp_path: Path) -> None:
    ran: list[tuple[TargetKind, str]] = []

    def u_url(ctx: UnitContext) -> UnitResult:
        ran.append((TargetKind.URL, ctx.target))
        return UnitResult()

    def u_img(ctx: UnitContext) -> UnitResult:
        ran.append((TargetKind.IMAGE, ctx.target))
        return UnitResult()

    def u_path(ctx: UnitContext) -> UnitResult:
        ran.append((TargetKind.PATH, ctx.target))
        return UnitResult()

    c = _client(
        tmp_path,
        lambda: [
            Unit(id="p", run=u_path, target_kind=TargetKind.PATH),
            Unit(id="u", run=u_url, target_kind=TargetKind.URL),
            Unit(id="i", run=u_img, target_kind=TargetKind.IMAGE),
        ],
    )
    body = urlencode(
        [
            ("csrf_token", TOKEN),
            ("origin_form", "full"),
            ("urls", "http://localhost:3000"),
            ("images", "myapp:dev"),
        ]
    )
    resp = c.post("/scans/new", content=body, headers=FORM, follow_redirects=False)
    assert resp.status_code == 303
    job_id = resp.headers["location"].rsplit("/", 1)[1]
    _wait_done(c.app.state.scans, job_id)  # type: ignore[attr-defined]
    job = c.app.state.scans.get(job_id)  # type: ignore[attr-defined]
    assert job is not None and job.state is JobState.DONE
    assert ran == [(TargetKind.URL, "http://localhost:3000"), (TargetKind.IMAGE, "myapp:dev")]
    with Store(tmp_path / "flawx.db") as store:
        scan = store.get_scan(job.scan_id or "")
    assert scan is not None
    assert scan.targets == ["http://localhost:3000", "myapp:dev"]


def test_new_scan_public_url_without_i_own_this_skips_gated_units(tmp_path: Path) -> None:
    gated_ran = False

    def passive(ctx: UnitContext) -> UnitResult:
        return UnitResult(status=CoverageStatus.RAN)

    def active(ctx: UnitContext) -> UnitResult:
        nonlocal gated_ran
        gated_ran = True
        return UnitResult(status=CoverageStatus.RAN)

    c = _client(
        tmp_path,
        lambda: [
            Unit(id="web-passive", run=passive, target_kind=TargetKind.URL, gated=False),
            Unit(
                id="zap-active",
                run=active,
                target_kind=TargetKind.URL,
                profiles=frozenset({Profile.DEEP}),
                gated=True,
            ),
        ],
    )
    body = urlencode(
        [
            ("csrf_token", TOKEN),
            ("origin_form", "full"),
            ("urls", "https://public.example.test"),
            ("profile", "deep"),
        ]
    )
    resp = c.post("/scans/new", content=body, headers=FORM, follow_redirects=False)
    assert resp.status_code == 303
    job_id = resp.headers["location"].rsplit("/", 1)[1]
    _wait_done(c.app.state.scans, job_id)  # type: ignore[attr-defined]
    assert gated_ran is False

    page = c.get(f"/jobs/{job_id}").text
    assert "zap-active" in page
    assert "blocked by the safety guard" in page


def test_new_scan_cancel_stops_queued_units_and_does_not_save(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    started = threading.Event()
    release = threading.Event()
    active_lock = threading.Lock()
    active_count = 0
    queued_ran = False

    def blocking_unit(ctx: UnitContext) -> UnitResult:
        nonlocal active_count
        with active_lock:
            active_count += 1
            if active_count == 4:
                started.set()
        release.wait(10)
        return UnitResult(findings=[make_finding("FX-JS-001", Severity.HIGH)])

    def queued_unit(ctx: UnitContext) -> UnitResult:
        nonlocal queued_ran
        queued_ran = True
        return UnitResult()

    c = _client(
        tmp_path,
        lambda: [
            *[Unit(id=f"u{i}", run=blocking_unit, target_kind=TargetKind.PATH) for i in range(4)],
            Unit(id="u-queued", run=queued_unit, target_kind=TargetKind.PATH),
        ],
    )
    try:
        body = urlencode([("csrf_token", TOKEN), ("origin_form", "full"), ("path", str(project))])
        resp = c.post("/scans/new", content=body, headers=FORM, follow_redirects=False)
        assert resp.status_code == 303
        job_id = resp.headers["location"].rsplit("/", 1)[1]
        assert started.wait(5)

        # Cancel requires CSRF and rejects foreign origin
        assert c.post(f"/jobs/{job_id}/cancel").status_code == 403
        assert (
            c.post(
                f"/jobs/{job_id}/cancel",
                content=f"csrf_token={TOKEN}",
                headers={**FORM, "origin": "https://evil.example"},
            ).status_code
            == 403
        )

        # Busy scan still refuses second scan
        busy = c.post("/scans/new", content=body, headers=FORM, follow_redirects=False)
        assert busy.status_code == 400
        assert "already running" in busy.text

        cancel_resp = c.post(
            f"/jobs/{job_id}/cancel",
            content=f"csrf_token={TOKEN}",
            headers=FORM,
            follow_redirects=False,
        )
        assert cancel_resp.status_code == 303
        release.set()
        _wait_done(c.app.state.scans, job_id)  # type: ignore[attr-defined]
    finally:
        release.set()

    assert queued_ran is False
    job = c.app.state.scans.get(job_id)  # type: ignore[attr-defined]
    assert job is not None and job.state is JobState.CANCELLED
    assert job.scan_id is None
    assert any(e.unit == "u-queued" and "cancelled" in e.note for e in job.skipped)
    with Store(tmp_path / "flawx.db") as store:
        assert store.list_scans() == []

    status = c.get(f"/jobs/{job_id}/status")
    assert "cancelled" in status.text.lower()
    assert "Partial results were not saved" in status.text
    assert "hx-trigger" not in status.text
    assert "hx-redirect" not in status.headers
    assert (
        c.post("/jobs/nope/cancel", content=f"csrf_token={TOKEN}", headers=FORM).status_code == 404
    )


def test_new_scan_validation_preserves_inputs_and_config_override(tmp_path: Path) -> None:
    cfg = tmp_path / "custom.yml"
    cfg.write_text("profile: quick\n", encoding="utf-8")
    c = _client(tmp_path, list)

    bad_url = c.post(
        "/scans/new",
        content=urlencode(
            [("csrf_token", TOKEN), ("origin_form", "full"), ("urls", "ftp://bad.example")]
        ),
        headers=FORM,
    )
    assert bad_url.status_code == 400
    assert "http://" in bad_url.text
    assert "ftp://bad.example" in bad_url.text

    empty = c.post(
        "/scans/new",
        content=urlencode([("csrf_token", TOKEN), ("origin_form", "full")]),
        headers=FORM,
    )
    assert empty.status_code == 400
    assert "Enter a folder, URL, or container image" in empty.text

    missing_cfg = c.post(
        "/scans/new",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("origin_form", "full"),
                ("urls", "http://localhost:3000"),
                ("config_file", str(tmp_path / "missing.yml")),
            ]
        ),
        headers=FORM,
    )
    assert missing_cfg.status_code == 400
    assert "Config file not found" in missing_cfg.text

    ok = c.post(
        "/scans/new",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("origin_form", "full"),
                ("urls", "http://localhost:3000"),
                ("config_file", str(cfg)),
            ]
        ),
        headers=FORM,
        follow_redirects=False,
    )
    assert ok.status_code == 303
    job_id = ok.headers["location"].rsplit("/", 1)[1]
    _wait_done(c.app.state.scans, job_id)  # type: ignore[attr-defined]
    job = c.app.state.scans.get(job_id)  # type: ignore[attr-defined]
    assert job is not None and job.state is JobState.DONE
    with Store(tmp_path / "flawx.db") as store:
        scan = store.get_scan(job.scan_id or "")
    assert scan is not None and scan.profile is Profile.QUICK


@pytest.mark.parametrize("bad_fmt", ["xml", "csv"])
def test_new_scan_rejects_unknown_format(tmp_path: Path, bad_fmt: str) -> None:
    c = _client(tmp_path, list)
    resp = c.post(
        "/scans/new",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("origin_form", "full"),
                ("urls", "http://localhost:3000"),
                ("formats", bad_fmt),
            ]
        ),
        headers=FORM,
    )
    assert resp.status_code == 400
    assert "Unknown report format" in resp.text
