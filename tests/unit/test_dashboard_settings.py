"""Settings page (/settings, /settings/preview, /settings/save) (FX-089)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode

from fastapi.testclient import TestClient

from flawx.config import CONFIG_FILENAME, Config, dump_config, load_config
from flawx.dashboard.app import create_app
from flawx.models import Grade, Profile, Scan, Severity
from flawx.storage.db import Store

HOST = "127.0.0.1:7878"
TOKEN = "fx089-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _client(tmp_path: Path, project: Path | None = None) -> TestClient:
    db = tmp_path / "flawx.db"
    if project is not None:
        scan = Scan(
            started_at=datetime(2026, 12, 6, 10, 0, tzinfo=UTC),
            finished_at=datetime(2026, 12, 6, 10, 1, tzinfo=UTC),
            profile=Profile.STANDARD,
            targets=[str(project.resolve())],
            findings=[],
            coverage=[],
            grade=Grade.A,
            summary={},
        )
        with Store(db) as store:
            store.save_scan(scan)
    return TestClient(create_app(db_path=db, token=TOKEN), base_url=f"http://{HOST}")


def test_dump_config_round_trips_through_load_config(tmp_path: Path) -> None:
    yaml_text = dump_config(Config(profile=Profile.DEEP, fail_on=Severity.MEDIUM))
    (tmp_path / CONFIG_FILENAME).write_text(yaml_text, encoding="utf-8")
    loaded = load_config(tmp_path)
    assert loaded.profile is Profile.DEEP and loaded.fail_on is Severity.MEDIUM


def test_settings_page_lists_history_projects_and_loads_defaults(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    c = _client(tmp_path, project=project)

    home = c.get("/settings").text
    assert "app" in home and "From history:" in home

    loaded = c.get("/settings", params={"path": str(project)}).text
    assert "not created yet" in loaded
    assert "Raw YAML" in loaded and "Preview diff" in loaded
    assert c.get("/settings", params={"path": "relative/path"}).status_code == 400


def test_settings_preview_and_save_form_with_env_vars_and_backup(
    tmp_path: Path, monkeypatch: object
) -> None:
    project = tmp_path / "app"
    project.mkdir()
    orig = "# team comment\nprofile: standard\n"
    (project / CONFIG_FILENAME).write_text(orig, encoding="utf-8")
    c = _client(tmp_path)

    body = urlencode(
        [
            ("csrf_token", TOKEN),
            ("project_path", str(project)),
            ("mode", "form"),
            ("profile", "deep"),
            ("fail_on", "medium"),
            ("formats", "html"),
            ("formats", "sarif"),
            ("code_exclude", "node_modules\ndist"),
            ("url_targets", "http://localhost:3000"),
            ("auth_headers", "Authorization: Bearer ${FLAWX_TOKEN_A}"),
            ("auth_b_headers", "Authorization: Bearer ${FLAWX_TOKEN_B}"),
            ("url_har", "session.har"),
            ("url_openapi", "openapi.yaml"),
            ("image_targets", "myapp:1.0"),
        ]
    )
    prev = c.post("/settings/preview", content=body, headers=FORM)
    assert prev.status_code == 200
    assert "Existing # comments in flawx.yml are not preserved" in prev.text
    assert "profile: deep" in prev.text
    assert (project / CONFIG_FILENAME).read_text(encoding="utf-8") == orig  # preview doesn't write

    saved = c.post("/settings/save", content=body, headers=FORM, follow_redirects=False)
    assert saved.status_code == 303 and "saved=1" in saved.headers["location"]
    assert (project / "flawx.yml.bak").read_text(encoding="utf-8") == orig

    # Round-trips through load_config with env vars supplied
    cfg = load_config(
        project,
        env={"FLAWX_TOKEN_A": "tok-a", "FLAWX_TOKEN_B": "tok-b"},
    )
    assert cfg.profile is Profile.DEEP
    assert cfg.fail_on is Severity.MEDIUM
    assert cfg.report.formats == ["html", "sarif"]
    assert cfg.url.targets == ["http://localhost:3000"]
    assert cfg.url.auth.headers == {"Authorization": "Bearer tok-a"}
    assert cfg.url.auth_b.headers == {"Authorization": "Bearer tok-b"}
    assert cfg.image.targets == ["myapp:1.0"]


def test_settings_raw_yaml_preserves_comments_and_rejects_invalid_config(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    c = _client(tmp_path)

    bad = c.post(
        "/settings/save",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("project_path", str(project)),
                ("mode", "raw"),
                ("raw_yaml", "unknown_setting: true\n"),
            ]
        ),
        headers=FORM,
    )
    assert bad.status_code == 400
    assert "Invalid configuration" in bad.text or "unknown setting" in bad.text
    assert not (project / CONFIG_FILENAME).exists()

    bad_yaml = c.post(
        "/settings/preview",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("project_path", str(project)),
                ("mode", "raw"),
                ("raw_yaml", "profile: [\n"),
            ]
        ),
        headers=FORM,
    )
    assert bad_yaml.status_code == 400
    assert "invalid YAML" in bad_yaml.text

    commented = "# keep this comment\nprofile: quick\nfail_on: low\n"
    ok = c.post(
        "/settings/save",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("project_path", str(project)),
                ("mode", "raw"),
                ("raw_yaml", commented),
            ]
        ),
        headers=FORM,
        follow_redirects=False,
    )
    assert ok.status_code == 303
    written = (project / CONFIG_FILENAME).read_text(encoding="utf-8")
    assert "# keep this comment" in written
    assert load_config(project).profile is Profile.QUICK


def test_settings_refuses_raw_secrets_and_requires_csrf(tmp_path: Path) -> None:
    project = tmp_path / "app"
    project.mkdir()
    c = _client(tmp_path)

    # Un-templated Authorization header in form is refused
    raw_auth = c.post(
        "/settings/save",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("project_path", str(project)),
                ("mode", "form"),
                ("profile", "standard"),
                ("fail_on", "high"),
                ("auth_headers", "Authorization: Bearer hardcoded_secret_12345"),
            ]
        ),
        headers=FORM,
    )
    assert raw_auth.status_code == 400
    assert "${ENV_VAR}" in raw_auth.text
    assert not (project / CONFIG_FILENAME).exists()

    # Raw token pattern in YAML is refused
    fake_tok = "sk_" + "live_" + "FLAWXDEMO000000000000"
    raw_token = c.post(
        "/settings/preview",
        content=urlencode(
            [
                ("csrf_token", TOKEN),
                ("project_path", str(project)),
                ("mode", "raw"),
                ("raw_yaml", f"ai:\n  model: {fake_tok}\n"),
            ]
        ),
        headers=FORM,
    )
    assert raw_token.status_code == 400
    assert "${ENV_VAR}" in raw_token.text

    # CSRF + foreign origin checks
    assert (
        c.post(
            "/settings/save",
            content=urlencode([("project_path", str(project)), ("mode", "raw")]),
            headers=FORM,
        ).status_code
        == 403
    )
    assert (
        c.post(
            "/settings/preview",
            content=urlencode([("csrf_token", TOKEN), ("project_path", str(project))]),
            headers={**FORM, "origin": "https://evil.example"},
        ).status_code
        == 403
    )
