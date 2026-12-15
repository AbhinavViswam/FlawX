"""In-app "How to use" guide page (FX-094)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from flawx.dashboard.app import create_app
from flawx.runners.base import ToolResolver

HOST = "127.0.0.1:7878"


def _client(tmp_path: Path) -> TestClient:
    def resolver() -> ToolResolver:  # no real tool lookups or subprocesses
        return ToolResolver(use_docker=False, which=lambda _name: None)

    app = create_app(db_path=tmp_path / "flawx.db", token="fx094-tok", tools_resolver=resolver)
    return TestClient(app, base_url=f"http://{HOST}")


def test_guide_page_renders_every_section(tmp_path: Path) -> None:
    resp = _client(tmp_path).get("/guide")
    assert resp.status_code == 200
    html = resp.text
    assert "How to use FlawX" in html
    anchors = set(re.findall(r'href="#([a-z-]+)"', html))
    assert len(anchors) == 12
    for anchor in anchors:
        assert f'id="{anchor}"' in html
    assert "default-src 'self'" in resp.headers["content-security-policy"]
    for marker in (
        "Needs running app?",
        "How it runs",
        "local executable",
        "Docker container",
        "Folder scans do not need your app running",
        "Rescan",
        "url.owned_domains",
    ):
        assert marker in html


def test_guide_page_links_only_to_existing_pages(tmp_path: Path) -> None:
    client = _client(tmp_path)
    html = client.get("/guide").text
    for path in set(re.findall(r'href="(/[a-z]*)"', html)):
        assert client.get(path).status_code == 200, path


def test_guide_is_linked_from_sidebar_and_marked_active(tmp_path: Path) -> None:
    client = _client(tmp_path)
    assert 'href="/guide"' in client.get("/").text
    assert 'class="nav-link is-active" href="/guide"' in client.get("/guide").text


def test_guide_offers_both_demo_apps_and_explains_language_detection(tmp_path: Path) -> None:
    html = _client(tmp_path).get("/guide").text
    assert "vulnerable-express" in html
    assert "vulnerable-flask" in html
    assert "Flask demo (Python)" in html
    assert "Languages are detected automatically" in html
    assert "pip install -r requirements.txt" in html
    assert "NestJS, Next.js, Flask, FastAPI, Django, aiohttp and Tornado routes" in html


def test_guide_falls_back_to_demo_names_when_no_demo_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import flawx.dashboard.app as app_mod

    monkeypatch.setattr(app_mod, "_find_demo_apps", list)
    html = _client(tmp_path).get("/guide").text
    assert "<code>demo/vulnerable-express</code>" in html
    assert "<code>demo/vulnerable-flask</code>" in html
