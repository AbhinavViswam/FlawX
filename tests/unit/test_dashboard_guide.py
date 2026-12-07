"""In-app "How to use" guide page (FX-094)."""

from __future__ import annotations

import re
from pathlib import Path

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
