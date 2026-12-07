"""Server-side "Browse…" folder picker (FX-095). Uses tmp_path folders only."""

from __future__ import annotations

import re
from html import unescape
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from flawx.dashboard.app import create_app
from flawx.dashboard.fsbrowse import is_folder, list_folders

HOST = "127.0.0.1:7878"


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "work"
    for name in ("beta", "Alpha", ".git", "gamma"):
        (root / name).mkdir(parents=True)
    (root / "secret.txt").write_text("not listed", encoding="utf-8")
    return root


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    app = create_app(db_path=tmp_path / "flawx.db", token="fx095-tok")
    return TestClient(app, base_url=f"http://{HOST}")


def _browse(client: TestClient, **params: str) -> str:
    query = urlencode({"field": "scan-path", "name": "path", **params})
    resp = client.get(f"/fs/browse?{query}")
    assert resp.status_code == 200
    return unescape(resp.text)


def test_list_folders_sorted_dirs_only_hidden_skipped(tree: Path) -> None:
    listing = list_folders(str(tree))
    assert [p.name for p in listing.dirs] == ["Alpha", "beta", "gamma"]
    assert listing.parent == tree.parent
    assert listing.error is None


def test_list_folders_missing_path_falls_back_to_nearest_parent(tree: Path) -> None:
    listing = list_folders(str(tree / "nope" / "deeper"))
    assert listing.path == tree
    assert listing.error and "nearest parent" in listing.error


def test_list_folders_relative_path_uses_home() -> None:
    listing = list_folders("relative/dir")
    assert listing.path == Path.home()
    assert listing.error and "absolute" in listing.error


def test_list_folders_truncates(tree: Path) -> None:
    listing = list_folders(str(tree), limit=2)
    assert len(listing.dirs) == 2 and listing.truncated


def test_is_folder(tree: Path) -> None:
    assert is_folder(str(tree)) == tree
    assert is_folder(str(tree / "secret.txt")) is None
    assert is_folder("relative") is None
    assert is_folder("") is None


def test_browse_fragment_lists_folder_names_only(client: TestClient, tree: Path) -> None:
    html = _browse(client, path=str(tree))
    assert str(tree) in html
    for name in ("Alpha", "beta", "gamma"):
        assert f">{name}</button>" in html
    assert "secret.txt" not in html and ".git" not in html
    assert "Use this folder" in html
    assert 'hx-target="#scan-path-browser"' in html


def test_pick_returns_oob_input_with_chosen_path(client: TestClient, tree: Path) -> None:
    query = urlencode(
        {"field": "scan-path", "name": "path", "req": "1", "ph": "C:\\x", "path": str(tree)}
    )
    html = unescape(client.get(f"/fs/pick?{query}").text)
    assert 'id="scan-path"' in html and 'name="path"' in html
    assert f'value="{tree}"' in html
    assert 'hx-swap-oob="true"' in html and " required" in html


def test_pick_without_folder_just_closes(client: TestClient, tree: Path) -> None:
    query = urlencode({"field": "scan-path", "name": "path", "path": str(tree / "secret.txt")})
    assert client.get(f"/fs/pick?{query}").text.strip() == ""


@pytest.mark.parametrize("field", ['x" onmouseover="1', "Scan", "../a", ""])
def test_picker_rejects_bad_field_ids(client: TestClient, field: str) -> None:
    resp = client.get("/fs/browse?" + urlencode({"field": field, "name": "path"}))
    assert resp.status_code in (400, 422)


def test_picker_refuses_foreign_host(tmp_path: Path, tree: Path) -> None:
    app = create_app(db_path=tmp_path / "flawx.db", token="fx095-tok")
    evil = TestClient(app, base_url="http://evil.example:7878")
    assert evil.get("/fs/browse?field=scan-path&path=" + str(tree)).status_code in (400, 403)


@pytest.mark.parametrize("page", ["/", "/scan", "/settings"])
def test_folder_fields_have_browse_button(client: TestClient, page: str) -> None:
    html = client.get(page).text
    assert "Browse…" in html
    assert re.search(r'hx-get="/fs/browse\?field=[a-z-]+&amp;name=path', html)
