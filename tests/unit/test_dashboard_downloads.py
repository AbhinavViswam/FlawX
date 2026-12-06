"""Report downloads from the scan page (FX-086): HTML, JSON, SARIF, Markdown, badge."""

from __future__ import annotations

import json
import tempfile
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

import jsonschema
import pytest
from fastapi.testclient import TestClient

from flawx.dashboard.app import SECURITY_HEADERS, create_app
from flawx.models import Grade, Profile, Scan, Severity
from flawx.report.html import CSP as REPORT_CSP
from flawx.storage.db import Store

from .scan_fakes import make_finding

HOST = "127.0.0.1:7878"
TOKEN = "fx086-tok"
SARIF_SCHEMA = Path(__file__).resolve().parents[1] / "fixtures" / "sarif" / "sarif-2.1.0.json"


def _saved_scan(tmp_path: Path) -> tuple[TestClient, Scan]:
    project = tmp_path / "app"
    project.mkdir()
    finding = make_finding("FX-JS-001", Severity.HIGH, path="src/db.js")
    scan = Scan(
        started_at=datetime(2026, 12, 6, 10, 0, tzinfo=UTC),
        finished_at=datetime(2026, 12, 6, 10, 1, tzinfo=UTC),
        profile=Profile.STANDARD,
        targets=[str(project)],
        findings=[finding],
        coverage=[],
        grade=Grade.C,
        summary={Severity.HIGH: 1},
    )
    db = tmp_path / "flawx.db"
    with Store(db) as store:
        store.save_scan(scan)
    return TestClient(create_app(db_path=db, token=TOKEN), base_url=f"http://{HOST}"), scan


def test_scan_page_shows_download_menu_and_copy_badge(tmp_path: Path) -> None:
    c, scan = _saved_scan(tmp_path)
    html = c.get(f"/scans/{scan.id}").text
    assert "Download" in html
    for fmt in ("html", "json", "sarif", "markdown", "badge"):
        assert f"/scans/{scan.id}/download/{fmt}" in html
    assert "Copy badge Markdown" in html
    assert "![FlawX: grade C · 1 high+](flawx-badge.svg)" in html


def test_download_all_formats_parse_and_clean_tempdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scratch = tmp_path / "dl-tmp"
    scratch.mkdir()
    monkeypatch.setenv("TMP", str(scratch))
    monkeypatch.setenv("TEMP", str(scratch))
    monkeypatch.setenv("TMPDIR", str(scratch))
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))

    c, scan = _saved_scan(tmp_path)

    for fmt, expected_file in (
        ("html", "flawx-report.html"),
        ("json", "flawx-results.json"),
        ("sarif", "flawx-results.sarif"),
        ("markdown", "flawx-summary.md"),
        ("badge", "flawx-badge.svg"),
    ):
        resp = c.get(f"/scans/{scan.id}/download/{fmt}")
        assert resp.status_code == 200, fmt
        assert resp.headers["content-disposition"] == f'attachment; filename="{expected_file}"'
        for header, value in SECURITY_HEADERS.items():
            assert resp.headers[header.lower()] == value

        if fmt == "html":
            assert resp.text.startswith("<!DOCTYPE html>")
            assert "FlawX security report" in resp.text
            assert resp.headers["content-security-policy"] == REPORT_CSP
        elif fmt == "json":
            data = json.loads(resp.text)
            assert data["schema_version"] == "1"
            assert len(data["findings"]) == 1
        elif fmt == "sarif":
            sarif = json.loads(resp.text)
            schema = json.loads(SARIF_SCHEMA.read_text(encoding="utf-8"))
            jsonschema.validate(instance=sarif, schema=schema)
        elif fmt == "markdown":
            assert "FlawX" in resp.text and "FX-JS-001" in resp.text
        elif fmt == "badge":
            root = ET.fromstring(resp.text)  # noqa: S314 - our own SVG
            assert root.tag == "{http://www.w3.org/2000/svg}svg"
            assert "grade C · 1 high+" in resp.text

    assert list(scratch.iterdir()) == []


def test_download_unknown_format_or_scan_returns_404(tmp_path: Path) -> None:
    c, scan = _saved_scan(tmp_path)
    assert c.get(f"/scans/{scan.id}/download/xml").status_code == 404
    assert c.get("/scans/nope/download/json").status_code == 404
