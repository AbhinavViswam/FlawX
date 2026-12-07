"""Tools status page (/tools) shared with `flawx doctor` (FX-087). No real subprocesses."""

from __future__ import annotations

import html
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from flawx.cli import app as cli_app
from flawx.core.tools_status import DOCKER_DESKTOP_URL, check_tools_status
from flawx.dashboard.app import create_app
from flawx.runners.base import TOOLS, ProcessResult, ToolMode, ToolResolver

HOST = "127.0.0.1:7878"
TOKEN = "fx087-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _fake_resolver(
    *, bins: dict[str, tuple[str, str]] | None = None, docker: str | None = None
) -> ToolResolver:
    bin_map = bins or {}

    def which(name: str) -> str | None:
        if name == "docker":
            return docker
        if name in bin_map:
            return bin_map[name][0]
        return None

    def probe(exe: str, _args: tuple[str, ...]) -> str | None:
        for path, version in bin_map.values():
            if path == exe:
                return version
        return None

    return ToolResolver(which=which, version_probe=probe)


def test_doctor_and_tools_page_share_same_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "userhome"))
    (tmp_path / "home" / "cache" / "nuclei-templates").mkdir(parents=True)
    (tmp_path / "home" / "cache" / "nuclei-templates" / "exposed.yaml").write_text(
        "id: test\n", encoding="utf-8"
    )
    (tmp_path / "home" / "cache" / "trivy" / "db").mkdir(parents=True)
    (tmp_path / "home" / "cache" / "trivy" / "db" / "trivy.db").write_bytes(b"db")

    resolver = _fake_resolver(
        bins={"gitleaks": ("/bin/gitleaks", "8.30.1"), "opengrep": ("/bin/opengrep", "2.1.0")}
    )
    status = check_tools_status(resolver, check_daemon=False)
    assert status.docker.installed is False
    assert status.nuclei_templates_present is True
    assert status.trivy_db_present is True
    by_name = {row.name: row for row in status.tools}
    assert by_name["gitleaks"].mode is ToolMode.BINARY and by_name["gitleaks"].version == "8.30.1"
    assert by_name["trivy"].mode is ToolMode.MISSING

    # `flawx doctor` delegates to check_tools_status
    called: list[bool] = []
    monkeypatch.setattr(
        "flawx.cli.check_tools_status",
        lambda check_daemon=False: (called.append(check_daemon), status)[1],
    )
    cli_res = CliRunner().invoke(cli_app, ["doctor"])
    assert cli_res.exit_code == 0
    assert called == [False]
    assert "8.30.1" in cli_res.stdout and "2.1.0" in cli_res.stdout

    client = TestClient(
        create_app(db_path=tmp_path / "flawx.db", token=TOKEN, tools_resolver=lambda: resolver),
        base_url=f"http://{HOST}",
    )
    page = client.get("/tools").text
    plain_page = html.unescape(page)
    for marker in (
        "Needs running app?",
        "How it runs",
        "Local executable (.exe / CLI)",
        "(app must run)",
        "Not installed",
    ):
        assert marker in plain_page
    for spec in TOOLS.values():
        assert spec.name in page
        assert spec.purpose and spec.purpose in plain_page
    assert "8.30.1" in page and "2.1.0" in page
    assert "Get Docker Desktop" in page and DOCKER_DESKTOP_URL in page
    assert "present" in page


def test_index_never_runs_tool_detection_and_tools_caches_until_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    calls = 0

    def counting_resolver() -> ToolResolver:
        nonlocal calls
        calls += 1
        return _fake_resolver()

    client = TestClient(
        create_app(db_path=tmp_path / "flawx.db", token=TOKEN, tools_resolver=counting_resolver),
        base_url=f"http://{HOST}",
    )
    assert client.get("/").status_code == 200
    assert calls == 0  # plain GET / never spawns tool detection

    assert client.get("/tools").status_code == 200
    assert calls == 1
    assert client.get("/tools").status_code == 200
    assert calls == 1  # cached on subsequent GET /tools

    # Recheck requires CSRF + local origin, and refreshes cache on valid POST
    assert client.post("/tools/recheck").status_code == 403
    assert (
        client.post(
            "/tools/recheck",
            content=f"csrf_token={TOKEN}",
            headers={**FORM, "origin": "https://evil.example"},
        ).status_code
        == 403
    )
    resp = client.post(
        "/tools/recheck", content=f"csrf_token={TOKEN}", headers=FORM, follow_redirects=False
    )
    assert resp.status_code == 303 and resp.headers["location"] == "/tools"
    assert calls == 2


def test_tools_page_shows_docker_daemon_down_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(
        "flawx.core.tools_status.run_command",
        lambda *_a, **_kw: ProcessResult(
            argv=["docker", "info"],
            returncode=1,
            stdout="",
            stderr="error during connect: cannot connect to the docker daemon",
            duration_s=0.1,
        ),
    )
    resolver = _fake_resolver(docker="/usr/bin/docker")
    client = TestClient(
        create_app(db_path=tmp_path / "flawx.db", token=TOKEN, tools_resolver=lambda: resolver),
        base_url=f"http://{HOST}",
    )
    page = client.get("/tools").text
    assert "daemon down" in page
    assert "Docker isn&#39;t running" in page or "Docker isn't running" in page
    assert "docker" in page


def test_tools_page_shows_repull_when_zap_image_is_pulled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(
        "flawx.core.tools_status.run_command",
        lambda argv, **_kw: ProcessResult(
            argv=list(argv), returncode=0, stdout="", stderr="", duration_s=0.01
        ),
    )
    resolver = _fake_resolver(docker="/usr/bin/docker")
    client = TestClient(
        create_app(db_path=tmp_path / "flawx.db", token=TOKEN, tools_resolver=lambda: resolver),
        base_url=f"http://{HOST}",
    )
    page = client.get("/tools").text
    assert "pulled locally" in page
    assert "Re-pull ZAP image" in page
