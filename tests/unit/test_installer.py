"""One-click tool installer, SHA-256 verification, archive safety and busy locks (FX-088)."""

from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
import threading
import time
import zipfile
from pathlib import Path

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from flawx.core.installer import InstallError, install_tool
from flawx.core.orchestrator import TargetKind, Unit, UnitContext
from flawx.core.tools_status import check_tools_status
from flawx.dashboard.app import create_app
from flawx.dashboard.jobs import JobState, ScanManager
from flawx.runners.base import ProcessResult, ToolMode, ToolResolver, UnitResult
from flawx.tools_manifest import MANIFEST, ZAP_IMAGE_REF, PlatformArtifact, ToolManifest

HOST = "127.0.0.1:7878"
TOKEN = "fx088-tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}


def _make_zip_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data, ext_attr in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr = ext_attr
            zf.writestr(info, data)
    return buf.getvalue()


def _make_tar_gz_bytes(builder: object) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        builder(tf)  # type: ignore[operator]
    return buf.getvalue()


def _wait_job(manager: ScanManager, job_id: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = manager.get(job_id)
        if job is not None and job.state is not JobState.RUNNING:
            return
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def test_manifest_has_sha256_for_all_five_tools() -> None:
    assert set(MANIFEST) == {"opengrep", "gitleaks", "trivy", "nuclei", "osv"}
    for tool in MANIFEST.values():
        assert len(tool.artifacts) == 5
        for art in tool.artifacts.values():
            assert len(art.sha256) == 64
            assert art.url.startswith("https://github.com/")


def test_installer_zip_install_and_doctor_discovers_managed_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))
    bin_dir = tmp_path / "empty_bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))

    bin_name = "gitleaks.exe" if os.name == "nt" else "gitleaks"
    plat = ("windows", "amd64") if os.name == "nt" else ("linux", "amd64")
    payload = _make_zip_bytes([(bin_name, b"fake-gitleaks-binary", 0o100755 << 16)])
    digest = hashlib.sha256(payload).hexdigest()

    monkeypatch.setitem(
        MANIFEST,
        "gitleaks",
        ToolManifest(
            name="gitleaks",
            version="8.30.1",
            artifacts={
                plat: PlatformArtifact(
                    url="https://downloads.example.test/gitleaks.zip",
                    sha256=digest,
                    archive_type="zip",
                    binary_path=bin_name,
                )
            },
        ),
    )

    with respx.mock(assert_all_mocked=True, assert_all_called=True) as mock:
        mock.get("https://downloads.example.test/gitleaks.zip").mock(
            return_value=httpx.Response(200, content=payload)
        )
        installed = install_tool("gitleaks", plat=plat)

    assert installed.is_file()
    assert installed.parent == (tmp_path / "flawx_home" / "tools" / "gitleaks-8.30.1").resolve()

    # ToolResolver / doctor detects the installed managed tool
    resolver = ToolResolver(
        use_docker=False,
        version_probe=lambda _exe, _args: "8.30.1",
    )
    status = check_tools_status(resolver, check_daemon=False)
    row = next(r for r in status.tools if r.name == "gitleaks")
    assert row.mode is ToolMode.BINARY
    assert row.resolved.executable == str(installed)
    assert row.version == "8.30.1"


def test_installer_rejects_bad_sha256_and_leaves_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))
    payload = _make_zip_bytes([("gitleaks.exe", b"tampered", 0o100755 << 16)])
    with respx.mock(assert_all_mocked=True) as mock:
        mock.get(MANIFEST["gitleaks"].artifacts[("windows", "amd64")].url).mock(
            return_value=httpx.Response(200, content=payload)
        )
        with pytest.raises(InstallError, match="SHA-256 mismatch"):
            install_tool("gitleaks", plat=("windows", "amd64"))

    tools_dir = tmp_path / "flawx_home" / "tools"
    assert not tools_dir.exists() or list(tools_dir.iterdir()) == []


@pytest.mark.parametrize(
    ("bad_name", "ext_attr"),
    [
        ("../escape.txt", 0o100644 << 16),
        ("/etc/passwd", 0o100644 << 16),
        ("C:\\evil.exe", 0o100755 << 16),
        ("link", stat.S_IFLNK << 16),
    ],
)
def test_installer_rejects_unsafe_zip_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_name: str, ext_attr: int
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))
    payload = _make_zip_bytes([(bad_name, b"evil", ext_attr)])
    digest = hashlib.sha256(payload).hexdigest()
    monkeypatch.setitem(
        MANIFEST,
        "nuclei",
        ToolManifest(
            name="nuclei",
            version="3.11.1",
            artifacts={
                ("linux", "amd64"): PlatformArtifact(
                    url="https://downloads.example.test/nuclei.zip",
                    sha256=digest,
                    archive_type="zip",
                    binary_path="nuclei",
                )
            },
        ),
    )
    with respx.mock(assert_all_mocked=True) as mock:
        mock.get("https://downloads.example.test/nuclei.zip").mock(
            return_value=httpx.Response(200, content=payload)
        )
        with pytest.raises(InstallError):
            install_tool("nuclei", plat=("linux", "amd64"))
    assert list((tmp_path / "flawx_home" / "tools").iterdir()) == []


def test_installer_rejects_unsafe_tar_links_and_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))

    def add_symlink(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("evil-link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)

    def add_hardlink(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("evil-hard")
        info.type = tarfile.LNKTYPE
        info.linkname = "other"
        tf.addfile(info)

    def add_traversal(tf: tarfile.TarFile) -> None:
        info = tarfile.TarInfo("../outside")
        data = b"x"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

    for builder in (add_symlink, add_hardlink, add_traversal):
        payload = _make_tar_gz_bytes(builder)
        digest = hashlib.sha256(payload).hexdigest()
        monkeypatch.setitem(
            MANIFEST,
            "trivy",
            ToolManifest(
                name="trivy",
                version="0.77.0",
                artifacts={
                    ("linux", "amd64"): PlatformArtifact(
                        url="https://downloads.example.test/trivy.tar.gz",
                        sha256=digest,
                        archive_type="tar.gz",
                        binary_path="trivy",
                    )
                },
            ),
        )
        with respx.mock(assert_all_mocked=True) as mock:
            mock.get("https://downloads.example.test/trivy.tar.gz").mock(
                return_value=httpx.Response(200, content=payload)
            )
            with pytest.raises(InstallError):
                install_tool("trivy", plat=("linux", "amd64"))


def test_tools_page_no_network_until_post_and_busy_while_scanning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))
    project = tmp_path / "app"
    project.mkdir()
    started = threading.Event()
    release = threading.Event()

    def slow(ctx: UnitContext) -> UnitResult:
        started.set()
        release.wait(10)
        return UnitResult()

    resolver = ToolResolver(which=lambda name: "/usr/bin/docker" if name == "docker" else None)
    monkeypatch.setattr(
        "flawx.core.tools_status.run_command",
        lambda argv, **_kw: ProcessResult(
            argv=list(argv),
            returncode=0 if list(argv)[:2] == ["/usr/bin/docker", "info"] else 1,
            stdout="",
            stderr="",
            duration_s=0.01,
        ),
    )

    app = create_app(
        db_path=tmp_path / "flawx.db",
        token=TOKEN,
        units=lambda: [Unit(id="slow", run=slow, target_kind=TargetKind.PATH)],
        tools_resolver=lambda: resolver,
    )
    c = TestClient(app, base_url=f"http://{HOST}")

    # Zero network requests on GET / and GET /tools
    with respx.mock(assert_all_mocked=True):
        assert c.get("/").status_code == 200
        tools_html = c.get("/tools").text
        assert "Install 2.1.0" in tools_html
        assert "Pull ZAP image" in tools_html
        assert "Update Nuclei templates" in tools_html
        assert "Update Trivy DB" in tools_html

    # Install while scan runs -> Busy (400), plus CSRF/unknown checks
    assert c.post("/tools/gitleaks/install").status_code == 403
    assert (
        c.post(
            "/tools/gitleaks/install",
            content=f"csrf_token={TOKEN}",
            headers={**FORM, "origin": "https://evil.example"},
        ).status_code
        == 403
    )
    assert (
        c.post("/tools/nope/install", content=f"csrf_token={TOKEN}", headers=FORM).status_code
        == 404
    )
    assert (
        c.post("/tools/nope/update", content=f"csrf_token={TOKEN}", headers=FORM).status_code == 404
    )

    scan_resp = c.post(
        "/scans/new",
        content=f"csrf_token={TOKEN}&path={project}",
        headers=FORM,
        follow_redirects=False,
    )
    assert scan_resp.status_code == 303
    assert started.wait(5)
    try:
        busy = c.post(
            "/tools/gitleaks/install",
            content=f"csrf_token={TOKEN}",
            headers=FORM,
        )
        assert busy.status_code == 400
        assert "Busy" in busy.text or "already running" in busy.text
    finally:
        release.set()
    _wait_job(app.state.scans, scan_resp.headers["location"].rsplit("/", 1)[1])


def test_tools_install_zap_and_updates_run_expected_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))
    commands: list[list[str]] = []

    def fake_run(argv: list[str], **_kw: object) -> ProcessResult:
        commands.append(list(argv))
        return ProcessResult(argv=list(argv), returncode=0, stdout="", stderr="", duration_s=0.01)

    monkeypatch.setattr("flawx.core.tools_status.run_command", fake_run)
    monkeypatch.setattr("flawx.core.installer.run_command", fake_run)

    resolver = ToolResolver(
        which=lambda name: f"/bin/{name}" if name in {"docker", "nuclei", "trivy"} else None,
        version_probe=lambda exe, _args: "3.11.1" if "nuclei" in exe else "0.77.0",
    )
    app = create_app(
        db_path=tmp_path / "flawx.db",
        token=TOKEN,
        tools_resolver=lambda: resolver,
    )
    c = TestClient(app, base_url=f"http://{HOST}")

    for endpoint in (
        "/tools/zap/install",
        "/tools/nuclei-templates/update",
        "/tools/trivy-db/update",
    ):
        resp = c.post(endpoint, content=f"csrf_token={TOKEN}", headers=FORM, follow_redirects=False)
        assert resp.status_code == 303
        job_id = resp.headers["location"].rsplit("/", 1)[1]
        _wait_job(app.state.scans, job_id)
        job_html = c.get(f"/jobs/{job_id}").text
        assert "Running" in job_html
        assert ">tools<" in job_html
        assert "Scanning" not in job_html
        assert "Cancel scan" not in job_html
        status = c.get(f"/jobs/{job_id}/status")
        assert status.headers["hx-redirect"] == "/tools"

    assert ["/bin/docker", "pull", ZAP_IMAGE_REF] in commands
    assert ["/bin/nuclei", "-update-templates"] in commands
    assert any(cmd[:3] == ["/bin/trivy", "image", "--download-db-only"] for cmd in commands)


def test_tool_install_job_page_while_running_shows_task_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started = threading.Event()
    release = threading.Event()

    def slow_pull(_resolver: ToolResolver) -> str:
        started.set()
        assert release.wait(5)
        return ZAP_IMAGE_REF

    monkeypatch.setattr("flawx.core.installer.pull_zap_image", slow_pull)
    app = create_app(db_path=tmp_path / "flawx.db", token=TOKEN)
    c = TestClient(app, base_url=f"http://{HOST}")
    resp = c.post(
        "/tools/zap/install", content=f"csrf_token={TOKEN}", headers=FORM, follow_redirects=False
    )
    assert resp.status_code == 303
    job_id = resp.headers["location"].rsplit("/", 1)[1]
    assert started.wait(5)
    try:
        html = c.get(f"/jobs/{job_id}").text
        assert "Running tool task:" in html
        assert "0 of 1 tasks finished" in html
        assert "<th>Task</th>" in html
        assert "Scanning" not in html
        assert "A scan is running" not in html
        assert "Cancel scan" not in html
    finally:
        release.set()
    _wait_job(app.state.scans, job_id)
