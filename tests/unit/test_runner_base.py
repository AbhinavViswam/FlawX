"""Runner base tests (FX-004). No Docker and no network: Docker is only checked as an argv."""

from __future__ import annotations

import os
import shutil
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from flawx.cli import app
from flawx.runners.base import (
    TOOLS,
    Mount,
    ToolMode,
    ToolResolver,
    ToolSpec,
    docker_argv,
    rewrite_localhost_for_docker,
    run_command,
)

FAKE_DOCKER = "/usr/bin/docker"


def make_fake_tool(directory: Path, name: str, output: str = "fake 1.0.0") -> Path:
    """Create an executable that prints `output`: a .bat on Windows, a shell script elsewhere."""
    if os.name == "nt":
        path = directory / f"{name}.bat"
        path.write_text(f"@echo off\r\necho {output}\r\n", encoding="utf-8")
    else:
        path = directory / name
        path.write_text(f"#!/bin/sh\necho '{output}'\n", encoding="utf-8")
        path.chmod(0o755)
    return path


@pytest.fixture
def fake_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """PATH contains only an empty temp dir (plus whatever a test adds to it)."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "flawx_home"))
    return bin_dir


def test_resolver_finds_fake_tool_on_path(fake_path: Path) -> None:
    tool = make_fake_tool(fake_path, "gitleaks", "gitleaks 8.99.0")
    resolved = ToolResolver().resolve(TOOLS["gitleaks"])
    assert resolved.mode is ToolMode.BINARY
    assert resolved.executable is not None
    assert Path(resolved.executable).resolve() == tool.resolve()

    result = run_command([resolved.executable, "version"], timeout=30)
    assert result.ok
    assert "gitleaks 8.99.0" in result.stdout


def test_resolver_falls_back_to_docker_image() -> None:
    spec = ToolSpec("trivy", ("trivy",), "aquasec/trivy", "hint", image_tag="0.0.0")
    which = {"docker": FAKE_DOCKER}.get
    resolved = ToolResolver(which=which).resolve(spec)
    assert resolved.mode is ToolMode.DOCKER
    assert resolved.executable == FAKE_DOCKER
    assert resolved.image == "aquasec/trivy:0.0.0"
    assert resolved.note == ""


def test_resolver_notes_unpinned_image() -> None:
    spec = ToolSpec("trivy", ("trivy",), "aquasec/trivy", "hint")
    resolved = ToolResolver(which={"docker": FAKE_DOCKER}.get).resolve(spec)
    assert resolved.mode is ToolMode.DOCKER
    assert "not pinned" in resolved.note


@pytest.mark.parametrize(
    ("image", "has_docker", "expected"),
    [
        ("aquasec/trivy", False, "Docker is not available"),
        (None, True, "no official Docker image"),
    ],
)
def test_resolver_missing_tool_explains_why(
    image: str | None, has_docker: bool, expected: str
) -> None:
    spec = ToolSpec("x", ("x",), image, "pip install x")
    which = {"docker": FAKE_DOCKER}.get if has_docker else (lambda _name: None)
    resolved = ToolResolver(which=which).resolve(spec)
    assert resolved.mode is ToolMode.MISSING
    assert expected in resolved.note
    assert "pip install x" in resolved.note


def test_resolver_use_docker_false_never_uses_docker() -> None:
    resolved = ToolResolver(which={"docker": FAKE_DOCKER}.get, use_docker=False).resolve(
        TOOLS["trivy"]
    )
    assert resolved.mode is ToolMode.MISSING


def test_docker_argv_mounts_read_only_and_names_container(tmp_path: Path) -> None:
    argv = docker_argv(
        FAKE_DOCKER,
        "zricethezav/gitleaks:v0",
        ["detect", "--source", "/src"],
        mounts=[Mount(tmp_path, "/src")],
        workdir="/src",
        name="flawx-test",
        env={"A": "1"},
    )
    assert argv[:3] == [FAKE_DOCKER, "run", "--rm"]
    assert argv[argv.index("--name") + 1] == "flawx-test"
    assert argv[argv.index("-v") + 1] == f"{tmp_path}:/src:ro"
    assert argv[argv.index("-w") + 1] == "/src"
    assert argv[argv.index("-e") + 1] == "A=1"
    image_at = argv.index("zricethezav/gitleaks:v0")
    assert argv[image_at + 1 :] == ["detect", "--source", "/src"]
    assert "--network" not in argv


def test_docker_argv_writable_mount_and_linux_host_network(tmp_path: Path) -> None:
    argv = docker_argv(
        FAKE_DOCKER, "img", [], mounts=[Mount(tmp_path, "/out", read_only=False)],
        network=True, platform="linux",
    )  # fmt: skip
    assert f"{tmp_path}:/out" in argv
    assert argv[argv.index("--network") + 1] == "host"


@pytest.mark.parametrize(
    ("url", "platform", "expected"),
    [
        ("http://localhost:3000/a?b=1", "win32", "http://host.docker.internal:3000/a?b=1"),
        ("http://127.0.0.1/", "darwin", "http://host.docker.internal/"),
        ("http://[::1]:8080", "win32", "http://host.docker.internal:8080"),
        ("http://localhost:3000", "linux", "http://localhost:3000"),
        ("https://example.com", "win32", "https://example.com"),
    ],
)
def test_rewrite_localhost_for_docker(url: str, platform: str, expected: str) -> None:
    assert rewrite_localhost_for_docker(url, platform=platform) == expected


def test_run_command_timeout_kills_process() -> None:
    result = run_command([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)
    assert result.timed_out
    assert not result.ok
    assert result.duration_s < 10


def test_run_command_timeout_runs_cleanup() -> None:
    calls: list[str] = []
    run_command(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        timeout=0.5,
        on_timeout=lambda: calls.append("cleaned"),
    )
    assert calls == ["cleaned"]


def test_run_command_captures_stdout_stderr_and_exit_code() -> None:
    code = "import sys; print('out é'); print('err', file=sys.stderr); sys.exit(3)"
    result = run_command([sys.executable, "-c", code], timeout=30, env={"PYTHONUTF8": "1"})
    assert result.returncode == 3
    assert "out é" in result.stdout
    assert "err" in result.stderr
    assert not result.ok


def test_run_command_missing_binary_returns_error(tmp_path: Path) -> None:
    result = run_command([str(tmp_path / "does-not-exist")], timeout=5)
    assert result.error is not None
    assert result.returncode is None
    assert not result.ok


def test_doctor_lists_every_tool_as_missing_on_empty_path(fake_path: Path) -> None:
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 0
    for name in TOOLS:
        assert name in result.stdout
    assert "Docker: not found" in result.stdout
    assert f"{len(TOOLS)} tool(s) missing" in result.stdout


def test_doctor_shows_fake_binary(fake_path: Path) -> None:
    make_fake_tool(fake_path, "gitleaks")
    result = CliRunner().invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "binary" in result.stdout
    assert f"{len(TOOLS) - 1} tool(s) missing" in result.stdout


# ---------------------------------------------------------------- versions (FX-006)

from flawx.runners import base as base_module  # noqa: E402
from flawx.runners.base import parse_version, version_in_range  # noqa: E402


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("2.1.0", "2.1.0"),
        ("8.30.1\n", "8.30.1"),
        ("Version: 0.77.0\nVulnerability DB:", "0.77.0"),
        ("v3.4.10", "3.4.10"),
        ("\n\n1.2", "1.2"),
        ('{"version": "1.0"}', None),
        ("opengrep 2.1.0", None),
        ("osv-scanner version: 2.7.1\nosv-scalibr version: 0.5.3\ncommit: 02f96a4", "2.7.1"),
        ("osv-scanner version 2.0.2", "2.0.2"),
        ("osv-scanner unknown", None),
        ("", None),
    ],
)
def test_runner_base_parse_version(output: str, expected: str | None) -> None:
    assert parse_version(output) == expected


@pytest.mark.parametrize(
    ("version", "ok"),
    [("8.19", True), ("8.19.0", True), ("8.30.1", True), ("8.18.4", False), ("9.0.0", False)],
)
def test_runner_base_version_in_range(version: str, ok: bool) -> None:
    assert version_in_range(version, TOOLS["gitleaks"]) is ok


def resolver_with(version: str | None, docker: bool) -> ToolResolver:
    def which(name: str) -> str | None:
        if name == "docker":
            return "/usr/bin/docker" if docker else None
        return f"/bin/{name}"

    return ToolResolver(which=which, version_probe=lambda path, args: version)


def test_runner_base_supported_version_uses_binary() -> None:
    resolved = resolver_with("8.30.1", docker=True).resolve(TOOLS["gitleaks"])
    assert resolved.mode is ToolMode.BINARY
    assert resolved.version == "8.30.1" and resolved.note == ""


def test_runner_base_unsupported_version_falls_back_to_docker() -> None:
    resolved = resolver_with("7.6.0", docker=True).resolve(TOOLS["gitleaks"])
    assert resolved.mode is ToolMode.DOCKER
    assert "found gitleaks 7.6.0 at /bin/gitleaks, but FlawX supports >=8.19, <9" in resolved.note


def test_runner_base_unsupported_version_without_docker_is_missing() -> None:
    resolved = resolver_with("3.0.0", docker=False).resolve(TOOLS["opengrep"])
    assert resolved.mode is ToolMode.MISSING
    assert "opengrep 3.0.0" in resolved.note and ">=2.0, <3" in resolved.note
    assert "install:" in resolved.note


def test_runner_base_unknown_version_still_used() -> None:
    resolved = resolver_with(None, docker=False).resolve(TOOLS["trivy"])
    assert resolved.mode is ToolMode.BINARY
    assert resolved.version is None and resolved.note == "version unknown"


def test_runner_base_tools_without_version_check() -> None:
    resolved = resolver_with("0.0.1", docker=False).resolve(TOOLS["zap"])
    assert resolved.mode is ToolMode.BINARY and resolved.note == ""


def test_runner_base_probe_version_runs_binary_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if os.name == "nt":
        exe = tmp_path / "tool.bat"
        exe.write_text("@echo off\r\necho Version: 1.2.3\r\n", encoding="utf-8")
    else:
        exe = tmp_path / "tool"
        exe.write_text("#!/bin/sh\necho 'Version: 1.2.3'\n", encoding="utf-8")
        exe.chmod(0o755)
    calls: list[list[str]] = []
    real = base_module.run_command

    def counting(argv: list[str], **kw: object) -> object:
        calls.append(list(argv))
        return real(argv, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(base_module, "run_command", counting)
    monkeypatch.setattr(base_module, "_VERSION_CACHE", {})
    assert base_module.probe_version(str(exe), ("--version",)) == "1.2.3"
    assert base_module.probe_version(str(exe), ("--version",)) == "1.2.3"
    assert len(calls) == 1


# ---------------------------------------------------------------- FX-007


def _alive(pid: int) -> bool:
    if os.name == "nt":
        tasklist = shutil.which("tasklist")
        assert tasklist is not None
        out = base_module.run_command([tasklist, "/FI", f"PID eq {pid}", "/NH"], timeout=30)
        return str(pid) in out.stdout
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_runner_base_timeout_kills_process_tree(tmp_path: Path) -> None:
    pid_file = tmp_path / "grandchild.pid"
    parent = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
        "time.sleep(120)\n"
    )
    started = time.monotonic()
    result = base_module.run_command([sys.executable, "-c", parent], timeout=3)
    assert result.timed_out
    assert time.monotonic() - started < 20  # doesn't hang on the grandchild's open pipes
    grandchild = int(pid_file.read_text(encoding="utf-8"))
    deadline = time.monotonic() + 10
    while _alive(grandchild) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not _alive(grandchild)


def test_runner_base_docker_env_goes_through_env_file(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def capture(argv: list[str], **kw: object) -> base_module.ProcessResult:
        seen["argv"] = list(argv)
        env_file = Path(argv[argv.index("--env-file") + 1])
        seen["content"] = env_file.read_text(encoding="utf-8")
        return base_module.ProcessResult(argv, 0, "", "", 0.0)

    monkeypatch.setattr(base_module, "run_command", capture)
    base_module.run_docker("docker", "img:1", ["scan"], timeout=5, env={"TOKEN": "s3cr3t-value"})
    argv = seen["argv"]
    assert isinstance(argv, list)
    assert "-e" not in argv
    assert not any("s3cr3t-value" in a for a in argv)  # never on the command line
    assert seen["content"] == "TOKEN=s3cr3t-value\n"
    env_file = Path(argv[argv.index("--env-file") + 1])
    assert not env_file.exists()  # deleted after the run


def test_runner_base_docker_env_rejects_newlines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base_module, "run_command", lambda *a, **k: pytest.fail("must not run"))
    result = base_module.run_docker("docker", "img", [], timeout=5, env={"A": "x\nB=evil"})
    assert result.error is not None and "invalid env" in result.error


def test_runner_base_docker_without_env_has_no_env_file(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(
        base_module,
        "run_command",
        lambda argv, **kw: (
            seen.append(list(argv)) or base_module.ProcessResult(argv, 0, "", "", 0.0)
        ),
    )
    base_module.run_docker("docker", "img", ["x"], timeout=5)
    assert "--env-file" not in seen[0]


def test_runner_base_docker_daemon_down_detection() -> None:
    from flawx.runners.base import ProcessResult, docker_daemon_down

    def proc(code: int | None, err: str) -> ProcessResult:
        return ProcessResult(["docker"], code, "", err, 0.1)

    assert docker_daemon_down(proc(1, "failed to connect to the docker API at npipe:////./pipe/x"))
    assert docker_daemon_down(proc(125, "Cannot connect to the Docker daemon at unix:///var/run"))
    assert not docker_daemon_down(proc(1, "ZAP failed"))
    assert not docker_daemon_down(proc(0, "Cannot connect to the Docker daemon"))
