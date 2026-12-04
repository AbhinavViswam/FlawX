"""Runner base tests (FX-004). No Docker and no network: Docker is only checked as an argv."""

from __future__ import annotations

import os
import sys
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
