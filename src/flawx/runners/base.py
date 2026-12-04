"""Runner base: tool registry, ToolResolver (PATH -> Docker image -> skip), safe subprocess. FX-004.

Every subprocess FlawX starts goes through :func:`run_command` (AGENTS.md 3.5): argument lists
only, never ``shell=True``, always a timeout, stdout and stderr captured as UTF-8.

Tool resolution (ADR-002):
1. binary on PATH -> run it directly;
2. else Docker on PATH and the tool has an official image -> ``docker run`` that image;
3. else the unit is skipped with a coverage note (`flawx doctor` shows the install hint).

Each adapter task (FX-010, FX-011, ...) pins its image tag by setting ``image_tag`` in ``TOOLS``.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from flawx.models import CoverageStatus, Finding

logger = logging.getLogger(__name__)

WhichFn = Callable[[str], str | None]

DOCKER_HOST_ALIAS = "host.docker.internal"
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 - matching, not binding


@dataclass(frozen=True)
class ToolSpec:
    """Static description of one external tool."""

    name: str
    binaries: tuple[str, ...]
    docker_image: str | None
    install_hint: str
    image_tag: str | None = None  # pinned by the adapter task; None = not pinned yet

    @property
    def image_ref(self) -> str | None:
        if self.docker_image is None:
            return None
        return f"{self.docker_image}:{self.image_tag}" if self.image_tag else self.docker_image


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec(
            name="opengrep",
            binaries=("opengrep",),
            docker_image=None,  # no official image (checked in FX-012): binary only
            install_hint="https://github.com/opengrep/opengrep#installation",
        ),
        ToolSpec(
            name="trivy",
            binaries=("trivy",),
            docker_image="aquasec/trivy",
            install_hint="https://github.com/aquasecurity/trivy#get-trivy",
        ),
        ToolSpec(
            name="gitleaks",
            binaries=("gitleaks",),
            docker_image="zricethezav/gitleaks",
            install_hint="https://github.com/gitleaks/gitleaks#installing",
        ),
        ToolSpec(
            name="osv",
            binaries=("osv-scanner",),
            docker_image="ghcr.io/google/osv-scanner",
            install_hint="https://github.com/google/osv-scanner#installation",
        ),
        ToolSpec(
            name="nuclei",
            binaries=("nuclei",),
            docker_image="projectdiscovery/nuclei",
            install_hint="https://github.com/projectdiscovery/nuclei#install-nuclei",
        ),
        ToolSpec(
            name="zap",
            binaries=("zap.sh", "zap.bat", "zaproxy"),
            docker_image="zaproxy/zap-stable",
            install_hint="https://www.zaproxy.org/download/",
        ),
        ToolSpec(
            name="sqlmap",
            binaries=("sqlmap",),
            docker_image=None,  # no official image; binary or `pip install sqlmap` only
            install_hint="pip install sqlmap  (or https://github.com/sqlmapproject/sqlmap)",
        ),
    )
}


class ToolMode(StrEnum):
    BINARY = "binary"
    DOCKER = "docker"
    MISSING = "missing"


@dataclass(frozen=True)
class ResolvedTool:
    spec: ToolSpec
    mode: ToolMode
    executable: str | None = None  # tool binary (BINARY) or docker binary (DOCKER)
    image: str | None = None
    note: str = ""


class ToolResolver:
    """Decides how a tool will run. `which` is injectable so tests never depend on the host."""

    def __init__(self, which: WhichFn = shutil.which, use_docker: bool = True) -> None:
        self._which = which
        self._use_docker = use_docker

    def docker_path(self) -> str | None:
        return self._which("docker") if self._use_docker else None

    def resolve(self, spec: ToolSpec) -> ResolvedTool:
        for binary in spec.binaries:
            path = self._which(binary)
            if path:
                return ResolvedTool(spec, ToolMode.BINARY, executable=path)
        docker = self.docker_path()
        if spec.image_ref and docker:
            note = "" if spec.image_tag else "image tag not pinned yet"
            return ResolvedTool(
                spec, ToolMode.DOCKER, executable=docker, image=spec.image_ref, note=note
            )
        reason = "not on PATH"
        if spec.image_ref and not docker:
            reason += " and Docker is not available"
        elif not spec.image_ref:
            reason += " (no official Docker image)"
        return ResolvedTool(spec, ToolMode.MISSING, note=f"{reason}; install: {spec.install_hint}")


@dataclass(frozen=True)
class Mount:
    host: Path
    container: str
    read_only: bool = True


def docker_network_args(platform: str = sys.platform) -> list[str]:
    """Linux: share the host network so localhost targets work. Elsewhere: Docker Desktop alias."""
    return ["--network", "host"] if platform.startswith("linux") else []


def rewrite_localhost_for_docker(url: str, platform: str = sys.platform) -> str:
    """On Windows/macOS a container reaches the host via `host.docker.internal` (ADR-002)."""
    if platform.startswith("linux"):
        return url
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host not in _LOCAL_HOSTS:
        return url
    netloc = DOCKER_HOST_ALIAS
    if parts.port is not None:
        netloc = f"{netloc}:{parts.port}"
    if parts.username:
        auth = parts.username + (f":{parts.password}" if parts.password else "")
        netloc = f"{auth}@{netloc}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def new_container_name() -> str:
    return f"flawx-{uuid.uuid4().hex[:12]}"


def docker_argv(
    docker: str,
    image: str,
    args: Sequence[str],
    *,
    mounts: Sequence[Mount] = (),
    workdir: str | None = None,
    name: str | None = None,
    env: Mapping[str, str] | None = None,
    network: bool = False,
    platform: str = sys.platform,
) -> list[str]:
    """Build a `docker run` argument list. Target directories are mounted read-only by default."""
    argv = [docker, "run", "--rm"]
    if name:
        argv += ["--name", name]
    if network:
        argv += docker_network_args(platform)
    for mount in mounts:
        suffix = ":ro" if mount.read_only else ""
        argv += ["-v", f"{mount.host}:{mount.container}{suffix}"]
    if workdir:
        argv += ["-w", workdir]
    for key, value in (env or {}).items():
        argv += ["-e", f"{key}={value}"]
    argv.append(image)
    argv += list(args)
    return argv


@dataclass(frozen=True)
class ProcessResult:
    argv: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    error: str | None = None  # set when the process could not be started

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and self.error is None


def run_command(
    argv: Sequence[str],
    *,
    timeout: float,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    on_timeout: Callable[[], None] | None = None,
) -> ProcessResult:
    """Run a process safely. Never raises for timeouts or missing binaries; returns a result."""
    args = [str(a) for a in argv]
    full_env = {**os.environ, **env} if env else None
    logger.debug("run: %s (timeout %ss)", args[0], timeout)
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            args,
            cwd=cwd,
            env=full_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        return ProcessResult(args, None, "", "", time.monotonic() - started, error=str(exc))

    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""
        if on_timeout is not None:
            try:
                on_timeout()
            except Exception:  # cleanup must never mask the timeout result
                logger.warning("timeout cleanup failed for %s", args[0], exc_info=True)
        logger.warning("%s timed out after %ss", args[0], timeout)
        return ProcessResult(
            args, proc.returncode, stdout, stderr, time.monotonic() - started, timed_out=True
        )
    return ProcessResult(args, proc.returncode, stdout, stderr, time.monotonic() - started)


def run_docker(
    docker: str,
    image: str,
    args: Sequence[str],
    *,
    timeout: float,
    mounts: Sequence[Mount] = (),
    workdir: str | None = None,
    env: Mapping[str, str] | None = None,
    network: bool = False,
) -> ProcessResult:
    """`docker run` with a named container that is force-removed if the timeout hits."""
    name = new_container_name()
    argv = docker_argv(
        docker, image, args, mounts=mounts, workdir=workdir, name=name, env=env, network=network
    )

    def cleanup() -> None:
        run_command([docker, "rm", "-f", name], timeout=30)

    return run_command(argv, timeout=timeout, on_timeout=cleanup)


@dataclass
class UnitResult:
    """What every unit (adapter, native check, access test) returns. Units never raise."""

    findings: list[Finding] = field(default_factory=list)
    status: CoverageStatus = CoverageStatus.RAN
    coverage_note: str = ""
    errors: list[str] = field(default_factory=list)
    duration_s: float = 0.0
