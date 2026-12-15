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
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any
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
    version_args: tuple[str, ...] = ()  # e.g. ("--version",); empty = no version check
    min_version: str | None = None  # inclusive
    max_version: str | None = None  # exclusive (usually the next major version)
    purpose: str = ""  # short UI/doctor summary of what the tool checks
    needs_running_app: bool = False
    target_scope: str = "Folder files"

    @property
    def version_range(self) -> str:
        parts = []
        if self.min_version:
            parts.append(f">={self.min_version}")
        if self.max_version:
            parts.append(f"<{self.max_version}")
        return ", ".join(parts) or "any"

    @property
    def image_ref(self) -> str | None:
        if self.docker_image is None:
            return None
        if not self.image_tag:
            return self.docker_image
        separator = "@" if self.image_tag.startswith("sha256:") else ":"  # digest or tag
        return f"{self.docker_image}{separator}{self.image_tag}"


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec(
            name="opengrep",
            binaries=("opengrep",),
            docker_image=None,  # no official image (checked in FX-012): binary only
            install_hint="https://github.com/opengrep/opengrep#installation",
            version_args=("--version",),
            min_version="2.0",
            max_version="3",
            purpose="JS/TS/Next.js and Python SAST rules (injection, XSS, auth, SSRF, secrets)",
            needs_running_app=False,
            target_scope="Folder files",
        ),
        ToolSpec(
            name="trivy",
            binaries=("trivy",),
            docker_image="aquasec/trivy",
            install_hint="https://github.com/aquasecurity/trivy#get-trivy",
            version_args=("--version",),
            min_version="0.70",
            max_version="1",
            purpose="Dependencies (npm CVEs & licenses), Dockerfiles, compose & container images",
            needs_running_app=False,
            target_scope="Folder or image",
        ),
        ToolSpec(
            name="gitleaks",
            binaries=("gitleaks",),
            docker_image="zricethezav/gitleaks",
            install_hint="https://github.com/gitleaks/gitleaks#installing",
            version_args=("version",),
            min_version="8.19",
            max_version="9",
            purpose="Hard-coded secrets & credentials in working tree & git history",
            needs_running_app=False,
            target_scope="Folder & git history",
        ),
        ToolSpec(
            name="osv",
            binaries=("osv-scanner",),
            docker_image="ghcr.io/google/osv-scanner",
            install_hint="https://github.com/google/osv-scanner#installation",
            version_args=("--version",),
            min_version="2.0",
            max_version="3",
            purpose="Package vulnerabilities, malicious packages & deprecated dependencies",
            needs_running_app=False,
            target_scope="Folder lockfiles",
        ),
        ToolSpec(
            name="nuclei",
            binaries=("nuclei",),
            docker_image="projectdiscovery/nuclei",
            install_hint="https://github.com/projectdiscovery/nuclei#install-nuclei",
            version_args=("-version",),
            min_version="3.0",
            max_version="4",
            purpose="CVE templates, exposed files/panels & deep open-redirect probes",
            needs_running_app=True,
            target_scope="Live URL",
        ),
        ToolSpec(
            name="zap",
            binaries=("zap.sh", "zap.bat", "zaproxy"),
            docker_image="zaproxy/zap-stable",
            install_hint="https://www.zaproxy.org/download/",
            purpose="OWASP ZAP passive baseline & deep active crawling/attack scan",
            needs_running_app=True,
            target_scope="Live URL",
        ),
        ToolSpec(
            name="sqlmap",
            binaries=("sqlmap",),
            docker_image=None,  # no official image; binary or `pip install sqlmap` only
            install_hint="pip install sqlmap  (or https://github.com/sqlmapproject/sqlmap)",
            version_args=("--version",),
            min_version="1.7",
            max_version="2",
            purpose="SQL injection probing on URL parameters & forms (gated)",
            needs_running_app=True,
            target_scope="Live URL (deep)",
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
    version: str | None = None  # detected binary version (FX-006)


_VERSION_LINE = re.compile(r"^(?:version:?\s*)?v?(\d+\.\d+(?:\.\d+)?)\b", re.I)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_LOG_TAG = re.compile(r"^\s*\[(?:INF|INFO|WRN|WARN)\]\s*", re.I)
_ENGINE_PREFIX = re.compile(r"^(?:[A-Za-z]+ engine|[A-Za-z][\w.-]*) (?=version)", re.I)
_VERSION_CACHE: dict[tuple[str, float], str | None] = {}
VERSION_TIMEOUT_S = 20.0

VersionProbe = Callable[[str, tuple[str, ...]], str | None]


def parse_version(output: str) -> str | None:
    """The version from a tool's version output: the first non-empty line, like `2.1.0`,
    `v8.30.1`, `Version: 0.77.0`, `osv-scanner version: 2.7.1` or
    `[INF] Nuclei Engine Version: v3.11.1` (colour codes and a
    leading `[LEVEL]` log tag are ignored). Anything else (e.g. JSON) gives None."""
    for line in output.splitlines():
        text = _LOG_TAG.sub("", _ANSI.sub("", line)).strip()
        if text:
            text = _ENGINE_PREFIX.sub("", text)
            match = _VERSION_LINE.match(text)
            return match.group(1) if match else None
    return None


def version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def version_in_range(version: str, spec: ToolSpec) -> bool:
    value = version_tuple(version)
    if spec.min_version and value < version_tuple(spec.min_version):
        return False
    return not (spec.max_version and value >= version_tuple(spec.max_version))


def probe_version(executable: str, args: tuple[str, ...]) -> str | None:
    """Run `<executable> <args>` once per binary (cached by path + mtime) and parse it."""
    try:
        key = (executable, Path(executable).stat().st_mtime)
    except OSError:
        key = (executable, 0.0)
    if key not in _VERSION_CACHE:
        result = run_command([executable, *args], timeout=VERSION_TIMEOUT_S)
        _VERSION_CACHE[key] = parse_version(result.stdout) or parse_version(result.stderr)
    return _VERSION_CACHE[key]


def managed_tools_dir() -> Path:
    """FlawX-managed tool directory (`$FLAWX_HOME/tools` or `~/.flawx/tools`, ADR-024)."""
    override = os.environ.get("FLAWX_HOME")
    base = Path(override).expanduser() if override else Path.home() / ".flawx"
    return base / "tools"


def _candidate_names(binary: str) -> tuple[str, ...]:
    if os.name == "nt" and not binary.lower().endswith((".exe", ".bat", ".cmd")):
        return (f"{binary}.exe", f"{binary}.bat", f"{binary}.cmd", binary)
    return (binary,)


def find_managed_binary(binary: str, tools_dir: Path | None = None) -> str | None:
    """Find `binary` inside `$FLAWX_HOME/tools/<tool>-<version>/`, newest version first."""
    root = tools_dir if tools_dir is not None else managed_tools_dir()
    if not root.is_dir():
        return None
    try:
        subdirs = sorted(
            (p for p in root.iterdir() if p.is_dir()),
            key=lambda p: p.name,
            reverse=True,
        )
    except OSError:
        return None
    names = _candidate_names(binary)
    for folder in subdirs:
        for name in names:
            candidate = folder / name
            if candidate.is_file():
                return str(candidate)
    return None


class ToolResolver:
    """Decides how a tool will run. `which` is injectable so tests never depend on the host.

    Resolution order (ADR-024):
    1. Binary on PATH (with supported version range check);
    2. Binary in FlawX-managed folder `$FLAWX_HOME/tools/` (ADR-024);
    3. Official pinned Docker image;
    4. Otherwise skip (`ToolMode.MISSING`).
    """

    def __init__(
        self,
        which: WhichFn = shutil.which,
        use_docker: bool = True,
        version_probe: VersionProbe | None = probe_version,
        managed_dir: Path | None = None,
    ) -> None:
        self._which = which
        self._use_docker = use_docker
        self._probe = version_probe
        self._managed_dir = managed_dir

    def docker_path(self) -> str | None:
        return self._which("docker") if self._use_docker else None

    def _find_binary(self, binary: str) -> str | None:
        on_path = self._which(binary)
        if on_path:
            return on_path
        if self._managed_dir is not None:
            return find_managed_binary(binary, self._managed_dir)
        if self._which is shutil.which or "FLAWX_HOME" in os.environ:
            return find_managed_binary(binary)
        return None

    def resolve(self, spec: ToolSpec) -> ResolvedTool:
        rejected: list[str] = []
        for binary in spec.binaries:
            path = self._find_binary(binary)
            if not path:
                continue
            version = None
            if spec.version_args and self._probe is not None:
                version = self._probe(path, spec.version_args)
                if version is not None and not version_in_range(version, spec):
                    rejected.append(f"{binary} {version} at {path}")
                    continue
            note = "" if version or not spec.version_args else "version unknown"
            return ResolvedTool(spec, ToolMode.BINARY, executable=path, version=version, note=note)
        unsupported = (
            f"found {', '.join(rejected)}, but FlawX supports {spec.version_range}; "
            if rejected
            else ""
        )
        docker = self.docker_path()
        if spec.image_ref and docker:
            note = unsupported + ("" if spec.image_tag else "image tag not pinned yet")
            return ResolvedTool(
                spec,
                ToolMode.DOCKER,
                executable=docker,
                image=spec.image_ref,
                note=note.strip("; "),
            )
        if rejected:
            return ResolvedTool(
                spec, ToolMode.MISSING, note=f"{unsupported}install: {spec.install_hint}"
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
    env_file: Path | None = None,
) -> list[str]:
    """Build a `docker run` argument list. Target directories are mounted read-only by default.

    Prefer `env_file` for anything sensitive: `-e KEY=value` shows up in process listings.
    """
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
    if env_file is not None:
        argv += ["--env-file", str(env_file)]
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


def _new_process_group() -> dict[str, Any]:
    """Start the tool in its own process group, so a timeout can kill everything it started."""
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """Kill `proc` and all its children (FX-007). Falls back to killing just `proc`."""
    try:
        if sys.platform == "win32":
            taskkill = shutil.which("taskkill") or str(
                Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
            )
            subprocess.run(
                [taskkill, "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        logger.debug("process tree kill failed; killing the direct child", exc_info=True)
    if proc.poll() is None:
        proc.kill()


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
            **_new_process_group(),
        )
    except OSError as exc:
        return ProcessResult(args, None, "", "", time.monotonic() - started, error=str(exc))

    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_process_tree(proc)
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
    """`docker run` with a named container that is force-removed if the timeout hits.

    Environment values go through a private temporary `--env-file` (deleted afterwards), never
    `-e KEY=value`, so they don't appear in process listings (FX-007).
    """
    name = new_container_name()

    def cleanup() -> None:
        run_command([docker, "rm", "-f", name], timeout=30)

    if not env:
        argv = docker_argv(
            docker, image, args, mounts=mounts, workdir=workdir, name=name, network=network
        )
        return run_command(argv, timeout=timeout, on_timeout=cleanup)

    bad = [k for k, v in env.items() if any(c in v or c in k for c in "\r\n") or "=" in k]
    if bad:
        return ProcessResult([docker], None, "", "", 0.0, error=f"invalid env entries: {bad}")
    with tempfile.TemporaryDirectory(prefix="flawx-env-") as tmp:
        env_file = Path(tmp) / "docker.env"
        lines = "".join(f"{k}={v}\n" for k, v in env.items())
        env_file.write_text(lines, encoding="utf-8", newline="\n")
        env_file.chmod(0o600)
        argv = docker_argv(
            docker,
            image,
            args,
            mounts=mounts,
            workdir=workdir,
            name=name,
            network=network,
            env_file=env_file,
        )
        return run_command(argv, timeout=timeout, on_timeout=cleanup)


_DOCKER_DOWN_MARKERS = (
    "failed to connect to the docker api",  # Docker Desktop (Windows/macOS) not started
    "cannot connect to the docker daemon",  # Linux daemon not running
    "is the docker daemon running",
    "error during connect",
)
DOCKER_DOWN_NOTE = "Docker isn't running (start Docker Desktop or the Docker daemon)"


def docker_daemon_down(proc: ProcessResult) -> bool:
    """True if a `docker run` failed only because the Docker daemon isn't reachable (FX-039)."""
    if proc.returncode in (None, 0):
        return False
    text = f"{proc.stderr}\n{proc.stdout}".lower()
    return any(marker in text for marker in _DOCKER_DOWN_MARKERS)


@dataclass
class UnitResult:
    """What every unit (adapter, native check, access test) returns. Units never raise."""

    findings: list[Finding] = field(default_factory=list)
    status: CoverageStatus = CoverageStatus.RAN
    coverage_note: str = ""
    errors: list[str] = field(default_factory=list)
    duration_s: float = 0.0
