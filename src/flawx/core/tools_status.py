"""Shared external-tool detection for `flawx doctor` and the dashboard Tools page. Task: FX-087.

Reads binary/Docker availability via `ToolResolver`, Docker daemon reachability, and local cache
presence for Nuclei templates and the Trivy vulnerability database.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from flawx.runners.base import (
    DOCKER_DOWN_NOTE,
    TOOLS,
    ProcessResult,
    ResolvedTool,
    ToolMode,
    ToolResolver,
    docker_daemon_down,
    run_command,
)
from flawx.storage.db import flawx_home

DOCKER_DESKTOP_URL = "https://www.docker.com/products/docker-desktop/"
DOCKER_INFO_TIMEOUT_S = 5.0


@dataclass(frozen=True)
class DockerStatus:
    installed: bool
    path: str | None
    daemon_running: bool
    note: str = ""


@dataclass(frozen=True)
class ToolRow:
    name: str
    mode: ToolMode
    version: str | None
    supported: str
    details: str
    install_hint: str
    resolved: ResolvedTool
    purpose: str = ""
    needs_running_app: bool = False
    target_scope: str = ""


@dataclass(frozen=True)
class ToolsStatus:
    checked_at: datetime
    docker: DockerStatus
    tools: list[ToolRow]
    nuclei_templates_present: bool
    nuclei_templates_path: Path
    trivy_db_present: bool
    trivy_cache_path: Path
    zap_image_present: bool = False

    @property
    def missing_count(self) -> int:
        return sum(1 for t in self.tools if t.mode is ToolMode.MISSING)


def check_docker(
    docker_path: str | None,
    *,
    check_daemon: bool = True,
    run_fn: Callable[..., ProcessResult] | None = None,
) -> DockerStatus:
    """Check whether the Docker CLI exists and (when present) whether its daemon responds."""
    if not docker_path:
        return DockerStatus(installed=False, path=None, daemon_running=False)
    if not check_daemon:
        return DockerStatus(installed=True, path=docker_path, daemon_running=True)
    runner = run_fn or run_command
    proc = runner([docker_path, "info"], timeout=DOCKER_INFO_TIMEOUT_S)
    if proc.ok:
        return DockerStatus(installed=True, path=docker_path, daemon_running=True)
    note = DOCKER_DOWN_NOTE if docker_daemon_down(proc) else (proc.error or "Docker daemon error")
    return DockerStatus(installed=True, path=docker_path, daemon_running=False, note=note)


def _dir_has_entries(directory: Path) -> bool:
    try:
        return directory.is_dir() and any(directory.iterdir())
    except OSError:
        return False


def _nuclei_templates_status() -> tuple[bool, Path]:
    managed = flawx_home() / "cache" / "nuclei-templates"
    if _dir_has_entries(managed):
        return True, managed
    user_home = Path.home() / "nuclei-templates"
    if _dir_has_entries(user_home):
        return True, user_home
    return False, managed


def _trivy_db_status() -> tuple[bool, Path]:
    candidates = [
        flawx_home() / "cache" / "trivy",
        Path.home() / ".cache" / "trivy",
    ]
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "trivy")
    for base in candidates:
        if (base / "db" / "trivy.db").is_file() or _dir_has_entries(base / "db"):
            return True, base
    return False, candidates[0]


def _zap_image_pulled(
    docker: DockerStatus,
    *,
    check_daemon: bool = True,
    run_fn: Callable[..., ProcessResult] | None = None,
) -> bool:
    if not (check_daemon and docker.installed and docker.daemon_running and docker.path):
        return False
    from flawx.tools_manifest import ZAP_IMAGE_REF

    runner = run_fn or run_command
    for ref in (ZAP_IMAGE_REF, TOOLS["zap"].docker_image or "zaproxy/zap-stable"):
        proc = runner([docker.path, "image", "inspect", ref], timeout=DOCKER_INFO_TIMEOUT_S)
        if proc.ok:
            return True
    return False


def check_tools_status(
    resolver: ToolResolver | None = None,
    *,
    check_daemon: bool = True,
    run_fn: Callable[..., ProcessResult] | None = None,
) -> ToolsStatus:
    """Detect Docker, every registered tool in `TOOLS`, and local template/DB caches."""
    active_resolver = resolver or ToolResolver()
    docker = check_docker(active_resolver.docker_path(), check_daemon=check_daemon, run_fn=run_fn)
    rows: list[ToolRow] = []
    for spec in TOOLS.values():
        resolved = active_resolver.resolve(spec)
        if resolved.mode is ToolMode.BINARY:
            details = resolved.executable or ""
            if resolved.note:
                details += f" ({resolved.note})"
        elif resolved.mode is ToolMode.DOCKER:
            details = f"via Docker image {resolved.image}"
            if resolved.note:
                details += f" ({resolved.note})"
        else:
            details = resolved.note
        rows.append(
            ToolRow(
                name=spec.name,
                mode=resolved.mode,
                version=resolved.version,
                supported=spec.version_range if spec.version_args else "-",
                details=details,
                install_hint=spec.install_hint,
                resolved=resolved,
                purpose=spec.purpose,
                needs_running_app=spec.needs_running_app,
                target_scope=spec.target_scope,
            )
        )
    nuclei_ok, nuclei_path = _nuclei_templates_status()
    trivy_ok, trivy_path = _trivy_db_status()
    zap_ok = _zap_image_pulled(docker, check_daemon=check_daemon, run_fn=run_fn)
    return ToolsStatus(
        checked_at=datetime.now(UTC),
        docker=docker,
        tools=rows,
        nuclei_templates_present=nuclei_ok,
        nuclei_templates_path=nuclei_path,
        trivy_db_present=trivy_ok,
        trivy_cache_path=trivy_path,
        zap_image_present=zap_ok,
    )
