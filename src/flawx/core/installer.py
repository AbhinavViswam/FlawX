"""Safe one-click tool installer and updater (ADR-024, FX-088).

Downloads happen only after an explicit UI action, verify SHA-256 before extraction, reject
zip-slip / symlinks / hardlinks, and install only into `$FLAWX_HOME/tools/<tool>-<version>/`.
Never writes outside the managed folder and never modifies system PATH.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath

import httpx

from flawx.runners.base import (
    TOOLS,
    ProcessResult,
    ToolMode,
    ToolResolver,
    managed_tools_dir,
    run_command,
)
from flawx.storage.db import flawx_home
from flawx.tools_manifest import MANIFEST, ZAP_IMAGE_REF, PlatformArtifact, current_platform

log = logging.getLogger(__name__)

MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024  # 512 MiB hard cap
DOWNLOAD_TIMEOUT_S = 300.0
COMMAND_TIMEOUT_S = 600.0
_CHUNK_BYTES = 64 * 1024


class InstallError(RuntimeError):
    """Tool installation or update failed safely without leaving partial state."""


def _safe_rel_path(raw_name: str) -> Path | None:
    """Validate an archive entry path; reject absolute paths, drive letters, and `..`."""
    if not raw_name or "\x00" in raw_name:
        raise InstallError(f"Invalid archive member path: {raw_name!r}")
    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise InstallError(f"Unsafe absolute path in archive: {raw_name!r}")
    posix = PurePosixPath(normalized)
    parts = [p for p in posix.parts if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise InstallError(f"Unsafe path traversal in archive: {raw_name!r}")
    if not parts:
        return None
    return Path(*parts)


def _extract_zip(archive_path: Path, stage_dir: Path) -> None:
    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise InstallError(f"Refusing symlink in zip archive: {info.filename!r}")
            rel = _safe_rel_path(info.filename)
            if rel is None:
                continue
            target = (stage_dir / rel).resolve()
            if not target.is_relative_to(stage_dir.resolve()):
                raise InstallError(f"Archive path escapes staging directory: {info.filename!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)


def _extract_tar_gz(archive_path: Path, stage_dir: Path) -> None:
    with tarfile.open(archive_path, "r:gz") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise InstallError(f"Refusing link in tar archive: {member.name!r}")
            if not (member.isfile() or member.isdir()):
                raise InstallError(f"Refusing special file in tar archive: {member.name!r}")
            rel = _safe_rel_path(member.name)
            if rel is None:
                continue
            target = (stage_dir / rel).resolve()
            if not target.is_relative_to(stage_dir.resolve()):
                raise InstallError(f"Archive path escapes staging directory: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(member)
            if extracted is None:
                raise InstallError(f"Cannot read tar member: {member.name!r}")
            with extracted, target.open("wb") as dst:
                shutil.copyfileobj(extracted, dst)


def _download_verified(
    artifact: PlatformArtifact,
    dest_file: Path,
    *,
    client: httpx.Client | None = None,
    progress: Callable[[int, int | None], None] | None = None,
) -> None:
    hasher = hashlib.sha256()
    downloaded = 0

    def run_with(http: httpx.Client) -> None:
        nonlocal downloaded
        with http.stream(
            "GET", artifact.url, follow_redirects=True, timeout=DOWNLOAD_TIMEOUT_S
        ) as resp:
            if resp.status_code != 200:
                raise InstallError(
                    f"Download failed with HTTP {resp.status_code} from {artifact.url}"
                )
            raw_len = resp.headers.get("content-length")
            total = int(raw_len) if raw_len and raw_len.isdigit() else None
            if total is not None and total > MAX_DOWNLOAD_BYTES:
                raise InstallError(
                    f"Download size {total} exceeds cap ({MAX_DOWNLOAD_BYTES} bytes)"
                )
            with dest_file.open("wb") as handle:
                for chunk in resp.iter_bytes(_CHUNK_BYTES):
                    downloaded += len(chunk)
                    if downloaded > MAX_DOWNLOAD_BYTES:
                        raise InstallError(f"Download exceeded {MAX_DOWNLOAD_BYTES} byte cap")
                    hasher.update(chunk)
                    handle.write(chunk)
                    if progress is not None:
                        progress(downloaded, total)

    try:
        if client is not None:
            run_with(client)
        else:
            with httpx.Client() as owned_client:
                run_with(owned_client)
    except httpx.HTTPError as exc:
        raise InstallError(f"Download error: {exc}") from exc

    digest = hasher.hexdigest().lower()
    expected = artifact.sha256.lower()
    if digest != expected:
        raise InstallError(
            f"SHA-256 mismatch for {artifact.url}: expected {expected}, got {digest}"
        )


def install_tool(
    name: str,
    *,
    plat: tuple[str, str] | None = None,
    tools_dir: Path | None = None,
    client: httpx.Client | None = None,
    progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    """Download, verify SHA-256, safely extract, and install `<tool>-<version>`."""
    manifest = MANIFEST.get(name)
    if manifest is None:
        raise InstallError(f"No managed installer entry for tool {name!r}.")
    target_plat = plat or current_platform()
    artifact = manifest.artifacts.get(target_plat)
    if artifact is None:
        os_name, arch = target_plat
        raise InstallError(
            f"{manifest.name} {manifest.version} has no binary build for {os_name}/{arch}."
        )

    managed_root = (tools_dir or managed_tools_dir()).resolve()
    managed_root.mkdir(parents=True, exist_ok=True)
    dest_dir = managed_root / f"{manifest.name}-{manifest.version}"

    with tempfile.TemporaryDirectory(prefix=f"flawx-install-{name}-") as tmp:
        tmp_path = Path(tmp)
        download_path = tmp_path / "payload"
        _download_verified(artifact, download_path, client=client, progress=progress)

        stage_dir = tmp_path / "stage"
        stage_dir.mkdir()
        if artifact.archive_type == "binary":
            rel_bin = _safe_rel_path(artifact.binary_path)
            if rel_bin is None:  # pragma: no cover
                raise InstallError("Invalid binary_path in manifest")
            bin_target = stage_dir / rel_bin
            bin_target.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(download_path), str(bin_target))
        elif artifact.archive_type == "zip":
            _extract_zip(download_path, stage_dir)
        else:
            _extract_tar_gz(download_path, stage_dir)

        expected_bin = stage_dir / artifact.binary_path
        if not expected_bin.is_file():
            raise InstallError(
                f"Expected binary {artifact.binary_path!r} not found in archive for {name}"
            )
        if os.name != "nt":
            expected_bin.chmod(0o755)

        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        shutil.move(str(stage_dir), str(dest_dir))

    installed_bin = dest_dir / artifact.binary_path
    log.info("installed %s %s to %s", manifest.name, manifest.version, installed_bin)
    return installed_bin


def pull_zap_image(resolver: ToolResolver | None = None) -> ProcessResult:
    """Pull the pinned OWASP ZAP Docker image via `runners/base.run_command`."""
    active = resolver or ToolResolver()
    docker = active.docker_path()
    if not docker:
        raise InstallError("Docker is not installed or not on PATH.")
    proc = run_command([docker, "pull", ZAP_IMAGE_REF], timeout=COMMAND_TIMEOUT_S)
    if not proc.ok:
        raise InstallError(proc.stderr.strip() or proc.error or "docker pull failed")
    return proc


def update_nuclei_templates(resolver: ToolResolver | None = None) -> ProcessResult:
    """Update Nuclei templates explicitly via binary or Docker."""
    active = resolver or ToolResolver()
    resolved = active.resolve(TOOLS["nuclei"])
    if resolved.mode is ToolMode.BINARY and resolved.executable:
        proc = run_command([resolved.executable, "-update-templates"], timeout=COMMAND_TIMEOUT_S)
    elif resolved.mode is ToolMode.DOCKER and resolved.executable and resolved.image:
        cache_dir = flawx_home() / "cache" / "nuclei-templates"
        cache_dir.mkdir(parents=True, exist_ok=True)
        proc = run_command(
            [
                resolved.executable,
                "run",
                "--rm",
                "-v",
                f"{cache_dir.resolve()}:/root/nuclei-templates",
                resolved.image,
                "-update-templates",
            ],
            timeout=COMMAND_TIMEOUT_S,
        )
    else:
        raise InstallError("Nuclei is not available (install Nuclei or Docker first).")
    if not proc.ok:
        raise InstallError(proc.stderr.strip() or proc.error or "nuclei -update-templates failed")
    return proc


def update_trivy_db(resolver: ToolResolver | None = None) -> ProcessResult:
    """Update the Trivy vulnerability DB explicitly via binary or Docker."""
    active = resolver or ToolResolver()
    resolved = active.resolve(TOOLS["trivy"])
    cache_dir = flawx_home() / "cache" / "trivy"
    cache_dir.mkdir(parents=True, exist_ok=True)
    if resolved.mode is ToolMode.BINARY and resolved.executable:
        proc = run_command(
            [
                resolved.executable,
                "image",
                "--download-db-only",
                "--cache-dir",
                str(cache_dir.resolve()),
                "--disable-telemetry",
            ],
            timeout=COMMAND_TIMEOUT_S,
        )
    elif resolved.mode is ToolMode.DOCKER and resolved.executable and resolved.image:
        proc = run_command(
            [
                resolved.executable,
                "run",
                "--rm",
                "-v",
                f"{cache_dir.resolve()}:/root/.cache/trivy",
                resolved.image,
                "image",
                "--download-db-only",
                "--disable-telemetry",
            ],
            timeout=COMMAND_TIMEOUT_S,
        )
    else:
        raise InstallError("Trivy is not available (install Trivy or Docker first).")
    if not proc.ok:
        raise InstallError(proc.stderr.strip() or proc.error or "trivy DB update failed")
    return proc
