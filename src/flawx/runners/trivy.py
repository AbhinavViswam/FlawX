"""Trivy runner: `fs` scan for npm dependencies, Dockerfile/IaC misconfigurations and licenses.
Task: FX-011.

One run of `trivy fs` covers what ARCHITECTURE.md calls Trivy `fs` + `config`:
`--scanners vuln,misconfig` (+ `license` outside the quick profile). Secrets are left to Gitleaks.

Privacy (ADR-007): always `--disable-telemetry` and `--skip-version-check`. Trivy still downloads
its vulnerability DB and check bundle when they are out of date; tool database updates are
allowed. `code.exclude` maps to `--skip-dirs`. `--exit-code 0`, so any non-zero exit is an error.

Docker: image pinned to `aquasec/trivy:0.77.0`. The target is mounted read-only and Trivy's cache
is a persistent folder in `$FLAWX_HOME/cache/trivy`, so the DB isn't downloaded on every run.
Tested with Trivy 0.77.0.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Sequence
from pathlib import Path

from flawx.models import CoverageStatus
from flawx.parsers.trivy import parse
from flawx.runners.base import (
    TOOLS,
    Mount,
    ToolMode,
    ToolResolver,
    UnitResult,
    run_command,
    run_docker,
)
from flawx.storage.db import flawx_home

UNIT_ID = "trivy"
TESTED_VERSION = "0.77.0"
IMAGE_TAG = "0.77.0"
DEFAULT_TIMEOUT_S = 900.0
_CONTAINER_SRC = "/src"
_CONTAINER_CACHE = "/root/.cache/trivy"

SPEC = dataclasses.replace(TOOLS[UNIT_ID], image_tag=IMAGE_TAG)


def scanners(licenses: bool) -> str:
    return "vuln,misconfig,license" if licenses else "vuln,misconfig"


def skip_dir_globs(exclude: Sequence[str]) -> list[str]:
    """`code.exclude` names -> Trivy `--skip-dirs` globs (at any depth)."""
    globs: list[str] = []
    for pattern in exclude:
        name = pattern.strip("/\\")
        if name:
            globs += [name, f"**/{name}"]
    return globs


def build_args(exclude: Sequence[str] = (), *, licenses: bool = True) -> list[str]:
    args = [
        "fs",
        "--scanners",
        scanners(licenses),
        "--format",
        "json",
        "--quiet",
        "--exit-code",
        "0",
        "--disable-telemetry",
        "--skip-version-check",
    ]
    for glob in skip_dir_globs(exclude):
        args += ["--skip-dirs", glob]
    args.append(".")
    return args


def cache_dir() -> Path:
    return flawx_home() / "cache" / "trivy"


def run(
    target: Path,
    *,
    exclude: Sequence[str] = (),
    licenses: bool = True,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """Scan `target` with `trivy fs`. Never raises."""
    started = time.monotonic()
    if not target.is_dir():
        return UnitResult(
            status=CoverageStatus.FAILED, errors=[f"trivy target is not a directory: {target}"]
        )
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is ToolMode.MISSING or resolved.executable is None:
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=f"trivy {resolved.note}")

    args = build_args(exclude, licenses=licenses)
    if resolved.mode is ToolMode.DOCKER:
        cache = cache_dir()
        cache.mkdir(parents=True, exist_ok=True)
        proc = run_docker(
            resolved.executable,
            resolved.image or SPEC.image_ref or "",
            args,
            timeout=timeout,
            mounts=[
                Mount(target.resolve(), _CONTAINER_SRC),
                Mount(cache.resolve(), _CONTAINER_CACHE, read_only=False),
            ],
            workdir=_CONTAINER_SRC,
            network=True,  # DB updates
        )
    else:
        proc = run_command([resolved.executable, *args], timeout=timeout, cwd=target)
    duration = time.monotonic() - started

    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"trivy could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"trivy timed out after {timeout:.0f}s"],
            duration_s=duration,
        )
    if proc.returncode != 0:
        last = proc.stderr.strip().splitlines()[-1:] or ["no error output"]
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"trivy exited with code {proc.returncode}: {last[0]}"],
            duration_s=duration,
        )

    parsed = parse(proc.stdout)
    version = parsed.trivy_version or "unknown version"
    via = f" via Docker {resolved.image}" if resolved.mode is ToolMode.DOCKER else ""
    note = f"trivy {version}{via}: {len(parsed.findings)} findings"
    if parsed.db_updated_at:
        note += f" (vulnerability DB from {parsed.db_updated_at[:10]})"
    if not licenses:
        note += "; licenses not checked in this profile"
    if parsed.trivy_version and parsed.trivy_version != TESTED_VERSION:
        note += f" (tested with {TESTED_VERSION})"
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )


IMAGE_UNIT_ID = "trivy-image"
# Local images only (Docker/Podman/containerd daemons): FlawX never pulls from a registry behind
# the user's back. Pull the image yourself first (FX-076).
IMAGE_SOURCES = "docker,podman,containerd"


def build_image_args(image: str) -> list[str]:
    return [
        "image",
        "--image-src",
        IMAGE_SOURCES,
        "--scanners",
        "vuln",
        "--format",
        "json",
        "--quiet",
        "--exit-code",
        "0",
        "--disable-telemetry",
        "--skip-version-check",
        image,
    ]


def run_image(
    image: str, *, timeout: float = DEFAULT_TIMEOUT_S, resolver: ToolResolver | None = None
) -> UnitResult:
    """Scan a local container image with `trivy image` (FX-CT-007/008). Never raises."""
    started = time.monotonic()
    if not image.strip() or image.startswith("-"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"invalid image name: {image!r}"])
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is not ToolMode.BINARY or resolved.executable is None:
        note = (
            "trivy image via Docker isn't supported yet (needs the Docker socket); "
            "put the trivy binary on PATH"
            if resolved.mode is ToolMode.DOCKER
            else f"trivy {resolved.note}"
        )
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=note)
    proc = run_command([resolved.executable, *build_image_args(image)], timeout=timeout)
    duration = time.monotonic() - started
    if proc.error is not None or proc.timed_out:
        reason = proc.error or f"timed out after {timeout:.0f}s"
        return UnitResult(
            status=CoverageStatus.FAILED, errors=[f"trivy image: {reason}"], duration_s=duration
        )
    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        if "unable to find the specified image" in stderr.lower():
            return UnitResult(
                status=CoverageStatus.FAILED,
                errors=[f"image {image} is not available locally; `docker pull {image}` first"],
                duration_s=duration,
            )
        last = stderr.splitlines()[-1:] or ["no error output"]
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"trivy image exited with code {proc.returncode}: {last[0][:300]}"],
            duration_s=duration,
        )
    parsed = parse(proc.stdout)
    version = parsed.trivy_version or "unknown version"
    note = f"trivy {version} image {image}: {len(parsed.findings)} findings"
    if parsed.db_updated_at:
        note += f" (vulnerability DB from {parsed.db_updated_at[:10]})"
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )
