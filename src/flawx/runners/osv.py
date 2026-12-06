"""osv-scanner runner (malicious packages, second CVE source, deprecated packages). Task: FX-074.

Runs `osv-scanner scan source --format json -r --allow-no-lockfiles [--x-flag-deprecated-packages]
[--x-exclude ...] <target>` via local binary or `ghcr.io/google/osv-scanner:v2.7.1`.

Exit codes: 0 = clean, 1 = vulnerabilities/deprecated found, anything else = error.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Sequence
from pathlib import Path

from flawx.models import CoverageStatus
from flawx.parsers.osv import MALICIOUS_RULE, parse
from flawx.runners.base import (
    TOOLS,
    Mount,
    ToolMode,
    ToolResolver,
    UnitResult,
    docker_daemon_down,
    run_command,
    run_docker,
)

UNIT_ID = "osv"
TESTED_VERSION = "2.7.1"
IMAGE_TAG = "v2.7.1"
DEFAULT_TIMEOUT_S = 600.0
_CONTAINER_SRC = "/src"
_OK_EXIT_CODES = {0, 1}

SPEC = dataclasses.replace(TOOLS[UNIT_ID], image_tag=IMAGE_TAG)


def build_args(
    target: str,
    *,
    exclude: Sequence[str] = (),
    deprecated: bool = True,
) -> list[str]:
    args = [
        "scan",
        "source",
        "--format",
        "json",
        "-r",
        "--allow-no-lockfiles",
    ]
    if deprecated:
        args.append("--x-flag-deprecated-packages")
    for pattern in exclude:
        cleaned = pattern.strip("/\\")
        if cleaned:
            args += ["--x-exclude", cleaned]
    args.append(target)
    return args


def run(
    target: Path,
    *,
    exclude: Sequence[str] = (),
    include_cves: bool = True,
    deprecated: bool = True,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """Scan `target` with `osv-scanner`. Never raises."""
    started = time.monotonic()
    if not target.is_dir():
        return UnitResult(
            status=CoverageStatus.FAILED, errors=[f"osv target is not a directory: {target}"]
        )
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is ToolMode.MISSING or resolved.executable is None:
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=f"osv {resolved.note}")

    if resolved.mode is ToolMode.DOCKER:
        args = build_args(_CONTAINER_SRC, exclude=exclude, deprecated=deprecated)
        proc = run_docker(
            resolved.executable,
            resolved.image or SPEC.image_ref or "",
            args,
            timeout=timeout,
            mounts=[Mount(target.resolve(), _CONTAINER_SRC, read_only=True)],
            network=True,  # queries api.osv.dev / deps.dev
        )
    else:
        args = build_args(".", exclude=exclude, deprecated=deprecated)
        proc = run_command([resolved.executable, *args], timeout=timeout, cwd=target)
    duration = time.monotonic() - started

    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"osv-scanner could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"osv-scanner timed out after {timeout:.0f}s"],
            duration_s=duration,
        )
    if resolved.mode is ToolMode.DOCKER and docker_daemon_down(proc):
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note="osv-scanner needs Docker (Docker isn't running)",
            duration_s=duration,
        )
    if proc.returncode not in _OK_EXIT_CODES:
        last = (proc.stderr.strip() or proc.stdout.strip()).splitlines()[-1:] or ["no output"]
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"osv-scanner exited with code {proc.returncode}: {last[0][:300]}"],
            duration_s=duration,
        )

    parsed = parse(proc.stdout)
    findings = (
        parsed.findings
        if include_cves
        else [f for f in parsed.findings if f.rule_id == MALICIOUS_RULE]
    )
    version = resolved.version or (
        TESTED_VERSION if resolved.mode is ToolMode.DOCKER else "unknown version"
    )
    via = f" via Docker {resolved.image}" if resolved.mode is ToolMode.DOCKER else ""
    scope = "" if include_cves else "; CVEs skipped in quick profile"
    note = f"osv-scanner {version}{via}: {len(findings)} findings{scope}"
    return UnitResult(
        findings=findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )
