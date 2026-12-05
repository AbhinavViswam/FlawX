"""OWASP ZAP runner: baseline (passive) and full (active, gated). Task: FX-047, FX-060.

FX-047 implements the **baseline** scan only: `zap-baseline.py` spiders the site for a minute and
runs ZAP's *passive* rules. It sends no attacks, so it's not gated (ADR-006). The native checks'
request budget doesn't apply: ZAP has its own spider limits (`-m` minutes, `-T` max time).
The active/full scan is FX-060 and will be gated.

Docker only: the official `zaproxy/zap-stable` image, pinned by digest (ZAP 2.17.1). A local
`zap.sh`/`zap.bat` install isn't driven yet; the coverage note says so.

- Privacy (ADR-007): always `-z "-silent"`, so ZAP makes no unsolicited requests (no update checks,
  no add-on downloads, no call-home).
- Local targets: `localhost`/`127.0.0.1` become `host.docker.internal` (ADR-002); Docker Desktop
  forwards that to the host's loopback, so apps bound to 127.0.0.1 are reachable. Reported URLs
  are mapped back to the original host by the parser.
- The JSON report is written to a temporary folder mounted read-write at `/zap/wrk`.
- `zap-baseline.py` exit codes: 0 = clean, 1 = FAIL alerts, 2 = WARN alerts, 3 = error.
"""

from __future__ import annotations

import dataclasses
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from flawx.models import CoverageStatus
from flawx.parsers.zap import parse
from flawx.runners.base import (
    DOCKER_DOWN_NOTE,
    TOOLS,
    Mount,
    ToolMode,
    ToolResolver,
    UnitResult,
    docker_daemon_down,
    rewrite_localhost_for_docker,
    run_docker,
)

UNIT_ID = "zap-baseline"
TESTED_VERSION = "2.17.1"
IMAGE_DIGEST = "sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
SPIDER_MINUTES = 1
MAX_MINUTES = 10  # ZAP start + spider + passive scan
DEFAULT_TIMEOUT_S = (MAX_MINUTES + 3) * 60.0
REPORT_NAME = "zap-baseline.json"
_WRK = "/zap/wrk"
_OK_EXIT_CODES = {0, 1, 2}

SPEC = dataclasses.replace(TOOLS["zap"], image_tag=IMAGE_DIGEST)


def baseline_args(target: str, *, spider_minutes: int = SPIDER_MINUTES) -> list[str]:
    return [
        "zap-baseline.py",
        "-t",
        target,
        "-J",
        REPORT_NAME,
        "-m",
        str(spider_minutes),
        "-T",
        str(MAX_MINUTES),
        "-I",  # WARN alerts don't change the exit code
        "-s",  # short console output
        "-z",
        "-silent",  # no update checks, add-on downloads or call-home (privacy)
    ]


def run(
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    spider_minutes: int = SPIDER_MINUTES,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """ZAP baseline (spider + passive rules) against `target`. Never raises."""
    started = time.monotonic()
    if urlsplit(target).scheme not in ("http", "https"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"])
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is not ToolMode.DOCKER or resolved.executable is None:
        if resolved.mode is ToolMode.BINARY:
            note = "a local ZAP install isn't supported yet; FlawX runs ZAP via Docker"
        else:
            note = f"zap {resolved.note}"
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=note)

    scan_url = rewrite_localhost_for_docker(target)
    with tempfile.TemporaryDirectory(prefix="flawx-zap-") as tmp:
        work = Path(tmp)
        work.chmod(0o777)  # the image runs as the `zap` user, which must write the report
        proc = run_docker(
            resolved.executable,
            resolved.image or SPEC.image_ref or "",
            baseline_args(scan_url, spider_minutes=spider_minutes),
            timeout=timeout,
            mounts=[Mount(work.resolve(), _WRK, read_only=False)],
            network=True,
        )
        report = work / REPORT_NAME
        output = report.read_text(encoding="utf-8", errors="replace") if report.is_file() else ""
    duration = time.monotonic() - started

    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"zap could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"zap timed out after {timeout:.0f}s"],
            duration_s=duration,
        )
    if docker_daemon_down(proc):
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note=f"zap needs Docker: {DOCKER_DOWN_NOTE}",
            duration_s=duration,
        )
    if proc.returncode not in _OK_EXIT_CODES or not output:
        last = (proc.stderr.strip() or proc.stdout.strip()).splitlines()[-1:] or ["no output"]
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"zap baseline exited with code {proc.returncode}: {last[0][:300]}"],
            duration_s=duration,
        )

    parsed = parse(output, scanned_url=scan_url, original_url=target)
    note = (
        f"zap {TESTED_VERSION} baseline (Docker, {spider_minutes} min spider, passive rules): "
        f"{len(parsed.findings)} findings on {parsed.urls_seen} URL(s)"
    )
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )
