"""OWASP ZAP runner: baseline (passive) and full (active, gated). Task: FX-047, FX-060.

FX-047 implements the **baseline** scan only: `zap-baseline.py` spiders the site for a minute and
runs ZAP's *passive* rules. It sends no attacks, so it's not gated (ADR-006). The native checks'
request budget doesn't apply: ZAP has its own spider limits (`-m` minutes, `-T` max time).
FX-060 adds the **full** scan (`zap-full-scan.py`, active attack rules): gated by the
orchestrator (ADR-006: local or owned + confirmed targets, deep profile or `url.active`), up to
30 minutes, authenticated with one `url.auth` header via ZAP_AUTH_HEADER* env vars (FX-ACT-005).
Unmapped active alerts become FX-ACT-001 (per parameter).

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
from collections.abc import Mapping, Sequence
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
from flawx.runners.zap_seed import ZapSeed, write_zap_hook

UNIT_ID = "zap-baseline"
TESTED_VERSION = "2.17.1"
IMAGE_DIGEST = "sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
SPIDER_MINUTES = 1
MAX_MINUTES = 10  # ZAP start + spider + passive scan
DEFAULT_TIMEOUT_S = (MAX_MINUTES + 3) * 60.0
REPORT_NAME = "zap-baseline.json"
_WRK = "/zap/wrk"
_OK_EXIT_CODES = {0, 1, 2}
_TARGET = "{target}"  # placeholder replaced with the Docker-reachable URL

SPEC = dataclasses.replace(TOOLS["zap"], image_tag=IMAGE_DIGEST)


def _scan_args(
    script: str,
    target: str,
    *,
    spider_minutes: int,
    max_minutes: int,
    hook: str | None = None,
) -> list[str]:
    args = [
        script,
        "-t",
        target,
        "-J",
        REPORT_NAME,
        "-m",
        str(spider_minutes),
        "-T",
        str(max_minutes),
        "-I",  # WARN alerts don't change the exit code
        "-s",  # short console output
        "-z",
        "-silent",  # no update checks, add-on downloads or call-home (privacy)
    ]
    if hook:
        args += ["--hook", hook]
    return args


def baseline_args(
    target: str, *, spider_minutes: int = SPIDER_MINUTES, hook: str | None = None
) -> list[str]:
    return _scan_args(
        "zap-baseline.py",
        target,
        spider_minutes=spider_minutes,
        max_minutes=MAX_MINUTES,
        hook=hook,
    )


@dataclasses.dataclass
class _ZapRun:
    output: str = ""
    scan_url: str = ""
    duration: float = 0.0
    failure: UnitResult | None = None


def _execute(
    target: str,
    args: Sequence[str],
    *,
    label: str,
    timeout: float,
    resolver: ToolResolver | None,
    env: Mapping[str, str] | None = None,
    seeds: Sequence[ZapSeed] = (),
) -> _ZapRun:
    """Run a packaged ZAP scan in Docker; `failure` is set when there is nothing to parse."""
    started = time.monotonic()
    if urlsplit(target).scheme not in ("http", "https"):
        return _ZapRun(
            failure=UnitResult(
                status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"]
            )
        )
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is not ToolMode.DOCKER or resolved.executable is None:
        if resolved.mode is ToolMode.BINARY:
            note = "a local ZAP install isn't supported yet; FlawX runs ZAP via Docker"
        else:
            note = f"zap {resolved.note}"
        return _ZapRun(failure=UnitResult(status=CoverageStatus.SKIPPED, coverage_note=note))

    scan_url = rewrite_localhost_for_docker(target)
    with tempfile.TemporaryDirectory(prefix="flawx-zap-") as tmp:
        work = Path(tmp)
        work.chmod(0o777)  # the image runs as the `zap` user, which must write the report
        docker_args = [a.replace(_TARGET, scan_url) for a in args]
        if seeds and "--hook" not in docker_args:
            hook_path = write_zap_hook(work, scan_url, seeds, _WRK)
            docker_args += ["--hook", hook_path]
        proc = run_docker(
            resolved.executable,
            resolved.image or SPEC.image_ref or "",
            docker_args,
            timeout=timeout,
            mounts=[Mount(work.resolve(), _WRK, read_only=False)],
            network=True,
            env=env,
        )
        report = work / REPORT_NAME
        output = report.read_text(encoding="utf-8", errors="replace") if report.is_file() else ""
    duration = time.monotonic() - started

    def failed(error: str) -> _ZapRun:
        return _ZapRun(
            failure=UnitResult(status=CoverageStatus.FAILED, errors=[error], duration_s=duration)
        )

    if proc.error is not None:
        return failed(f"zap could not start: {proc.error}")
    if proc.timed_out:
        return failed(f"zap timed out after {timeout:.0f}s")
    if docker_daemon_down(proc):
        return _ZapRun(
            failure=UnitResult(
                status=CoverageStatus.SKIPPED,
                coverage_note=f"zap needs Docker: {DOCKER_DOWN_NOTE}",
                duration_s=duration,
            )
        )
    if proc.returncode not in _OK_EXIT_CODES or not output:
        last = (proc.stderr.strip() or proc.stdout.strip()).splitlines()[-1:] or ["no output"]
        return failed(f"zap {label} exited with code {proc.returncode}: {last[0][:300]}")
    return _ZapRun(output=output, scan_url=scan_url, duration=duration)


def run(
    target: str,
    *,
    seeds: Sequence[ZapSeed] = (),
    timeout: float = DEFAULT_TIMEOUT_S,
    spider_minutes: int = SPIDER_MINUTES,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """ZAP baseline (spider + passive rules) against `target`. Never raises."""
    zap = _execute(
        target,
        baseline_args(_TARGET, spider_minutes=spider_minutes),
        label="baseline",
        timeout=timeout,
        resolver=resolver,
        seeds=seeds,
    )
    if zap.failure is not None:
        return zap.failure
    parsed = parse(zap.output, scanned_url=zap.scan_url, original_url=target)
    seeded = f", {len(seeds)} seeded" if seeds else ""
    note = (
        f"zap {TESTED_VERSION} baseline (Docker, {spider_minutes} min spider, passive rules"
        f"{seeded}): {len(parsed.findings)} findings on {parsed.urls_seen} URL(s)"
    )
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=zap.duration,
    )


# ----------------------------------------------------------------------------- active (FX-060)

ACTIVE_UNIT_ID = "zap-active"
ACTIVE_RULE = "FX-ACT-001"
ACTIVE_MAX_MINUTES = 30
ACTIVE_TIMEOUT_S = (ACTIVE_MAX_MINUTES + 5) * 60.0


def active_args(
    target: str, *, spider_minutes: int = SPIDER_MINUTES, hook: str | None = None
) -> list[str]:
    return _scan_args(
        "zap-full-scan.py",
        target,
        spider_minutes=spider_minutes,
        max_minutes=ACTIVE_MAX_MINUTES,
        hook=hook,
    )


def auth_env(headers: Mapping[str, str], cookies: Mapping[str, str], host: str) -> dict[str, str]:
    """ZAP packaged-scan auth env vars (FX-ACT-005): one header, sent only to the target host.

    ZAP supports a single auth header this way: the first `url.auth` header, else the cookies as a
    `Cookie` header. Passed through run_docker's private env-file, never on the command line.
    """
    if headers:
        name, value = next(iter(headers.items()))
    elif cookies:
        name, value = "Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())
    else:
        return {}
    return {"ZAP_AUTH_HEADER": name, "ZAP_AUTH_HEADER_VALUE": value, "ZAP_AUTH_HEADER_SITE": host}


def run_active(
    target: str,
    *,
    headers: Mapping[str, str] | None = None,
    cookies: Mapping[str, str] | None = None,
    seeds: Sequence[ZapSeed] = (),
    timeout: float = ACTIVE_TIMEOUT_S,
    spider_minutes: int = SPIDER_MINUTES,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """ZAP full scan (spider + ACTIVE attack rules). Gated by the orchestrator (ADR-006)."""
    scan_host = urlsplit(rewrite_localhost_for_docker(target)).hostname or ""
    env = auth_env(headers or {}, cookies or {}, scan_host)
    zap = _execute(
        target,
        active_args(_TARGET, spider_minutes=spider_minutes),
        label="full scan",
        timeout=timeout,
        resolver=resolver,
        env=env or None,
        seeds=seeds,
    )
    if zap.failure is not None:
        return zap.failure
    parsed = parse(
        zap.output,
        scanned_url=zap.scan_url,
        original_url=target,
        umbrella=ACTIVE_RULE,
        source=ACTIVE_UNIT_ID,
    )
    auth = f", authenticated as {env['ZAP_AUTH_HEADER']}" if env else ", unauthenticated"
    seeded = f", {len(seeds)} seeded" if seeds else ""
    note = (
        f"zap {TESTED_VERSION} full scan (Docker, active rules{auth}{seeded}): "
        f"{len(parsed.findings)} findings on {parsed.urls_seen} URL(s)"
    )
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=zap.duration,
    )
