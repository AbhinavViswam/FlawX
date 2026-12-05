"""Nuclei runner with a curated *safe* template selection. Task: FX-046.

Runs `nuclei -u <target> -jsonl ...` with the community templates the human downloaded
(`nuclei -update-templates`), selected by tag:

- Included tags (`SAFE_TAGS`): exposure, misconfig, panel, cve, config, takeover.
- **Always excluded** (`UNSAFE_TAGS`): intrusive, dos, fuzz, fuzzing, bruteforce, brute-force,
  default-login, oast. These are Nuclei's own markers for templates that change state, flood or
  log in. Excluding them keeps this unit non-intrusive, so it's not gated (ADR-006). Intrusive
  templates are a separate, gated unit later.
- Protocols: http only, plus dns in standard/deep for subdomain takeover (FX-WEB-023).
- Severity low..critical (tech-detection "info" results are skipped as noise).

Privacy (ADR-007): `-ni` (no interactsh, so no callbacks to ProjectDiscovery's OAST servers),
`-duc` (no update check), never `-dashboard`/cloud upload. Output: JSONL to stdout with
request/response and template bodies omitted (`-or -ot`).

Politeness: `-rl` 50 req/s for loopback/private targets, 5 req/s for public ones (the same split
as the native checks' RequestBudget).

Binary only for now: the Docker image would have to download the templates on every run. Tested
with Nuclei 3.11.1.
"""

from __future__ import annotations

import time
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

from flawx.core.safety import ResolveFn, TargetClass, classify_host, system_resolve, target_host
from flawx.models import CoverageStatus
from flawx.parsers.nuclei import parse
from flawx.runners.base import TOOLS, ToolMode, ToolResolver, UnitResult, run_command

UNIT_ID = "nuclei"
TESTED_VERSION = "3.11.1"
DEFAULT_TIMEOUT_S = 900.0
SAFE_TAGS = ("exposure", "misconfig", "panel", "cve", "config", "takeover")
UNSAFE_TAGS = (
    "intrusive",
    "dos",
    "fuzz",
    "fuzzing",
    "bruteforce",
    "brute-force",
    "default-login",
    "oast",
)
SEVERITIES = "low,medium,high,critical"
LOCAL_RATE = 50
PUBLIC_RATE = 5

SPEC = TOOLS[UNIT_ID]  # version range 3.x lives in the shared registry (FX-006)


def build_args(
    target: str,
    *,
    rate_limit: int,
    templates: Sequence[Path] = (),
    protocols: str = "http,dns",
) -> list[str]:
    args = ["-u", target]
    for template in templates:
        args += ["-t", str(template)]
    if not templates:
        args += ["-tags", ",".join(SAFE_TAGS)]
    args += [
        "-etags",
        ",".join(UNSAFE_TAGS),
        "-pt",
        protocols,
        "-severity",
        SEVERITIES,
        "-jsonl",
        "-or",  # omit request/response pairs (may contain cookies/tokens)
        "-ot",  # omit the encoded template
        "-silent",
        "-nc",
        "-ni",  # no interactsh / OAST callbacks to external servers
        "-duc",  # no update check
        "-rl",
        str(rate_limit),
        "-timeout",
        "10",
    ]
    return args


def run(
    target: str,
    *,
    templates: Sequence[Path] = (),
    include_dns: bool = True,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
    resolve: ResolveFn = system_resolve,
) -> UnitResult:
    """Run the curated, non-intrusive Nuclei templates against `target`. Never raises."""
    started = time.monotonic()
    if urlsplit(target).scheme not in ("http", "https"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"])
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is not ToolMode.BINARY or resolved.executable is None:
        note = (
            "Nuclei via Docker isn't supported yet (templates would be re-downloaded every run)"
            if resolved.mode is ToolMode.DOCKER
            else f"nuclei {resolved.note}"
        )
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=note)

    target_class = classify_host(target_host(target), resolve)
    if target_class is TargetClass.UNRESOLVED:
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"cannot resolve {target}"])
    local = target_class in (TargetClass.LOOPBACK, TargetClass.PRIVATE)
    protocols = "http,dns" if include_dns and not local else "http"
    args = build_args(
        target,
        rate_limit=LOCAL_RATE if local else PUBLIC_RATE,
        templates=templates,
        protocols=protocols,
    )
    proc = run_command([resolved.executable, *args], timeout=timeout)
    duration = time.monotonic() - started
    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"nuclei could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"nuclei timed out after {timeout:.0f}s"],
            duration_s=duration,
        )
    stderr = proc.stderr.strip()
    # Checked before the exit code: Nuclei 3.11 exits 1 with "[FTL] ... no templates provided".
    if "no templates provided" in stderr.lower() or "could not find template" in stderr.lower():
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note="nuclei templates are missing; run `nuclei -update-templates` once",
            duration_s=duration,
        )
    if proc.returncode != 0:
        last = stderr.splitlines()[-1:] or ["no error output"]
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"nuclei exited with code {proc.returncode}: {last[0][:300]}"],
            duration_s=duration,
        )

    parsed = parse(proc.stdout)
    version = resolved.version or "unknown version"
    note = (
        f"nuclei {version} (safe templates: {', '.join(SAFE_TAGS)}; "
        f"{'local' if local else 'public'} rate {LOCAL_RATE if local else PUBLIC_RATE}/s): "
        f"{len(parsed.findings)} findings"
    )
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )
