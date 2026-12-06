"""Nuclei runner with curated safe and gated intrusive templates. Tasks: FX-046, FX-038, FX-066.

Runs `nuclei -u <target> -jsonl ...` with the community templates (`nuclei -update-templates`
or mounted into `$FLAWX_HOME/cache/nuclei-templates` in Docker), plus optional FlawX templates
from `rules/nuclei/` passed via `-t` alongside the community set:

- Safe unit (`nuclei`, FX-046): `SAFE_TAGS` (`exposure, misconfig, panel, cve, config, takeover`),
  excluding `UNSAFE_TAGS` (`intrusive, dos, fuzz, fuzzing, bruteforce, brute-force,
  default-login, oast`). Not gated.
- Intrusive unit (`nuclei-intrusive`, FX-066): `INTRUSIVE_TAGS` (`intrusive, fuzz, fuzzing,
  default-login`), excluding `dos` and `oast`. **Gated** by the orchestrator (ADR-006: local or
  owned + confirmed targets only, deep profile or `url.active`). Supports `url.auth` via a
  private `-H <headers_file>` (0600, never on command-line argv, FX-ACT-005). Results use
  `FX-ACT-002` and source `nuclei-intrusive`.

Privacy (ADR-007): `-ni` (no interactsh), `-duc` (no update check), `-or -ot` (omit raw bodies).
Politeness: `-rl` 50 req/s for loopback/private targets, 5 req/s for public ones.
Docker (FX-038): image pinned to `projectdiscovery/nuclei:v3.11.1`, mounting a persistent
templates directory at `/root/nuclei-templates` and rewriting localhost URLs to
`host.docker.internal`.
"""

from __future__ import annotations

import contextlib
import dataclasses
import os
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from flawx.core.safety import ResolveFn, TargetClass, classify_host, system_resolve, target_host
from flawx.models import CoverageStatus
from flawx.parsers.nuclei import SOURCE, UMBRELLA_RULE, parse
from flawx.runners.base import (
    DOCKER_DOWN_NOTE,
    TOOLS,
    Mount,
    ToolMode,
    ToolResolver,
    UnitResult,
    docker_daemon_down,
    rewrite_localhost_for_docker,
    run_command,
    run_docker,
)
from flawx.storage.db import flawx_home

UNIT_ID = "nuclei"
INTRUSIVE_UNIT_ID = "nuclei-intrusive"
INTRUSIVE_RULE = "FX-ACT-002"
TESTED_VERSION = "3.11.1"
IMAGE_TAG = "v3.11.1"
DEFAULT_TIMEOUT_S = 900.0
INTRUSIVE_TIMEOUT_S = 1200.0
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
INTRUSIVE_TAGS = ("intrusive", "fuzz", "fuzzing", "default-login")
INTRUSIVE_EXCLUDE_TAGS = ("dos", "oast", "bruteforce", "brute-force")
SEVERITIES = "low,medium,high,critical"
LOCAL_RATE = 50
PUBLIC_RATE = 5
RULES_ENV_VAR = "FLAWX_NUCLEI_RULES"
_CONTAINER_TEMPLATES = "/root/nuclei-templates"
_CONTAINER_CUSTOM = "/flawx-rules"
_CONTAINER_HEADERS_DIR = "/flawx-headers"

PACKAGED_RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "nuclei"
SOURCE_RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "nuclei"

SPEC = dataclasses.replace(TOOLS[UNIT_ID], image_tag=IMAGE_TAG)


def templates_cache_dir() -> Path:
    """Persistent Nuclei templates cache under `$FLAWX_HOME/cache/nuclei-templates`."""
    return flawx_home() / "cache" / "nuclei-templates"


def default_rules_dir() -> Path:
    """Where FlawX's own Nuclei templates live (env override -> packaged -> source tree)."""
    override = os.environ.get(RULES_ENV_VAR)
    if override:
        return Path(override)
    if PACKAGED_RULES_DIR.is_dir():
        return PACKAGED_RULES_DIR
    return SOURCE_RULES_DIR


def has_yaml_templates(directory: Path) -> bool:
    return directory.is_dir() and any(
        p.suffix.lower() in (".yaml", ".yml") for p in directory.rglob("*") if p.is_file()
    )


def _dir_nonempty(directory: Path) -> bool:
    try:
        return directory.is_dir() and any(directory.iterdir())
    except OSError:
        return False


def resolve_docker_templates_dir() -> tuple[Path, bool]:
    """Return `(host_dir, read_only)` for Docker `/root/nuclei-templates` mount.

    Prefers `$FLAWX_HOME/cache/nuclei-templates` if already populated; falls back to the user's
    `~/nuclei-templates` (mounted read-only) when populated; otherwise creates the cache dir.
    """
    cache = templates_cache_dir()
    if _dir_nonempty(cache):
        return cache, False
    home_templates = Path.home() / "nuclei-templates"
    if _dir_nonempty(home_templates):
        return home_templates, True
    cache.mkdir(parents=True, exist_ok=True)
    return cache, False


def auth_header_lines(headers: Mapping[str, str], cookies: Mapping[str, str]) -> list[str]:
    """Build `Header: Value` lines for Nuclei `-H <file>`, omitting control characters."""
    lines = [
        f"{name}: {value}"
        for name, value in headers.items()
        if name and not any(c in name or c in value for c in "\r\n")
    ]
    if cookies:
        cookie_val = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if "\r" not in cookie_val and "\n" not in cookie_val:
            lines.append(f"Cookie: {cookie_val}")
    return lines


@contextlib.contextmanager
def _headers_file(lines: Sequence[str]) -> Iterator[Path | None]:
    if not lines:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="flawx-nuclei-hdr-") as tmp:
        path = Path(tmp) / "headers.txt"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        path.chmod(0o600)
        yield path


def build_args(
    target: str,
    *,
    rate_limit: int,
    templates: Sequence[Path] = (),
    extra_templates: Sequence[str] = (),
    tags: Sequence[str] = SAFE_TAGS,
    exclude_tags: Sequence[str] = UNSAFE_TAGS,
    header_file: str | None = None,
    protocols: str = "http,dns",
) -> list[str]:
    args = ["-u", target]
    if templates:
        for template in templates:
            args += ["-t", str(template)]
    else:
        for extra in extra_templates:
            args += ["-t", extra]
        args += ["-tags", ",".join(tags)]
    if header_file:
        args += ["-H", header_file]
    args += [
        "-etags",
        ",".join(exclude_tags),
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


def _execute(
    target: str,
    *,
    tags: Sequence[str],
    exclude_tags: Sequence[str],
    templates: Sequence[Path] = (),
    include_dns: bool = True,
    rules_dir: Path | None = None,
    headers: Mapping[str, str] | None = None,
    cookies: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
    resolve: ResolveFn = system_resolve,
    umbrella: str = UMBRELLA_RULE,
    source: str = SOURCE,
    label: str = "safe templates",
) -> UnitResult:
    """Shared Nuclei runner for safe (`run`) and gated intrusive (`run_intrusive`) modes."""
    started = time.monotonic()
    if urlsplit(target).scheme not in ("http", "https"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"])
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is ToolMode.MISSING or resolved.executable is None:
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=f"nuclei {resolved.note}")

    target_class = classify_host(target_host(target), resolve)
    if target_class is TargetClass.UNRESOLVED:
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"cannot resolve {target}"])
    local = target_class in (TargetClass.LOOPBACK, TargetClass.PRIVATE)
    protocols = "http,dns" if include_dns and not local else "http"
    rate_limit = LOCAL_RATE if local else PUBLIC_RATE

    custom_dir = rules_dir if rules_dir is not None else default_rules_dir()
    has_custom = not templates and has_yaml_templates(custom_dir)
    hdr_lines = auth_header_lines(headers or {}, cookies or {})

    scan_url = target
    with _headers_file(hdr_lines) as host_hdr_file:
        if resolved.mode is ToolMode.DOCKER:
            scan_url = rewrite_localhost_for_docker(target)
            mounts: list[Mount] = []
            extra_templates: list[str] = []
            docker_templates = templates
            if not templates:
                host_tpl_dir, tpl_ro = resolve_docker_templates_dir()
                mounts.append(Mount(host_tpl_dir.resolve(), _CONTAINER_TEMPLATES, read_only=tpl_ro))
                if has_custom:
                    mounts.append(Mount(custom_dir.resolve(), _CONTAINER_CUSTOM, read_only=True))
                    # Passing -t <custom> alone overrides the default directory, so list both.
                    extra_templates = [_CONTAINER_TEMPLATES, _CONTAINER_CUSTOM]
            else:
                mounts = [
                    Mount(t.resolve(), f"/flawx-t-{i}", read_only=True)
                    for i, t in enumerate(templates)
                ]
                docker_templates = [Path(f"/flawx-t-{i}") for i in range(len(templates))]
            container_hdr: str | None = None
            if host_hdr_file is not None:
                mounts.append(
                    Mount(host_hdr_file.parent.resolve(), _CONTAINER_HEADERS_DIR, read_only=True)
                )
                container_hdr = f"{_CONTAINER_HEADERS_DIR}/{host_hdr_file.name}"
            args = build_args(
                scan_url,
                rate_limit=rate_limit,
                templates=docker_templates,
                extra_templates=extra_templates,
                tags=tags,
                exclude_tags=exclude_tags,
                header_file=container_hdr,
                protocols=protocols,
            )
            proc = run_docker(
                resolved.executable,
                resolved.image or SPEC.image_ref or "",
                args,
                timeout=timeout,
                mounts=mounts,
                network=True,
            )
        else:
            extra_templates = []
            if has_custom:
                community = Path.home() / "nuclei-templates"
                if _dir_nonempty(community):
                    extra_templates = [str(community), str(custom_dir)]
                else:
                    extra_templates = [str(custom_dir)]
            args = build_args(
                target,
                rate_limit=rate_limit,
                templates=templates,
                extra_templates=extra_templates,
                tags=tags,
                exclude_tags=exclude_tags,
                header_file=str(host_hdr_file) if host_hdr_file is not None else None,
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
    if resolved.mode is ToolMode.DOCKER and docker_daemon_down(proc):
        return UnitResult(
            status=CoverageStatus.SKIPPED,
            coverage_note=f"nuclei needs Docker: {DOCKER_DOWN_NOTE}",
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

    parsed = parse(
        proc.stdout, scanned_url=scan_url, original_url=target, umbrella=umbrella, source=source
    )
    version = resolved.version or (
        TESTED_VERSION if resolved.mode is ToolMode.DOCKER else "unknown version"
    )
    via = f" via Docker {resolved.image}" if resolved.mode is ToolMode.DOCKER else ""
    custom_note = " + FlawX rules" if has_custom else ""
    auth_note = ", authenticated" if hdr_lines else ""
    note = (
        f"nuclei {version}{via} ({label}: {', '.join(tags)}{custom_note}{auth_note}; "
        f"{'local' if local else 'public'} rate {rate_limit}/s): "
        f"{len(parsed.findings)} findings"
    )
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=parsed.errors,
        duration_s=duration,
    )


def run(
    target: str,
    *,
    templates: Sequence[Path] = (),
    include_dns: bool = True,
    rules_dir: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
    resolve: ResolveFn = system_resolve,
) -> UnitResult:
    """Run curated non-intrusive Nuclei templates (binary or Docker). Never raises."""
    return _execute(
        target,
        tags=SAFE_TAGS,
        exclude_tags=UNSAFE_TAGS,
        templates=templates,
        include_dns=include_dns,
        rules_dir=rules_dir,
        timeout=timeout,
        resolver=resolver,
        resolve=resolve,
        umbrella=UMBRELLA_RULE,
        source=SOURCE,
        label="safe templates",
    )


def run_intrusive(
    target: str,
    *,
    headers: Mapping[str, str] | None = None,
    cookies: Mapping[str, str] | None = None,
    templates: Sequence[Path] = (),
    rules_dir: Path | None = None,
    timeout: float = INTRUSIVE_TIMEOUT_S,
    resolver: ToolResolver | None = None,
    resolve: ResolveFn = system_resolve,
) -> UnitResult:
    """Run intrusive/fuzzing Nuclei templates (FX-ACT-002). Gated by the orchestrator (ADR-006)."""
    return _execute(
        target,
        tags=INTRUSIVE_TAGS,
        exclude_tags=INTRUSIVE_EXCLUDE_TAGS,
        templates=templates,
        include_dns=False,
        rules_dir=rules_dir,
        headers=headers,
        cookies=cookies,
        timeout=timeout,
        resolver=resolver,
        resolve=resolve,
        umbrella=INTRUSIVE_RULE,
        source=INTRUSIVE_UNIT_ID,
        label="intrusive templates",
    )
