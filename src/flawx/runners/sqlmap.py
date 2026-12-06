"""sqlmap runner (`--deep` only, gated by safety guard). Task: FX-061.

Binary/pip only (no official Docker image, ADR-002). Runs non-interactively (`--batch`) against
parameterized endpoints collected from HAR, OpenAPI and the static code route map (`zap_seed`).

Auth (`FX-ACT-005`): `url.auth` headers and cookies are placed inside the temporary `0600` HAR
file passed via `-l`, never on the command line.
Safety (`ADR-006`): gated unit in `deep` profile (or `url.active: true`), loopback/private or
owned + `--i-own-this` only.
"""

from __future__ import annotations

import json
import re
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

from flawx.config import Config
from flawx.models import CoverageStatus
from flawx.parsers.sqlmap import parse
from flawx.runners.base import TOOLS, ToolMode, ToolResolver, UnitResult, run_command
from flawx.runners.zap_seed import ZapSeed, collect_seeds

UNIT_ID = "sqlmap"
TESTED_VERSION = "1.10.12"
DEFAULT_TIMEOUT_S = 900.0
MAX_TARGETS = 25
_CRITICAL_RE = re.compile(r"\[CRITICAL\]\s*(.+)")

SPEC = TOOLS[UNIT_ID]


def build_har_payload(
    target: str,
    seeds: Sequence[ZapSeed],
    *,
    headers: Mapping[str, str] | None = None,
    cookies: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Build a minimal HAR 1.2 document for `sqlmap -l`, including auth headers in the file."""
    parts = urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    auth_headers: list[dict[str, str]] = [
        {"name": k, "value": v} for k, v in (headers or {}).items() if k
    ]
    if cookies:
        auth_headers.append(
            {"name": "Cookie", "value": "; ".join(f"{k}={v}" for k, v in cookies.items())}
        )

    entries: list[dict[str, object]] = []
    for seed in seeds[:MAX_TARGETS]:
        path = seed.path if seed.path.startswith("/") else f"/{seed.path}"
        req: dict[str, object] = {
            "method": seed.method,
            "url": origin + path,
            "headers": list(auth_headers),
        }
        if seed.body and seed.method in ("POST", "PUT", "PATCH"):
            req["postData"] = {
                "mimeType": seed.content_type or "application/json",
                "text": seed.body,
            }
        entries.append({"request": req, "response": {"status": 200}})
    return {"log": {"version": "1.2", "entries": entries}}


def select_targets(
    target: str,
    config: Config | None,
    code_roots: Sequence[Path],
) -> tuple[list[ZapSeed], list[str]]:
    """Select parameterized GET/POST seeds for sqlmap (or fall back to the target URL)."""
    if config is not None:
        seeds, errors = collect_seeds(target, config, code_roots, include_unsafe=True)
    else:
        seeds, errors = [], []
    parameterized = [
        s
        for s in seeds
        if "?" in s.path or (s.body is not None and s.body.strip() not in ("", "{}"))
    ]
    if not parameterized:
        parts = urlsplit(target)
        fallback_path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        parameterized = [ZapSeed("GET", fallback_path)]
    return parameterized[:MAX_TARGETS], errors


def build_args(
    har_file: Path, out_dir: Path, results_csv: Path, *, forms: bool = False
) -> list[str]:
    args = [
        "-l",
        str(har_file),
        "--batch",
        "--disable-coloring",
        "--flush-session",
        "--answers=follow=N,exploit=N",
        "--level=1",
        "--risk=1",
        "--timeout=10",
        "--retries=1",
        f"--output-dir={out_dir}",
        f"--results-file={results_csv}",
    ]
    if forms:
        args.append("--forms")
    return args


def run(
    target: str,
    *,
    config: Config | None = None,
    code_roots: Sequence[Path] = (),
    headers: Mapping[str, str] | None = None,
    cookies: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    resolver: ToolResolver | None = None,
) -> UnitResult:
    """Run sqlmap against parameterized endpoints on `target`. Never raises."""
    started = time.monotonic()
    if urlsplit(target).scheme not in ("http", "https"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"])
    resolved = (resolver or ToolResolver()).resolve(SPEC)
    if resolved.mode is not ToolMode.BINARY or resolved.executable is None:
        note = (
            "sqlmap has no official Docker image; install with `pip install sqlmap`"
            if resolved.mode is ToolMode.DOCKER
            else f"sqlmap {resolved.note}"
        )
        return UnitResult(status=CoverageStatus.SKIPPED, coverage_note=note)

    seeds, seed_errors = select_targets(target, config, code_roots)
    use_forms = len(seeds) == 1 and "?" not in seeds[0].path and not seeds[0].body
    eff_headers = headers if headers is not None else (config.url.auth.headers if config else {})
    eff_cookies = cookies if cookies is not None else (config.url.auth.cookies if config else {})
    har_payload = build_har_payload(target, seeds, headers=eff_headers, cookies=eff_cookies)

    with tempfile.TemporaryDirectory(prefix="flawx-sqlmap-") as tmp:
        work = Path(tmp)
        har_file = work / "targets.har"
        har_file.write_text(json.dumps(har_payload), encoding="utf-8")
        har_file.chmod(0o600)
        out_dir = work / "out"
        out_dir.mkdir()
        results_csv = work / "results.csv"
        args = build_args(har_file, out_dir, results_csv, forms=use_forms)
        proc = run_command([resolved.executable, *args], timeout=timeout)
        csv_text = (
            results_csv.read_text(encoding="utf-8", errors="replace")
            if results_csv.is_file()
            else ""
        )

    duration = time.monotonic() - started
    if proc.error is not None:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"sqlmap could not start: {proc.error}"],
            duration_s=duration,
        )
    if proc.timed_out:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"sqlmap timed out after {timeout:.0f}s"],
            duration_s=duration,
        )
    crit = _CRITICAL_RE.search(f"{proc.stdout}\n{proc.stderr}")
    if proc.returncode != 0 or (not csv_text and crit is not None):
        msg = (
            crit.group(1).strip()
            if crit
            else ((proc.stderr.strip() or proc.stdout.strip()).splitlines()[-1:] or ["no output"])[
                0
            ]
        )
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"sqlmap failed: {msg[:300]}"],
            duration_s=duration,
        )

    parsed = parse(csv_text)
    version = resolved.version or "unknown version"
    auth_note = ", authenticated" if (eff_headers or eff_cookies) else ""
    note = f"sqlmap {version} ({len(seeds)} target(s){auth_note}): {len(parsed.findings)} findings"
    return UnitResult(
        findings=parsed.findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=[*seed_errors, *parsed.errors],
        duration_s=duration,
    )
