"""Typer CLI entry point: `flawx scan`, `flawx ui`, `flawx doctor`, `flawx version`.

Tasks: FX-001 (bootstrap), FX-004 (doctor), FX-020 (scan wiring), FX-030 (ui).
The CLI is thin: no business logic here. Commands and flags are a CONTRACT (AGENTS.md 3.1).
"""

from __future__ import annotations

import dataclasses
import json
import time
import webbrowser
from pathlib import Path
from typing import Annotated, get_args

import typer
from rich.console import Console
from rich.table import Table

from flawx import __version__
from flawx.config import ConfigError, ReportFormat, load_config
from flawx.core.baseline import write_baseline
from flawx.core.pipeline import (
    REPORT_FILES,
    ScanOutcome,
    baseline_path,
    failing_findings,
    run_scan,
    write_reports,
)
from flawx.log import setup_logging
from flawx.models import CoverageStatus, FindingStatus, Profile, Severity
from flawx.report.html import format_location
from flawx.runners.base import TOOLS, ToolMode, ToolResolver
from flawx.storage.db import StorageError, Store

app = typer.Typer(
    name="flawx",
    help="FlawX: local-first security scanner for web apps.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _not_implemented(command: str, task_id: str) -> None:
    err_console.print(f"[yellow]`flawx {command}` is not implemented yet ({task_id}).[/yellow]")
    raise typer.Exit(code=1)


@app.callback()
def main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show debug logging.")] = False,
) -> None:
    """FlawX: local-first security scanner for web apps."""
    setup_logging(verbose)


@app.command()
def version() -> None:
    """Print the FlawX version."""
    console.print(f"flawx {__version__}")


@app.command()
def scan(
    path: Annotated[
        Path, typer.Argument(help="Project directory to scan (code, deps, secrets).")
    ] = Path("."),
    url: Annotated[
        list[str] | None, typer.Option("--url", help="Running web app URL to scan (repeatable).")
    ] = None,
    image: Annotated[
        list[str] | None,
        typer.Option("--image", help="Local container image to scan, e.g. myapp:1.2 (repeatable)."),
    ] = None,
    profile: Annotated[
        Profile | None, typer.Option("--profile", "-p", help="quick, standard or deep.")
    ] = None,
    config_file: Annotated[
        Path | None, typer.Option("--config", "-c", help="flawx.yml to use.")
    ] = None,
    formats: Annotated[
        list[str] | None,
        typer.Option(
            "--format", "-f", help="Report format: html, json, sarif, markdown, badge (repeatable)."
        ),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Report folder (relative to PATH).")
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option("--fail-on", help="Exit 1 if a finding is at or above this severity."),
    ] = None,
    i_own_this: Annotated[
        bool,
        typer.Option("--i-own-this", help="Confirm you may actively test url.owned_domains."),
    ] = False,
    no_save: Annotated[
        bool, typer.Option("--no-save", help="Don't store this scan in the local history.")
    ] = False,
    update_baseline: Annotated[
        bool,
        typer.Option(
            "--update-baseline",
            help="Accept the current findings: write them to the baseline file (see flawx.yml).",
        ),
    ] = False,
) -> None:
    """Scan a project directory and/or a running URL.

    Exit codes: 0 = OK, 1 = findings at or above --fail-on, 2 = error or nothing was scanned.
    """
    root = path.resolve()
    if not root.is_dir():
        err_console.print(f"[red]Not a directory: {path}[/red]")
        raise typer.Exit(code=EXIT_ERROR)

    overrides: dict[str, object] = {}
    if profile is not None:
        overrides["profile"] = profile.value
    if formats:
        unknown = sorted(set(formats) - set(get_args(ReportFormat)))
        if unknown:
            err_console.print(f"[red]Unknown report format(s): {', '.join(unknown)}[/red]")
            raise typer.Exit(code=EXIT_ERROR)
        overrides["report.formats"] = formats
    if output is not None:
        overrides["report.output_dir"] = str(output)
    if fail_on is not None:
        overrides["fail_on"] = fail_on.value
    try:
        config = load_config(root, config_file, overrides)
    except ConfigError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_ERROR) from exc
    if url:
        targets = [*config.url.targets, *(u for u in url if u not in config.url.targets)]
        config = config.model_copy(
            update={"url": config.url.model_copy(update={"targets": targets})}
        )
    if image:
        images = [*config.image.targets, *(i for i in image if i not in config.image.targets)]
        config = config.model_copy(
            update={"image": config.image.model_copy(update={"targets": images})}
        )

    store = None
    if not no_save:
        try:
            store = Store()
        except StorageError as exc:
            err_console.print(f"[yellow]Scan history disabled: {exc}[/yellow]")

    console.print(f"Scanning [bold]{root}[/bold] ({config.profile.value} profile)...")
    try:
        outcome = run_scan(root, config, confirmed=i_own_this, store=store)
    except StorageError as exc:
        err_console.print(f"[red]Could not save the scan: {exc}[/red]")
        raise typer.Exit(code=EXIT_ERROR) from exc
    finally:
        if store is not None:
            store.close()

    output_dir = config.report.output_dir
    if not output_dir.is_absolute():
        output_dir = root / output_dir
    reports = write_reports(outcome.scan, config.report.formats, output_dir, root)
    _print_summary(outcome, reports, saved=store is not None)
    for warning in outcome.ignore_errors:
        err_console.print(f"[yellow].flawxignore: {warning}[/yellow]")
    if outcome.expired_ignores:
        lines = ", ".join(str(r.line) for r in outcome.expired_ignores)
        err_console.print(
            f"[yellow]{len(outcome.expired_ignores)} expired .flawxignore rule(s) "
            f"(line {lines}) no longer apply.[/yellow]"
        )
    if update_baseline and outcome.anything_ran:
        target = baseline_path(root, config)
        count = write_baseline(outcome.scan.findings, target)
        console.print(f"Baseline updated: {count} finding(s) accepted in {target}")

    if not outcome.anything_ran:
        err_console.print(
            "[red]Nothing was scanned: every check was skipped or failed "
            "(run `flawx doctor`).[/red]"
        )
        raise typer.Exit(code=EXIT_ERROR)
    if update_baseline:
        return  # the findings were just accepted
    new_only = outcome.baseline_found
    failing = failing_findings(outcome.scan, config.fail_on, new_only=new_only)
    if failing:
        kind = "new finding(s)" if new_only else "finding(s)"
        console.print(
            f"[red]{len(failing)} {kind} at or above '{config.fail_on.value}' "
            "(--fail-on): exit code 1[/red]"
        )
        raise typer.Exit(code=EXIT_FINDINGS)


_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
_STATUS_STYLE = {
    CoverageStatus.RAN: "green",
    CoverageStatus.SKIPPED: "yellow",
    CoverageStatus.FAILED: "red",
}
TOP_FINDINGS = 10
TITLE_WIDTH = 80


def _shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3].rstrip() + "..."


def _print_summary(outcome: ScanOutcome, reports: dict[str, Path], *, saved: bool) -> None:
    scan = outcome.scan
    counts = "  ".join(
        f"[{_SEVERITY_STYLE[sev]}]{sev.value} {n}[/{_SEVERITY_STYLE[sev]}]"
        for sev, n in scan.summary.items()
    )
    console.print()
    console.print(f"[bold]Grade {scan.grade.value}[/bold]   {counts}")
    statuses = outcome.status_counts()
    parts = [f"{n} {status.value}" for status, n in statuses.items() if n]
    if outcome.baseline_found or statuses[FindingStatus.IGNORED]:
        console.print(", ".join(parts) + ("" if outcome.baseline_found else "  (no baseline yet)"))

    shown = [f for f in scan.findings if f.status is not FindingStatus.FIXED]
    if outcome.baseline_found:  # new findings first (stable: keeps the risk order within groups)
        shown.sort(key=lambda f: f.status is not FindingStatus.NEW)
    if shown:
        table = Table(title=f"Top findings ({len(shown)} total)", show_lines=False)
        table.add_column("Severity")
        table.add_column("Rule")
        table.add_column("Title", overflow="fold")
        table.add_column("Location", overflow="fold")
        for finding in shown[:TOP_FINDINGS]:
            style = _SEVERITY_STYLE[finding.severity]
            status = ""
            if finding.status is FindingStatus.IGNORED:
                status = " (ignored)"
            elif finding.status is FindingStatus.NEW and outcome.baseline_found:
                status = " (new)"
            table.add_row(
                f"[{style}]{finding.severity.value}[/{style}]",
                finding.rule_id,
                _shorten(finding.title, TITLE_WIDTH) + status,
                format_location(finding.location),
            )
        console.print(table)
        if len(shown) > TOP_FINDINGS:
            console.print(f"... and {len(shown) - TOP_FINDINGS} more in the report.")
    else:
        console.print("No findings.")

    coverage = Table(title="Coverage")
    coverage.add_column("Unit")
    coverage.add_column("Status")
    coverage.add_column("Time", justify="right")
    coverage.add_column("Note", overflow="fold")
    for entry in scan.coverage:
        style = _STATUS_STYLE[entry.status]
        coverage.add_row(
            entry.unit,
            f"[{style}]{entry.status.value}[/{style}]",
            f"{entry.duration_s:.1f}s",
            entry.note,
        )
    console.print(coverage)

    for fmt, report_path in reports.items():
        console.print(f"{fmt.upper()} report: {report_path}")
    if saved:
        console.print(f"Saved to history as scan {scan.id}")


@app.command()
def ui(
    port: Annotated[
        int, typer.Option("--port", help="Port on 127.0.0.1.", min=1, max=65535)
    ] = 7878,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Don't open the browser automatically.")
    ] = False,
) -> None:
    """Start the local dashboard (127.0.0.1 only). Stop it with Ctrl+C."""
    from flawx.dashboard.app import create_app

    url = f"http://127.0.0.1:{port}/"
    try:
        application = create_app(port=port)
    except StorageError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_ERROR) from exc
    console.print(f"FlawX dashboard: [bold]{url}[/bold]  (only reachable from this computer)")
    console.print("Press Ctrl+C to stop.")
    if not no_browser:
        webbrowser.open(url)
    serve(application, port)


def serve(application: object, port: int) -> None:
    """Run the dashboard with uvicorn on 127.0.0.1 (separate so tests can replace it)."""
    import uvicorn

    uvicorn.run(application, host="127.0.0.1", port=port, log_level="warning", access_log=False)  # type: ignore[arg-type]


@app.command()
def watch(
    path: Annotated[Path, typer.Argument(help="Project folder to watch.")] = Path("."),
    profile: Annotated[
        Profile, typer.Option("--profile", "-p", help="Scan profile for each run.")
    ] = Profile.QUICK,
    config_file: Annotated[
        Path | None, typer.Option("--config", "-c", help="flawx.yml to use.")
    ] = None,
    interval: Annotated[
        float, typer.Option("--interval", min=0.5, help="Seconds between file checks.")
    ] = 2.0,
) -> None:
    """Re-scan the code whenever files change (Ctrl+C to stop). Nothing is saved (ADR-020)."""
    from flawx.core.watch import Delta
    from flawx.core.watch import watch as watch_loop
    from flawx.models import Scan

    root = path.resolve()
    if not root.is_dir():
        err_console.print(f"[red]Not a directory: {path}[/red]")
        raise typer.Exit(code=EXIT_ERROR)
    try:
        config = load_config(root, config_file, {"profile": profile.value})
    except ConfigError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_ERROR) from exc
    # Code only: hitting URL targets on every save would be noisy and slow.
    config = config.model_copy(update={"url": config.url.model_copy(update={"targets": []})})

    def scan_once() -> Scan:
        return run_scan(root, config).scan

    def report(changes: list[str], scan: Scan, delta: Delta) -> None:
        stamp = time.strftime("%H:%M:%S")
        if changes:
            shown = ", ".join(changes[:3]) + (f" (+{len(changes) - 3})" if len(changes) > 3 else "")
            console.print(f"\n[dim]{stamp}[/dim] changed: {shown}")
        console.print(
            f"[dim]{stamp}[/dim] [bold]Grade {scan.grade.value}[/bold]: "
            f"{len(delta.appeared)} new, {len(delta.resolved)} resolved"
        )
        for f in delta.appeared[:TOP_FINDINGS]:
            style = _SEVERITY_STYLE[f.severity]
            console.print(
                f"  [{style}]+ {f.severity.value}[/{style}] {f.rule_id} "
                f"{_shorten(f.title, 60)} ({format_location(f.location)})"
            )
        for f in delta.resolved[:TOP_FINDINGS]:
            console.print(f"  [green]- fixed[/green] {f.rule_id} ({format_location(f.location)})")

    console.print(
        f"Watching [bold]{root}[/bold] ({config.profile.value} profile, every {interval:g}s). "
        "Ctrl+C to stop."
    )
    try:
        watch_loop(root, config.code.exclude, scan_once, report, interval=interval)
    except KeyboardInterrupt:
        console.print("Stopped.")


@app.command()
def fix(
    path: Annotated[Path, typer.Argument(help="Project folder.")] = Path("."),
    config_file: Annotated[
        Path | None, typer.Option("--config", "-c", help="flawx.yml to use.")
    ] = None,
    report: Annotated[
        Path | None,
        typer.Option(
            "--from",
            help="JSON report with dependency findings (default: <output_dir>/flawx-results.json).",
        ),
    ] = None,
    patch_file: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Patch file (default: <output_dir>/flawx-fix.patch)."),
    ] = None,
) -> None:
    """Write safe, mechanical fixes as a patch file. Never edits your code (ADR-021)."""
    from flawx.core.fix import plan_fixes
    from flawx.report.json_out import load_json

    root = path.resolve()
    if not root.is_dir():
        err_console.print(f"[red]Not a directory: {path}[/red]")
        raise typer.Exit(code=EXIT_ERROR)
    try:
        config = load_config(root, config_file, {})
    except ConfigError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_ERROR) from exc
    output_dir = config.report.output_dir
    if not output_dir.is_absolute():
        output_dir = root / output_dir
    report_path = report or output_dir / REPORT_FILES["json"]
    findings = []
    if report_path.is_file():
        try:
            findings = load_json(report_path).findings
        except ValueError as exc:
            err_console.print(f"[red]Cannot read {report_path}: {exc}[/red]")
            raise typer.Exit(code=EXIT_ERROR) from exc
    elif report is not None:
        err_console.print(f"[red]No such report: {report}[/red]")
        raise typer.Exit(code=EXIT_ERROR)
    else:
        console.print(
            "[dim]No JSON report found, so no dependency bumps "
            "(run `flawx scan -f json` first).[/dim]"
        )

    plan = plan_fixes(root, findings, config.code.exclude)
    patch = plan.patch()
    if not patch:
        console.print("Nothing to fix mechanically.")
        return
    target = patch_file or output_dir / "flawx-fix.patch"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(patch, encoding="utf-8", newline="")
    table = Table(title=f"Proposed fixes ({len(plan.changes)})")
    for column in ("Fix", "File", "Change"):
        table.add_column(column, overflow="fold")
    for change in plan.changes:
        table.add_row(change.fixer, change.path, change.summary)
    console.print(table)
    for note in plan.notes:
        console.print(f"[yellow]{note}[/yellow]")
    console.print(
        f"Patch written to {target}. Nothing was changed. Review it, then apply with "
        f"`git apply {target}`."
    )


@app.command()
def routes(
    path: Annotated[Path, typer.Argument(help="Project folder.")] = Path("."),
    config_file: Annotated[
        Path | None, typer.Option("--config", "-c", help="flawx.yml to use.")
    ] = None,
    unauthenticated: Annotated[
        bool, typer.Option("--unauthenticated", "-u", help="Only routes with no auth check found.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON instead of a table.")] = False,
) -> None:
    """List HTTP routes defined in Express/Next.js code and whether they check auth (ADR-017)."""
    from flawx.checks.code.routes import route_map

    root = path.resolve()
    if not root.is_dir():
        err_console.print(f"[red]Not a folder: {path}[/red]")
        raise typer.Exit(code=EXIT_ERROR)
    try:
        config = load_config(root, config_file, {})
    except ConfigError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=EXIT_ERROR) from exc
    found = route_map(root, config.code.exclude)
    if unauthenticated:
        found = [r for r in found if r.auth is False]
    if as_json:
        rows = [dataclasses.asdict(r) for r in found]
        typer.echo(json.dumps(rows, indent=2))
        return
    if not found:
        console.print("No routes found.")
        return
    table = Table(title=f"Routes ({len(found)})")
    for column in ("Method", "Path", "Auth", "Where", "Middleware"):
        table.add_column(column, overflow="fold")
    labels = {True: "[green]yes[/green]", False: "[red]none found[/red]", None: "?"}
    for r in found:
        table.add_row(
            r.method, r.path, labels[r.auth], f"{r.file}:{r.line}", ", ".join(r.middleware)
        )
    console.print(table)
    open_routes = sum(1 for r in found if r.auth is False)
    if open_routes:
        console.print(
            f"{open_routes} route(s) with no auth check found (a heuristic: check each one)."
        )


@app.command()
def doctor() -> None:
    """Show which external tools are available and how they will run."""
    resolver = ToolResolver()
    docker = resolver.docker_path()
    console.print(f"Docker: {docker if docker else '[yellow]not found[/yellow]'}")

    table = Table(title="External tools")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Version")
    table.add_column("Supported")
    table.add_column("Details", overflow="fold")
    styles = {ToolMode.BINARY: "green", ToolMode.DOCKER: "cyan", ToolMode.MISSING: "red"}
    missing = 0
    for spec in TOOLS.values():
        resolved = resolver.resolve(spec)
        if resolved.mode is ToolMode.BINARY:
            details = resolved.executable or ""
            if resolved.note:
                details += f" ({resolved.note})"
        elif resolved.mode is ToolMode.DOCKER:
            details = f"via Docker image {resolved.image}"
            if resolved.note:
                details += f" ({resolved.note})"
        else:
            missing += 1
            details = resolved.note
        style = styles[resolved.mode]
        table.add_row(
            spec.name,
            f"[{style}]{resolved.mode.value}[/{style}]",
            resolved.version or ("-" if resolved.mode is not ToolMode.BINARY else "?"),
            spec.version_range if spec.version_args else "-",
            details,
        )
    console.print(table)
    if missing:
        console.print(f"{missing} tool(s) missing: scans skip them and say so in the report.")
