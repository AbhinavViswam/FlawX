"""Typer CLI entry point: `flawx scan`, `flawx ui`, `flawx doctor`, `flawx version`.

Tasks: FX-001 (bootstrap), FX-004 (doctor), FX-020 (scan wiring), FX-030 (ui).
The CLI is thin: no business logic here. Commands and flags are a CONTRACT (AGENTS.md 3.1).
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from flawx import __version__
from flawx.log import setup_logging
from flawx.runners.base import TOOLS, ToolMode, ToolResolver

app = typer.Typer(
    name="flawx",
    help="FlawX: local-first security scanner for web apps.",
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
err_console = Console(stderr=True)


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
        Path | None, typer.Argument(help="Project directory to scan (code, deps, secrets).")
    ] = None,
    url: Annotated[str | None, typer.Option("--url", help="Running web app URL to scan.")] = None,
) -> None:
    """Scan a project directory and/or a running URL."""
    _not_implemented("scan", "FX-020")


@app.command()
def ui() -> None:
    """Start the local dashboard (127.0.0.1 only)."""
    _not_implemented("ui", "FX-030")


@app.command()
def doctor() -> None:
    """Show which external tools are available and how they will run."""
    resolver = ToolResolver()
    docker = resolver.docker_path()
    console.print(f"Docker: {docker if docker else '[yellow]not found[/yellow]'}")

    table = Table(title="External tools")
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Details", overflow="fold")
    styles = {ToolMode.BINARY: "green", ToolMode.DOCKER: "cyan", ToolMode.MISSING: "red"}
    missing = 0
    for spec in TOOLS.values():
        resolved = resolver.resolve(spec)
        if resolved.mode is ToolMode.BINARY:
            details = resolved.executable or ""
        elif resolved.mode is ToolMode.DOCKER:
            details = f"via Docker image {resolved.image}"
            if resolved.note:
                details += f" ({resolved.note})"
        else:
            missing += 1
            details = resolved.note
        style = styles[resolved.mode]
        table.add_row(spec.name, f"[{style}]{resolved.mode.value}[/{style}]", details)
    console.print(table)
    if missing:
        console.print(f"{missing} tool(s) missing: scans skip them and say so in the report.")
