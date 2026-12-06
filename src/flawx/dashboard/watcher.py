"""Single background project watcher for the dashboard. Task: FX-091.

Reuses `core/watch.py` (`quick` profile, interval >= 2 s, nothing saved to SQLite). At most one
watcher thread runs at a time, and it stops on Stop, when a full scan starts, or on app shutdown.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from flawx.models import Finding, Profile, Scan

if TYPE_CHECKING:
    from flawx.config import Config
    from flawx.core.orchestrator import Unit
    from flawx.core.watch import Delta, Snapshot

log = logging.getLogger(__name__)

MIN_INTERVAL_S = 2.0
UnitsFactory = Callable[[], Sequence["Unit"]]


@dataclass
class WatchState:
    running: bool = False
    project_root: Path | None = None
    interval_s: float = MIN_INTERVAL_S
    started_at: datetime | None = None
    last_run_at: datetime | None = None
    run_count: int = 0
    changed: list[str] = field(default_factory=list)
    appeared: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    error: str | None = None

    @property
    def label(self) -> str:
        if self.project_root is None:
            return ""
        return self.project_root.name or str(self.project_root)


class WatchManager:
    """Manages at most one active `core.watch` thread. Thread-safe."""

    def __init__(
        self,
        units: UnitsFactory | None = None,
        *,
        interval: float = MIN_INTERVAL_S,
        take_snapshot: Callable[[Path, Sequence[str]], Snapshot] | None = None,
    ) -> None:
        self._units = units
        self._interval = max(MIN_INTERVAL_S, interval)
        self._snapshot = take_snapshot
        self._lock = threading.Lock()
        self._state = WatchState(interval_s=self._interval)
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None

    def status(self) -> WatchState:
        with self._lock:
            return WatchState(
                running=self._state.running,
                project_root=self._state.project_root,
                interval_s=self._state.interval_s,
                started_at=self._state.started_at,
                last_run_at=self._state.last_run_at,
                run_count=self._state.run_count,
                changed=list(self._state.changed),
                appeared=list(self._state.appeared),
                resolved=list(self._state.resolved),
                error=self._state.error,
            )

    def is_running(self) -> bool:
        with self._lock:
            return self._state.running

    def start(self, project_root: Path) -> WatchState:
        """Start watching `project_root` (stopping any previous watcher first)."""
        expanded = project_root.expanduser()
        if not expanded.is_absolute():
            raise ValueError("Project path must be absolute.")
        if not expanded.is_dir():
            raise ValueError(f"Folder not found: {expanded}")
        root = expanded.resolve()
        try:
            from flawx.config import ConfigError, load_config

            config = load_config(root)
        except ConfigError as exc:
            raise ValueError(str(exc)) from exc
        # Code-only quick scans (ADR-020): never hit URL or image targets on file save
        watch_cfg = config.model_copy(
            update={
                "url": config.url.model_copy(update={"targets": []}),
                "image": config.image.model_copy(update={"targets": []}),
            }
        )

        self.stop()

        stop_event = threading.Event()
        with self._lock:
            self._stop_event = stop_event
            self._state = WatchState(
                running=True,
                project_root=root,
                interval_s=self._interval,
                started_at=datetime.now(UTC),
            )
            thread = threading.Thread(
                target=self._run,
                args=(root, watch_cfg, stop_event),
                name=f"flawx-ui-watch-{root.name[:16]}",
                daemon=True,
            )
            self._thread = thread
        thread.start()
        return self.status()

    def stop(self) -> WatchState:
        """Stop the active watcher (if any) and wait for its thread to finish."""
        with self._lock:
            event = self._stop_event
            thread = self._thread
            if event is not None:
                event.set()
            self._stop_event = None
            self._thread = None
            self._state.running = False
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        return self.status()

    def _run(self, root: Path, config: Config, stop_event: threading.Event) -> None:
        from flawx.core.pipeline import run_scan
        from flawx.core.watch import snapshot, watch

        def do_scan() -> Scan:
            units = list(self._units()) if self._units is not None else None
            return run_scan(
                root,
                config,
                profile=Profile.QUICK,
                units=units,
                store=None,
                cancel_event=stop_event,
            ).scan

        def on_report(changes: list[str], _scan: Scan, delta: Delta) -> None:
            with self._lock:
                self._state.last_run_at = datetime.now(UTC)
                self._state.run_count += 1
                self._state.changed = list(changes)
                self._state.appeared = list(delta.appeared)
                self._state.resolved = list(delta.resolved)

        try:
            watch(
                root,
                config.code.exclude,
                do_scan,
                on_report,
                interval=self._interval,
                take_snapshot=self._snapshot or snapshot,
                stop_event=stop_event,
            )
        except Exception as exc:  # never let a watcher thread crash silently
            log.exception("dashboard watcher failed")
            with self._lock:
                self._state.error = f"{type(exc).__name__}: {exc}"
        finally:
            with self._lock:
                if self._stop_event is stop_event:
                    self._state.running = False
                    self._stop_event = None
                    self._thread = None
