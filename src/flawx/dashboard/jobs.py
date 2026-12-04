"""Scans started from the dashboard, run in a background thread. Task: FX-034.

One scan at a time, because the tools are CPU- and disk-heavy, and two scans of one project would
race. A job runs `core.pipeline.run_scan` (the same pipeline as `flawx scan`), saves the scan to
the history and records live progress through the orchestrator's `ProgressListener` hook.
UI scans never write report files into the scanned project; the dashboard renders them from the
history instead.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from flawx.config import Config, ConfigError, load_config
from flawx.core.orchestrator import Unit
from flawx.core.pipeline import run_scan
from flawx.models import CoverageEntry, Profile
from flawx.storage.db import StorageError, Store

log = logging.getLogger(__name__)

UnitsFactory = Callable[[], Sequence[Unit]]


class JobState(StrEnum):
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class ScanBusyError(RuntimeError):
    """Another dashboard scan is still running."""


@dataclass
class ScanJob:
    id: str
    path: Path
    profile: Profile | None
    started_at: datetime
    state: JobState = JobState.RUNNING
    planned: list[str] = field(default_factory=list)
    done: list[CoverageEntry] = field(default_factory=list)
    skipped: list[CoverageEntry] = field(default_factory=list)
    scan_id: str | None = None
    error: str | None = None
    finished_at: datetime | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    # ProgressListener -------------------------------------------------------------------------
    def planned_units(self, labels: list[str], skipped: list[CoverageEntry]) -> None:
        with self._lock:
            self.planned = list(labels)
            self.skipped = list(skipped)

    def unit_done(self, entry: CoverageEntry) -> None:
        with self._lock:
            self.done.append(entry)

    def snapshot(self) -> ScanJob:
        """A consistent copy for rendering while the scan thread keeps writing."""
        with self._lock:
            return ScanJob(
                id=self.id,
                path=self.path,
                profile=self.profile,
                started_at=self.started_at,
                state=self.state,
                planned=list(self.planned),
                done=list(self.done),
                skipped=list(self.skipped),
                scan_id=self.scan_id,
                error=self.error,
                finished_at=self.finished_at,
            )

    @property
    def running_units(self) -> list[str]:
        finished = {e.unit for e in self.done}
        return [label for label in self.planned if label not in finished]


class _Listener:
    """Adapts the orchestrator's `ProgressListener` protocol to a ScanJob."""

    def __init__(self, job: ScanJob) -> None:
        self._job = job

    def planned(self, labels: list[str], skipped: list[CoverageEntry]) -> None:
        self._job.planned_units(labels, skipped)

    def unit_done(self, entry: CoverageEntry) -> None:
        self._job.unit_done(entry)


class ScanManager:
    """Starts and tracks dashboard scans. Thread-safe."""

    def __init__(self, db_path: Path, units: UnitsFactory | None = None) -> None:
        self._db_path = db_path
        self._units = units
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
        return job.snapshot() if job else None

    def active(self) -> ScanJob | None:
        with self._lock:
            running = [j for j in self._jobs.values() if j.state is JobState.RUNNING]
        return running[0].snapshot() if running else None

    def start(self, path: Path, profile: Profile | None = None) -> ScanJob:
        """Validate and start a scan. Raises ValueError (bad input) or ScanBusyError."""
        root = path.expanduser()
        if not root.is_absolute():
            raise ValueError("Enter the full path of the folder, e.g. C:\\code\\my-app")
        if not root.is_dir():
            raise ValueError(f"Folder not found: {root}")
        try:
            config = load_config(root.resolve())
        except ConfigError as exc:
            raise ValueError(str(exc)) from exc
        with self._lock:
            if any(j.state is JobState.RUNNING for j in self._jobs.values()):
                raise ScanBusyError("A scan is already running. Wait for it to finish.")
            job = ScanJob(
                id=uuid.uuid4().hex,
                path=root.resolve(),
                profile=profile,
                started_at=datetime.now(UTC),
            )
            self._jobs[job.id] = job
        thread = threading.Thread(
            target=self._run, args=(job, config), name=f"flawx-ui-scan-{job.id[:8]}", daemon=True
        )
        thread.start()
        return job.snapshot()

    def _run(self, job: ScanJob, config: Config) -> None:
        try:
            units = list(self._units()) if self._units is not None else None
            with Store(self._db_path) as store:
                outcome = run_scan(
                    job.path,
                    config,
                    profile=job.profile,
                    units=units,
                    store=store,
                    progress=_Listener(job),
                )
            with job._lock:
                job.scan_id = outcome.scan.id
                job.state = JobState.DONE
        except (StorageError, OSError, ValueError) as exc:
            log.exception("dashboard scan failed")
            with job._lock:
                job.error = str(exc)
                job.state = JobState.FAILED
        except Exception as exc:  # never let a scan thread die silently
            log.exception("dashboard scan crashed")
            with job._lock:
                job.error = f"{type(exc).__name__}: {exc}"
                job.state = JobState.FAILED
        finally:
            with job._lock:
                job.finished_at = datetime.now(UTC)
