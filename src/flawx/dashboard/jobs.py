"""Scans started from the dashboard, run in a background thread. Tasks: FX-034, FX-085.

One scan at a time, because the tools are CPU- and disk-heavy, and two scans of one project would
race. A job runs `core.pipeline.run_scan` (the same pipeline as `flawx scan`), saves the scan to
the history (unless cancelled) and records live progress through `ProgressListener`.
UI scans never write report files into the scanned project; the dashboard renders or downloads
them from the history instead.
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
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from flawx.models import CoverageEntry, CoverageStatus, Profile
from flawx.storage.db import StorageError, Store

if TYPE_CHECKING:
    from flawx.config import Config
    from flawx.core.orchestrator import Unit

log = logging.getLogger(__name__)

UnitsFactory = Callable[[], Sequence["Unit"]]


class JobState(StrEnum):
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanBusyError(RuntimeError):
    """Another dashboard scan is still running."""


@dataclass
class ScanJob:
    id: str
    path: Path | None
    profile: Profile | None
    started_at: datetime
    urls: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    i_own_this: bool = False
    formats: list[str] = field(default_factory=list)
    config_file: Path | None = None
    redirect_to: str | None = None
    state: JobState = JobState.RUNNING
    cancel_requested: bool = False
    planned: list[str] = field(default_factory=list)
    done: list[CoverageEntry] = field(default_factory=list)
    skipped: list[CoverageEntry] = field(default_factory=list)
    scan_id: str | None = None
    error: str | None = None
    finished_at: datetime | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)

    # ProgressListener -------------------------------------------------------------------------
    def planned_units(self, labels: list[str], skipped: list[CoverageEntry]) -> None:
        with self._lock:
            self.planned = list(labels)
            self.skipped = list(skipped)

    def unit_done(self, entry: CoverageEntry) -> None:
        with self._lock:
            self.done.append(entry)

    def request_cancel(self) -> None:
        with self._lock:
            if self.state is JobState.RUNNING:
                self.cancel_requested = True
                self._cancel_event.set()

    def snapshot(self) -> ScanJob:
        """A consistent copy for rendering while the scan thread keeps writing."""
        with self._lock:
            return ScanJob(
                id=self.id,
                path=self.path,
                profile=self.profile,
                started_at=self.started_at,
                urls=list(self.urls),
                images=list(self.images),
                i_own_this=self.i_own_this,
                formats=list(self.formats),
                config_file=self.config_file,
                redirect_to=self.redirect_to,
                state=self.state,
                cancel_requested=self.cancel_requested,
                planned=list(self.planned),
                done=list(self.done),
                skipped=list(self.skipped),
                scan_id=self.scan_id,
                error=self.error,
                finished_at=self.finished_at,
            )

    @property
    def is_task(self) -> bool:
        return self.redirect_to is not None

    @property
    def running_units(self) -> list[str]:
        finished = {e.unit for e in self.done}
        return [label for label in self.planned if label not in finished]

    @property
    def display_target(self) -> str:
        parts = [
            *([str(self.path)] if self.path is not None else []),
            *self.urls,
            *self.images,
        ]
        return ", ".join(parts) if parts else "scan"

    @property
    def display_name(self) -> str:
        if self.path is not None:
            return self.path.name or str(self.path)
        if self.urls:
            return self.urls[0]
        if self.images:
            return self.images[0]
        return "scan"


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

    def cancel(self, job_id: str) -> ScanJob | None:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            return None
        job.request_cancel()
        return job.snapshot()

    def start(
        self,
        path: Path | None = None,
        profile: Profile | None = None,
        *,
        urls: Sequence[str] = (),
        images: Sequence[str] = (),
        i_own_this: bool = False,
        formats: Sequence[str] | None = None,
        config_file: Path | None = None,
    ) -> ScanJob:
        """Validate and start a scan. Raises ValueError (bad input) or ScanBusyError."""
        url_list = [u.strip() for u in urls if u.strip()]
        image_list = [i.strip() for i in images if i.strip()]
        for url in url_list:
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError(f"Enter a valid http:// or https:// URL: {url}")

        root_resolved: Path | None = None
        if path is not None:
            expanded = path.expanduser()
            if not expanded.is_absolute():
                raise ValueError("Enter the full path of the folder, e.g. C:\\code\\my-app")
            if not expanded.is_dir():
                raise ValueError(f"Folder not found: {expanded}")
            root_resolved = expanded.resolve()

        if root_resolved is None and not url_list and not image_list:
            raise ValueError("Enter a folder, URL, or container image to scan.")

        cfg_resolved: Path | None = None
        if config_file is not None:
            cfg_exp = config_file.expanduser()
            if not cfg_exp.is_absolute():
                raise ValueError("Config file path must be absolute.")
            if not cfg_exp.is_file():
                raise ValueError(f"Config file not found: {cfg_exp}")
            cfg_resolved = cfg_exp.resolve()

        try:
            from flawx.config import ConfigError, build_scan_config

            config = build_scan_config(
                root_resolved,
                config_file=cfg_resolved,
                profile=profile,
                formats=formats,
                urls=url_list,
                images=image_list,
            )
        except ConfigError as exc:
            raise ValueError(str(exc)) from exc

        with self._lock:
            if any(j.state is JobState.RUNNING for j in self._jobs.values()):
                raise ScanBusyError("A scan is already running. Wait for it to finish.")
            job = ScanJob(
                id=uuid.uuid4().hex,
                path=root_resolved,
                profile=profile,
                started_at=datetime.now(UTC),
                urls=url_list,
                images=image_list,
                i_own_this=i_own_this,
                formats=list(config.report.formats),
                config_file=cfg_resolved,
            )
            self._jobs[job.id] = job
        thread = threading.Thread(
            target=self._run, args=(job, config), name=f"flawx-ui-scan-{job.id[:8]}", daemon=True
        )
        thread.start()
        return job.snapshot()

    def start_task(
        self,
        label: str,
        task: Callable[[], str],
        *,
        redirect_to: str = "/tools",
        on_done: Callable[[], None] | None = None,
    ) -> ScanJob:
        """Run a maintenance/install job using the shared single-job busy lock (FX-088)."""
        with self._lock:
            if any(j.state is JobState.RUNNING for j in self._jobs.values()):
                raise ScanBusyError("Another job is already running. Wait for it to finish.")
            job = ScanJob(
                id=uuid.uuid4().hex,
                path=None,
                profile=None,
                started_at=datetime.now(UTC),
                urls=[label],
                redirect_to=redirect_to,
                planned=[label],
            )
            self._jobs[job.id] = job
        thread = threading.Thread(
            target=self._run_task,
            args=(job, label, task, on_done),
            name=f"flawx-ui-task-{job.id[:8]}",
            daemon=True,
        )
        thread.start()
        return job.snapshot()

    def _run_task(
        self,
        job: ScanJob,
        label: str,
        task: Callable[[], str],
        on_done: Callable[[], None] | None,
    ) -> None:
        started = datetime.now(UTC)
        try:
            note = task()
            elapsed = (datetime.now(UTC) - started).total_seconds()
            with job._lock:
                job.done.append(
                    CoverageEntry(
                        unit=label, status=CoverageStatus.RAN, note=note, duration_s=elapsed
                    )
                )
                job.state = JobState.DONE
        except Exception as exc:
            log.exception("dashboard tool job failed")
            elapsed = (datetime.now(UTC) - started).total_seconds()
            with job._lock:
                job.error = str(exc)
                job.done.append(
                    CoverageEntry(
                        unit=label, status=CoverageStatus.FAILED, note=str(exc), duration_s=elapsed
                    )
                )
                job.state = JobState.FAILED
        finally:
            if on_done is not None:
                try:
                    on_done()
                except Exception:
                    log.exception("task completion callback failed")
            with job._lock:
                job.finished_at = datetime.now(UTC)

    def _run(self, job: ScanJob, config: Config) -> None:
        try:
            from flawx.core.pipeline import run_scan

            units = list(self._units()) if self._units is not None else None
            scan_root = job.path or (job.config_file.parent if job.config_file else Path.cwd())
            with Store(self._db_path) as store:
                outcome = run_scan(
                    scan_root,
                    config,
                    profile=job.profile,
                    confirmed=job.i_own_this,
                    units=units,
                    store=store,
                    progress=_Listener(job),
                    cancel_event=job._cancel_event,
                    include_root_target=job.path is not None,
                )
            with job._lock:
                if outcome.cancelled:
                    job.state = JobState.CANCELLED
                    job.scan_id = None
                    job.done = [
                        e for e in outcome.scan.coverage if e.status is not CoverageStatus.SKIPPED
                    ]
                    job.skipped = [
                        e for e in outcome.scan.coverage if e.status is CoverageStatus.SKIPPED
                    ]
                else:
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
