"""Runs enabled runners/checks per scan profile, collects Findings. Task: FX-014.

A **unit** (see ARCHITECTURE.md "Units") is registered as a `Unit`: id, profiles, target kind,
whether it is gated (active/intrusive), an optional `code.scanners` name, a timeout and a `run`
function that takes a `UnitContext` and returns a `UnitResult`.

`plan()` pairs every unit with every target of its kind and decides, without running anything:

1. **profile**: the unit must list the scan profile. A gated unit may also run outside its
   profiles when `url.active: true`.
2. **scanner switch**: a unit with a `scanner` name must be listed in `code.scanners`.
3. **safety** (gated units only, ADR-006): `core.safety.check_target` must allow the target.

Jobs that fail a rule become `skipped` coverage entries with the reason, so reports can show what
was **not** covered. `run()` executes the remaining jobs in a thread pool. Each job has a deadline
(its timeout plus a grace period). A unit that raises or misses its deadline is recorded as
`failed`, and the other units carry on. Python threads can't be killed: a unit that overruns keeps
running in the background until its own subprocess timeout (runners/base.py) ends it.

Results keep the plan order, so the output does not depend on which unit finished first.
Dedupe, scoring and storage happen after this (FX-015/FX-016), wired up in FX-020.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from flawx.config import Config
from flawx.core.safety import ResolveFn, SafetyDecision, check_target, system_resolve
from flawx.models import CoverageEntry, CoverageStatus, Finding, Profile
from flawx.runners.base import UnitResult

log = logging.getLogger(__name__)

ALL_PROFILES = frozenset(Profile)
DEFAULT_UNIT_TIMEOUT_S = 600.0
TIMEOUT_GRACE_S = 5.0
DEFAULT_MAX_WORKERS = 4
_POLL_S = 0.05


class TargetKind(StrEnum):
    PATH = "path"
    URL = "url"
    IMAGE = "image"  # local container image (FX-076)


@dataclass(frozen=True)
class UnitContext:
    """Everything a unit gets: the config, its one target and the run settings."""

    config: Config
    profile: Profile
    target: str
    path: Path | None  # set for PATH units
    timeout_s: float
    safety: SafetyDecision | None = None  # set for gated units (carries request limits)
    code_roots: tuple[Path, ...] = ()  # the scan's PATH targets, also given to URL units (FX-078)


UnitFn = Callable[[UnitContext], UnitResult]


@dataclass(frozen=True)
class Unit:
    id: str
    run: UnitFn
    target_kind: TargetKind
    profiles: frozenset[Profile] = ALL_PROFILES
    gated: bool = False
    scanner: str | None = None  # name in `code.scanners` that switches this unit on/off
    timeout_s: float = DEFAULT_UNIT_TIMEOUT_S


class ProgressListener(Protocol):
    """Optional callbacks for live progress (the dashboard uses them). Must not raise."""

    def planned(self, labels: list[str], skipped: list[CoverageEntry]) -> None: ...

    def unit_done(self, entry: CoverageEntry) -> None: ...


@dataclass(frozen=True)
class Job:
    unit: Unit
    context: UnitContext
    label: str  # coverage `unit` name


@dataclass
class ScanPlan:
    jobs: list[Job] = field(default_factory=list)
    skipped: list[CoverageEntry] = field(default_factory=list)


@dataclass
class OrchestratorResult:
    findings: list[Finding] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    cancelled: bool = False


def path_targets(project_root: Path, config: Config) -> list[Path]:
    """`code.paths` resolved against the project root."""
    return [(project_root / p).resolve() for p in config.code.paths]


def _label(unit: Unit, target: str, several: bool) -> str:
    return f"{unit.id} [{target}]" if several else unit.id


def plan(
    units: Sequence[Unit],
    config: Config,
    *,
    paths: Sequence[Path] = (),
    urls: Sequence[str] = (),
    images: Sequence[str] = (),
    profile: Profile | None = None,
    confirmed: bool = False,
    resolve: ResolveFn = system_resolve,
) -> ScanPlan:
    """Decide which (unit, target) jobs run and why the others don't. Runs nothing."""
    active_profile = profile or config.profile
    result = ScanPlan()
    safety_cache: dict[str, SafetyDecision] = {}

    for unit in units:
        if unit.target_kind is TargetKind.PATH:
            targets: list[tuple[str, Path | None]] = [(str(p), p) for p in paths]
        elif unit.target_kind is TargetKind.IMAGE:
            targets = [(i, None) for i in images]
        else:
            targets = [(u, None) for u in urls]
        several = len(targets) > 1

        def skip(label: str, note: str) -> None:
            result.skipped.append(
                CoverageEntry(unit=label, status=CoverageStatus.SKIPPED, note=note)
            )

        if not targets:
            skip(unit.id, f"no {unit.target_kind.value} target")
            continue
        in_profile = active_profile in unit.profiles or (unit.gated and config.url.active)
        if not in_profile:
            names = ", ".join(sorted(p.value for p in unit.profiles))
            skip(unit.id, f"not in the {active_profile.value} profile (runs in: {names})")
            continue
        if unit.scanner is not None and unit.scanner not in config.code.scanners:
            skip(unit.id, f"disabled in flawx.yml (code.scanners has no '{unit.scanner}')")
            continue

        for target, path in targets:
            label = _label(unit, target, several)
            decision: SafetyDecision | None = None
            if unit.gated:
                if target not in safety_cache:
                    safety_cache[target] = check_target(
                        target, config.url.owned_domains, confirmed, resolve
                    )
                decision = safety_cache[target]
                if not decision.allowed:
                    skip(label, f"blocked by the safety guard: {decision.reason}")
                    continue
            context = UnitContext(
                config=config,
                profile=active_profile,
                target=target,
                path=path,
                timeout_s=unit.timeout_s,
                safety=decision,
                code_roots=tuple(paths),
            )
            result.jobs.append(Job(unit=unit, context=context, label=label))
    return result


def _call(job: Job, started: dict[int, float], key: int) -> UnitResult:
    started[key] = time.monotonic()
    return job.unit.run(job.context)


def _entry(job: Job, result: UnitResult) -> CoverageEntry:
    return CoverageEntry(
        unit=job.label,
        status=result.status,
        # A failed unit often sets only `errors`; show them so users see *why* it failed (FX-039).
        note=result.coverage_note or "; ".join(result.errors),
        duration_s=max(result.duration_s, 0.0),
    )


def _failed(job: Job, error: str, duration: float) -> tuple[UnitResult, list[str]]:
    result = UnitResult(
        status=CoverageStatus.FAILED,
        coverage_note=error,
        errors=[error],
        duration_s=duration,
    )
    return result, [f"{job.label}: {error}"]


def run(
    scan_plan: ScanPlan,
    *,
    max_workers: int = DEFAULT_MAX_WORKERS,
    grace_s: float = TIMEOUT_GRACE_S,
    progress: ProgressListener | None = None,
    cancel_event: threading.Event | None = None,
) -> OrchestratorResult:
    """Run the planned jobs in parallel. Never raises because of a unit.

    If `cancel_event` is set, no further queued units are scheduled while running ones finish or
    time out, and `OrchestratorResult.cancelled` is set to True.
    """
    jobs = scan_plan.jobs
    outcomes: dict[int, UnitResult] = {}
    started: dict[int, float] = {}
    lock = threading.Lock()
    cancelled = cancel_event is not None and cancel_event.is_set()

    def record(key: int, result: UnitResult) -> None:
        with lock:
            if key in outcomes:
                return
            outcomes[key] = result
        if progress is not None:
            try:
                progress.unit_done(_entry(jobs[key], result))
            except Exception:  # a broken listener must never break the scan
                log.exception("progress listener failed")

    if progress is not None:
        try:
            progress.planned([job.label for job in jobs], list(scan_plan.skipped))
        except Exception:
            log.exception("progress listener failed")

    limit_workers = max(1, max_workers)
    if not cancelled and jobs:
        executor = ThreadPoolExecutor(max_workers=limit_workers, thread_name_prefix="flawx-unit")
        try:
            next_idx = 0
            pending: dict[Future[UnitResult], int] = {}

            def fill_slots() -> None:
                nonlocal next_idx
                while (
                    not (cancel_event is not None and cancel_event.is_set())
                    and next_idx < len(jobs)
                    and len(pending) < limit_workers
                ):
                    key = next_idx
                    next_idx += 1
                    pending[executor.submit(_call, jobs[key], started, key)] = key

            fill_slots()
            while pending:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                done, _ = wait(pending, timeout=_POLL_S, return_when=FIRST_COMPLETED)
                for future in done:
                    key = pending.pop(future)
                    job = jobs[key]
                    try:
                        result = future.result()
                    except Exception as exc:  # units must not raise; contain it anyway
                        log.exception("unit %s raised", job.label)
                        duration = time.monotonic() - started.get(key, time.monotonic())
                        result = _failed(job, f"crashed: {type(exc).__name__}: {exc}", duration)[0]
                    record(key, result)
                now = time.monotonic()
                for future, key in list(pending.items()):
                    begin = started.get(key)
                    limit = jobs[key].context.timeout_s + grace_s
                    if begin is not None and now - begin > limit:
                        log.warning("unit %s exceeded %.0fs; abandoning it", jobs[key].label, limit)
                        record(
                            key,
                            _failed(jobs[key], f"timed out after {limit:.0f}s", now - begin)[0],
                        )
                        future.cancel()
                        del pending[future]
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                if not cancelled:
                    fill_slots()
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    output = OrchestratorResult(coverage=list(scan_plan.skipped), cancelled=cancelled)
    for key, job in enumerate(jobs):
        if key not in outcomes:
            output.coverage.append(
                CoverageEntry(
                    unit=job.label,
                    status=CoverageStatus.SKIPPED,
                    note="cancelled before running",
                )
            )
            continue
        result = outcomes[key]
        output.findings.extend(result.findings)
        output.coverage.append(_entry(job, result))
        output.errors.extend(f"{job.label}: {e}" for e in result.errors)
    return output


def default_units() -> list[Unit]:
    """Every unit FlawX ships. Adapter/check tasks register theirs here."""
    from flawx.access import control as access_control
    from flawx.checks.code import project_hygiene
    from flawx.checks.web import base as web_base
    from flawx.runners import gitleaks, nuclei, opengrep, osv, sqlmap, trivy, zap, zap_seed

    def run_opengrep(ctx: UnitContext) -> UnitResult:
        if ctx.path is None:  # pragma: no cover - PATH units always get a path
            return UnitResult(status=CoverageStatus.FAILED, errors=["no path target"])
        return opengrep.run(
            ctx.path, exclude=ctx.config.code.exclude, profile=ctx.profile, timeout=ctx.timeout_s
        )

    def run_gitleaks(ctx: UnitContext) -> UnitResult:
        if ctx.path is None:  # pragma: no cover - PATH units always get a path
            return UnitResult(status=CoverageStatus.FAILED, errors=["no path target"])
        return gitleaks.run(ctx.path, exclude=ctx.config.code.exclude, timeout=ctx.timeout_s)

    def run_gitleaks_history(ctx: UnitContext) -> UnitResult:
        if ctx.path is None:  # pragma: no cover - PATH units always get a path
            return UnitResult(status=CoverageStatus.FAILED, errors=["no path target"])
        if not ctx.config.code.git_history:
            return UnitResult(
                status=CoverageStatus.SKIPPED,
                coverage_note="disabled in flawx.yml (code.git_history: false)",
            )
        return gitleaks.run(
            ctx.path, exclude=ctx.config.code.exclude, history=True, timeout=ctx.timeout_s
        )

    def run_trivy(ctx: UnitContext) -> UnitResult:
        if ctx.path is None:  # pragma: no cover - PATH units always get a path
            return UnitResult(status=CoverageStatus.FAILED, errors=["no path target"])
        return trivy.run(
            ctx.path,
            exclude=ctx.config.code.exclude,
            licenses=ctx.profile is not Profile.QUICK,
            timeout=ctx.timeout_s,
        )

    def run_osv(ctx: UnitContext) -> UnitResult:
        if ctx.path is None:  # pragma: no cover - PATH units always get a path
            return UnitResult(status=CoverageStatus.FAILED, errors=["no path target"])
        return osv.run(
            ctx.path,
            exclude=ctx.config.code.exclude,
            include_cves=ctx.profile is not Profile.QUICK,
            deprecated=ctx.profile is not Profile.QUICK,
            timeout=ctx.timeout_s,
        )

    def run_hygiene(ctx: UnitContext) -> UnitResult:
        if ctx.path is None:  # pragma: no cover - PATH units always get a path
            return UnitResult(status=CoverageStatus.FAILED, errors=["no path target"])
        return project_hygiene.run(
            ctx.path,
            exclude=ctx.config.code.exclude,
            install_scripts=ctx.profile is not Profile.QUICK,
        )

    def run_web_passive(ctx: UnitContext) -> UnitResult:
        return web_base.run(ctx.target, ctx.config, profile=ctx.profile, code_roots=ctx.code_roots)

    def run_zap_baseline(ctx: UnitContext) -> UnitResult:
        seeds, seed_errors = zap_seed.collect_seeds(
            ctx.target, ctx.config, ctx.code_roots, include_unsafe=False
        )
        result = zap.run(ctx.target, seeds=seeds, timeout=ctx.timeout_s)
        if seed_errors:
            result.errors = [*seed_errors, *result.errors]
        return result

    def run_nuclei(ctx: UnitContext) -> UnitResult:
        return nuclei.run(ctx.target, timeout=ctx.timeout_s)

    def run_nuclei_intrusive(ctx: UnitContext) -> UnitResult:
        return nuclei.run_intrusive(
            ctx.target,
            headers=ctx.config.url.auth.headers,
            cookies=ctx.config.url.auth.cookies,
            timeout=ctx.timeout_s,
        )

    def run_zap_active(ctx: UnitContext) -> UnitResult:
        seeds, seed_errors = zap_seed.collect_seeds(
            ctx.target, ctx.config, ctx.code_roots, include_unsafe=True
        )
        result = zap.run_active(
            ctx.target,
            headers=ctx.config.url.auth.headers,
            cookies=ctx.config.url.auth.cookies,
            seeds=seeds,
            timeout=ctx.timeout_s,
        )
        if seed_errors:
            result.errors = [*seed_errors, *result.errors]
        return result

    def run_trivy_image(ctx: UnitContext) -> UnitResult:
        return trivy.run_image(ctx.target, timeout=ctx.timeout_s)

    def run_access_control(ctx: UnitContext) -> UnitResult:
        return access_control.run(
            ctx.target, ctx.config, safety=ctx.safety, code_roots=ctx.code_roots
        )

    def run_sqlmap(ctx: UnitContext) -> UnitResult:
        return sqlmap.run(
            ctx.target,
            config=ctx.config,
            code_roots=ctx.code_roots,
            timeout=ctx.timeout_s,
        )

    return [
        Unit(
            id=gitleaks.UNIT_ID,
            run=run_gitleaks,
            target_kind=TargetKind.PATH,
            scanner="gitleaks",
            timeout_s=gitleaks.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=gitleaks.HISTORY_UNIT_ID,
            run=run_gitleaks_history,
            target_kind=TargetKind.PATH,
            profiles=frozenset({Profile.STANDARD, Profile.DEEP}),
            scanner="gitleaks",
            timeout_s=gitleaks.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=trivy.UNIT_ID,
            run=run_trivy,
            target_kind=TargetKind.PATH,
            scanner="trivy",
            timeout_s=trivy.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=osv.UNIT_ID,
            run=run_osv,
            target_kind=TargetKind.PATH,
            scanner="osv",
            timeout_s=osv.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=trivy.IMAGE_UNIT_ID,
            run=run_trivy_image,
            target_kind=TargetKind.IMAGE,
            scanner="trivy",
            timeout_s=trivy.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=project_hygiene.UNIT_ID,
            run=run_hygiene,
            target_kind=TargetKind.PATH,
            timeout_s=120.0,
        ),
        Unit(
            id=web_base.UNIT_ID,
            run=run_web_passive,
            target_kind=TargetKind.URL,
            timeout_s=300.0,
        ),
        Unit(
            id=zap.UNIT_ID,
            run=run_zap_baseline,
            target_kind=TargetKind.URL,
            profiles=frozenset({Profile.STANDARD, Profile.DEEP}),
            timeout_s=zap.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=zap.ACTIVE_UNIT_ID,
            run=run_zap_active,
            target_kind=TargetKind.URL,
            profiles=frozenset({Profile.DEEP}),
            gated=True,  # active attacks: local or owned + confirmed targets only (ADR-006)
            timeout_s=zap.ACTIVE_TIMEOUT_S,
        ),
        Unit(
            id=nuclei.UNIT_ID,
            run=run_nuclei,
            target_kind=TargetKind.URL,
            profiles=frozenset({Profile.STANDARD, Profile.DEEP}),
            timeout_s=nuclei.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=nuclei.INTRUSIVE_UNIT_ID,
            run=run_nuclei_intrusive,
            target_kind=TargetKind.URL,
            profiles=frozenset({Profile.DEEP}),
            gated=True,  # active/intrusive templates: local or owned + confirmed only (ADR-006)
            timeout_s=nuclei.INTRUSIVE_TIMEOUT_S,
        ),
        Unit(
            id=access_control.UNIT_ID,
            run=run_access_control,
            target_kind=TargetKind.URL,
            profiles=frozenset({Profile.DEEP}),
            gated=True,  # active tests: local or owned + confirmed targets only (ADR-006)
            timeout_s=access_control.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=sqlmap.UNIT_ID,
            run=run_sqlmap,
            target_kind=TargetKind.URL,
            profiles=frozenset({Profile.DEEP}),
            gated=True,  # active SQLi probing: local or owned + confirmed targets only (ADR-006)
            timeout_s=sqlmap.DEFAULT_TIMEOUT_S,
        ),
        Unit(
            id=opengrep.UNIT_ID,
            run=run_opengrep,
            target_kind=TargetKind.PATH,
            scanner="opengrep",
            timeout_s=opengrep.DEFAULT_TIMEOUT_S,
        ),
    ]


def scan_units(
    config: Config,
    project_root: Path,
    *,
    units: Iterable[Unit] | None = None,
    profile: Profile | None = None,
    confirmed: bool = False,
    resolve: ResolveFn = system_resolve,
    max_workers: int = DEFAULT_MAX_WORKERS,
    progress: ProgressListener | None = None,
    cancel_event: threading.Event | None = None,
) -> OrchestratorResult:
    """Plan and run: code paths from `code.paths`, URLs from `url.targets`."""
    scan_plan = plan(
        list(default_units() if units is None else units),
        config,
        paths=path_targets(project_root, config),
        urls=config.url.targets,
        images=config.image.targets,
        profile=profile,
        confirmed=confirmed,
        resolve=resolve,
    )
    return run(scan_plan, max_workers=max_workers, progress=progress, cancel_event=cancel_event)
