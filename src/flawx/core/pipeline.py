"""The scan pipeline shared by `flawx scan` and the dashboard. Task: FX-020.

    orchestrator (units in parallel) -> dedupe -> triage -> grade/summary -> Scan -> store
    write_reports(scan, ...) -> html / json / sarif files

No console output here (only logging), so the CLI and the dashboard present results their own way.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from flawx.config import Config, ReportFormat
from flawx.core.baseline import (
    IgnoreRule,
    apply_baseline,
    apply_ignore,
    load_baseline,
    load_ignore,
    units_that_ran,
)
from flawx.core.correlate import correlate
from flawx.core.dedupe import dedupe
from flawx.core.orchestrator import ProgressListener, Unit, path_targets, scan_units
from flawx.core.reachability import apply_reachability
from flawx.core.safety import ResolveFn, system_resolve
from flawx.core.scoring import grade, sort_findings, summarize
from flawx.models import CoverageStatus, Finding, FindingStatus, Grade, Profile, Scan, Severity
from flawx.report.badge import write_badge
from flawx.report.html import write_html
from flawx.report.json_out import write_json
from flawx.report.markdown import write_markdown
from flawx.report.sarif import write_sarif
from flawx.storage.db import Store

log = logging.getLogger(__name__)

REPORT_FILES: dict[str, str] = {
    "html": "flawx-report.html",
    "json": "flawx-results.json",
    "sarif": "flawx-results.sarif",
    "markdown": "flawx-summary.md",
    "badge": "flawx-badge.svg",
}


@dataclass
class ScanOutcome:
    scan: Scan
    errors: list[str] = field(default_factory=list)
    baseline_found: bool = False
    expired_ignores: list[IgnoreRule] = field(default_factory=list)
    ignore_errors: list[str] = field(default_factory=list)
    cancelled: bool = False

    def status_counts(self) -> dict[FindingStatus, int]:
        return {s: sum(1 for f in self.scan.findings if f.status is s) for s in FindingStatus}

    @property
    def anything_ran(self) -> bool:
        return any(c.status is CoverageStatus.RAN for c in self.scan.coverage)


def apply_triage(findings: Iterable[Finding], ignored: Iterable[str]) -> list[Finding]:
    """Mark findings whose fingerprint was triaged (and not expired) as `ignored`."""
    fingerprints = set(ignored)
    return [
        f.model_copy(update={"status": FindingStatus.IGNORED})
        if f.fingerprint in fingerprints and f.status is not FindingStatus.FIXED
        else f
        for f in findings
    ]


def run_scan(
    project_root: Path,
    config: Config,
    *,
    profile: Profile | None = None,
    confirmed: bool = False,
    units: Sequence[Unit] | None = None,
    store: Store | None = None,
    resolve: ResolveFn = system_resolve,
    progress: ProgressListener | None = None,
    cancel_event: threading.Event | None = None,
    include_root_target: bool = True,
) -> ScanOutcome:
    """Run every planned unit, merge and grade the findings, and save the scan if `store`.

    Dashboard hooks (FX-085):
    - `cancel_event`: stops scheduling further queued units while running ones finish or time out;
      when triggered, returns `ScanOutcome(..., cancelled=True)` without saving partial results.
    - `include_root_target`: when False (e.g. URL-only or image-only UI scans), `project_root`
      is omitted from `Scan.targets` and code reachability/ignore lookups.
    """
    root = project_root.resolve()
    started = datetime.now(UTC)
    result = scan_units(
        config,
        root,
        units=units,
        profile=profile,
        confirmed=confirmed,
        resolve=resolve,
        progress=progress,
        cancel_event=cancel_event,
    )
    scan_targets = [
        *([str(root)] if include_root_target else []),
        *config.url.targets,
        *config.image.targets,
    ]
    if result.cancelled:
        cancelled_scan = Scan(
            started_at=started,
            finished_at=datetime.now(UTC),
            profile=profile or config.profile,
            targets=scan_targets,
            findings=[],
            coverage=result.coverage,
            grade=Grade.A,
            summary={s: 0 for s in Severity},
        )
        return ScanOutcome(scan=cancelled_scan, errors=result.errors, cancelled=True)

    findings = dedupe(result.findings)
    targets = path_targets(root, config) if include_root_target else []
    findings = apply_reachability(findings, targets, config.code.exclude)  # FX-073
    findings = correlate(findings, targets, config.code.exclude)  # FX-065
    if include_root_target:
        baseline = load_baseline(baseline_path(root, config))
        if baseline is not None:
            findings = apply_baseline(findings, baseline, units_that_ran(result.coverage))
        ignore = load_ignore(root)
        findings, expired = apply_ignore(findings, ignore, started.date())
        ignore_errors = ignore.errors
    else:
        baseline = None
        expired = []
        ignore_errors = []
    if store is not None:
        findings = apply_triage(findings, store.active_triage())
    findings = sort_findings(findings)

    scan = Scan(
        started_at=started,
        finished_at=datetime.now(UTC),
        profile=profile or config.profile,
        targets=scan_targets,
        findings=findings,
        coverage=result.coverage,
        grade=grade(findings),
        summary=summarize(findings),
    )
    if store is not None:
        store.save_scan(scan)
        log.info("saved scan %s to %s", scan.id, store.path)
    return ScanOutcome(
        scan=scan,
        errors=result.errors,
        baseline_found=baseline is not None,
        expired_ignores=expired,
        ignore_errors=ignore_errors,
    )


def write_reports(
    scan: Scan,
    formats: Iterable[ReportFormat],
    output_dir: Path,
    project_root: Path,
) -> dict[str, Path]:
    """Write the requested reports into `output_dir`. Unsupported formats are logged and skipped."""
    written: dict[str, Path] = {}
    for fmt in dict.fromkeys(formats):
        filename = REPORT_FILES.get(fmt)
        if filename is None:
            log.warning("report format %r is not available yet; skipped", fmt)
            continue
        path = output_dir / filename
        if fmt == "html":
            written[fmt] = write_html(scan, path)
        elif fmt == "json":
            written[fmt] = write_json(scan, path)
        elif fmt == "markdown":
            written[fmt] = write_markdown(scan, path)
        elif fmt == "badge":
            written[fmt] = write_badge(scan, path)
        else:
            written[fmt] = write_sarif(scan, path, source_root=project_root.resolve())
    return written


def failing_findings(scan: Scan, fail_on: Severity, *, new_only: bool = False) -> list[Finding]:
    """Findings at or above `fail_on` that make `flawx scan` exit 1 (ADR-014).

    With a baseline (`new_only=True`) only `new` findings count; otherwise all active ones.
    """
    statuses = (FindingStatus.NEW,) if new_only else (FindingStatus.NEW, FindingStatus.EXISTING)
    return [f for f in scan.findings if f.status in statuses and f.severity.rank >= fail_on.rank]


def baseline_path(project_root: Path, config: Config) -> Path:
    path = config.baseline
    return path if path.is_absolute() else project_root / path
