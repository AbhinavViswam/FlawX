"""The scan pipeline shared by `flawx scan` and the dashboard. Task: FX-020.

    orchestrator (units in parallel) -> dedupe -> triage -> grade/summary -> Scan -> store
    write_reports(scan, ...) -> html / json / sarif files

No console output here (only logging), so the CLI and the dashboard present results their own way.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from flawx.config import Config, ReportFormat
from flawx.core.dedupe import dedupe
from flawx.core.orchestrator import ProgressListener, Unit, scan_units
from flawx.core.safety import ResolveFn, system_resolve
from flawx.core.scoring import grade, is_active, sort_findings, summarize
from flawx.models import CoverageStatus, Finding, FindingStatus, Profile, Scan, Severity
from flawx.report.html import write_html
from flawx.report.json_out import write_json
from flawx.report.sarif import write_sarif
from flawx.storage.db import Store

log = logging.getLogger(__name__)

REPORT_FILES: dict[str, str] = {
    "html": "flawx-report.html",
    "json": "flawx-results.json",
    "sarif": "flawx-results.sarif",
}


@dataclass
class ScanOutcome:
    scan: Scan
    errors: list[str] = field(default_factory=list)

    @property
    def anything_ran(self) -> bool:
        return any(c.status is CoverageStatus.RAN for c in self.scan.coverage)


def apply_triage(findings: Iterable[Finding], ignored: Iterable[str]) -> list[Finding]:
    """Mark findings whose fingerprint was triaged (and not expired) as `ignored`."""
    fingerprints = set(ignored)
    return [
        f.model_copy(update={"status": FindingStatus.IGNORED})
        if f.fingerprint in fingerprints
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
) -> ScanOutcome:
    """Run every planned unit, merge and grade the findings, and save the scan if `store`."""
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
    )
    findings = dedupe(result.findings)
    if store is not None:
        findings = apply_triage(findings, store.active_triage())
    findings = sort_findings(findings)

    scan = Scan(
        started_at=started,
        finished_at=datetime.now(UTC),
        profile=profile or config.profile,
        targets=[str(root), *config.url.targets],
        findings=findings,
        coverage=result.coverage,
        grade=grade(findings),
        summary=summarize(findings),
    )
    if store is not None:
        store.save_scan(scan)
        log.info("saved scan %s to %s", scan.id, store.path)
    return ScanOutcome(scan=scan, errors=result.errors)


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
        else:
            written[fmt] = write_sarif(scan, path, source_root=project_root.resolve())
    return written


def failing_findings(scan: Scan, fail_on: Severity) -> list[Finding]:
    """Active findings at or above `fail_on` (what makes `flawx scan` exit 1)."""
    return [f for f in scan.findings if is_active(f) and f.severity.rank >= fail_on.rank]
