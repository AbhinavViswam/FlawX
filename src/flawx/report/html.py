"""Single self-contained HTML report. Task: FX-018.

One file, no external assets, no JavaScript, works offline. A strict Content-Security-Policy
(`default-src 'none'`, inline styles only) means the report can't load or send anything.

Security: evidence, titles and paths come from scanned code and HTTP responses, which may be
attacker-controlled. Jinja2 autoescaping is on for everything, and reference links are only
rendered as links when they are http(s) URLs.

Sections: header (targets, profile, time, grade), summary per severity, findings (worst first,
see `core.scoring.sort_findings`), coverage (what ran / was skipped / failed), and "Not covered":
the units that didn't run plus what automated scanning can't check at all.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from flawx.core.scoring import risk_score, sort_findings
from flawx.models import CoverageStatus, Finding, Location, LocationKind, Scan, Severity
from flawx.report.duration import format_duration

CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)

# Things no automated scanner (FlawX included) can check. Shown in every report so a good grade
# isn't read as "secure".
NOT_COVERED_BY_DESIGN = (
    "Business-logic flaws (e.g. paying a negative amount, skipping a workflow step).",
    "Authorization rules that need knowledge of your users and roles, unless the access-control "
    "tests ran with credentials (deep profile).",
    "Code paths and pages the scanners never reached, and code in languages other than "
    "JS/TS and Python (dependencies, secrets and URL checks still apply).",
    "Infrastructure outside the scanned targets (cloud settings, DNS, email, third-party "
    "services).",
    "New vulnerabilities not yet in the tools' rules or advisory databases.",
)

_env = Environment(
    loader=PackageLoader("flawx.report", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)
_env.filters["duration"] = format_duration


def format_location(location: Location) -> str:
    """One-line, human-readable location."""
    kind = location.kind
    if kind is LocationKind.FILE:
        text = location.path or ""
        if location.line_start:
            text += f":{location.line_start}"
            if location.line_end and location.line_end != location.line_start:
                text += f"-{location.line_end}"
        if location.commit:
            text += f" (commit {location.commit[:12]})"
        return text
    if kind is LocationKind.URL:
        text = f"{location.method + ' ' if location.method else ''}{location.url}"
        return f"{text} (parameter: {location.parameter})" if location.parameter else text
    if kind is LocationKind.PACKAGE:
        text = f"{location.package}@{location.version or '?'}"
        if location.ecosystem:
            text = f"{location.ecosystem}: {text}"
        if location.fixed_version:
            text += f" (fixed in {location.fixed_version})"
        if location.path:
            text += f" in {location.path}"
        return text
    if kind is LocationKind.IMAGE:
        return location.image or ""
    return location.domain or ""


def is_safe_link(url: str) -> bool:
    return url.lower().startswith(("https://", "http://"))


def _finding_view(finding: Finding) -> dict[str, Any]:
    return {
        "f": finding,
        "location": format_location(finding.location),
        "risk": risk_score(finding),
        "links": [(ref, is_safe_link(ref)) for ref in finding.references],
    }


def render_html(scan: Scan) -> str:
    """Render the report for a finished scan."""
    findings = sort_findings(scan.findings)
    not_run = [c for c in scan.coverage if c.status is not CoverageStatus.RAN]
    summary = {sev: scan.summary.get(sev, 0) for sev in Severity}
    template = _env.get_template("report.html.j2")
    return template.render(
        scan=scan,
        csp=CSP,
        summary=summary,
        findings=[_finding_view(f) for f in findings],
        coverage=scan.coverage,
        not_run=not_run,
        not_covered_by_design=NOT_COVERED_BY_DESIGN,
        started=scan.started_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
        duration_s=(scan.finished_at - scan.started_at).total_seconds(),
    )


def write_html(scan: Scan, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(scan), encoding="utf-8", newline="\n")
    return path
