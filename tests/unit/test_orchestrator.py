"""Orchestrator: planning rules, parallel run, timeouts, coverage (FX-014). No network, no tools."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from flawx.config import Config
from flawx.core.fingerprint import compute_fingerprint
from flawx.core.orchestrator import (
    ScanPlan,
    TargetKind,
    Unit,
    UnitContext,
    default_units,
    path_targets,
    plan,
    run,
    scan_units,
)
from flawx.models import (
    Category,
    Confidence,
    CoverageStatus,
    Finding,
    Location,
    LocationKind,
    Profile,
    Severity,
)
from flawx.runners.base import ToolResolver, UnitResult

PUBLIC_IP = "93.184.216.34"


def fake_resolve(host: str) -> list[str]:
    return {"example.com": [PUBLIC_IP], "intranet.test": ["10.0.0.5"]}.get(host, [])


def finding(rule_id: str, path: str = "a.js") -> Finding:
    loc = Location(kind=LocationKind.FILE, path=path, line_start=1)
    return Finding(
        fingerprint=compute_fingerprint(rule_id, loc, rule_id),
        rule_id=rule_id,
        title=rule_id,
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.INJECTION,
        cwe=[89],
        owasp=[],
        location=loc,
        remediation="r",
        references=[],
        sources=["test"],
    )


def returning(*rule_ids: str, delay: float = 0.0, note: str = "ok") -> object:
    def unit_run(ctx: UnitContext) -> UnitResult:
        if delay:
            time.sleep(delay)
        return UnitResult(
            findings=[finding(r, path=ctx.target) for r in rule_ids],
            coverage_note=note,
            duration_s=delay,
        )

    return unit_run


def code_unit(uid: str, **kw: object) -> Unit:
    return Unit(
        id=uid, run=kw.pop("run", returning(uid.upper())), target_kind=TargetKind.PATH, **kw
    )  # type: ignore[arg-type]


def url_unit(uid: str, **kw: object) -> Unit:
    return Unit(id=uid, run=kw.pop("run", returning(uid.upper())), target_kind=TargetKind.URL, **kw)  # type: ignore[arg-type]


def notes(scan_plan: ScanPlan) -> dict[str, str]:
    return {e.unit: e.note for e in scan_plan.skipped}


# --- plan -----------------------------------------------------------------------------------


def test_orchestrator_plan_filters_by_profile() -> None:
    units = [
        code_unit("fast"),
        code_unit("slow", profiles=frozenset({Profile.STANDARD, Profile.DEEP})),
    ]
    p = plan(units, Config(), paths=[Path("app")], profile=Profile.QUICK)
    assert [j.unit.id for j in p.jobs] == ["fast"]
    assert notes(p)["slow"] == "not in the quick profile (runs in: deep, standard)"
    assert p.jobs[0].context.profile is Profile.QUICK


def test_orchestrator_plan_uses_config_profile_by_default() -> None:
    units = [code_unit("deep-only", profiles=frozenset({Profile.DEEP}))]
    assert plan(units, Config(profile=Profile.DEEP), paths=[Path("app")]).jobs
    assert not plan(units, Config(), paths=[Path("app")]).jobs  # default: standard


def test_orchestrator_plan_respects_code_scanners() -> None:
    config = Config.model_validate({"code": {"scanners": ["gitleaks"]}})
    p = plan([code_unit("opengrep", scanner="opengrep")], config, paths=[Path("app")])
    assert p.jobs == []
    assert "code.scanners has no 'opengrep'" in notes(p)["opengrep"]


def test_orchestrator_plan_skips_units_without_targets() -> None:
    p = plan([url_unit("headers")], Config(), paths=[Path("app")])
    assert notes(p) == {"headers": "no url target"}


def test_orchestrator_plan_one_job_per_target_with_labels() -> None:
    p = plan([url_unit("headers")], Config(), urls=["http://localhost:3000", "http://10.0.0.2"])
    assert [j.label for j in p.jobs] == [
        "headers [http://localhost:3000]",
        "headers [http://10.0.0.2]",
    ]
    assert all(j.context.path is None and j.context.safety is None for j in p.jobs)


def test_orchestrator_plan_gated_units_allowed_on_local_targets() -> None:
    zap = url_unit("zap-active", gated=True, profiles=frozenset({Profile.DEEP}))
    p = plan(
        [zap],
        Config(),
        urls=["http://localhost:3000", "http://intranet.test"],
        profile=Profile.DEEP,
        resolve=fake_resolve,
    )
    assert len(p.jobs) == 2
    safety = p.jobs[0].context.safety
    assert safety is not None and safety.allowed


@pytest.mark.parametrize(
    ("owned", "confirmed", "expected"),
    [
        ([], True, "not listed in url.owned_domains"),
        (["example.com"], False, "not confirmed"),
    ],
)
def test_orchestrator_plan_gated_units_blocked_on_public_targets(
    owned: list[str], confirmed: bool, expected: str
) -> None:
    config = Config.model_validate({"url": {"owned_domains": owned}})
    zap = url_unit("zap-active", gated=True, profiles=frozenset({Profile.DEEP}))
    p = plan(
        [zap],
        config,
        urls=["https://example.com"],
        profile=Profile.DEEP,
        confirmed=confirmed,
        resolve=fake_resolve,
    )
    assert p.jobs == []
    assert "blocked by the safety guard" in notes(p)["zap-active"]
    assert expected in notes(p)["zap-active"]


def test_orchestrator_plan_gated_public_owned_and_confirmed_runs() -> None:
    config = Config.model_validate({"url": {"owned_domains": ["example.com"]}})
    zap = url_unit("zap-active", gated=True, profiles=frozenset({Profile.DEEP}))
    p = plan(
        [zap],
        config,
        urls=["https://example.com"],
        profile=Profile.DEEP,
        confirmed=True,
        resolve=fake_resolve,
    )
    assert len(p.jobs) == 1


def test_orchestrator_plan_url_active_enables_gated_units_outside_profile() -> None:
    zap = url_unit("zap-active", gated=True, profiles=frozenset({Profile.DEEP}))
    off = plan([zap], Config(), urls=["http://localhost"], resolve=fake_resolve)
    on = plan(
        [zap],
        Config.model_validate({"url": {"active": True}}),
        urls=["http://localhost"],
        resolve=fake_resolve,
    )
    assert off.jobs == [] and len(on.jobs) == 1


def test_orchestrator_plan_safety_never_bypassed_by_url_active() -> None:
    config = Config.model_validate({"url": {"active": True}})
    zap = url_unit("zap-active", gated=True)
    p = plan([zap], config, urls=["https://example.com"], resolve=fake_resolve)
    assert p.jobs == []


# --- run ------------------------------------------------------------------------------------


def test_orchestrator_run_collects_findings_and_coverage_in_plan_order() -> None:
    units = [
        code_unit("slow", run=returning("SLOW", delay=0.2)),
        code_unit("fast", run=returning("FAST", note="done")),
        code_unit("off", profiles=frozenset({Profile.DEEP})),
    ]
    result = run(plan(units, Config(), paths=[Path("app")]))
    assert [f.rule_id for f in result.findings] == ["SLOW", "FAST"]
    by_unit = {c.unit: c for c in result.coverage}
    assert by_unit["slow"].status is CoverageStatus.RAN
    assert by_unit["fast"].note == "done"
    assert by_unit["off"].status is CoverageStatus.SKIPPED
    assert result.errors == []


def test_orchestrator_run_units_in_parallel() -> None:
    barrier = threading.Barrier(3, timeout=5)

    def meet(ctx: UnitContext) -> UnitResult:
        barrier.wait()  # deadlocks (then BrokenBarrierError) unless all three run at once
        return UnitResult()

    units = [code_unit(f"u{i}", run=meet) for i in range(3)]
    result = run(plan(units, Config(), paths=[Path("app")]), max_workers=3)
    assert all(c.status is CoverageStatus.RAN for c in result.coverage)


def test_orchestrator_run_contains_crashing_unit() -> None:
    def boom(ctx: UnitContext) -> UnitResult:
        raise RuntimeError("kaput")

    units = [code_unit("bad", run=boom), code_unit("good")]
    result = run(plan(units, Config(), paths=[Path("app")]))
    by_unit = {c.unit: c for c in result.coverage}
    assert by_unit["bad"].status is CoverageStatus.FAILED
    assert "RuntimeError: kaput" in by_unit["bad"].note
    assert by_unit["good"].status is CoverageStatus.RAN
    assert [f.rule_id for f in result.findings] == ["GOOD"]
    assert result.errors == ["bad: crashed: RuntimeError: kaput"]


def test_orchestrator_run_times_out_hanging_unit_without_blocking_others() -> None:
    release = threading.Event()

    def hang(ctx: UnitContext) -> UnitResult:
        release.wait(10)
        return UnitResult(findings=[finding("LATE")])

    units = [code_unit("hang", run=hang, timeout_s=0.1), code_unit("good")]
    started = time.monotonic()
    try:
        result = run(plan(units, Config(), paths=[Path("app")]), grace_s=0.1)
    finally:
        release.set()
    assert time.monotonic() - started < 5
    by_unit = {c.unit: c for c in result.coverage}
    assert by_unit["hang"].status is CoverageStatus.FAILED
    assert "timed out" in by_unit["hang"].note
    assert [f.rule_id for f in result.findings] == ["GOOD"]  # late findings are dropped


def test_orchestrator_run_reports_unit_errors_and_failed_status() -> None:
    def failing(ctx: UnitContext) -> UnitResult:
        return UnitResult(status=CoverageStatus.FAILED, errors=["tool exited 2"])

    result = run(plan([code_unit("tool", run=failing)], Config(), paths=[Path("app")]))
    assert result.coverage[0].status is CoverageStatus.FAILED
    assert result.coverage[0].note == "tool exited 2"  # the reason is visible in coverage
    assert result.errors == ["tool: tool exited 2"]


def test_orchestrator_run_empty_plan() -> None:
    result = run(ScanPlan())
    assert result.findings == [] and result.coverage == [] and result.errors == []


# --- wiring ---------------------------------------------------------------------------------


def test_orchestrator_path_targets_resolve_against_root(tmp_path: Path) -> None:
    config = Config.model_validate({"code": {"paths": [".", "web"]}})
    assert path_targets(tmp_path, config) == [tmp_path.resolve(), (tmp_path / "web").resolve()]


def test_orchestrator_default_units_include_opengrep_and_gitleaks() -> None:
    units = {u.id: u for u in default_units()}
    assert units["gitleaks"].scanner == units["gitleaks-history"].scanner == "gitleaks"
    assert Profile.QUICK not in units["gitleaks-history"].profiles
    assert units["opengrep"].scanner == "opengrep"
    assert units["opengrep"].target_kind is TargetKind.PATH
    assert not units["opengrep"].gated


def test_orchestrator_scan_units_skips_missing_opengrep(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for module in ("opengrep", "gitleaks", "trivy", "osv"):
        monkeypatch.setattr(
            f"flawx.runners.{module}.ToolResolver",
            lambda: ToolResolver(which=lambda name: None, use_docker=False),
        )
    result = scan_units(Config(), tmp_path)
    by_unit = {c.unit: c for c in result.coverage}
    assert set(by_unit) == {
        "opengrep",
        "gitleaks",
        "gitleaks-history",
        "trivy",
        "osv",
        "project-hygiene",
        "web-passive",
        "zap-baseline",
        "nuclei",
        "nuclei-intrusive",
        "access-control",
        "sqlmap",
        "trivy-image",
        "zap-active",
    }
    assert by_unit["trivy-image"].note == "no image target"
    assert by_unit["web-passive"].note == "no url target"
    assert by_unit["zap-baseline"].note == "no url target"
    tools = [c for c in result.coverage if c.unit not in ("project-hygiene", "web-passive")]
    assert all(c.status is CoverageStatus.SKIPPED for c in tools)
    assert by_unit["project-hygiene"].status is CoverageStatus.RAN  # native, needs no tool
    assert "not in a git repository" in by_unit["gitleaks-history"].note
    assert result.findings == []


def test_orchestrator_url_jobs_get_the_code_roots() -> None:
    p = plan(
        [url_unit("headers"), code_unit("code")],
        Config(),
        paths=[Path("app")],
        urls=["http://localhost:3000"],
    )
    contexts = {j.unit.id: j.context for j in p.jobs}
    assert contexts["headers"].code_roots == (Path("app"),)  # route map for FX-078
    assert contexts["headers"].path is None
