"""SQLite storage (FX-016). Every test uses its own database in tmp_path."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from flawx.core.fingerprint import compute_fingerprint
from flawx.models import (
    Category,
    Confidence,
    CoverageEntry,
    CoverageStatus,
    Finding,
    FindingStatus,
    Grade,
    Location,
    LocationKind,
    Profile,
    Scan,
    Severity,
)
from flawx.storage.db import (
    DB_FILENAME,
    StorageError,
    Store,
    default_db_path,
    flawx_home,
    load_migrations,
)

T0 = datetime(2026, 12, 4, 10, 0, 0, 123456, tzinfo=UTC)

LOCATIONS = [
    Location(kind=LocationKind.FILE, path="src/db.js", line_start=4, line_end=6, commit="abc123"),
    Location(
        kind=LocationKind.URL, url="http://localhost:3000/users?id=1", method="GET", parameter="id"
    ),
    Location(
        kind=LocationKind.PACKAGE,
        path="package-lock.json",
        package="lodash",
        version="4.17.15",
        fixed_version="4.17.21",
        ecosystem="npm",
    ),
    Location(kind=LocationKind.IMAGE, image="node:14"),
    Location(kind=LocationKind.DOMAIN, domain="example.test"),
]


def finding(index: int, location: Location, **fields: object) -> Finding:
    rule_id = f"FX-T-{index:03d}"
    data: dict[str, object] = {
        "fingerprint": compute_fingerprint(rule_id, location, f"evidence {index}"),
        "rule_id": rule_id,
        "tool_rule_id": f"tool-{index}",
        "title": f"Title {index}",
        "description": "Why it matters.",
        "severity": Severity.HIGH,
        "confidence": Confidence.MEDIUM,
        "category": Category.INJECTION,
        "cwe": [89],
        "owasp": ["A03:2021"],
        "location": location,
        "evidence": f"evidence {index} — ünïcode",
        "remediation": "Fix it.",
        "references": ["https://owasp.org/"],
        "sources": ["opengrep", "zap"],
        "extra": {"merged": [{"rule_id": "X", "sources": ["gitleaks"]}], "n": 1},
    }
    data.update(fields)
    return Finding.model_validate(data)


def make_scan(
    started: datetime = T0, targets: list[str] | None = None, findings: list[Finding] | None = None
) -> Scan:
    return Scan(
        started_at=started,
        finished_at=started + timedelta(seconds=42),
        profile=Profile.QUICK,
        targets=targets or ["/work/app", "http://localhost:3000"],
        findings=[finding(i, loc) for i, loc in enumerate(LOCATIONS)]
        if findings is None
        else findings,
        coverage=[
            CoverageEntry(
                unit="opengrep", status=CoverageStatus.RAN, note="14 findings", duration_s=3.5
            ),
            CoverageEntry(unit="trivy", status=CoverageStatus.SKIPPED, note="not installed"),
        ],
        grade=Grade.F,
        summary={
            Severity.CRITICAL: 0,
            Severity.HIGH: 5,
            Severity.MEDIUM: 0,
            Severity.LOW: 0,
            Severity.INFO: 0,
        },
    )


@pytest.fixture
def db(tmp_path: Path) -> Path:
    return tmp_path / "nested" / "dir" / DB_FILENAME


def tables(path: Path) -> set[str]:
    with sqlite3.connect(path) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    conn.close()
    return {r[0] for r in rows}


def test_storage_fresh_db_is_migrated_and_parent_created(db: Path) -> None:
    with Store(db) as store:
        assert store.schema_version() == len(load_migrations()) == 1
    assert db.is_file()
    assert {"scans", "scan_targets", "findings", "triage"} <= tables(db)


def test_storage_reopen_is_idempotent_and_keeps_data(db: Path) -> None:
    scan = make_scan()
    with Store(db) as store:
        store.save_scan(scan)
    with Store(db) as store:
        assert store.schema_version() == 1
        assert store.get_scan(scan.id) == scan


def test_storage_home_env_override(tmp_path: Path) -> None:
    env = {"FLAWX_HOME": str(tmp_path / "home")}
    assert flawx_home(env) == tmp_path / "home"
    assert default_db_path(env) == tmp_path / "home" / DB_FILENAME
    assert flawx_home({}) == Path.home() / ".flawx"


def test_storage_scan_round_trip_every_location_kind(db: Path) -> None:
    scan = make_scan()
    with Store(db) as store:
        store.save_scan(scan)
        loaded = store.get_scan(scan.id)
    assert loaded == scan
    assert loaded is not None
    assert [f.location.kind for f in loaded.findings] == [loc.kind for loc in LOCATIONS]
    assert loaded.started_at == T0  # microseconds and UTC survive


def test_storage_non_utc_times_are_stored_as_utc(db: Path) -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    scan = make_scan(started=datetime(2026, 12, 4, 15, 30, tzinfo=ist))
    with Store(db) as store:
        store.save_scan(scan)
        loaded = store.get_scan(scan.id)
    assert loaded is not None
    assert loaded.started_at == datetime(2026, 12, 4, 10, 0, tzinfo=UTC)


def test_storage_get_missing_scan_returns_none(db: Path) -> None:
    with Store(db) as store:
        assert store.get_scan("nope") is None
        assert store.latest_scan() is None


def test_storage_list_scans_newest_first_filter_and_limit(db: Path) -> None:
    old = make_scan(started=T0, targets=["/work/app"])
    mid = make_scan(started=T0 + timedelta(hours=1), targets=["/work/other"], findings=[])
    new = make_scan(started=T0 + timedelta(days=1), targets=["/work/app", "http://localhost"])
    with Store(db) as store:
        for scan in (mid, old, new):
            store.save_scan(scan)
        assert [s.id for s in store.list_scans()] == [new.id, mid.id, old.id]
        assert [s.id for s in store.list_scans(target="/work/app")] == [new.id, old.id]
        assert [s.id for s in store.list_scans(limit=1)] == [new.id]
        assert store.list_scans(target="/missing") == []
        summary = store.list_scans()[0]
        assert summary.targets == ["/work/app", "http://localhost"]
        assert summary.finding_count == len(LOCATIONS)
        assert summary.grade is Grade.F
        assert summary.summary[Severity.HIGH] == 5
        latest = store.latest_scan(target="/work/other")
        assert latest == mid


def test_storage_delete_scan_cascades(db: Path) -> None:
    scan = make_scan()
    with Store(db) as store:
        store.save_scan(scan)
        assert store.delete_scan(scan.id) is True
        assert store.delete_scan(scan.id) is False
        assert store.get_scan(scan.id) is None
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM scan_targets").fetchone()[0] == 0
    conn.close()


def test_storage_duplicate_fingerprint_writes_nothing(db: Path) -> None:
    one = finding(1, LOCATIONS[0])
    scan = make_scan(findings=[one, one])
    with Store(db) as store:
        with pytest.raises(StorageError):
            store.save_scan(scan)
        assert store.get_scan(scan.id) is None
        assert store.list_scans() == []


def test_storage_same_scan_id_twice_is_refused(db: Path) -> None:
    scan = make_scan()
    with Store(db) as store:
        store.save_scan(scan)
        with pytest.raises(StorageError):
            store.save_scan(scan)
        assert store.get_scan(scan.id) == scan


def test_storage_refuses_db_from_newer_flawx(db: Path) -> None:
    db.parent.mkdir(parents=True)
    with sqlite3.connect(db) as conn:
        conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(StorageError, match="newer FlawX"):
        Store(db)
    assert tables(db) == set()  # untouched


def test_storage_triage_upsert_expiry_and_clear(db: Path) -> None:
    fp_a, fp_b = "a" * 64, "b" * 64
    with Store(db) as store:
        entry = store.set_triage(fp_a, reason="test fixture", now=T0)
        assert entry.status is FindingStatus.IGNORED
        assert entry.expires_at is None
        assert entry.updated_at == T0

        store.set_triage(
            fp_a,
            reason="still a fixture",
            expires_at=T0 + timedelta(days=30),
            now=T0 + timedelta(minutes=1),
        )
        updated = store.get_triage(fp_a)
        assert updated is not None
        assert updated.reason == "still a fixture"
        assert updated.expires_at == T0 + timedelta(days=30)

        store.set_triage(fp_b, expires_at=T0 + timedelta(days=1), now=T0)
        assert set(store.active_triage(now=T0)) == {fp_a, fp_b}
        assert set(store.active_triage(now=T0 + timedelta(days=2))) == {fp_a}
        assert store.active_triage(now=T0 + timedelta(days=31)) == {}

        assert store.clear_triage(fp_a) is True
        assert store.clear_triage(fp_a) is False
        assert store.get_triage(fp_a) is None


def test_storage_triage_rejects_unknown_status(db: Path) -> None:
    with Store(db) as store, pytest.raises(ValueError):
        store.set_triage("c" * 64, status="maybe")  # type: ignore[arg-type]
