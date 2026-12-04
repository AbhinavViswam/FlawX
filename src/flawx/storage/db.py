"""SQLite store (~/.flawx/flawx.db): scans, findings, triage state. Task: FX-016.

Schema (CONTRACT, ADR-011) lives in numbered migrations: `storage/migrations/NNNN_*.sql`.
The applied version is `PRAGMA user_version`. Each migration runs in one transaction together with
its version bump. A database created by a newer FlawX is refused and never modified.

Findings are stored with a few query columns plus `data_json`, the full Finding JSON, which is
the source of truth when reading back, so optional Finding fields can be added without a migration.

Only stdlib `sqlite3`. All writes are transactional; nothing partial is left behind on errors.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from types import TracebackType
from typing import Any

from flawx.models import CoverageEntry, Finding, FindingStatus, Grade, Profile, Scan, Severity

log = logging.getLogger(__name__)

HOME_ENV_VAR = "FLAWX_HOME"
DB_FILENAME = "flawx.db"
BUSY_TIMEOUT_S = 10.0
_MIGRATIONS_PACKAGE = "flawx.storage.migrations"
_MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"  # fixed width, so text order == time order


class StorageError(Exception):
    """The database cannot be used or the write was refused (nothing was changed)."""


def flawx_home(env: Mapping[str, str] | None = None) -> Path:
    """`$FLAWX_HOME` if set, else `~/.flawx`."""
    environ = os.environ if env is None else env
    override = environ.get(HOME_ENV_VAR)
    return Path(override).expanduser() if override else Path.home() / ".flawx"


def default_db_path(env: Mapping[str, str] | None = None) -> Path:
    return flawx_home(env) / DB_FILENAME


def format_time(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(UTC).strftime(_TIME_FORMAT)


def parse_time(value: str) -> datetime:
    return datetime.strptime(value, _TIME_FORMAT).replace(tzinfo=UTC)


def load_migrations() -> list[tuple[int, str, str]]:
    """(version, filename, sql) for every bundled migration, in order. Versions must be 1..N."""
    found: list[tuple[int, str, str]] = []
    for entry in resources.files(_MIGRATIONS_PACKAGE).iterdir():
        match = _MIGRATION_NAME.match(entry.name)
        if match:
            found.append((int(match.group(1)), entry.name, entry.read_text(encoding="utf-8")))
    found.sort()
    if [v for v, _, _ in found] != list(range(1, len(found) + 1)):
        raise StorageError(f"migrations must be numbered 1..N without gaps: {found}")
    return found


@dataclass(frozen=True)
class ScanSummary:
    """One row of scan history (no findings)."""

    id: str
    started_at: datetime
    finished_at: datetime
    profile: Profile
    grade: Grade
    summary: dict[Severity, int]
    targets: list[str]
    finding_count: int


@dataclass(frozen=True)
class FindingSighting:
    """One scan in which a finding (by fingerprint) was reported."""

    scan_id: str
    started_at: datetime
    grade: Grade
    status: FindingStatus


@dataclass(frozen=True)
class TriageEntry:
    fingerprint: str
    status: FindingStatus
    reason: str
    expires_at: datetime | None
    updated_at: datetime

    def is_active(self, now: datetime) -> bool:
        return self.expires_at is None or self.expires_at > now


class Store:
    """A FlawX database. Use as a context manager: `with Store(path) as store: ...`."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = sqlite3.connect(self.path, timeout=BUSY_TIMEOUT_S, isolation_level=None)
        except sqlite3.Error as exc:
            raise StorageError(f"cannot open database {self.path}: {exc}") from exc
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        try:
            self._migrate()
        except BaseException:
            self._conn.close()
            raise

    # --- lifecycle --------------------------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
        except BaseException:
            self._conn.execute("ROLLBACK")
            raise
        self._conn.execute("COMMIT")

    def schema_version(self) -> int:
        row = self._conn.execute("PRAGMA user_version").fetchone()
        return int(row[0])

    def _migrate(self) -> None:
        migrations = load_migrations()
        latest = migrations[-1][0] if migrations else 0
        current = self.schema_version()
        if current > latest:
            raise StorageError(
                f"{self.path} has schema version {current}, but this FlawX only knows up to "
                f"{latest}. It was created by a newer FlawX; upgrade FlawX to use it."
            )
        for version, name, sql in migrations:
            if version <= current:
                continue
            log.info("applying database migration %s to %s", name, self.path)
            script = f"BEGIN IMMEDIATE;\n{sql}\nPRAGMA user_version = {version};\nCOMMIT;"
            try:
                self._conn.executescript(script)
            except sqlite3.Error as exc:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise StorageError(f"migration {name} failed: {exc}") from exc

    # --- scans ------------------------------------------------------------------------------

    def save_scan(self, scan: Scan) -> None:
        """Store a scan with its findings. Raises StorageError (nothing written) on conflicts."""
        summary = {str(k): v for k, v in scan.summary.items()}
        coverage = [c.model_dump(mode="json") for c in scan.coverage]
        try:
            with self._transaction() as conn:
                conn.execute(
                    "INSERT INTO scans (id, schema_version, flawx_version, started_at, "
                    "finished_at, profile, grade, summary_json, coverage_json, finding_count) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan.id,
                        scan.schema_version,
                        scan.flawx_version,
                        format_time(scan.started_at),
                        format_time(scan.finished_at),
                        str(scan.profile),
                        str(scan.grade),
                        json.dumps(summary),
                        json.dumps(coverage),
                        len(scan.findings),
                    ),
                )
                conn.executemany(
                    "INSERT INTO scan_targets (scan_id, position, target) VALUES (?, ?, ?)",
                    [(scan.id, i, target) for i, target in enumerate(scan.targets)],
                )
                conn.executemany(
                    "INSERT INTO findings (scan_id, fingerprint, position, rule_id, title, "
                    "severity, confidence, category, status, location_kind, path, url, package, "
                    "data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [_finding_row(scan.id, i, f) for i, f in enumerate(scan.findings)],
                )
        except sqlite3.IntegrityError as exc:
            raise StorageError(f"cannot save scan {scan.id}: {exc}") from exc

    def get_scan(self, scan_id: str) -> Scan | None:
        row = self._conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        findings = [
            Finding.model_validate_json(r["data_json"])
            for r in self._conn.execute(
                "SELECT data_json FROM findings WHERE scan_id = ? ORDER BY position", (scan_id,)
            )
        ]
        return Scan(
            id=row["id"],
            schema_version=row["schema_version"],
            flawx_version=row["flawx_version"],
            started_at=parse_time(row["started_at"]),
            finished_at=parse_time(row["finished_at"]),
            profile=Profile(row["profile"]),
            targets=self._targets(scan_id),
            findings=findings,
            coverage=[CoverageEntry.model_validate(c) for c in json.loads(row["coverage_json"])],
            grade=Grade(row["grade"]),
            summary=_summary(row["summary_json"]),
        )

    def list_scans(self, target: str | None = None, limit: int = 50) -> list[ScanSummary]:
        """Scan history, newest first, optionally only scans that included `target`."""
        query = "SELECT * FROM scans"
        params: list[Any] = []
        if target is not None:
            query += " WHERE id IN (SELECT scan_id FROM scan_targets WHERE target = ?)"
            params.append(target)
        query += " ORDER BY started_at DESC, id LIMIT ?"
        params.append(limit)
        return [
            ScanSummary(
                id=row["id"],
                started_at=parse_time(row["started_at"]),
                finished_at=parse_time(row["finished_at"]),
                profile=Profile(row["profile"]),
                grade=Grade(row["grade"]),
                summary=_summary(row["summary_json"]),
                targets=self._targets(row["id"]),
                finding_count=row["finding_count"],
            )
            for row in self._conn.execute(query, params).fetchall()
        ]

    def finding_history(self, fingerprint: str, limit: int = 50) -> list[FindingSighting]:
        """Scans that reported this fingerprint, newest first (read-only, no schema change)."""
        rows = self._conn.execute(
            "SELECT s.id, s.started_at, s.grade, f.status FROM findings f "
            "JOIN scans s ON s.id = f.scan_id WHERE f.fingerprint = ? "
            "ORDER BY s.started_at DESC, s.id LIMIT ?",
            (fingerprint, limit),
        )
        return [
            FindingSighting(
                scan_id=r["id"],
                started_at=parse_time(r["started_at"]),
                grade=Grade(r["grade"]),
                status=FindingStatus(r["status"]),
            )
            for r in rows
        ]

    def latest_scan(self, target: str | None = None) -> Scan | None:
        history = self.list_scans(target=target, limit=1)
        return self.get_scan(history[0].id) if history else None

    def delete_scan(self, scan_id: str) -> bool:
        with self._transaction() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0

    def _targets(self, scan_id: str) -> list[str]:
        rows = self._conn.execute(
            "SELECT target FROM scan_targets WHERE scan_id = ? ORDER BY position", (scan_id,)
        )
        return [r["target"] for r in rows]

    # --- triage -----------------------------------------------------------------------------

    def set_triage(
        self,
        fingerprint: str,
        status: FindingStatus = FindingStatus.IGNORED,
        reason: str = "",
        expires_at: datetime | None = None,
        now: datetime | None = None,
    ) -> TriageEntry:
        """Create or replace the triage decision for a fingerprint."""
        updated = now or datetime.now(UTC)
        with self._transaction() as conn:
            conn.execute(
                "INSERT INTO triage (fingerprint, status, reason, expires_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (fingerprint) DO UPDATE SET "
                "status = excluded.status, reason = excluded.reason, "
                "expires_at = excluded.expires_at, updated_at = excluded.updated_at",
                (
                    fingerprint,
                    str(FindingStatus(status)),
                    reason,
                    format_time(expires_at) if expires_at else None,
                    format_time(updated),
                ),
            )
        entry = self.get_triage(fingerprint)
        if entry is None:  # pragma: no cover - the row was just written
            raise StorageError(f"triage for {fingerprint} was not saved")
        return entry

    def get_triage(self, fingerprint: str) -> TriageEntry | None:
        row = self._conn.execute(
            "SELECT * FROM triage WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()
        return _triage(row) if row else None

    def active_triage(self, now: datetime | None = None) -> dict[str, TriageEntry]:
        """Triage decisions that have not expired at `now`, keyed by fingerprint."""
        moment = now or datetime.now(UTC)
        entries = (_triage(r) for r in self._conn.execute("SELECT * FROM triage"))
        return {e.fingerprint: e for e in entries if e.is_active(moment)}

    def clear_triage(self, fingerprint: str) -> bool:
        with self._transaction() as conn:
            cursor = conn.execute("DELETE FROM triage WHERE fingerprint = ?", (fingerprint,))
        return cursor.rowcount > 0


def _finding_row(scan_id: str, position: int, finding: Finding) -> tuple[Any, ...]:
    loc = finding.location
    return (
        scan_id,
        finding.fingerprint,
        position,
        finding.rule_id,
        finding.title,
        str(finding.severity),
        str(finding.confidence),
        str(finding.category),
        str(finding.status),
        str(loc.kind),
        loc.path,
        loc.url,
        loc.package,
        finding.model_dump_json(),
    )


def _summary(raw: str) -> dict[Severity, int]:
    return {Severity(k): int(v) for k, v in json.loads(raw).items()}


def _triage(row: sqlite3.Row) -> TriageEntry:
    return TriageEntry(
        fingerprint=row["fingerprint"],
        status=FindingStatus(row["status"]),
        reason=row["reason"],
        expires_at=parse_time(row["expires_at"]) if row["expires_at"] else None,
        updated_at=parse_time(row["updated_at"]),
    )
