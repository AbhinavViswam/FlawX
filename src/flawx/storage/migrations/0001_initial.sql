-- FlawX storage schema v1 (FX-016, ADR-011). CONTRACT: never edit after release, add 000N_*.sql.
-- Timestamps are ISO-8601 UTC text in a fixed-width format, so they sort correctly as strings.

CREATE TABLE scans (
    id              TEXT PRIMARY KEY,
    schema_version  TEXT NOT NULL,
    flawx_version   TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    profile         TEXT NOT NULL,
    grade           TEXT NOT NULL,
    summary_json    TEXT NOT NULL,
    coverage_json   TEXT NOT NULL,
    finding_count   INTEGER NOT NULL
);
CREATE INDEX idx_scans_started_at ON scans (started_at);

CREATE TABLE scan_targets (
    scan_id   TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    position  INTEGER NOT NULL,
    target    TEXT NOT NULL,
    PRIMARY KEY (scan_id, position)
);
CREATE INDEX idx_scan_targets_target ON scan_targets (target);

CREATE TABLE findings (
    scan_id        TEXT NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    fingerprint    TEXT NOT NULL,
    position       INTEGER NOT NULL,
    rule_id        TEXT NOT NULL,
    title          TEXT NOT NULL,
    severity       TEXT NOT NULL,
    confidence     TEXT NOT NULL,
    category       TEXT NOT NULL,
    status         TEXT NOT NULL,
    location_kind  TEXT NOT NULL,
    path           TEXT,
    url            TEXT,
    package        TEXT,
    data_json      TEXT NOT NULL,  -- full Finding JSON: the source of truth when reading back
    PRIMARY KEY (scan_id, fingerprint)
);
CREATE INDEX idx_findings_fingerprint ON findings (fingerprint);
CREATE INDEX idx_findings_scan_severity ON findings (scan_id, severity);

CREATE TABLE triage (
    fingerprint  TEXT PRIMARY KEY,
    status       TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    expires_at   TEXT,              -- NULL = never expires
    updated_at   TEXT NOT NULL
);
