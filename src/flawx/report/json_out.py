"""JSON report: the full `Scan` (docs/FINDING_SCHEMA.md, schema_version "1"). Task: FX-017.

The JSON output is a CONTRACT. It is the `Scan` model as-is, so its shape follows the schema
doc automatically. Every field is always present (nulls included), so consumers never need to
guess whether a key exists.
"""

from __future__ import annotations

from pathlib import Path

from flawx.models import Scan


def scan_to_json(scan: Scan) -> str:
    """Serialize a scan to pretty-printed JSON text."""
    return scan.model_dump_json(indent=2) + "\n"


def write_json(scan: Scan, path: Path) -> Path:
    """Write the JSON report (UTF-8), creating parent directories. Returns the path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(scan_to_json(scan), encoding="utf-8")
    return path


def load_json(path: Path) -> Scan:
    """Read a JSON report back into a `Scan` (used by baselines and the dashboard)."""
    return Scan.model_validate_json(path.read_text(encoding="utf-8"))
