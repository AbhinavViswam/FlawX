"""Resource budget and template security invariants for the dashboard (FX-093, UI_PLAN §3)."""

from __future__ import annotations

import re
import subprocess
import sys
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from flawx.dashboard.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]
STATIC_DIR = REPO_ROOT / "src" / "flawx" / "dashboard" / "static"
TEMPLATES_DIR = REPO_ROOT / "src" / "flawx" / "dashboard" / "templates"
MAX_STATIC_BYTES = 150 * 1024


def test_create_app_imports_lazily_in_clean_interpreter(tmp_path: Path) -> None:
    db_file = tmp_path / "flawx.db"
    script = (
        "import sys; "
        "from pathlib import Path; "
        "from flawx.dashboard.app import create_app; "
        f"create_app(db_path=Path({str(db_file)!r})); "
        "bad = sorted(m for m in sys.modules if m == 'yaml' or m.startswith('yaml.') "
        "or m == 'flawx.core.pipeline' or m == 'flawx.runners' or m.startswith('flawx.runners.')); "
        "assert not bad, f'eagerly imported: {bad}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"


def test_idle_dashboard_leaves_no_worker_threads(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "flawx.db", token="budget-tok")
    with TestClient(app, base_url="http://127.0.0.1:7878") as client:
        assert client.get("/").status_code == 200
        assert client.get("/scan").status_code == 200
        assert client.get("/projects").status_code == 200
        assert client.get("/settings").status_code == 200
        alive = [
            t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("flawx-ui-")
        ]
        assert alive == []
    alive_after = [
        t.name for t in threading.enumerate() if t.is_alive() and t.name.startswith("flawx-ui-")
    ]
    assert alive_after == []


def test_dashboard_static_assets_within_150_kb_budget() -> None:
    files = [p for p in STATIC_DIR.rglob("*") if p.is_file()]
    assert files, "expected dashboard static files"
    total_bytes = sum(p.stat().st_size for p in files)
    assert total_bytes <= MAX_STATIC_BYTES, (
        f"static/ size {total_bytes} B exceeds {MAX_STATIC_BYTES} B limit"
    )


def test_dashboard_templates_have_no_inline_scripts_handlers_or_styles() -> None:
    templates = sorted(TEMPLATES_DIR.rglob("*.j2"))
    assert templates
    for tmpl in templates:
        text = tmpl.read_text(encoding="utf-8")
        for match in re.finditer(r"<script\b([^>]*)>", text, flags=re.IGNORECASE):
            assert "src=" in match.group(1), f"inline <script> in {tmpl.name}: {match.group(0)}"
        assert not re.search(r"\bon[a-z]+\s*=", text, flags=re.IGNORECASE), (
            f"inline event handler attribute in {tmpl.name}"
        )
        assert not re.search(r"\bstyle\s*=", text, flags=re.IGNORECASE), (
            f"inline style= attribute in {tmpl.name}"
        )
