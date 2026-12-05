"""M3 acceptance (FX-039): `flawx scan --url` against the demo app served on 127.0.0.1.

Needs `node` on PATH and `npm ci` run in demo/vulnerable-express. The server binds to 127.0.0.1
only (a free port, via PORT), so nothing leaves the machine. ZAP (Docker) and Nuclei (binary +
templates) are optional: each must either run or be skipped with a note, never fail.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import urlopen

import pytest
from typer.testing import CliRunner

from flawx.cli import app

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-express"
NODE = shutil.which("node")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(NODE is None, reason="node not on PATH"),
    pytest.mark.skipif(
        not (DEMO / "node_modules").is_dir(), reason="run `npm ci` in demo/vulnerable-express"
    ),
]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    assert NODE is not None
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    # Test harness only: library code runs subprocesses through runners/base.py (AGENTS.md 3.5).
    proc = subprocess.Popen(
        [NODE, "server.js"],
        cwd=DEMO,
        env={**os.environ, "PORT": str(port)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                with urlopen(url + "/", timeout=1):  # noqa: S310 - fixed loopback http URL
                    break
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    pytest.fail("the demo app did not start")
                time.sleep(0.2)
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def matches(finding: dict[str, Any], entry: dict[str, Any]) -> bool:
    url = finding["location"].get("url")
    if finding["rule_id"] != entry["rule_id"] or not url:
        return False
    path = urlsplit(url).path or "/"
    # Header/cookie/CORS checks report the page they probed (often "/"); file checks the file.
    return path in (entry["url_path"], "/")


def test_scan_url_demo_end_to_end(
    demo_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FLAWX_HOME", str(tmp_path / "home"))
    project = tmp_path / "empty-project"  # keep the code units out of the way
    project.mkdir()
    out = tmp_path / "reports"
    result = CliRunner().invoke(
        app, ["scan", str(project), "--url", demo_url, "-o", str(out), "-f", "json", "--no-save"]
    )
    assert result.exit_code == 1, result.output  # the demo has high findings (CORS, .env)

    scan = json.loads((out / "flawx-results.json").read_text(encoding="utf-8"))
    coverage = {c["unit"]: c for c in scan["coverage"]}
    assert coverage["web-passive"]["status"] == "ran"
    for unit in ("zap-baseline", "nuclei"):  # optional tools: ran, or skipped with a reason
        assert coverage[unit]["status"] in ("ran", "skipped"), coverage[unit]
        assert coverage[unit]["note"], coverage[unit]

    expected = json.loads((DEMO / "expected-findings.json").read_text(encoding="utf-8"))
    url_entries = [e for e in expected["expected"] if e["mode"] == "url"]
    assert url_entries
    missing = [e for e in url_entries if not any(matches(f, e) for f in scan["findings"])]
    assert missing == []

    raw = (out / "flawx-results.json").read_text(encoding="utf-8")
    fakes = ("AKIAFLAWXDEMOK3Y7Q2Z", "flawx-demo-fake-password", "flawx-demo-fake-jwt-secret")
    for secret in fakes:
        assert secret not in raw  # the exposed .env body is never echoed into the report
