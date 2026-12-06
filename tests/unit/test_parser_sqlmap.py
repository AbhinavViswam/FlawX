"""sqlmap parser + runner (FX-061). Fixture is real sqlmap 1.10.12 `--results-file` CSV output."""

from __future__ import annotations

import json
import shutil
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from flawx.config import Config
from flawx.core.orchestrator import default_units, plan
from flawx.models import Category, Confidence, CoverageStatus, LocationKind, Profile, Severity
from flawx.parsers.sqlmap import RULE_ID, SOURCE, parse
from flawx.runners import sqlmap as runner
from flawx.runners.base import ProcessResult, ToolResolver, parse_version

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "sqlmap" / "results.csv"


def load() -> str:
    return FIXTURE.read_text(encoding="utf-8")


# ---------------------------------------------------------------- parser


def test_parser_sqlmap_maps_real_fixture() -> None:
    res = parse(load())
    assert res.errors == []
    (finding,) = res.findings
    assert finding.rule_id == RULE_ID
    assert finding.severity is Severity.CRITICAL and finding.confidence is Confidence.HIGH
    assert finding.category is Category.INJECTION and finding.cwe == [89]
    assert finding.location.kind is LocationKind.URL
    assert finding.location.url == "http://127.0.0.1:62043/users?id=1"
    assert finding.location.method == "GET" and finding.location.parameter == "id"
    assert finding.sources == [SOURCE]
    assert "boolean-based blind" in (finding.evidence or "")
    assert "UNION query" in (finding.evidence or "")


def test_parser_sqlmap_handles_empty_and_malformed_csv() -> None:
    assert parse("").findings == []
    assert parse("Target URL,Place,Parameter,Technique(s),Note(s)\n").findings == []
    assert len(parse("not,a,sqlmap,csv\n1,2,3,4\n").errors) == 1
    bad_rows = (
        "Target URL,Place,Parameter,Technique(s),Note(s)\n"
        ",GET,id,B,\n"
        "http://127.0.0.1/a,POST,name,E,custom note\n"
    )
    res = parse(bad_rows)
    assert len(res.errors) == 1
    assert len(res.findings) == 1
    assert res.findings[0].location.method == "POST"
    assert "custom note" in (res.findings[0].evidence or "")


# ---------------------------------------------------------------- runner


def make_resolver() -> ToolResolver:
    return ToolResolver(
        which=lambda n: "/bin/sqlmap" if n == "sqlmap" else None,
        use_docker=False,
        version_probe=lambda _p, _a: "1.10.12",
    )


def test_runner_sqlmap_seeds_har_with_auth_and_keeps_secrets_out_of_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "tools.js").write_text(
        'const router = require("express").Router();\n'
        'router.get("/ping", (req, res) => res.send(req.query.host));\n'
        'router.post("/calc", (req, res) => res.json(req.body.expr));\n'
        'router.get("/static", (req, res) => res.send("ok"));\n',
        encoding="utf-8",
    )
    seen: list[dict[str, Any]] = []

    def fake_run(argv: list[str], **kw: Any) -> ProcessResult:
        har_path = Path(argv[argv.index("-l") + 1])
        har_data = json.loads(har_path.read_text(encoding="utf-8"))
        csv_arg = next(a for a in argv if a.startswith("--results-file="))
        csv_path = Path(csv_arg.split("=", 1)[1])
        csv_path.write_text(load(), encoding="utf-8")
        seen.append({"argv": list(argv), "har": har_data})
        return ProcessResult(argv, 0, "", "", 1.0)

    monkeypatch.setattr(runner, "run_command", fake_run)
    cfg = Config.model_validate(
        {
            "url": {
                "auth": {
                    "headers": {"Authorization": "Bearer secret-jwt"},
                    "cookies": {"sid": "secret-cookie"},
                }
            }
        }
    )
    res = runner.run(
        "http://127.0.0.1:3000", config=cfg, code_roots=(tmp_path,), resolver=make_resolver()
    )
    assert res.status is CoverageStatus.RAN and len(res.findings) == 1
    assert "authenticated" in res.coverage_note and "2 target(s)" in res.coverage_note
    (call,) = seen
    joined = " ".join(call["argv"])
    assert "secret-jwt" not in joined and "secret-cookie" not in joined
    assert "--batch" in call["argv"] and "--flush-session" in call["argv"]
    urls = {e["request"]["url"] for e in call["har"]["log"]["entries"]}
    assert urls == {"http://127.0.0.1:3000/ping?host=1", "http://127.0.0.1:3000/calc"}
    hdrs = {h["name"]: h["value"] for h in call["har"]["log"]["entries"][0]["request"]["headers"]}
    assert hdrs["Authorization"] == "Bearer secret-jwt"
    assert hdrs["Cookie"] == "sid=secret-cookie"


def test_runner_sqlmap_failures_and_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    assert runner.run("ftp://x/").status is CoverageStatus.FAILED
    assert (
        runner.run("http://127.0.0.1/", resolver=ToolResolver(which=lambda _: None)).status
        is CoverageStatus.SKIPPED
    )
    docker = ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)
    assert (
        "no official Docker image" in runner.run("http://127.0.0.1/", resolver=docker).coverage_note
    )

    monkeypatch.setattr(
        runner,
        "run_command",
        lambda argv, **kw: ProcessResult(argv, 0, "[CRITICAL] connection timed out", "", 1.0),
    )
    failed = runner.run("http://127.0.0.1/", resolver=make_resolver())
    assert failed.status is CoverageStatus.FAILED and "connection timed out" in failed.errors[0]
    assert parse_version("1.10.12#pip\n\nPress Enter to continue...") == "1.10.12"


def test_sqlmap_unit_is_gated_and_deep_only() -> None:
    unit = next(u for u in default_units() if u.id == runner.UNIT_ID)
    assert unit.gated and unit.profiles == frozenset({Profile.DEEP})
    public = plan(
        [unit],
        Config(),
        urls=["https://example.com"],
        profile=Profile.DEEP,
        resolve=lambda _: ["93.184.216.34"],
    )
    assert public.jobs == [] and "safety guard" in public.skipped[0].note
    standard = plan(
        [unit], Config(), urls=["http://127.0.0.1:3000"], resolve=lambda _: ["127.0.0.1"]
    )
    assert standard.jobs == []
    deep = plan(
        [unit],
        Config(),
        urls=["http://127.0.0.1:3000"],
        profile=Profile.DEEP,
        resolve=lambda _: ["127.0.0.1"],
    )
    assert len(deep.jobs) == 1


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("sqlmap") is None, reason="sqlmap not on PATH")
def test_sqlmap_live_against_local_sqlite_server(tmp_path: Path) -> None:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("INSERT INTO users (id, name) VALUES (1, 'alice')")
    db.commit()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            q = parse_qs(urlsplit(self.path).query).get("id", [""])[0]
            try:
                rows = db.execute(f"SELECT id, name FROM users WHERE id = {q}").fetchall()  # noqa: S608 - intentional SQLi target for sqlmap integration test
                body, status = str(rows).encode("utf-8"), 200
            except sqlite3.Error as exc:
                body, status = f"SQLite error: {exc}".encode(), 500
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        (tmp_path / "users.js").write_text(
            'const app = require("express")();\n'
            'app.get("/users", (req, res) => res.send(req.query.id));\n',
            encoding="utf-8",
        )
        res = runner.run(f"http://127.0.0.1:{port}", config=Config(), code_roots=(tmp_path,))
        assert res.status is CoverageStatus.RAN, res.errors
        assert len(res.findings) == 1
        assert res.findings[0].rule_id == RULE_ID
        assert res.findings[0].location.parameter == "id"
    finally:
        srv.shutdown()
        srv.server_close()
        db.close()
