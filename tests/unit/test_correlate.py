"""Code↔runtime correlation (FX-065). Routes from a tmp project; findings built in the test."""

from __future__ import annotations

from pathlib import Path

import pytest

from flawx.checks.code.routes import Route
from flawx.checks.web.base import url_finding
from flawx.core.correlate import correlate, match_route, route_regex
from flawx.models import Category, Confidence, Finding, FindingStatus, Severity

from .scan_fakes import make_finding

SITE = "http://127.0.0.1:3000"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "routes").mkdir()
    (tmp_path / "app.js").write_text(
        'const users = require("./routes/users");\napp.use("/users", users);\n'
        'app.post("/login", login);\n',
        encoding="utf-8",
    )
    (tmp_path / "routes" / "users.js").write_text(
        'router.get("/", list);\nrouter.get("/:id", show);\nrouter.get("/search", search);\n',
        encoding="utf-8",
    )
    return tmp_path


def web(
    path: str, *, cwe: int = 89, method: str = "GET", conf: Confidence = Confidence.MEDIUM
) -> Finding:
    return url_finding(
        "FX-WEB-026",
        f"{SITE}{path}",
        f"k{path}{cwe}",
        title="t",
        description="d",
        severity=Severity.HIGH,
        category=Category.INJECTION,
        cwe=[cwe],
        owasp=[],
        remediation="r",
        confidence=conf,
        method=method,
    )


@pytest.mark.parametrize(
    ("route", "path", "hit"),
    [
        ("/users/:id", "/users/7", True),
        ("/users/:id", "/users/7/", True),
        ("/users/:id", "/users/7/edit", False),
        ("/users/:id?", "/users", True),
        ("/files/:p*", "/files/a/b", True),
        ("/files/:p*", "/files", True),
        ("/", "/", True),
        ("/", "/x", False),
        ("/a.b", "/aXb", False),
        ("*", "/anything", True),
    ],
)
def test_correlate_route_regex(route: str, path: str, hit: bool) -> None:
    assert bool(route_regex(route).match(path)) is hit


def test_correlate_prefers_the_most_specific_route() -> None:
    routes = [
        Route("GET", "/users/:id", "u.js", 2, "express", False),
        Route("GET", "/users/search", "u.js", 3, "express", False),
        Route("ANY", "/users/:p*", "n.js", 1, "next-pages", None),
    ]
    assert match_route(routes, "GET", "/users/search") == routes[1]
    assert match_route(routes, "GET", "/users/9") == routes[0]
    assert match_route(routes, "DELETE", "/users/9") == routes[2]
    assert match_route(routes, "POST", "/nope") is None


def test_correlate_links_handler_and_confirms_with_code(project: Path) -> None:
    sqli_code = make_finding("FX-JS-001", Severity.HIGH, path="routes/users.js", line=2, cwe=89)
    other_code = make_finding("FX-JS-099", Severity.LOW, path="routes/users.js", line=3, cwe=200)
    fixed_code = make_finding(
        "FX-JS-002", Severity.HIGH, path="routes/users.js", cwe=89
    ).model_copy(update={"status": FindingStatus.FIXED})
    runtime = web("/users/42", cwe=89)
    unrelated = web("/users", cwe=79)
    static = web("/.env", cwe=538)
    login = web("/login", cwe=307, method="POST")
    out = correlate(
        [sqli_code, other_code, fixed_code, runtime, unrelated, static, login], [project]
    )
    by_url = {f.location.url: f for f in out if f.location.url}
    linked = by_url[f"{SITE}/users/42"]
    assert linked.extra["handler"] == "routes/users.js:2"
    assert linked.extra["route"] == "GET /users/:id"
    assert linked.extra["confirmed_by"] == ["FX-JS-001"]  # not the fixed one, not CWE-200
    assert linked.confidence is Confidence.HIGH and linked.severity is Severity.HIGH
    assert by_url[f"{SITE}/users"].extra == {"handler": "routes/users.js:1", "route": "GET /users"}
    assert by_url[f"{SITE}/users"].confidence is Confidence.MEDIUM
    assert "handler" not in by_url[f"{SITE}/.env"].extra
    assert by_url[f"{SITE}/login"].extra["handler"] == "app.js:3"
    code = next(f for f in out if f.rule_id == "FX-JS-001")
    assert code.extra["confirmed_at"] == [f"{SITE}/users/42"]
    assert "confirmed_at" not in next(f for f in out if f.rule_id == "FX-JS-099").extra


def test_correlate_noop_without_url_findings_or_routes(project: Path, tmp_path: Path) -> None:
    code = [make_finding("FX-JS-001", Severity.HIGH)]
    assert correlate(code, [project]) == code
    empty = tmp_path / "empty"
    empty.mkdir()
    runtime = [web("/users/1")]
    assert correlate(runtime, [empty]) == runtime
    assert correlate(runtime, []) == runtime
