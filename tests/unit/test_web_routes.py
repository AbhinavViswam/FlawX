"""Unauthenticated route inventory, runtime part (FX-078). respx only, routes from tmp projects."""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest
import respx

from flawx.checks.code.routes import Route
from flawx.checks.web import base
from flawx.checks.web.routes import (
    MAX_ROUTES,
    PUBLIC_PATHS,
    candidates,
    check_unauthenticated_routes,
    concrete_path,
)
from flawx.config import Config
from flawx.core.safety import LOCAL_LIMITS, RequestBudget
from flawx.models import Category, Confidence, Profile, Severity

SITE = "http://127.0.0.1:4000"
APP = (
    'const express = require("express");\n'
    "const app = express();\n"
    'app.get("/", home);\n'
    'app.get("/login", loginPage);\n'
    'app.get("/users/:id", (req, res) => {});\n'
    'app.get("/admin", (req, res) => {});\n'
    'app.get("/reports", (req, res) => {});\n'
    'app.get("/gone", (req, res) => {});\n'
    'app.get("/me", requireUser, (req, res) => {});\n'
    'app.post("/orders", (req, res) => {});\n'
    'app.get("/files/:path*", (req, res) => {});\n'
)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "server.js").write_text(APP, encoding="utf-8")
    return tmp_path


def context(
    roots: tuple[Path, ...],
    *,
    local: bool = True,
    profile: Profile = Profile.STANDARD,
    config: Config | None = None,
) -> base.WebContext:
    config = config or Config()
    client = base.WebClient(
        SITE,
        budget=RequestBudget(LOCAL_LIMITS, sleep=lambda _s: None),
        headers=config.url.auth.headers,
        cookies=config.url.auth.cookies,
    )
    home = client.get(f"{SITE}/")
    return base.WebContext(
        target=SITE,
        client=client,
        config=config,
        home=home,
        profile=profile,
        local=local,
        code_roots=roots,
    )


def mock_site() -> respx.Route:
    respx.get(f"{SITE}/").mock(return_value=httpx.Response(200, text="home"))
    respx.get(url__regex=rf"{re.escape(SITE)}/flawx-[0-9a-f]+").mock(
        return_value=httpx.Response(404, text="not found")
    )
    users = respx.get(f"{SITE}/users/1").mock(
        return_value=httpx.Response(200, json={"email": "victim@example.test"})
    )
    respx.get(f"{SITE}/admin").mock(
        return_value=httpx.Response(302, headers={"location": "/login?next=/admin"})
    )
    respx.get(f"{SITE}/login").mock(return_value=httpx.Response(200, text="login form"))
    respx.get(f"{SITE}/reports").mock(return_value=httpx.Response(401))
    respx.get(f"{SITE}/gone").mock(return_value=httpx.Response(404))
    return users


@pytest.mark.parametrize(
    ("path", "concrete"),
    [("/users/:id", "/users/1"), ("/a/:x/b/:y?", "/a/1/b/1"), ("/f/:p*", None), ("/x", "/x")],
)
def test_web_routes_concrete_path(path: str, concrete: str | None) -> None:
    assert concrete_path(path) == concrete


@pytest.mark.parametrize(
    "path", ["/", "/login", "/api/v1/auth/login", "/healthz", "/robots.txt", "/.well-known/x"]
)
def test_web_routes_public_paths(path: str) -> None:
    assert PUBLIC_PATHS.match(path)


@pytest.mark.parametrize("path", ["/users", "/admin", "/loginhistory", "/api/orders"])
def test_web_routes_not_public(path: str) -> None:
    assert not PUBLIC_PATHS.match(path)


def test_web_routes_candidates_cap_and_filters() -> None:
    routes = [Route("GET", f"/r{i}", "a.js", i + 1, "express", False) for i in range(40)]
    routes += [
        Route("GET", "/p", "a.js", 1, "express", True),
        Route("POST", "/q", "a.js", 1, "express", False),
        Route("ANY", "/api/x", "a.js", 1, "next-pages", False),
        Route("GET", "/r0", "b.js", 1, "express", False),  # same path twice
    ]
    picked = candidates(routes)
    assert len(picked) == MAX_ROUTES
    assert all(r.method == "GET" and r.auth is False for r, _ in picked)
    assert len({p for _, p in picked}) == len(picked)


@respx.mock
def test_web_routes_flags_only_open_routes(project: Path) -> None:
    users = mock_site()
    found = check_unauthenticated_routes(context((project,)))
    assert [f.location.url for f in found] == [f"{SITE}/users/1"]
    finding = found[0]
    assert finding.rule_id == "FX-AC-006" and finding.severity is Severity.MEDIUM
    assert finding.confidence is Confidence.MEDIUM and finding.category is Category.ACCESS_CONTROL
    assert finding.cwe == [306] and finding.title.endswith("GET /users/:id")
    evidence = finding.evidence or ""
    assert "HTTP 200" in evidence and "server.js:5" in evidence
    assert "victim@example.test" not in finding.model_dump_json()  # body never copied
    assert users.called
    paths = {c.request.url.path for c in respx.calls}
    assert "/me" not in paths and "/orders" not in paths  # protected / non-GET never requested


@respx.mock
def test_web_routes_requests_are_anonymous(project: Path) -> None:
    users = mock_site()
    config = Config.model_validate(
        {"url": {"auth": {"headers": {"Authorization": "Bearer t0k"}, "cookies": {"sid": "abc"}}}}
    )
    check_unauthenticated_routes(context((project,), config=config))
    request = users.calls.last.request
    assert "authorization" not in request.headers and "cookie" not in request.headers


@respx.mock
def test_web_routes_soft_404_site_gives_nothing(project: Path) -> None:
    respx.get(url__regex=rf"{re.escape(SITE)}/.*").mock(
        return_value=httpx.Response(200, text="spa shell")
    )
    assert check_unauthenticated_routes(context((project,))) == []


@respx.mock
def test_web_routes_needs_local_target_code_and_standard_profile(project: Path) -> None:
    mock_site()
    assert check_unauthenticated_routes(context((project,), local=False)) == []
    assert check_unauthenticated_routes(context(())) == []
    assert check_unauthenticated_routes(context((project,), profile=Profile.QUICK)) == []
    assert not respx.routes[2].called  # /users/1 never requested
