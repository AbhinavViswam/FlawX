"""Passive web checks: GraphQL introspection + API docs exposure (FX-049). respx only."""

from __future__ import annotations

import httpx
import respx

from flawx.checks.web import base
from flawx.checks.web.api_exposure import (
    DOCS_PATHS,
    check_api_docs,
    check_graphql_introspection,
    introspection_types,
)
from flawx.config import Config
from flawx.core.safety import LOCAL_LIMITS, RequestBudget
from flawx.models import Category, Profile, Severity

SITE = "http://127.0.0.1:4000"
HTML = {"content-type": "text/html; charset=utf-8"}
SCHEMA = {
    "data": {"__schema": {"types": [{"name": "Query"}, {"name": "AdminUser"}, {"name": "__Type"}]}}
}
OPENAPI = {"openapi": "3.0.0", "info": {"title": "demo"}, "paths": {"/users": {}}}
SWAGGER_HTML = '<html><div id="swagger-ui"></div><script src="swagger-ui-bundle.js"></script>'


def context(profile: Profile = Profile.STANDARD) -> base.WebContext:
    client = base.WebClient(SITE, budget=RequestBudget(LOCAL_LIMITS, sleep=lambda _s: None))
    home = client.get(f"{SITE}/")
    return base.WebContext(target=SITE, client=client, config=Config(), home=home, profile=profile)


def mock_home() -> None:
    respx.get(f"{SITE}/").mock(return_value=httpx.Response(200, headers=HTML, text="<h1>hi</h1>"))


# ---------------------------------------------------------------- GraphQL


def test_web_api_introspection_types_parsing() -> None:
    assert introspection_types(SCHEMA) == ["Query", "AdminUser", "__Type"]
    assert introspection_types({"errors": [{"message": "GET not supported"}]}) is None
    assert introspection_types({"data": None}) is None
    assert introspection_types(["x"]) is None


@respx.mock
def test_web_api_graphql_introspection_enabled() -> None:
    mock_home()
    route = respx.get(f"{SITE}/graphql").mock(return_value=httpx.Response(200, json=SCHEMA))
    api = respx.get(f"{SITE}/api/graphql").mock(return_value=httpx.Response(404))
    found = check_graphql_introspection(context())
    assert len(found) == 1
    finding = found[0]
    assert finding.rule_id == "FX-WEB-015" and finding.severity is Severity.MEDIUM
    assert finding.category is Category.INFO_DISCLOSURE and finding.cwe == [200]
    assert finding.location.url == f"{SITE}/graphql"
    assert "3 types" in (finding.evidence or "") and "AdminUser" in (finding.evidence or "")
    request = route.calls.last.request
    assert request.method == "GET"
    assert request.url.params["query"] == "{__schema{types{name}}}"
    assert not api.called  # stops at the first positive endpoint


@respx.mock
def test_web_api_graphql_get_rejected_or_disabled_gives_no_finding() -> None:
    mock_home()
    respx.get(f"{SITE}/graphql").mock(
        return_value=httpx.Response(400, json={"errors": [{"message": "POST only"}]})
    )
    respx.get(f"{SITE}/api/graphql").mock(
        return_value=httpx.Response(
            200, json={"errors": [{"message": "introspection is disabled"}], "data": None}
        )
    )
    assert check_graphql_introspection(context()) == []


@respx.mock
def test_web_api_graphql_on_second_path() -> None:
    mock_home()
    respx.get(f"{SITE}/graphql").mock(
        return_value=httpx.Response(200, headers=HTML, text="<h1>spa</h1>")
    )
    respx.get(f"{SITE}/api/graphql").mock(return_value=httpx.Response(200, json=SCHEMA))
    found = check_graphql_introspection(context())
    assert [f.location.url for f in found] == [f"{SITE}/api/graphql"]


# ---------------------------------------------------------------- Swagger / OpenAPI


def mock_docs(responses: dict[str, httpx.Response], probe: httpx.Response) -> None:
    for path in DOCS_PATHS:
        respx.get(f"{SITE}{path}").mock(return_value=responses.get(path, httpx.Response(404)))
    respx.get(url__regex=rf"{SITE}/flawx-404-[0-9a-f]+$").mock(return_value=probe)


@respx.mock
def test_web_api_docs_exposed() -> None:
    mock_home()
    mock_docs(
        {
            "/openapi.json": httpx.Response(200, json=OPENAPI),
            "/docs": httpx.Response(200, headers=HTML, text=SWAGGER_HTML),
            "/api-docs": httpx.Response(200, json={"status": "ok"}),  # JSON, but not OpenAPI
        },
        probe=httpx.Response(404),
    )
    found = check_api_docs(context())
    assert len(found) == 1
    finding = found[0]
    assert finding.rule_id == "FX-WEB-016" and finding.severity is Severity.LOW
    assert finding.cwe == [200] and finding.category is Category.INFO_DISCLOSURE
    evidence = finding.evidence or ""
    assert f"OpenAPI document at {SITE}/openapi.json" in evidence
    assert f"Swagger UI at {SITE}/docs" in evidence
    assert "api-docs" not in evidence


@respx.mock
def test_web_api_docs_soft_404_site_gives_no_finding() -> None:
    mock_home()
    spa = httpx.Response(200, headers=HTML, text="<div id=root></div><!-- redoc -->")
    # Every path (and the random probe) returns the same SPA shell that happens to say "redoc".
    mock_docs({path: spa for path in DOCS_PATHS}, probe=spa)
    assert check_api_docs(context()) == []


@respx.mock
def test_web_api_docs_identical_to_soft_404_body_is_skipped() -> None:
    mock_home()
    shell = "<html><div id=root></div></html>"
    mock_docs(
        {
            "/docs": httpx.Response(200, headers=HTML, text=shell),
            "/redoc": httpx.Response(200, headers=HTML, text='<redoc spec-url="/o.json"></redoc>'),
        },
        probe=httpx.Response(200, headers=HTML, text=shell),
    )
    found = check_api_docs(context())
    assert len(found) == 1
    assert found[0].evidence == f"ReDoc at {SITE}/redoc"


@respx.mock
def test_web_api_docs_nothing_exposed() -> None:
    mock_home()
    mock_docs({}, probe=httpx.Response(404))
    assert check_api_docs(context()) == []


@respx.mock
def test_web_api_quick_profile_sends_no_requests() -> None:
    mock_home()
    graphql = respx.get(url__regex=r".*graphql.*").mock(return_value=httpx.Response(200))
    docs = respx.get(url__regex=r".*(docs|swagger|openapi|redoc|flawx-404).*").mock(
        return_value=httpx.Response(200)
    )
    ctx = context(Profile.QUICK)
    assert check_graphql_introspection(ctx) == []
    assert check_api_docs(ctx) == []
    assert not graphql.called and not docs.called
    assert ctx.client.budget.used == 1  # only the home page
