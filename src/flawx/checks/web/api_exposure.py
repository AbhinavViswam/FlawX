"""GraphQL introspection and Swagger/OpenAPI exposure. Task: FX-049.

Both checks are profile S and send only GET requests (passive checks never POST):

- FX-WEB-015 (medium): GET `/graphql` and `/api/graphql` with an introspection query
  (`{__schema{types{name}}}`) in the query string. Flagged only when the JSON answer contains
  `data.__schema`. Servers that only accept POST (or block GET for CSRF reasons) give no finding,
  so a missing finding doesn't prove introspection is off. Stops at the first positive endpoint.
  At most 2 requests.
- FX-WEB-016 (low): GET a short list of well-known docs paths (`DOCS_PATHS`). A path counts only
  when it answers 200 with real content: JSON with an `openapi`/`swagger` key (plus `paths` or
  `info`), or HTML mentioning `swagger-ui`/`redoc`. A random-path probe first detects soft-404
  sites (everything answers 200); a page identical to the probe, or a site whose probe itself
  looks like API docs, gives no finding. One finding per site listing every exposed path.
  At most 1 + len(DOCS_PATHS) = 9 requests.
"""

from __future__ import annotations

import json
import logging
import secrets
from typing import Any
from urllib.parse import quote

import httpx

from flawx.checks.web.base import Page, WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

GRAPHQL_PATHS = ("/graphql", "/api/graphql")
INTROSPECTION_QUERY = "{__schema{types{name}}}"
DOCS_PATHS = (
    "/swagger-ui.html",
    "/swagger-ui/",
    "/api-docs",
    "/v3/api-docs",
    "/swagger.json",
    "/openapi.json",
    "/docs",
    "/redoc",
)
GRAPHQL_REF = "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"
API_REF = "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"


def _get(ctx: WebContext, path: str, headers: dict[str, str] | None = None) -> Page | None:
    try:
        return ctx.client.get(ctx.url(path), headers=headers)
    except httpx.HTTPError as exc:
        log.warning("could not fetch %s: %s", path, exc)
        return None


def _json(page: Page) -> Any:
    try:
        return json.loads(page.body)
    except ValueError:
        return None


# ---------------------------------------------------------------- GraphQL


def introspection_types(payload: Any) -> list[str] | None:
    """Type names from an introspection answer, or None if it isn't one."""
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("__schema"), dict):
        return None
    types = data["__schema"].get("types")
    if not isinstance(types, list):
        return []
    return [t["name"] for t in types if isinstance(t, dict) and isinstance(t.get("name"), str)]


@register("graphql-introspection")
def check_graphql_introspection(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S"):
        return []
    for path in GRAPHQL_PATHS:
        page = _get(
            ctx,
            f"{path}?query={quote(INTROSPECTION_QUERY, safe='')}",
            # Apollo's CSRF protection rejects GETs without this header; it's harmless elsewhere.
            headers={"Accept": "application/json", "Apollo-Require-Preflight": "true"},
        )
        if page is None or page.status >= 400:
            continue
        names = introspection_types(_json(page))
        if names is None:
            continue
        custom = [n for n in names if not n.startswith("__")]
        endpoint = ctx.url(path)
        return [
            url_finding(
                "FX-WEB-015",
                endpoint,
                f"graphql-introspection:{path}",
                title="GraphQL introspection is enabled",
                description=(
                    "The GraphQL endpoint answers introspection queries, handing anyone the full "
                    "schema: every type, field, query and mutation, including internal or admin "
                    "operations the UI never shows."
                ),
                severity=Severity.MEDIUM,
                category=Category.INFO_DISCLOSURE,
                cwe=[200],
                owasp=["A05:2021"],
                remediation=(
                    "Disable introspection in production (Apollo: `introspection: false`; "
                    "graphql-js/Yoga/Mercurius: an introspection-blocking validation rule or "
                    "plugin) and enforce authorization on every resolver anyway."
                ),
                evidence=(
                    f"GET {path}?query={INTROSPECTION_QUERY} returned data.__schema with "
                    f"{len(names)} types" + (f", e.g. {', '.join(custom[:8])}" if custom else "")
                ),
                references=[GRAPHQL_REF],
                parameter="query",
            )
        ]
    return []


# ---------------------------------------------------------------- Swagger / OpenAPI


def docs_kind(page: Page) -> str | None:
    """'OpenAPI document' / 'Swagger UI' / 'ReDoc' if the page really is API docs, else None."""
    if page.status != 200 or not page.body:
        return None
    payload = _json(page)
    if isinstance(payload, dict):
        if ("openapi" in payload or "swagger" in payload) and (
            "paths" in payload or "info" in payload
        ):
            return "OpenAPI document"
        return None
    text = page.text.lower()
    if "swagger-ui" in text:
        return "Swagger UI"
    if "redoc" in text:
        return "ReDoc"
    return None


@register("api-docs")
def check_api_docs(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S"):
        return []
    probe = _get(ctx, f"/flawx-404-{secrets.token_hex(8)}")
    if probe is not None and docs_kind(probe) is not None:
        log.info("random paths look like API docs; skipping FX-WEB-016")
        return []
    soft_404_body = probe.body if probe is not None and probe.status == 200 else None
    exposed: list[tuple[str, str]] = []  # (url, kind)
    for path in DOCS_PATHS:
        page = _get(ctx, path, headers={"Accept": "application/json, text/html;q=0.9"})
        if page is None or (soft_404_body is not None and page.body == soft_404_body):
            continue
        kind = docs_kind(page)
        if kind is not None and all(page.url != url for url, _ in exposed):
            exposed.append((page.url, kind))
    if not exposed:
        return []
    return [
        url_finding(
            "FX-WEB-016",
            exposed[0][0],
            "api-docs:" + "|".join(sorted(url for url, _ in exposed)),
            title="API documentation is publicly exposed",
            description=(
                "Interactive API docs or the OpenAPI/Swagger document are reachable without "
                "logging in. They list every endpoint and parameter (including internal or "
                "admin ones), which makes it much easier to find weak spots in the API."
            ),
            severity=Severity.LOW,
            category=Category.INFO_DISCLOSURE,
            cwe=[200],
            owasp=["A05:2021"],
            remediation=(
                "Disable the docs routes in production (e.g. FastAPI `docs_url=None, "
                "redoc_url=None, openapi_url=None`; only mount swagger-ui-express in "
                "development) or put them behind authentication."
            ),
            evidence="; ".join(f"{kind} at {url}" for url, kind in exposed),
            confidence=Confidence.HIGH,
            references=[API_REF],
        )
    ]
