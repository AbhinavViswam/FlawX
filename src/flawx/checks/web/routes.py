"""Unauthenticated route inventory, runtime part (FX-AC-006). Task: FX-078.

When a scan has both a project folder and a `--url`, the code route map (`checks/code/routes.py`,
FX-064) lists the routes where no auth check was found. This check asks the running app whether
a logged-out visitor really gets them:

- **Local targets only** (loopback/private). On public targets the code may not match what is
  deployed, so the check does nothing there.
- **GET routes only**, sent anonymously (no `url.auth` headers/cookies, empty cookie jar).
  Never POST/PUT/DELETE: that would change state. `:param` segments are filled with `1`;
  wildcard routes (`:slug*`) and `ANY` routes are skipped.
- Routes that are public by design (`PUBLIC_PATHS`: `/`, login/logout/signup, health, robots...)
  are skipped, so the report isn't flooded with intended behaviour.
- **Open** = 2xx that isn't the soft-404 page (a random path is fetched first) and didn't end on
  a login page after redirects. 401/403/404/3xx-to-login count as protected or absent.
- One FX-AC-006 finding per open route (medium severity, medium confidence: the route may be
  public on purpose). Evidence: status, content type, size and where the route is defined, never
  the response body (it may hold personal data).
- At most `MAX_ROUTES` routes, so at most 1 + MAX_ROUTES requests.
"""

from __future__ import annotations

import logging
import re
import secrets
from urllib.parse import urlsplit

import httpx

from flawx.checks.code.routes import Route, route_map
from flawx.checks.web.base import Page, WebContext, register, url_finding
from flawx.models import Category, Confidence, Finding, Severity

log = logging.getLogger(__name__)

MAX_ROUTES = 25
PUBLIC_PATHS = re.compile(
    r"(?i)^/(?:$|(?:api/)?(?:v\d+/)?(?:auth/)?"
    r"(?:login|logout|signin|sign-in|signout|signup|sign-up|register|forgot[-_]?password"
    r"|reset[-_]?password|callback|oauth|health(?:z|check)?|ready|readyz|live|livez|status|ping"
    r"|version|robots\.txt|sitemap\.xml|favicon\.ico|manifest\.json|\.well-known)(?:/|$))"
)
LOGIN_PAGE = re.compile(r"(?i)/(?:login|signin|sign-in|auth)(?:/|$|\?)")
REF = "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/"


def concrete_path(path: str) -> str | None:
    """`/users/:id` -> `/users/1`; wildcard routes -> None (can't guess a meaningful value)."""
    if "*" in path:
        return None
    return re.sub(r":\w+\??", "1", path)


def candidates(routes: list[Route]) -> list[tuple[Route, str]]:
    picked: list[tuple[Route, str]] = []
    seen: set[str] = set()
    for route in routes:
        if route.auth is not False or route.method != "GET":
            continue
        path = concrete_path(route.path)
        if path is None or path in seen or PUBLIC_PATHS.match(route.path):
            continue
        seen.add(path)
        picked.append((route, path))
    return picked[:MAX_ROUTES]


def _get(ctx: WebContext, path: str) -> Page | None:
    try:
        return ctx.client.get(ctx.url(path), anonymous=True)
    except httpx.HTTPError as exc:
        log.warning("could not fetch %s: %s", path, exc)
        return None


def is_open(page: Page, soft404: Page | None) -> bool:
    if not 200 <= page.status < 300:
        return False
    if page.redirects and LOGIN_PAGE.search(urlsplit(page.url).path + "?"):
        return False  # redirected to a login page
    return not (soft404 is not None and soft404.status == page.status and soft404.body == page.body)


@register("unauthenticated-routes")
def check_unauthenticated_routes(ctx: WebContext) -> list[Finding]:
    if not ctx.runs("S") or not ctx.local or not ctx.code_roots:
        return []
    routes: list[Route] = []
    for root in ctx.code_roots:
        routes += route_map(root, ctx.config.code.exclude)
    picked = candidates(routes)
    if not picked:
        return []
    soft404 = _get(ctx, f"/flawx-{secrets.token_hex(6)}")
    findings: list[Finding] = []
    for route, path in picked:
        page = _get(ctx, path)
        if page is None or not is_open(page, soft404):
            continue
        content_type = page.headers.get("content-type", "?").split(";")[0]
        findings.append(
            url_finding(
                "FX-AC-006",
                ctx.url(path),
                f"GET {route.path}",
                title=f"Route answers without login: GET {route.path}",
                description=(
                    "This route has no auth check in the code, and the running app answered it for "
                    "a visitor with no session, cookie or token. If it returns user data or does "
                    "anything privileged, anyone can call it."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                category=Category.ACCESS_CONTROL,
                cwe=[306],
                owasp=["A01:2021"],
                remediation=(
                    "If the route isn't meant to be public, add your auth middleware to it (or to "
                    "its router), e.g. `router.get(path, requireUser, handler)`. If it is public "
                    "on purpose, accept it in .flawxignore with a reason."
                ),
                evidence=(
                    f"GET {path} -> HTTP {page.status} ({content_type}, {len(page.body)} bytes) "
                    f"without credentials; defined at {route.file}:{route.line}"
                ),
                references=[REF],
            )
        )
    return findings
