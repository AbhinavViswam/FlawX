"""The gated `access-control` unit: JWT tampering, IDOR/BOLA replay, login rate limit.

Tasks: FX-063 (JWT, rate limit), FX-062 (IDOR/BOLA, see `access/idor.py`).

Gated (ADR-006): it only runs on loopback/private targets, or on owned domains confirmed with
`--i-own-this`, in the deep profile (or with `url.active: true`). Request caps always apply.

FX-AC-004 JWT tampering (critical):
1. The token comes from `url.auth` (an `Authorization: Bearer <jwt>` style header or a cookie
   holding a JWT). Without one the test is skipped with a note.
2. A *probe route* is needed: one that answers 2xx with the token and 401/403 (or a login
   redirect) without it. Candidates: protected GET routes from the code route map (FX-064), then
   `PROBE_FALLBACKS`. At most `MAX_PROBES` candidates.
3. Forged tokens (`jwt.tampered_variants`: alg none, signature stripped, signature altered) are
   sent anonymously in the same header/cookie. A 2xx = the server accepted an unsigned/forged token.
4. The HS* signature is checked offline against `jwt.WEAK_SECRETS` (no requests). If it
   matches: a finding, plus an expired copy signed with that secret is sent (accepted = `exp` is
   not checked).

FX-AC-005 login rate limit (medium):
- Login route: POST routes from the route map matching `LOGIN_PATH`, else `LOGIN_FALLBACKS`
  (a fallback counts only if it doesn't answer 404/405).
- Up to `LOGIN_ATTEMPTS` POSTs with a made-up user and a random wrong password (JSON body). Any 429,
  `Retry-After`, `RateLimit-Remaining: 0` or "too many"/"locked" text stops the test: limited.
  Otherwise one finding. Never more than LOGIN_ATTEMPTS + fallbacks requests.

Evidence never contains tokens, secrets or response bodies; the weak secret is masked.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from flawx.access.idor import Replay, idor_findings, load_har, route_replays
from flawx.access.jwt import (
    Jwt,
    expired_copy,
    find_token,
    parse_jwt,
    tampered_variants,
    weak_secret,
)
from flawx.access.openapi import load_spec, openapi_replays
from flawx.access.redirect import open_redirect_findings
from flawx.checks.code.routes import Route, route_map
from flawx.checks.web.base import Page, WebClient, url_finding
from flawx.checks.web.routes import concrete_path
from flawx.config import Config
from flawx.core.redact import mask
from flawx.core.safety import (
    LOCAL_LIMITS,
    RequestBudget,
    RequestCapExceeded,
    SafetyDecision,
    TargetClass,
)
from flawx.models import Category, Confidence, CoverageStatus, Finding, Severity
from flawx.runners.base import UnitResult

log = logging.getLogger(__name__)

UNIT_ID = "access-control"
DEFAULT_TIMEOUT_S = 300.0
MAX_REQUESTS = 120
MAX_PROBES = 6
LOGIN_ATTEMPTS = 15
PROBE_FALLBACKS = ("/me", "/api/me", "/api/user", "/profile", "/api/profile", "/account")
LOGIN_FALLBACKS = ("/login", "/api/login", "/api/auth/login", "/auth/login", "/signin")
LOGIN_PATH = re.compile(r"(?i)(^|/)(login|signin|sign-in|log-in|authenticate|token|session)s?$")
LIMIT_TEXT = re.compile(r"(?i)(too many|rate limit|locked|try again later|slow down)")
LOGIN_PAGE = re.compile(r"(?i)/(?:login|signin|sign-in|auth)(?:/|$|\?)")
JWT_REF = "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"
RATE_REF = "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"


def _ok(page: Page | None) -> bool:
    return page is not None and 200 <= page.status < 300


def _refused(page: Page | None) -> bool:
    if page is None:
        return False
    if page.status in (401, 403):
        return True
    return bool(page.redirects) and bool(LOGIN_PAGE.search(urlsplit(page.url).path + "?"))


class _Tester:
    def __init__(self, client: WebClient, base: str) -> None:
        self.client = client
        self.base = base

    def url(self, path: str) -> str:
        return self.base.rstrip("/") + path

    def get(
        self, path: str, *, anonymous: bool = False, headers: dict[str, str] | None = None
    ) -> Page | None:
        try:
            return self.client.get(self.url(path), anonymous=anonymous, headers=headers)
        except httpx.HTTPError as exc:
            log.warning("access-control: GET %s failed: %s", path, exc)
            return None

    def post_json(self, path: str, body: dict[str, str]) -> Page | None:
        try:
            return self.client.request(
                "POST",
                self.url(path),
                anonymous=True,
                headers={"Content-Type": "application/json"},
                content=json.dumps(body).encode("utf-8"),
            )
        except httpx.HTTPError as exc:
            log.warning("access-control: POST %s failed: %s", path, exc)
            return None


def _send_token(where: str, original_header: str, token: str) -> dict[str, str]:
    kind, name = where.split(":", 1)
    if kind == "cookie":
        return {"Cookie": f"{name}={token}"}
    prefix = "Bearer " if original_header.lower().startswith("bearer") else ""
    return {name: prefix + token}


def _probe_paths(routes: Sequence[Route]) -> list[str]:
    paths = [concrete_path(r.path) for r in routes if r.method == "GET" and r.auth is True]
    ordered = [p for p in paths if p] + list(PROBE_FALLBACKS)
    return list(dict.fromkeys(ordered))[:MAX_PROBES]


def _login_paths(routes: Sequence[Route]) -> tuple[list[str], bool]:
    found = [
        r.path
        for r in routes
        if r.method in ("POST", "ANY")
        and "*" not in r.path
        and ":" not in r.path
        and LOGIN_PATH.search(r.path)
    ]
    if found:
        return list(dict.fromkeys(found))[:2], True
    return list(LOGIN_FALLBACKS), False


def jwt_findings(
    tester: _Tester, config: Config, routes: Sequence[Route]
) -> tuple[list[Finding], str]:
    located = find_token(config.url.auth.headers, config.url.auth.cookies)
    if located is None:
        return [], "JWT tests skipped: no JWT in url.auth (headers or cookies)"
    where, raw = located
    token = parse_jwt(raw)
    if token is None:  # pragma: no cover - find_token only returns parseable tokens
        return [], "JWT tests skipped: unreadable token"
    original_header = (
        config.url.auth.headers.get(where.split(":", 1)[1], "")
        if where.startswith("header")
        else ""
    )
    findings: list[Finding] = []
    secret = weak_secret(token)
    if secret is not None:
        findings.append(_weak_secret_finding(tester, token, secret))

    probe = None
    for path in _probe_paths(routes):
        if _ok(tester.get(path)) and _refused(tester.get(path, anonymous=True)):
            probe = path
            break
    if probe is None:
        return findings, (
            "JWT tampering skipped: no route found that accepts the token and refuses anonymous "
            "requests (weak-secret check still ran)"
        )

    def accepted(forged: str) -> bool:
        return _ok(
            tester.get(probe, anonymous=True, headers=_send_token(where, original_header, forged))
        )

    accepted_variants: list[str] = []
    for name, forged in tampered_variants(token).items():
        if name.startswith("alg:") and any(v.startswith("alg:") for v in accepted_variants):
            continue
        if accepted(forged):
            accepted_variants.append(name)
    if accepted_variants:
        findings.append(
            url_finding(
                "FX-AC-004",
                tester.url(probe),
                "forged-token-accepted",
                title="Forged JWTs are accepted (signature not verified)",
                description=(
                    "The server accepted tokens whose signature is missing or wrong. Anyone can "
                    "edit the claims of their token (user id, role) and be trusted."
                ),
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                category=Category.AUTH,
                cwe=[347],
                owasp=["A07:2021", "A02:2021"],
                remediation=(
                    "Verify every token with `jwt.verify(token, key, { algorithms: ['HS256'] })` "
                    "(or your library's equivalent), never `jwt.decode()`, and pin the allowed "
                    "algorithms so `alg: none` is rejected."
                ),
                evidence=(
                    f"GET {probe} with the token in {where}: accepted variants: "
                    f"{', '.join(accepted_variants)} (the unmodified request without a token gets "
                    "401/403)"
                ),
                references=[JWT_REF],
            )
        )
    if secret is not None and accepted(expired_copy(token, secret)):
        findings.append(
            url_finding(
                "FX-AC-004",
                tester.url(probe),
                "expired-token-accepted",
                title="Expired JWTs are accepted",
                description="A correctly signed token that expired an hour ago was still accepted.",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                category=Category.AUTH,
                cwe=[613],
                owasp=["A07:2021"],
                remediation="Check `exp` (most libraries do inside `verify()`); don't disable it.",
                evidence=f"GET {probe} with an expired, validly signed token in {where}: HTTP 2xx",
                references=[JWT_REF],
            )
        )
    note = f"JWT tests on {probe}: {len(findings)} finding(s)"
    return findings, note


def _weak_secret_finding(tester: _Tester, token: Jwt, secret: str) -> Finding:
    return url_finding(
        "FX-AC-004",
        tester.url("/"),
        "weak-hs-secret",
        title=f"JWT signed with a guessable {token.alg} secret",
        description=(
            "The token's HMAC secret is a well-known default. Anyone can sign their own tokens "
            "with any claims."
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.CRYPTO,
        cwe=[1391, 798],
        owasp=["A02:2021", "A07:2021"],
        remediation=(
            "Use a long random secret (32+ bytes from a CSPRNG) kept outside the code, rotate it "
            "now (every existing token is forgeable), or switch to RS256/EdDSA keys."
        ),
        evidence=(
            "secret found offline in the FlawX wordlist: "
            f"{mask(secret) if secret else '(empty string)'}"
        ),
        references=[JWT_REF],
    )


def _limited(page: Page) -> bool:
    headers = page.headers
    if page.status == 429 or "retry-after" in headers:
        return True
    for name in ("ratelimit-remaining", "x-ratelimit-remaining"):
        if headers.get(name, "").strip() == "0":
            return True
    return bool(LIMIT_TEXT.search(page.text[:2000]))


def rate_limit_findings(tester: _Tester, routes: Sequence[Route]) -> tuple[list[Finding], str]:
    paths, from_code = _login_paths(routes)
    user = f"flawx-ratelimit-test-{secrets.token_hex(3)}"
    for path in paths:
        statuses: list[int] = []
        for attempt in range(LOGIN_ATTEMPTS):
            body = {
                "username": user,
                "email": f"{user}@example.invalid",
                "password": f"wrong-{secrets.token_hex(6)}",
            }
            page = tester.post_json(path, body)
            if page is None:
                break
            if attempt == 0 and not from_code and page.status in (404, 405):
                break  # fallback path doesn't exist
            if _limited(page):
                return [], f"login rate limit present on POST {path} after {attempt + 1} attempt(s)"
            statuses.append(page.status)
        if len(statuses) == LOGIN_ATTEMPTS:
            counts = ", ".join(f"{s} x{statuses.count(s)}" for s in sorted(set(statuses)))
            finding = url_finding(
                "FX-AC-005",
                tester.url(path),
                "no-login-rate-limit",
                title=f"No rate limit on login: POST {path}",
                description=(
                    f"{LOGIN_ATTEMPTS} failed logins in a row were all answered normally (no 429, "
                    "Retry-After or lockout). Attackers can guess passwords or stuff leaked "
                    "credentials without being slowed down."
                ),
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                category=Category.AUTH,
                cwe=[307],
                owasp=["A07:2021"],
                remediation=(
                    "Limit login attempts per account and per IP (e.g. express-rate-limit, "
                    "rate-limiter-flexible), add increasing delays or a CAPTCHA, and alert on "
                    "bursts. Do the same for OTP and password-reset endpoints."
                ),
                evidence=f"{LOGIN_ATTEMPTS} wrong-password POSTs to {path}: HTTP {counts}",
                method="POST",
                references=[RATE_REF],
            )
            return [finding], f"login rate limit tested on POST {path}: none found"
    return [], "login rate limit skipped: no login route found"


def _idor(
    tester: _Tester,
    config: Config,
    routes: Sequence[Route],
    code_roots: Sequence[Path],
    errors: list[str],
) -> tuple[list[Finding], str]:
    root = code_roots[0] if code_roots else Path.cwd()
    replays: list[Replay] = []
    if config.url.har is not None:
        har = config.url.har if config.url.har.is_absolute() else root / config.url.har
        from_har, har_errors = load_har(har, urlsplit(tester.base).hostname or "")
        replays += from_har
        errors.extend(har_errors)
    if config.url.openapi is not None:
        spec_path = config.url.openapi
        spec, error = load_spec(spec_path if spec_path.is_absolute() else root / spec_path)
        if spec is not None:
            replays += openapi_replays(spec)
        if error:
            errors.append(error)
    if config.url.har is None and config.url.openapi is None:
        replays = route_replays(routes)
    replays = list(dict.fromkeys(replays))
    if not replays:
        return [], (
            "IDOR/auth replay skipped: no requests from url.har/url.openapi and no protected GET "
            "routes in code"
        )

    def fetch(path: str, anonymous: bool, headers: dict[str, str] | None) -> Page | None:
        return tester.get(path, anonymous=anonymous, headers=headers)

    return idor_findings(fetch, tester.url, replays, config.url.auth_b)


def run(
    target: str,
    config: Config,
    *,
    safety: SafetyDecision | None,
    code_roots: Sequence[Path] = (),
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> UnitResult:
    """Run the access-control tests against `target`. Never raises."""
    started = time.monotonic()
    if safety is None or not safety.allowed:
        return UnitResult(
            status=CoverageStatus.SKIPPED, coverage_note="not allowed by the safety guard"
        )
    url = target if "://" in target else f"http://{target}"
    if urlsplit(url).scheme not in ("http", "https"):
        return UnitResult(status=CoverageStatus.FAILED, errors=[f"not an http(s) URL: {target}"])
    limits = safety.limits or LOCAL_LIMITS
    budget = RequestBudget(
        type(limits)(
            max_requests=min(limits.max_requests, MAX_REQUESTS),
            min_interval_s=limits.min_interval_s,
        ),
        sleep=sleep,
    )
    local = safety.target_class in (TargetClass.LOOPBACK, TargetClass.PRIVATE)
    routes: list[Route] = []
    for root in code_roots:
        routes += route_map(root, config.code.exclude)
    base = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    findings: list[Finding] = []
    notes: list[str] = []
    errors: list[str] = []
    with WebClient(
        url,
        budget=budget,
        headers=config.url.auth.headers,
        cookies=config.url.auth.cookies,
        verify=not local,
        transport=transport,
    ) as client:
        tester = _Tester(client, base)
        tests: list[tuple[str, Callable[[], tuple[list[Finding], str]]]] = [
            ("jwt", lambda: jwt_findings(tester, config, routes)),
            ("idor", lambda: _idor(tester, config, routes, code_roots, errors)),
            (
                "open-redirect",
                lambda: open_redirect_findings(
                    tester.get, tester.url, target, config, routes, code_roots
                ),
            ),
            # last: failed logins could trigger an IP block that would spoil the other tests
            ("rate-limit", lambda: rate_limit_findings(tester, routes)),
        ]
        for name, test in tests:
            try:
                found, note = test()
                findings += found
                notes.append(note)
            except RequestCapExceeded as exc:
                errors.append(f"{name}: {exc}")
                break
    note = f"{'; '.join(notes)} ({budget.used} requests)"
    return UnitResult(
        findings=findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        errors=errors,
        duration_s=time.monotonic() - started,
    )
