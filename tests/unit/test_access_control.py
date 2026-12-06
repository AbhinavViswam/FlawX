"""The gated access-control unit (FX-063): JWT tampering + login rate limit. respx only."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest
import respx

from flawx.access import control
from flawx.access.jwt import make_token, parse_jwt, sign_hs
from flawx.config import Config
from flawx.core.safety import LOCAL_LIMITS, SafetyDecision, TargetClass
from flawx.models import CoverageStatus, Severity

SITE = "http://127.0.0.1:4000"
STRONG = "flawx-test-0f9c2d7e5b8a41c6a3e1d9b7f2c4e6a8"
LOCAL = SafetyDecision(True, TargetClass.LOOPBACK, "127.0.0.1", "loopback", LOCAL_LIMITS)


def token(secret: str = STRONG) -> str:
    return make_token({"alg": "HS256", "typ": "JWT"}, {"id": 1, "exp": 4102444800}, secret)


def config_with(tok: str | None, *, cookie: bool = False) -> Config:
    if tok is None:
        return Config()
    auth = (
        {"cookies": {"token": tok}} if cookie else {"headers": {"Authorization": f"Bearer {tok}"}}
    )
    return Config.model_validate({"url": {"auth": auth}})


def presented(request: httpx.Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    cookie = request.headers.get("cookie", "")
    return cookie.split("token=", 1)[1] if "token=" in cookie else None


def server(
    *, verifies: bool, secret: str = STRONG, checks_exp: bool = True, limited: bool = False
) -> None:
    """A fake API: /me needs a token; `verifies=False` mimics jwt.decode() without verify()."""

    def me(request: httpx.Request) -> httpx.Response:
        tok = presented(request)
        parsed = parse_jwt(tok) if tok else None
        if parsed is None:
            return httpx.Response(401)
        if verifies:
            good = parsed.alg == "HS256" and parsed.signature == sign_hs(
                parsed.signing_input, secret
            )
            expired = int(parsed.payload.get("exp", 0)) < time.time()
            if not good or (checks_exp and expired):
                return httpx.Response(401)
        return httpx.Response(200, json={"id": 1})

    attempts = {"n": 0}

    def login(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if limited and attempts["n"] > 5:
            return httpx.Response(429, headers={"Retry-After": "60"})
        return httpx.Response(401, json={"error": "bad credentials"})

    respx.get(f"{SITE}/me").mock(side_effect=me)
    respx.post(f"{SITE}/login").mock(side_effect=login)
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))


def run(cfg: Config, roots: tuple[Path, ...] = ()) -> control.UnitResult:
    return control.run(SITE, cfg, safety=LOCAL, code_roots=roots, sleep=lambda _s: None)


@respx.mock
def test_access_control_flags_forged_tokens_and_missing_rate_limit() -> None:
    real = token()
    server(verifies=False)
    result = run(config_with(real))
    assert result.status is CoverageStatus.RAN
    by_rule = {f.rule_id: f for f in result.findings}
    forged = by_rule["FX-AC-004"]
    assert forged.severity is Severity.CRITICAL and forged.cwe == [347]
    assert "alg:none" in (forged.evidence or "") and "signature altered" in (forged.evidence or "")
    limit = by_rule["FX-AC-005"]
    assert limit.severity is Severity.MEDIUM and limit.location.method == "POST"
    assert "HTTP 401 x15" in (limit.evidence or "")
    assert real not in json.dumps([f.model_dump(mode="json") for f in result.findings])
    logins = [c for c in respx.calls if c.request.method == "POST"]
    assert len(logins) == control.LOGIN_ATTEMPTS
    body = json.loads(logins[0].request.content)
    assert body["username"].startswith("flawx-ratelimit-test-")
    assert "authorization" not in logins[0].request.headers  # login attempts are anonymous


@respx.mock
def test_access_control_verifying_server_and_rate_limit_give_nothing() -> None:
    real = token()
    server(verifies=True, limited=True)
    result = run(config_with(real, cookie=True))
    assert result.findings == []
    assert "rate limit present on POST /login after 6 attempt(s)" in result.coverage_note


@respx.mock
def test_access_control_weak_secret_and_expired_token() -> None:
    real = token("secret")
    server(verifies=True, secret="secret", checks_exp=False)
    findings = run(config_with(real)).findings
    titles = {f.title for f in findings}
    assert titles == {
        "JWT signed with a guessable HS256 secret",
        "Expired JWTs are accepted",
        "No rate limit on login: POST /login",
    }  # the server verifies signatures, so no "forged tokens accepted"
    weak = next(f for f in findings if "guessable" in f.title)
    assert (
        weak.severity is Severity.CRITICAL and "secret" not in (weak.evidence or "").split(": ")[1]
    )


@respx.mock
def test_access_control_without_token_or_probe() -> None:
    server(verifies=True)
    note = run(config_with(None)).coverage_note
    assert "no JWT in url.auth" in note
    respx.get(f"{SITE}/me").mock(return_value=httpx.Response(200))  # nothing refuses anonymous
    assert "no route found that accepts the token" in run(config_with(token())).coverage_note


@respx.mock
def test_access_control_uses_route_map(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        'app.get("/api/account", requireUser, h);\napp.post("/api/session", h);\n',
        encoding="utf-8",
    )
    real = token()
    respx.get(f"{SITE}/api/account").mock(
        side_effect=lambda r: httpx.Response(200 if presented(r) else 401)
    )
    session = respx.post(f"{SITE}/api/session").mock(return_value=httpx.Response(401))
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))
    result = run(config_with(real), (tmp_path,))
    assert {f.location.url for f in result.findings} == {
        f"{SITE}/api/account",
        f"{SITE}/api/session",
    }
    assert session.call_count == control.LOGIN_ATTEMPTS


def test_access_control_needs_an_allowed_safety_decision() -> None:
    blocked = SafetyDecision(False, TargetClass.PUBLIC, "example.com", "not owned")
    result = control.run("https://example.com", Config(), safety=blocked)
    assert result.status is CoverageStatus.SKIPPED
    assert (
        control.run("https://example.com", Config(), safety=None).status is CoverageStatus.SKIPPED
    )


@pytest.mark.parametrize("fallback", control.LOGIN_FALLBACKS[1:])
@respx.mock
def test_access_control_missing_login_fallbacks_cost_one_request(fallback: str) -> None:
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))
    result = run(config_with(None))
    assert "no login route found" in result.coverage_note
    assert len([c for c in respx.calls if c.request.method == "POST"]) == len(
        control.LOGIN_FALLBACKS
    )
