"""FX-WEB-005 cookie flags (FX-041). respx only, no network."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import httpx
import respx

from flawx.checks.web import base
from flawx.checks.web.cookies import check_cookies, is_session_like, parse_set_cookie
from flawx.config import Config
from flawx.core.safety import RequestBudget, RequestLimits
from flawx.models import Category, Confidence, Finding, Severity

LOCAL = "http://127.0.0.1:3000/"
SECURE = "https://app.example.test/"
SESSION_VALUE = "s%3AFLAWXDEMOsessionvalue0000.signature"


@contextmanager
def context(url: str, cookies: list[str]) -> Iterator[base.WebContext]:
    headers = [("content-type", "text/html")] + [("set-cookie", c) for c in cookies]
    respx.get(url).mock(return_value=httpx.Response(200, headers=headers))
    budget = RequestBudget(RequestLimits(max_requests=50, min_interval_s=0))
    with base.WebClient(url, budget=budget) as client:
        home = client.get(url)
        yield base.WebContext(
            target=url, client=client, config=Config(), home=home, local="127.0.0.1" in url
        )


def run(url: str, cookies: list[str]) -> list[Finding]:
    with context(url, cookies) as ctx:
        return check_cookies(ctx)


@respx.mock
def test_web_cookies_secure_session_cookie_has_no_findings() -> None:
    line = f"__Host-sid={SESSION_VALUE}; Path=/; Secure; HttpOnly; SameSite=Lax"
    assert run(SECURE, [line]) == []


@respx.mock
def test_web_cookies_no_cookies_no_findings() -> None:
    assert run(SECURE, []) == []


@respx.mock
def test_web_cookies_insecure_session_cookie_on_https() -> None:
    (finding,) = run(SECURE, [f"connect.sid={SESSION_VALUE}; Path=/"])
    assert finding.rule_id == "FX-WEB-005"
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence is Confidence.HIGH
    assert finding.category is Category.SESSION
    assert finding.cwe == [614, 1004, 1275]
    assert finding.location.parameter == "connect.sid"
    assert "no Secure flag" in finding.description
    assert "no HttpOnly flag" in finding.description
    assert "no SameSite attribute" in finding.description
    assert finding.remediation and finding.references


@respx.mock
def test_web_cookies_value_is_masked_in_evidence() -> None:
    (finding,) = run(SECURE, [f"sessionid={SESSION_VALUE}; Path=/; HttpOnly"])
    evidence = finding.evidence or ""
    assert SESSION_VALUE not in evidence
    assert "FLAWXDEMO" not in evidence
    assert evidence == "Set-Cookie: sessionid=s%3A****; Path=/; HttpOnly"
    assert SESSION_VALUE not in finding.model_dump_json()


@respx.mock
def test_web_cookies_short_value_fully_masked() -> None:
    (finding,) = run(SECURE, ["token=abc123; Path=/"])
    assert finding.evidence == "Set-Cookie: token=****; Path=/"


@respx.mock
def test_web_cookies_http_local_session_cookie_low_confidence_secure() -> None:
    (finding,) = run(LOCAL, ["sid=abcdefghijklmnop; Path=/; HttpOnly; SameSite=Strict"])
    assert finding.confidence is Confidence.LOW
    assert "must be set in production" in finding.description


@respx.mock
def test_web_cookies_http_non_session_cookie_secure_not_reported() -> None:
    assert run(LOCAL, ["theme=dark; Path=/; HttpOnly; SameSite=Lax"]) == []


@respx.mock
def test_web_cookies_non_session_cookie_is_low_severity() -> None:
    (finding,) = run(SECURE, ["theme=dark; Path=/; Secure"])
    assert finding.severity is Severity.LOW
    assert finding.confidence is Confidence.LOW
    assert finding.title == "Cookie `theme` is missing security attributes"


@respx.mock
def test_web_cookies_samesite_none_without_secure_is_definite() -> None:
    (finding,) = run(LOCAL, ["prefs=1; Path=/; HttpOnly; SameSite=None"])
    assert finding.confidence is Confidence.HIGH
    assert "SameSite=None without Secure" in finding.description


@respx.mock
def test_web_cookies_invalid_samesite_reported() -> None:
    (finding,) = run(SECURE, ["auth=xyz; Secure; HttpOnly; SameSite=Sometimes"])
    assert "invalid SameSite=Sometimes" in finding.description


@respx.mock
def test_web_cookies_parent_domain_is_too_broad() -> None:
    url = "https://app.shop.example.test/"
    (finding,) = run(url, ["sid=x; Domain=.example.test; Secure; HttpOnly; SameSite=Lax"])
    assert "Domain=.example.test is a parent of app.shop.example.test" in finding.description
    assert finding.confidence is Confidence.MEDIUM


@respx.mock
def test_web_cookies_own_host_domain_is_fine() -> None:
    line = "sid=x; Domain=app.example.test; Secure; HttpOnly; SameSite=Lax"
    assert run(SECURE, [line]) == []


@respx.mock
def test_web_cookies_csrf_cookie_may_lack_httponly() -> None:
    assert run(SECURE, ["XSRF-TOKEN=abc; Path=/; Secure; SameSite=Strict"]) == []


@respx.mock
def test_web_cookies_deleted_cookies_are_skipped() -> None:
    cookies = [
        "sid=; Path=/; Max-Age=0",
        "auth=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ]
    assert run(SECURE, cookies) == []


@respx.mock
def test_web_cookies_one_finding_per_cookie_with_stable_fingerprints() -> None:
    cookies = ["sid=one; Path=/", "lang=en; Path=/", "sid=dup; Path=/", "garbage-without-equals"]
    first = run(SECURE, cookies)
    assert [f.location.parameter for f in first] == ["sid", "lang"]
    second = run(SECURE, ["sid=changed-value; Path=/; HttpOnly", "lang=fr"])
    assert [f.fingerprint for f in first] == [f.fingerprint for f in second]


def test_web_cookies_parse_and_session_names() -> None:
    cookie = parse_set_cookie("a=b=c; Path=/; secure; HTTPONLY; SameSite=Lax")
    assert cookie is not None
    assert cookie.value == "b=c" and cookie.secure and cookie.httponly
    assert cookie.attributes["samesite"] == "Lax"
    assert parse_set_cookie("=value") is None
    assert parse_set_cookie("noequals") is None
    assert is_session_like("connect.sid") and is_session_like("JSESSIONID")
    assert is_session_like("access_token") and not is_session_like("XSRF-TOKEN")
    assert not is_session_like("theme")
