"""Passive web checks: base client + security headers (FX-040). respx only, no network."""

from __future__ import annotations

import httpx
import pytest
import respx

from flawx.checks.web import base
from flawx.checks.web.headers import csp_problems, parse_csp
from flawx.config import Config
from flawx.core.safety import RequestBudget, RequestLimits
from flawx.models import CoverageStatus, Finding, LocationKind, Severity

LOCAL = "http://127.0.0.1:3000"
SECURE = "https://app.example.test"

GOOD_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-abc'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
    "server": "nginx",
}


HEADER_CHECKS = base.module_checks("flawx.checks.web.headers")


def run_headers(target: str, config: Config, **kw: object) -> base.UnitResult:
    """`base.run` with only the header checks (other modules' probes aren't mocked here)."""
    return base.run(target, config, checks=HEADER_CHECKS, **kw)  # type: ignore[arg-type]


def resolve(host: str) -> list[str]:
    return {"app.example.test": ["93.184.216.34"]}.get(host, [])


def scan(url: str) -> tuple[list[Finding], base.UnitResult]:
    result = run_headers(url, Config(), resolve=resolve, sleep=lambda _s: None)
    return result.findings, result


def rules(findings: list[Finding]) -> dict[str, Finding]:
    return {f.rule_id: f for f in findings}


# ---------------------------------------------------------------- headers


@respx.mock
def test_web_headers_good_site_has_no_findings() -> None:
    respx.get(f"{SECURE}/").mock(return_value=httpx.Response(200, headers=GOOD_HEADERS))
    findings, result = scan(f"{SECURE}/")
    assert findings == []
    assert result.status is CoverageStatus.RAN
    assert "5 passive check(s)" in result.coverage_note


@respx.mock
def test_web_headers_bare_express_app() -> None:
    respx.get(f"{LOCAL}/").mock(
        return_value=httpx.Response(
            200, headers={"content-type": "text/html", "x-powered-by": "Express"}, text="<h1>x</h1>"
        )
    )
    found = rules(scan(f"{LOCAL}/")[0])
    assert set(found) == {"FX-WEB-001", "FX-WEB-003", "FX-WEB-004", "FX-WEB-012"}  # no HSTS on http
    assert found["FX-WEB-001"].title == "No Content-Security-Policy"
    assert found["FX-WEB-001"].severity is Severity.MEDIUM
    assert found["FX-WEB-012"].evidence == "X-Powered-By: Express"
    assert "Permissions-Policy" in (found["FX-WEB-004"].evidence or "")
    loc = found["FX-WEB-001"].location
    assert loc.kind is LocationKind.URL and loc.url == f"{LOCAL}/" and loc.method == "GET"
    assert found["FX-WEB-001"].sources == ["web-passive"]


@respx.mock
def test_web_headers_hsts_missing_and_short() -> None:
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "strict-transport-security"}
    respx.get(f"{SECURE}/").mock(return_value=httpx.Response(200, headers=headers))
    assert rules(scan(f"{SECURE}/")[0])["FX-WEB-002"].title == "No HSTS header"
    respx.get(f"{SECURE}/").mock(
        return_value=httpx.Response(
            200, headers={**GOOD_HEADERS, "strict-transport-security": "max-age=600"}
        )
    )
    assert rules(scan(f"{SECURE}/")[0])["FX-WEB-002"].title == "HSTS max-age is too short"


@respx.mock
def test_web_headers_report_only_csp_is_not_protection() -> None:
    headers = {k: v for k, v in GOOD_HEADERS.items() if k != "content-security-policy"}
    headers["content-security-policy-report-only"] = GOOD_HEADERS["content-security-policy"]
    respx.get(f"{SECURE}/").mock(return_value=httpx.Response(200, headers=headers))
    found = rules(scan(f"{SECURE}/")[0])
    assert "Report-Only" in found["FX-WEB-001"].description
    assert "FX-WEB-003" in found  # frame-ancestors only in a report-only policy doesn't protect


@respx.mock
def test_web_headers_xfo_satisfies_clickjacking_and_json_skips_it() -> None:
    headers = {
        **GOOD_HEADERS,
        "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'none'",
        "x-frame-options": "DENY",
    }
    respx.get(f"{SECURE}/").mock(return_value=httpx.Response(200, headers=headers))
    assert "FX-WEB-003" not in rules(scan(f"{SECURE}/")[0])
    api = {**GOOD_HEADERS, "content-type": "application/json", "content-security-policy": ""}
    respx.get(f"{SECURE}/api").mock(return_value=httpx.Response(200, headers=api))
    found = rules(scan(f"{SECURE}/api")[0])
    assert "FX-WEB-003" not in found  # clickjacking only matters for HTML


@pytest.mark.parametrize(
    ("csp", "expected"),
    [
        ("default-src 'self'; object-src 'none'; base-uri 'none'", []),
        (
            "script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'",
            ["'unsafe-inline'"],
        ),
        ("script-src 'self' 'unsafe-inline' 'nonce-x'; object-src 'none'; base-uri 'self'", []),
        ("script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'self'", ["'unsafe-eval'"]),
        ("script-src https: *; object-src 'none'; base-uri 'self'", ["any site"]),
        ("script-src 'nonce-x' 'strict-dynamic' https:; object-src 'none'; base-uri 'self'", []),
        ("default-src 'self'", ["object-src", "base-uri"]),
        ("img-src *; object-src 'none'; base-uri 'none'", ["no script-src"]),
    ],
)
def test_web_headers_csp_quality(csp: str, expected: list[str]) -> None:
    problems = csp_problems(parse_csp(csp))
    assert len(problems) == len(expected), problems
    for fragment, problem in zip(expected, problems, strict=True):
        assert fragment in problem


def test_web_headers_parse_csp_first_wins_and_lowercases() -> None:
    parsed = parse_csp("Script-Src 'self'; script-src *;; img-src data:")
    assert parsed == {"script-src": ["'self'"], "img-src": ["data:"]}


@respx.mock
def test_web_headers_server_without_version_is_fine() -> None:
    respx.get(f"{SECURE}/").mock(
        return_value=httpx.Response(200, headers={**GOOD_HEADERS, "server": "nginx/1.18.0"})
    )
    assert rules(scan(f"{SECURE}/")[0])["FX-WEB-012"].evidence == "Server: nginx/1.18.0"


# ---------------------------------------------------------------- base client


@respx.mock
def test_web_base_follows_same_host_redirects_only() -> None:
    respx.get(f"{LOCAL}/").mock(return_value=httpx.Response(302, headers={"location": "/home"}))
    respx.get(f"{LOCAL}/home").mock(
        return_value=httpx.Response(200, headers={"content-type": "text/html"})
    )
    findings, result = scan(f"{LOCAL}/")
    assert all(f.location.url == f"{LOCAL}/home" for f in findings)
    assert "on http://127.0.0.1:3000/home (HTTP 200)" in result.coverage_note

    respx.get(f"{LOCAL}/out").mock(
        return_value=httpx.Response(302, headers={"location": "https://evil.example/x"})
    )
    evil = respx.get("https://evil.example/x")
    _, result = scan(f"{LOCAL}/out")
    assert not evil.called  # never leaves the target host
    assert "(HTTP 302)" in result.coverage_note


@respx.mock
def test_web_base_sends_configured_auth_and_user_agent() -> None:
    route = respx.get(f"{LOCAL}/").mock(return_value=httpx.Response(200))
    config = Config.model_validate(
        {"url": {"auth": {"headers": {"Authorization": "Bearer t"}, "cookies": {"sid": "1"}}}}
    )
    run_headers(f"{LOCAL}/", config, resolve=resolve, sleep=lambda _s: None)
    request = route.calls.last.request
    assert request.headers["authorization"] == "Bearer t"
    assert "sid=1" in request.headers["cookie"]
    assert request.headers["user-agent"].startswith("FlawX/")


def test_web_base_budget_and_body_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(base, "MAX_BODY_BYTES", 10)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=b"x" * 100))
    budget = RequestBudget(RequestLimits(max_requests=2, min_interval_s=0))
    with base.WebClient(LOCAL, budget=budget, transport=transport) as client:
        assert len(client.get(f"{LOCAL}/").body) == 10
        client.get(f"{LOCAL}/")
        with pytest.raises(base.RequestCapExceeded):
            client.get(f"{LOCAL}/")


def test_web_base_unresolvable_and_bad_scheme() -> None:
    assert run_headers("http://nowhere.invalid/", Config(), resolve=resolve).status is (
        CoverageStatus.FAILED
    )
    assert (
        run_headers("ftp://127.0.0.1/", Config(), resolve=resolve).status is CoverageStatus.FAILED
    )


@respx.mock
def test_web_base_connection_error_is_failed_not_crash() -> None:
    respx.get(f"{LOCAL}/").mock(side_effect=httpx.ConnectError("refused"))
    result = run_headers(f"{LOCAL}/", Config(), resolve=resolve, sleep=lambda _s: None)
    assert result.status is CoverageStatus.FAILED
    assert "could not fetch" in result.errors[0]
