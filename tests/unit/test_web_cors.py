"""FX-WEB-008 CORS probes (FX-043). respx only, no network."""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx

from flawx.checks.web import base
from flawx.checks.web.cors import ATTACKER_ORIGIN, check_cors
from flawx.config import Config
from flawx.core.safety import RequestBudget, RequestLimits
from flawx.models import Category, Confidence, Finding, Severity

URL = "http://127.0.0.1:3000/"
Responder = Callable[[str | None], dict[str, str]]


def run(responder: Responder) -> tuple[list[Finding], list[str | None]]:
    """Run the check against a mocked server; returns findings and the probe Origins sent."""
    origins: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin")
        origins.append(origin)
        return httpx.Response(200, headers={"content-type": "text/html", **responder(origin)})

    respx.get(URL).mock(side_effect=handler)
    budget = RequestBudget(RequestLimits(max_requests=50, min_interval_s=0))
    with base.WebClient(URL, budget=budget) as client:
        home = client.get(URL)
        ctx = base.WebContext(target=URL, client=client, config=Config(), home=home, local=True)
        findings = check_cors(ctx)
    return findings, origins[1:]  # drop the home fetch


def reflect(credentials: bool) -> Responder:
    def responder(origin: str | None) -> dict[str, str]:
        if origin is None:
            return {}
        headers = {"access-control-allow-origin": origin, "vary": "Origin"}
        if credentials:
            headers["access-control-allow-credentials"] = "true"
        return headers

    return responder


@respx.mock
def test_web_cors_reflects_any_origin_with_credentials_is_high() -> None:
    findings, origins = run(reflect(credentials=True))
    assert origins == [ATTACKER_ORIGIN, "null"]  # prefix probe skipped
    by_key = {f.title: f for f in findings}
    any_origin = by_key["CORS reflects any Origin with credentials"]
    assert any_origin.severity is Severity.HIGH
    assert any_origin.confidence is Confidence.HIGH
    assert any_origin.category is Category.CORS
    assert any_origin.cwe == [942, 346]
    assert any_origin.evidence == (
        f"Origin: {ATTACKER_ORIGIN} -> Access-Control-Allow-Origin: {ATTACKER_ORIGIN}; "
        "Access-Control-Allow-Credentials: true"
    )
    assert "CORS allows the `null` Origin with credentials" in by_key
    assert len(findings) == 2


@respx.mock
def test_web_cors_reflection_without_credentials_is_medium() -> None:
    findings, _ = run(reflect(credentials=False))
    assert {f.severity for f in findings} == {Severity.MEDIUM}
    assert {f.confidence for f in findings} == {Confidence.MEDIUM}
    assert findings[0].title == "CORS reflects any Origin"


@respx.mock
def test_web_cors_no_cors_headers_no_findings() -> None:
    findings, origins = run(lambda _o: {})
    assert findings == []
    assert len(origins) == 3  # at most 3 probe requests


@respx.mock
def test_web_cors_strict_allowlist_no_findings() -> None:
    def responder(_origin: str | None) -> dict[str, str]:
        return {
            "access-control-allow-origin": "https://app.example.test",
            "access-control-allow-credentials": "true",
        }

    assert run(responder)[0] == []


@respx.mock
def test_web_cors_wildcard_without_credentials_is_fine() -> None:
    assert run(lambda _o: {"access-control-allow-origin": "*"})[0] == []


@respx.mock
def test_web_cors_wildcard_with_credentials_is_low_once() -> None:
    findings, _ = run(
        lambda _o: {
            "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true",
        }
    )
    (finding,) = findings
    assert finding.severity is Severity.LOW
    assert finding.title == "CORS wildcard combined with credentials"


@respx.mock
def test_web_cors_null_origin_only() -> None:
    def responder(origin: str | None) -> dict[str, str]:
        if origin == "null":
            return {"access-control-allow-origin": "null"}
        return {}

    (finding,) = run(responder)[0]
    assert finding.title == "CORS allows the `null` Origin"
    assert finding.severity is Severity.MEDIUM


@respx.mock
def test_web_cors_prefix_trick_detected() -> None:
    def responder(origin: str | None) -> dict[str, str]:
        if origin and origin.startswith("https://127.0.0.1"):
            return {
                "access-control-allow-origin": origin,
                "access-control-allow-credentials": "true",
            }
        return {}

    findings, origins = run(responder)
    assert origins[-1] == "https://127.0.0.1.flawx-cors-probe.example"
    (finding,) = findings
    assert "start with its own host name" in finding.title
    assert finding.severity is Severity.HIGH


@respx.mock
def test_web_cors_probe_errors_are_tolerated() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 2:
            raise httpx.ConnectError("boom", request=request)
        origin = request.headers.get("origin")
        return httpx.Response(200, headers={"access-control-allow-origin": origin or ""})

    respx.get(URL).mock(side_effect=handler)
    budget = RequestBudget(RequestLimits(max_requests=50, min_interval_s=0))
    with base.WebClient(URL, budget=budget) as client:
        ctx = base.WebContext(
            target=URL, client=client, config=Config(), home=client.get(URL), local=True
        )
        findings = check_cors(ctx)
    # the attacker-origin probe failed, so the null and prefix probes still run and report
    assert [f.title for f in findings] == [
        "CORS allows the `null` Origin",
        "CORS trusts origins that merely start with its own host name",
    ]


@respx.mock
def test_web_cors_all_probes_failing_raises_http_error() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] > 1:
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200)

    respx.get(URL).mock(side_effect=handler)
    budget = RequestBudget(RequestLimits(max_requests=50, min_interval_s=0))
    with base.WebClient(URL, budget=budget) as client:
        ctx = base.WebContext(
            target=URL, client=client, config=Config(), home=client.get(URL), local=True
        )
        with pytest.raises(httpx.HTTPError):
            check_cors(ctx)
