"""Passive web checks: client bundle analysis (FX-048). respx only, no network."""

from __future__ import annotations

import httpx
import respx

from flawx.checks.web import base
from flawx.checks.web.client_bundle import (
    LIBRARIES,
    check_client_bundle,
    check_mixed_content,
    check_sri,
    detect_libraries,
    internal_host,
    parse_resources,
    vulnerable_range,
)
from flawx.config import Config
from flawx.core.redact import secret_digest
from flawx.core.safety import LOCAL_LIMITS, RequestBudget
from flawx.models import Category, Confidence, Finding, Profile, Severity

SITE = "https://app.example.test"
LOCAL = "http://127.0.0.1:3000"
HTML = {"content-type": "text/html; charset=utf-8"}
JS = {"content-type": "application/javascript"}
# Obviously fake credentials (right shape, never real).
FAKE_AWS = "AKIAFLAWXDEMO0000000"
FAKE_STRIPE = "sk_live_FLAWXDEMO000000000000000"
FAKE_GOOGLE = "AIzaFLAWXDEMO00000000000000000000000000"


def context(url: str, profile: Profile = Profile.STANDARD) -> base.WebContext:
    client = base.WebClient(url, budget=RequestBudget(LOCAL_LIMITS, sleep=lambda _s: None))
    home = client.get(url)
    return base.WebContext(target=url, client=client, config=Config(), home=home, profile=profile)


def bundle(url: str, profile: Profile = Profile.STANDARD) -> list[Finding]:
    return check_client_bundle(context(url, profile))


def by_rule(findings: list[Finding], rule_id: str) -> list[Finding]:
    return [f for f in findings if f.rule_id == rule_id]


# ---------------------------------------------------------------- parsing


def test_web_bundle_parse_resources_collects_tags() -> None:
    res = parse_resources(
        """<html><head>
        <script src="/static/app.js"></script>
        <script src="https://cdn.example.net/x.js" integrity="sha384-abc"></script>
        <link rel="stylesheet" href="https://cdn.example.net/x.css">
        <link rel="icon" href="/favicon.ico">
        <script id="__NEXT_DATA__" type="application/json">{"props":{}}</script>
        <script>window.cfg = 1</script>
        </head><body><img src="http://img.example.net/a.png">
        <form action="http://app.example.test/login"></form></body></html>"""
    )
    assert res.scripts == [("/static/app.js", None), ("https://cdn.example.net/x.js", "sha384-abc")]
    assert res.stylesheets == [("https://cdn.example.net/x.css", None)]
    assert res.next_data == '{"props":{}}'
    assert res.inline_scripts == ["window.cfg = 1"]
    assert ("img.src", "http://img.example.net/a.png") in res.mixed_candidates
    assert ("form.action", "http://app.example.test/login") in res.mixed_candidates


def test_web_bundle_internal_host_classification() -> None:
    assert internal_host("http://10.0.3.7:8080/api?token=x") == "http://10.0.3.7:8080"
    assert internal_host("https://user:pw@db.internal/x") == "https://db.internal"
    assert internal_host("http://192.168.1.20/") == "http://192.168.1.20"
    assert internal_host("http://172.20.0.5/") == "http://172.20.0.5"
    assert internal_host("http://localhost:4000/graphql") == "http://localhost:4000"
    assert internal_host("http://localhost") is None  # common library dummy base URL
    assert internal_host("http://172.32.0.1/") is None
    assert internal_host("https://example.com/") is None


# ---------------------------------------------------------------- secrets / internal URLs


@respx.mock
def test_web_bundle_secret_in_served_js_is_critical_and_masked() -> None:
    respx.get(f"{SITE}/").mock(
        return_value=httpx.Response(
            200, headers=HTML, text='<script src="/static/main.js"></script>'
        )
    )
    respx.get(f"{SITE}/static/main.js").mock(
        return_value=httpx.Response(
            200, headers=JS, text=f'const k="{FAKE_AWS}";const s="{FAKE_STRIPE}";'
        )
    )
    findings = bundle(f"{SITE}/")
    secrets = by_rule(findings, "FX-SEC-004")
    assert len(secrets) == 2
    for finding in secrets:
        assert finding.severity is Severity.CRITICAL
        assert finding.category is Category.SECRETS
        assert finding.cwe == [798]
        assert finding.location.url == f"{SITE}/static/main.js"
        dumped = finding.model_dump_json()
        assert FAKE_AWS not in dumped and FAKE_STRIPE not in dumped
    evidence = " ".join(f.evidence or "" for f in secrets)
    assert "AKIA****" in evidence and "sk_l****" in evidence
    assert by_rule(findings, "FX-WEB-019") == []


@respx.mock
def test_web_bundle_secret_fingerprint_uses_digest_and_is_stable() -> None:
    page = f'<script id="__NEXT_DATA__" type="application/json">{{"k":"{FAKE_AWS}"}}</script>'
    respx.get(f"{SITE}/").mock(return_value=httpx.Response(200, headers=HTML, text=page))
    first = by_rule(bundle(f"{SITE}/"), "FX-SEC-004")
    second = by_rule(bundle(f"{SITE}/"), "FX-SEC-004")
    assert len(first) == 1 and first[0].fingerprint == second[0].fingerprint
    assert "__NEXT_DATA__" in (first[0].evidence or "")
    assert secret_digest(FAKE_AWS) not in (first[0].evidence or "")


@respx.mock
def test_web_bundle_internal_urls_and_google_key_are_web_019() -> None:
    next_data = (
        '{"props":{"api":"http://10.1.2.3:8080/v1?token=abc","db":"https://billing.corp/x",'
        f'"maps":"{FAKE_GOOGLE}","public":"https://api.example.com"}}}}'
    )
    respx.get(f"{SITE}/").mock(
        return_value=httpx.Response(
            200,
            headers=HTML,
            text=f'<script id="__NEXT_DATA__" type="application/json">{next_data}</script>',
        )
    )
    found = by_rule(bundle(f"{SITE}/"), "FX-WEB-019")
    assert len(found) == 2
    internal = next(f for f in found if f.title.startswith("Internal URLs"))
    assert internal.severity is Severity.HIGH and internal.cwe == [200]
    assert internal.evidence is not None
    assert (
        "http://10.1.2.3:8080" in internal.evidence and "https://billing.corp" in internal.evidence
    )
    assert "token=abc" not in internal.evidence and "api.example.com" not in internal.evidence
    google = next(f for f in found if f.title.startswith("Google"))
    assert google.confidence is Confidence.LOW
    assert FAKE_GOOGLE not in google.model_dump_json()


@respx.mock
def test_web_bundle_local_target_ignores_its_own_and_loopback_urls() -> None:
    respx.get(f"{LOCAL}/").mock(
        return_value=httpx.Response(
            200,
            headers=HTML,
            text="<script>fetch('http://127.0.0.1:3000/api');"
            "new WebSocket('ws://localhost:3001');x='http://localhost:4000/hmr'</script>",
        )
    )
    assert by_rule(bundle(f"{LOCAL}/"), "FX-WEB-019") == []


@respx.mock
def test_web_bundle_clean_bundle_and_spa_fallback_have_no_findings() -> None:
    respx.get(f"{SITE}/").mock(
        return_value=httpx.Response(
            200,
            headers=HTML,
            text='<script src="/a.js"></script><script src="/missing.js"></script>',
        )
    )
    respx.get(f"{SITE}/a.js").mock(
        return_value=httpx.Response(
            200,
            headers=JS,
            text='const pk="pk_live_FLAWXDEMO0000000";new URL(p,"http://localhost")',
        )
    )
    # SPA fallback: unknown files answer with index.html, which must not be scanned as JS.
    respx.get(f"{SITE}/missing.js").mock(
        return_value=httpx.Response(200, headers=HTML, text=f"<p>{FAKE_AWS}</p>")
    )
    assert bundle(f"{SITE}/") == []


@respx.mock
def test_web_bundle_only_fetches_same_host_scripts_up_to_cap() -> None:
    scripts = "".join(f'<script src="/s{i}.js"></script>' for i in range(20))
    scripts += '<script src="https://cdn.example.net/lib.js"></script>'
    respx.get(f"{SITE}/").mock(return_value=httpx.Response(200, headers=HTML, text=scripts))
    route = respx.get(url__regex=r"https://app\.example\.test/s\d+\.js").mock(
        return_value=httpx.Response(200, headers=JS, text="1")
    )
    cdn = respx.get("https://cdn.example.net/lib.js").mock(return_value=httpx.Response(200))
    bundle(f"{SITE}/")
    assert route.call_count == 15
    assert not cdn.called


@respx.mock
def test_web_bundle_quick_profile_sends_no_requests() -> None:
    respx.get(f"{SITE}/").mock(
        return_value=httpx.Response(
            200,
            headers=HTML,
            text='<script src="/main.js"></script><script src="http://x.example.net/a.js"></script>',
        )
    )
    script = respx.get(f"{SITE}/main.js").mock(return_value=httpx.Response(200, text=FAKE_AWS))
    ctx = context(f"{SITE}/", Profile.QUICK)
    assert check_client_bundle(ctx) == []
    assert check_sri(ctx) == []
    assert check_mixed_content(ctx) == []
    assert not script.called


# ---------------------------------------------------------------- outdated libraries


def test_web_bundle_detect_libraries_from_urls_and_banners() -> None:
    def names(url: str, body: str | None = None) -> set[tuple[str, str]]:
        return {(lib.name, v) for lib, v in detect_libraries(url, body)}

    assert names("https://code.jquery.com/jquery-1.12.4.min.js") == {("jQuery", "1.12.4")}
    assert names("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js") == {
        ("jQuery", "3.4.1")
    }
    assert names("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js") == {
        ("Lodash", "4.17.15")
    }
    assert names("https://x/ajax/libs/angular.js/1.7.9/angular.min.js") == {("AngularJS", "1.7.9")}
    assert names("https://x/ajax/libs/twitter-bootstrap/3.3.7/js/bootstrap.min.js") == {
        ("Bootstrap", "3.3.7")
    }
    assert names("https://x/npm/vue-router@3.0.0/dist/vue-router.js") == set()
    assert names("https://x/js/jquery-ui-1.12.1.min.js") == set()
    assert names("/static/vendor.js", "/*! jQuery v1.12.4 | (c) jQuery Foundation */") == {
        ("jQuery", "1.12.4")
    }
    assert names(
        "/v.js", "/**\n * @license\n * Lodash <https://lodash.com/>\n */ var VERSION = '4.17.15';"
    ) == {("Lodash", "4.17.15")}
    moment = (
        "//! moment.js\n//! version : 2.29.1\n//! authors : x\n//! license : MIT\n//! momentjs.com"
    )
    assert names("/m.js", moment) == {("Moment", "2.29.1")}
    assert names("/h.js", "/**!\n\n @license\n handlebars v4.0.11") == {("Handlebars", "4.0.11")}
    assert names("/vue.js", "/*!\n * Vue.js v2.6.14\n") == {("Vue 2", "2.6.14")}


def test_web_bundle_vulnerable_range_table() -> None:
    def vuln(name: str, version: str) -> bool:
        library = next(entry for entry in LIBRARIES if entry.name == name)
        return vulnerable_range(library, version) is not None

    assert vuln("jQuery", "3.4.1") and not vuln("jQuery", "3.5.0")
    assert vuln("Lodash", "4.17.20") and not vuln("Lodash", "4.17.21")
    assert vuln("Bootstrap", "3.4.0") and not vuln("Bootstrap", "3.4.1")
    assert vuln("Bootstrap", "4.3.0") and not vuln("Bootstrap", "4.3.1")
    assert not vuln("Bootstrap", "5.3.0")
    assert vuln("Moment", "2.29.3") and not vuln("Moment", "2.29.4")
    assert vuln("Handlebars", "4.7.6") and not vuln("Handlebars", "4.7.7")
    assert vuln("AngularJS", "1.8.3")
    assert vuln("Vue 2", "2.7.16") and not vuln("Vue 2", "3.4.0")


@respx.mock
def test_web_bundle_reports_outdated_library_once_with_cve() -> None:
    respx.get(f"{SITE}/").mock(
        return_value=httpx.Response(
            200,
            headers=HTML,
            text='<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
            '<script src="/js/jquery-1.12.4.min.js"></script>'
            '<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"></script>',
        )
    )
    respx.get(f"{SITE}/js/jquery-1.12.4.min.js").mock(
        return_value=httpx.Response(200, headers=JS, text="/*! jQuery v1.12.4 */")
    )
    found = by_rule(bundle(f"{SITE}/"), "FX-WEB-018")
    assert len(found) == 1
    assert found[0].title == "Vulnerable client-side library: jQuery 1.12.4"
    assert found[0].severity is Severity.MEDIUM and found[0].cwe == [1104]
    assert found[0].category is Category.DEPENDENCY
    assert any("CVE-2020-11022" in ref for ref in found[0].references)


# ---------------------------------------------------------------- SRI


@respx.mock
def test_web_bundle_sri_flags_third_party_without_integrity() -> None:
    respx.get(f"{SITE}/").mock(
        return_value=httpx.Response(
            200,
            headers=HTML,
            text='<script src="/local.js"></script>'
            '<script src="https://cdn.example.net/a.js"></script>'
            '<link rel="stylesheet" href="//cdn.example.net/a.css">'
            '<script src="https://other.example.org/b.js" integrity="sha384-x" '
            'crossorigin="anonymous"></script>'
            '<link rel="preconnect" href="https://fonts.example.com">',
        )
    )
    found = check_sri(context(f"{SITE}/"))
    assert len(found) == 1
    finding = found[0]
    assert finding.rule_id == "FX-WEB-017" and finding.severity is Severity.LOW
    assert finding.category is Category.SUPPLY_CHAIN and finding.cwe == [353]
    assert finding.evidence is not None
    assert "script https://cdn.example.net/a.js" in finding.evidence
    assert "stylesheet https://cdn.example.net/a.css" in finding.evidence
    assert "other.example.org" not in finding.evidence


# ---------------------------------------------------------------- mixed content


@respx.mock
def test_web_bundle_mixed_content_on_https_page() -> None:
    page = (
        '<script src="http://cdn.example.net/a.js" integrity="sha384-x"></script>'
        '<img src="http://img.example.net/logo.png"><img src="/ok.png">'
        '<iframe src="https://ok.example.net/"></iframe>'
        '<form action="http://app.example.test/login"></form>'
    )
    respx.get(f"{SITE}/").mock(return_value=httpx.Response(200, headers=HTML, text=page))
    found = check_mixed_content(context(f"{SITE}/"))
    assert len(found) == 1
    evidence = found[0].evidence or ""
    assert found[0].rule_id == "FX-WEB-020" and found[0].category is Category.TLS
    assert "script.src=http://cdn.example.net/a.js" in evidence
    assert "img.src=http://img.example.net/logo.png" in evidence
    assert "form.action=http://app.example.test/login" in evidence
    assert "ok.png" not in evidence and "ok.example.net" not in evidence


@respx.mock
def test_web_bundle_mixed_content_ignored_on_http_page() -> None:
    respx.get(f"{LOCAL}/").mock(
        return_value=httpx.Response(200, headers=HTML, text='<img src="http://x.example.net/a">')
    )
    assert check_mixed_content(context(f"{LOCAL}/")) == []
