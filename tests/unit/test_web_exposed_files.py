"""Passive web checks: exposed files, source maps, listings, errors, methods (FX-044).

respx only, no network.
"""

from __future__ import annotations

from collections.abc import Iterator

import httpx
import pytest
import respx

from flawx.checks.web import base
from flawx.checks.web import exposed_files as ef
from flawx.config import Config
from flawx.core.safety import RequestBudget, RequestLimits
from flawx.models import Category, Finding, Profile, Severity

LOCAL = "http://127.0.0.1:3000"
HTML = {"content-type": "text/html; charset=utf-8"}
SPA_INDEX = '<!doctype html><html><head><title>App</title></head><body><div id="root"></div>'
ENV_BODY = (
    "# demo\nJWT_SECRET=flawx-demo-fake-jwt-secret-value\n"
    "AWS_ACCESS_KEY_ID=AKIAFLAWXDEMO00000000\nexport DATABASE_URL=postgres://u:p@db/x\n"
)
PACKAGE_JSON = '{"name": "demo", "dependencies": {"express": "4.17.1"}, "scripts": {"start": "x"}}'
SOURCE_MAP = (
    '{"version":3,"file":"app.js","sources":["../src/greet.js"],'
    '"sourcesContent":["x"],"mappings":"AAAA"}'
)

MY_CHECKS = base.module_checks("flawx.checks.web.exposed_files")


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


def not_found_by_default(router: respx.MockRouter) -> None:
    router.route().mock(return_value=httpx.Response(404, text="Cannot GET"))


def make_ctx(profile: Profile = Profile.STANDARD) -> base.WebContext:
    budget = RequestBudget(RequestLimits(max_requests=500, min_interval_s=0), sleep=lambda _s: None)
    client = base.WebClient(f"{LOCAL}/", budget=budget)
    home = client.get(f"{LOCAL}/")
    return base.WebContext(
        target=f"{LOCAL}/", client=client, config=Config(), home=home, profile=profile, local=True
    )


def by_rule(findings: list[Finding], rule_id: str) -> list[Finding]:
    return [f for f in findings if f.rule_id == rule_id]


# ---------------------------------------------------------------- FX-WEB-009


def test_web_exposed_files_env_and_package_json_found_and_redacted(
    router: respx.MockRouter,
) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<h1>hi</h1>"))
    router.get(f"{LOCAL}/.env").mock(return_value=httpx.Response(200, text=ENV_BODY))
    router.get(f"{LOCAL}/package.json").mock(return_value=httpx.Response(200, text=PACKAGE_JSON))
    not_found_by_default(router)
    findings = ef.check_exposed_files(make_ctx())
    urls = {f.location.url: f for f in findings}
    assert set(urls) == {f"{LOCAL}/.env", f"{LOCAL}/package.json"}
    env = urls[f"{LOCAL}/.env"]
    assert env.rule_id == "FX-WEB-009" and env.severity is Severity.HIGH
    assert env.category is Category.INFO_DISCLOSURE and env.cwe == [538, 552]
    evidence = env.evidence or ""
    assert (
        "JWT_SECRET" in evidence and "AWS_ACCESS_KEY_ID" in evidence and "DATABASE_URL" in evidence
    )
    assert (
        "flawx-demo-fake" not in evidence
        and "AKIAFLAWX" not in evidence
        and "postgres" not in evidence
    )
    assert "HTTP 200" in evidence
    assert '"demo"' in (urls[f"{LOCAL}/package.json"].evidence or "")
    # Stable fingerprints across scans.
    again = {f.location.url: f.fingerprint for f in ef.check_exposed_files(make_ctx())}
    assert again[f"{LOCAL}/.env"] == env.fingerprint


def test_web_exposed_files_spa_catch_all_has_no_findings(router: respx.MockRouter) -> None:
    # Every path returns 200 + the SPA index page.
    router.route().mock(return_value=httpx.Response(200, headers=HTML, text=SPA_INDEX))
    assert ef.check_exposed_files(make_ctx()) == []


def test_web_exposed_files_soft_404_text_body_is_ignored(router: respx.MockRouter) -> None:
    # A catch-all that answers every path with the same non-HTML text that happens to look like
    # KEY=VALUE: the soft-404 baseline rules it out.
    router.route().mock(return_value=httpx.Response(200, text="STATUS=ok\n"))
    assert ef.check_exposed_files(make_ctx()) == []


def test_web_exposed_files_validates_content_per_type(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    router.get(f"{LOCAL}/.git/HEAD").mock(
        return_value=httpx.Response(200, text="ref: refs/heads/main\n")
    )
    router.get(f"{LOCAL}/.git/config").mock(
        return_value=httpx.Response(
            200, text='[core]\n\tbare = false\n[remote "origin"]\n\turl = https://u:tok@h/r.git\n'
        )
    )
    router.get(f"{LOCAL}/.DS_Store").mock(
        return_value=httpx.Response(200, content=b"\x00\x00\x00\x01Bud1" + b"\x00" * 20)
    )
    router.get(f"{LOCAL}/backup.zip").mock(
        return_value=httpx.Response(200, content=b"PK\x03\x04rest")
    )
    router.get(f"{LOCAL}/dump.sql").mock(
        return_value=httpx.Response(200, text="CREATE TABLE users (id int);\nINSERT INTO users;")
    )
    router.get(f"{LOCAL}/server-status").mock(
        return_value=httpx.Response(200, headers=HTML, text="<h1>Apache Server Status for x</h1>")
    )
    # Wrong content for the type: not reported.
    router.get(f"{LOCAL}/db.sql").mock(return_value=httpx.Response(200, text="hello"))
    router.get(f"{LOCAL}/config.json").mock(
        return_value=httpx.Response(200, text='{"theme": "dark"}')
    )
    router.get(f"{LOCAL}/package-lock.json").mock(return_value=httpx.Response(200, text="[]"))
    not_found_by_default(router)
    paths = {(f.location.url or "").removeprefix(LOCAL) for f in ef.check_exposed_files(make_ctx())}
    assert paths == {
        "/.git/HEAD",
        "/.git/config",
        "/.DS_Store",
        "/backup.zip",
        "/dump.sql",
        "/server-status",
    }


def test_web_exposed_files_git_config_hides_remote_url(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    router.get(f"{LOCAL}/.git/config").mock(
        return_value=httpx.Response(
            200, text='[core]\n\tbare = false\n[remote "origin"]\n\turl = https://u:tok@h/r.git\n'
        )
    )
    not_found_by_default(router)
    (finding,) = ef.check_exposed_files(make_ctx())
    assert "tok" not in (finding.evidence or "") and "core" in (finding.evidence or "")


def test_web_exposed_files_redirect_is_not_a_hit(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    router.get(f"{LOCAL}/.env").mock(
        return_value=httpx.Response(302, headers={"location": "/login"})
    )
    router.get(f"{LOCAL}/login").mock(return_value=httpx.Response(200, text="A=1\n"))
    not_found_by_default(router)
    assert ef.check_exposed_files(make_ctx()) == []


def test_web_exposed_files_skipped_when_home_is_broken(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(503, text="down"))
    env = router.get(f"{LOCAL}/.env").mock(return_value=httpx.Response(200, text=ENV_BODY))
    not_found_by_default(router)
    ctx = make_ctx()
    assert ef.check_exposed_files(ctx) == []
    assert ef.check_source_maps(ctx) == []
    assert not env.called


def test_web_exposed_files_request_count_is_small(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    not_found_by_default(router)
    ctx = make_ctx()
    ef.check_exposed_files(ctx)
    assert ctx.client.budget.used == 1 + 1 + len(ef.EXPOSED_PATHS)  # home + baseline + paths


# ---------------------------------------------------------------- FX-WEB-010


def test_web_exposed_source_map_by_guess(router: respx.MockRouter) -> None:
    page = (
        '<html><script src="/app.js"></script><script src="https://cdn.example.test/x.js">'
        '</script><script src="/vendor.js?v=2"></script></html>'
    )
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text=page))
    router.get(f"{LOCAL}/app.js.map").mock(return_value=httpx.Response(200, text=SOURCE_MAP))
    cdn = router.get("https://cdn.example.test/x.js.map")
    not_found_by_default(router)
    (finding,) = ef.check_source_maps(make_ctx())
    assert finding.rule_id == "FX-WEB-010" and finding.severity is Severity.MEDIUM
    assert finding.location.url == f"{LOCAL}/app.js.map"
    assert finding.cwe == [540]
    assert "sourcesContent" in (finding.evidence or "") and "greet.js" in (finding.evidence or "")
    assert not cdn.called  # other hosts are never probed


def test_web_exposed_source_map_via_comment(router: respx.MockRouter) -> None:
    page = '<html><script src="/static/main.js"></script></html>'
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text=page))
    router.get(f"{LOCAL}/static/main.js").mock(
        return_value=httpx.Response(200, text="f();\n//# sourceMappingURL=maps/main.abc.map\n")
    )
    router.get(f"{LOCAL}/static/maps/main.abc.map").mock(
        return_value=httpx.Response(200, text='{"version": 3, "sources": [], "mappings": ""}')
    )
    not_found_by_default(router)
    (finding,) = ef.check_source_maps(make_ctx())
    assert finding.location.url == f"{LOCAL}/static/maps/main.abc.map"


def test_web_exposed_source_map_spa_html_is_not_a_map(router: respx.MockRouter) -> None:
    page = '<html><script src="/app.js"></script></html>'
    router.route().mock(return_value=httpx.Response(200, headers=HTML, text=page))
    assert ef.check_source_maps(make_ctx()) == []


# ---------------------------------------------------------------- FX-WEB-011


def test_web_exposed_directory_listing(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    router.get(f"{LOCAL}/uploads/").mock(
        return_value=httpx.Response(
            200, headers=HTML, text="<html><title>Index of /uploads</title><a>a.pdf</a></html>"
        )
    )
    not_found_by_default(router)
    (finding,) = ef.check_directory_listing(make_ctx())
    assert finding.rule_id == "FX-WEB-011" and finding.category is Category.CONFIG
    assert finding.location.url == f"{LOCAL}/uploads/"
    assert "Index of /" in (finding.evidence or "")


def test_web_exposed_directory_listing_not_in_quick_profile(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    listing = router.get(f"{LOCAL}/uploads/").mock(
        return_value=httpx.Response(200, headers=HTML, text="<title>Index of /uploads</title>")
    )
    not_found_by_default(router)
    ctx = make_ctx(Profile.QUICK)
    assert ef.check_directory_listing(ctx) == []
    assert ef.check_verbose_errors(ctx) == []
    assert ef.check_http_methods(ctx) == []
    assert not listing.called and ctx.client.budget.used == 1


def test_web_exposed_directory_listing_spa_has_none(router: respx.MockRouter) -> None:
    router.route().mock(return_value=httpx.Response(200, headers=HTML, text=SPA_INDEX))
    assert ef.check_directory_listing(make_ctx()) == []


# ---------------------------------------------------------------- FX-WEB-013

EXPRESS_DEV_ERROR = (
    "<!DOCTYPE html><html><body><pre>URIError: Failed to decode param &#39;/%&#39;<br> &nbsp;"
    " &nbsp;at decodeURIComponent (&lt;anonymous&gt;)<br> &nbsp; &nbsp;at decode_param "
    "(/app/node_modules/express/lib/router/layer.js:172:12)<br></pre></body></html>"
)


def test_web_exposed_verbose_error_node_stack(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    router.get(f"{LOCAL}/%").mock(
        return_value=httpx.Response(400, headers=HTML, text=EXPRESS_DEV_ERROR)
    )
    not_found_by_default(router)
    (finding,) = ef.check_verbose_errors(make_ctx())
    assert finding.rule_id == "FX-WEB-013" and finding.severity is Severity.MEDIUM
    assert "Node.js stack trace" in finding.title
    assert "layer.js:172" in (finding.evidence or "")
    assert finding.location.url == f"{LOCAL}/%"


@pytest.mark.parametrize(
    ("body", "marker"),
    [
        ('Traceback (most recent call last):\n  File "x.py"', "Python traceback"),
        (
            "<p>You&#x27;re seeing this error because you have <code>DEBUG = True</code></p>",
            "Django debug page",
        ),
        ("Exception\n\tat com.acme.Foo.bar(Foo.java:42)\n", "Java stack trace"),
        ("<h2> <i>Server Error in '/' Application.</i> </h2>", "ASP.NET error page"),
    ],
)
def test_web_exposed_verbose_error_markers(body: str, marker: str) -> None:
    page = base.Page(f"{LOCAL}/x", 500, httpx.Headers(HTML), body.encode())
    hit = ef.find_error_marker(page)
    assert hit is not None and hit[0] == marker


def test_web_exposed_verbose_error_plain_404_is_fine(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(
        return_value=httpx.Response(
            200, headers=HTML, text="<p>Blog: at Object.<anonymous> explained</p>"
        )
    )
    not_found_by_default(router)
    assert ef.check_verbose_errors(make_ctx()) == []  # home is 200: its text is not an error page


# ---------------------------------------------------------------- FX-WEB-014


def test_web_exposed_http_methods_trace_and_put(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    options = router.options(f"{LOCAL}/").mock(
        return_value=httpx.Response(200, headers={"allow": "GET, HEAD, PUT, TRACE, OPTIONS"})
    )
    not_found_by_default(router)
    (finding,) = ef.check_http_methods(make_ctx())
    assert options.call_count == 1
    assert finding.rule_id == "FX-WEB-014" and finding.severity is Severity.LOW
    assert finding.location.method == "OPTIONS"
    assert finding.title.endswith("TRACE, PUT")
    sent = {call.request.method for call in router.calls}
    assert sent <= {"GET", "OPTIONS"}  # never TRACE/PUT/DELETE


def test_web_exposed_http_methods_cors_default_is_not_reported(router: respx.MockRouter) -> None:
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text="<p>x</p>"))
    router.options(f"{LOCAL}/").mock(
        return_value=httpx.Response(
            204, headers={"access-control-allow-methods": "GET,HEAD,PUT,PATCH,POST,DELETE"}
        )
    )
    not_found_by_default(router)
    assert ef.check_http_methods(make_ctx()) == []


# ---------------------------------------------------------------- through the unit


def test_web_exposed_demo_like_site_through_run(router: respx.MockRouter) -> None:
    page = '<html><body><script src="/app.js"></script></body></html>'
    router.get(f"{LOCAL}/").mock(return_value=httpx.Response(200, headers=HTML, text=page))
    router.get(f"{LOCAL}/.env").mock(return_value=httpx.Response(200, text=ENV_BODY))
    router.get(f"{LOCAL}/package.json").mock(return_value=httpx.Response(200, text=PACKAGE_JSON))
    router.get(f"{LOCAL}/app.js.map").mock(return_value=httpx.Response(200, text=SOURCE_MAP))
    not_found_by_default(router)
    result = base.run(f"{LOCAL}/", Config(), checks=MY_CHECKS, sleep=lambda _s: None)
    assert {f.location.url for f in by_rule(result.findings, "FX-WEB-009")} == {
        f"{LOCAL}/.env",
        f"{LOCAL}/package.json",
    }
    assert [f.location.url for f in by_rule(result.findings, "FX-WEB-010")] == [
        f"{LOCAL}/app.js.map"
    ]
