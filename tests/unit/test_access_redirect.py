"""Open redirect probing (FX-ACT-004 / FX-082): respx unit tests."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx

from flawx.access import control
from flawx.access.redirect import MAX_PROBES, PROBE_HOST, open_redirect_findings
from flawx.checks.code.routes import route_map
from flawx.config import Config
from flawx.core.safety import LOCAL_LIMITS, SafetyDecision, TargetClass
from flawx.models import Category, Confidence, Severity

SITE = "http://127.0.0.1:4000"
LOCAL = SafetyDecision(True, TargetClass.LOOPBACK, "127.0.0.1", "loopback", LOCAL_LIMITS)


@respx.mock
def test_access_redirect_detects_open_redirect_from_code_route_param(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        'const app = require("express")();\n'
        'app.get("/go", (req, res) => res.redirect(req.query.to));\n',
        encoding="utf-8",
    )

    def go(request: httpx.Request) -> httpx.Response:
        to = request.url.params.get("to", "")
        if PROBE_HOST in to:
            return httpx.Response(302, headers={"Location": to})
        return httpx.Response(200)

    respx.get(f"{SITE}/go").mock(side_effect=go)
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))

    result = control.run(
        SITE, Config(), safety=LOCAL, code_roots=(tmp_path,), sleep=lambda _s: None
    )
    redirects = [f for f in result.findings if f.rule_id == "FX-ACT-004"]
    assert len(redirects) == 1
    f = redirects[0]
    assert f.severity is Severity.MEDIUM and f.confidence is Confidence.HIGH
    assert f.category is Category.ACCESS_CONTROL and f.cwe == [601]
    assert f.location.url == f"{SITE}/go"
    assert f.location.parameter == "to"
    assert f.sources == ["access-control"]
    assert PROBE_HOST in (f.evidence or "")


@respx.mock
def test_access_redirect_detects_scheme_relative_bypass_and_ignores_same_host(
    tmp_path: Path,
) -> None:
    (tmp_path / "session.har").write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {"method": "GET", "url": f"{SITE}/bounce?next=/dashboard"},
                            "response": {"status": 200},
                        },
                        {
                            "request": {"method": "GET", "url": f"{SITE}/safe?url=/home"},
                            "response": {"status": 200},
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    def bounce(request: httpx.Request) -> httpx.Response:
        target = request.url.params.get("next", "")
        if target.startswith("//"):
            return httpx.Response(302, headers={"Location": target})
        return httpx.Response(302, headers={"Location": "/dashboard"})

    respx.get(f"{SITE}/bounce").mock(side_effect=bounce)
    # Same-host redirect echoing the probe host only inside query params must not flag.
    respx.get(f"{SITE}/safe").mock(
        return_value=httpx.Response(302, headers={"Location": f"/login?err={PROBE_HOST}"})
    )
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))

    cfg = Config.model_validate({"url": {"har": "session.har"}})
    result = control.run(SITE, cfg, safety=LOCAL, code_roots=(tmp_path,), sleep=lambda _s: None)
    redirects = [f for f in result.findings if f.rule_id == "FX-ACT-004"]
    assert len(redirects) == 1
    assert redirects[0].location.url == f"{SITE}/bounce"
    assert redirects[0].location.parameter == "next"


@respx.mock
def test_access_redirect_probes_fallback_and_caps_requests(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        'const app = require("express")();\napp.get("/auth/sso", (req, res) => {});\n',
        encoding="utf-8",
    )
    respx.get(f"{SITE}/auth/sso").mock(
        side_effect=lambda r: (
            httpx.Response(302, headers={"Location": r.url.params["returnTo"]})
            if "returnTo" in r.url.params
            else httpx.Response(200)
        )
    )
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))

    calls = 0

    def fetch(path: str) -> object:
        nonlocal calls
        calls += 1
        with httpx.Client(follow_redirects=False) as c:
            resp = c.get(f"{SITE}{path}")
            from flawx.checks.web.base import Page

            return Page(str(resp.url), resp.status_code, resp.headers, resp.content)

    findings, note = open_redirect_findings(
        fetch,  # type: ignore[arg-type]
        lambda p: f"{SITE}{p}",
        SITE,
        Config(),
        route_map(tmp_path),
        (tmp_path,),
    )
    assert len(findings) == 1
    assert findings[0].location.url == f"{SITE}/auth/sso"
    assert findings[0].location.parameter == "returnTo"
    assert calls <= MAX_PROBES
    assert "1 finding(s)" in note
