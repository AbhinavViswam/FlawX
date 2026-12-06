"""IDOR/BOLA two-session replay (FX-062). Fake API via respx; HAR built in tmp_path."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx

from flawx.access import control
from flawx.access.idor import (
    Replay,
    addresses_object,
    load_har,
    route_replays,
    same_data,
)
from flawx.checks.code.routes import Route
from flawx.checks.web.base import Page
from flawx.config import Config
from flawx.core.safety import LOCAL_LIMITS, SafetyDecision, TargetClass

SITE = "http://127.0.0.1:4000"
LOCAL = SafetyDecision(True, TargetClass.LOOPBACK, "127.0.0.1", "loopback", LOCAL_LIMITS)
USERS = {
    "token-a": {"id": 1, "email": "alice@example.test", "role": "admin"},
    "token-b": {"id": 2, "email": "bob@example.test", "role": "user"},
}


def page(body: object, status: int = 200) -> Page:
    raw = json.dumps(body).encode() if not isinstance(body, bytes) else body
    return Page(f"{SITE}/x", status, httpx.Headers(), raw)


def caller(request: httpx.Request) -> dict[str, object] | None:
    auth = request.headers.get("authorization", "").removeprefix("Bearer ")
    return USERS.get(auth)


def api(*, checks_owner: bool, checks_role: bool, needs_login: bool = True) -> None:
    def order(request: httpx.Request) -> httpx.Response:
        user = caller(request)
        if needs_login and user is None:
            return httpx.Response(401)
        if checks_owner and (user is None or user["id"] != 1):
            return httpx.Response(404)
        return httpx.Response(
            200, json={"id": 77, "owner": 1, "total": 12.5, "updatedAt": request.url.path}
        )

    def admin(request: httpx.Request) -> httpx.Response:
        user = caller(request)
        if user is None:
            return httpx.Response(401)
        if checks_role and user["role"] != "admin":
            return httpx.Response(403)
        return httpx.Response(200, json={"users": 2, "mrr": 1000})

    def me(request: httpx.Request) -> httpx.Response:
        user = caller(request)
        return httpx.Response(200, json=user) if user else httpx.Response(401)

    respx.get(f"{SITE}/api/orders/77").mock(side_effect=order)
    respx.get(f"{SITE}/admin/stats").mock(side_effect=admin)
    respx.get(f"{SITE}/api/me").mock(side_effect=me)
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))


def har(tmp_path: Path, *urls: str, method: str = "GET", status: int = 200) -> Path:
    entries = [
        {"request": {"method": method, "url": u}, "response": {"status": status}} for u in urls
    ]
    entries.append({"request": {"method": "GET"}})  # malformed
    path = tmp_path / "session.har"
    path.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    return path


def config(har_path: Path | None, *, with_b: bool = True) -> Config:
    url: dict[str, object] = {"auth": {"headers": {"Authorization": "Bearer token-a"}}}
    if with_b:
        url["auth_b"] = {"headers": {"Authorization": "Bearer token-b"}}
    if har_path is not None:
        url["har"] = str(har_path)
    return Config.model_validate({"url": url})


def run(cfg: Config, roots: tuple[Path, ...] = ()) -> control.UnitResult:
    return control.run(SITE, cfg, safety=LOCAL, code_roots=roots, sleep=lambda _s: None)


def by_rule(result: control.UnitResult) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in result.findings:
        out.setdefault(f.rule_id, []).append(f.location.url or "")
    return out


URLS = (f"{SITE}/api/orders/77", f"{SITE}/admin/stats", f"{SITE}/api/me")


@respx.mock
def test_access_idor_flags_bola_and_vertical_escalation(tmp_path: Path) -> None:
    api(checks_owner=False, checks_role=False)
    result = run(config(har(tmp_path, *URLS)))
    found = by_rule(result)
    assert found["FX-AC-001"] == [f"{SITE}/api/orders/77"]
    assert found["FX-AC-003"] == [f"{SITE}/admin/stats"]
    assert "FX-AC-002" not in found  # anonymous is refused everywhere
    all_urls = [u for urls in found.values() for u in urls]
    assert f"{SITE}/api/me" not in all_urls  # B sees B's own data, not A's
    evidence = next(f.evidence for f in result.findings if f.rule_id == "FX-AC-001") or ""
    assert "user B HTTP 200 with the same data" in evidence and "a HAR recording" in evidence
    assert "alice@example.test" not in json.dumps(
        [f.model_dump(mode="json") for f in result.findings]
    )


@respx.mock
def test_access_idor_correct_server_gives_nothing(tmp_path: Path) -> None:
    api(checks_owner=True, checks_role=True)
    found = by_rule(run(config(har(tmp_path, *URLS))))
    assert not {"FX-AC-001", "FX-AC-002", "FX-AC-003"} & set(found)


@respx.mock
def test_access_idor_broken_auth_without_user_b(tmp_path: Path) -> None:
    api(checks_owner=False, checks_role=True, needs_login=False)
    result = run(config(har(tmp_path, *URLS), with_b=False))
    assert by_rule(result)["FX-AC-002"] == [f"{SITE}/api/orders/77"]
    assert "no url.auth_b" in result.coverage_note


@respx.mock
def test_access_idor_uses_route_map_without_har(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        'app.get("/api/orders/:id", requireUser, h);\napp.get("/public", h);\n', encoding="utf-8"
    )
    respx.get(f"{SITE}/api/orders/1").mock(
        side_effect=lambda r: (
            httpx.Response(200, json={"id": 1, "owner": 1}) if caller(r) else httpx.Response(401)
        )
    )
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))
    found = by_rule(run(config(None), (tmp_path,)))
    assert found["FX-AC-001"] == [f"{SITE}/api/orders/1"]


def test_access_idor_load_har_filters(tmp_path: Path) -> None:
    path = har(
        tmp_path, f"{SITE}/a?id=3", f"{SITE}/a?id=3", "https://cdn.example.test/x.js", f"{SITE}/b"
    )
    replays, errors = load_har(path, "127.0.0.1")
    assert [r.path for r in replays] == ["/a?id=3", "/b"] and errors
    posts, _ = load_har(har(tmp_path, f"{SITE}/a", method="POST"), "127.0.0.1")
    failed, _ = load_har(har(tmp_path, f"{SITE}/a", status=500), "127.0.0.1")
    assert posts == [] and failed == []
    (tmp_path / "bad.har").write_text("{oops", encoding="utf-8")
    assert load_har(tmp_path / "bad.har", "127.0.0.1")[0] == []


def test_access_idor_route_replays_only_protected_get() -> None:
    routes = [
        Route("GET", "/o/:id", "a.js", 1, "express", True),
        Route("GET", "/pub", "a.js", 2, "express", False),
        Route("POST", "/o", "a.js", 3, "express", True),
        Route("GET", "/f/:p*", "a.js", 4, "express", True),
    ]
    assert route_replays(routes) == [Replay("/o/1", "code:a.js:1", True)]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/api/orders/77", True),
        ("/api/orders/6f1c2a9e-1b2c-4d5e-8f90-1234567890ab", True),
        ("/api/invoice?invoice_id=5", True),
        ("/api/orders", False),
        ("/api/me", False),
    ],
)
def test_access_idor_addresses_object(path: str, expected: bool) -> None:
    assert addresses_object(path) is expected


def test_access_idor_same_data_ignores_volatile_fields() -> None:
    a = page({"id": 1, "email": "a@x.test", "items": [1, 2], "updatedAt": "t1", "csrf": "x"})
    b = page({"id": 1, "email": "a@x.test", "items": [1, 2], "updatedAt": "t2", "csrf": "y"})
    other = page({"id": 2, "email": "b@x.test", "items": [3], "updatedAt": "t1"})
    assert same_data(a, b) and not same_data(a, other)
    assert same_data(page(b"<p>x</p>"), page(b"<p>x</p>"))
    assert not same_data(page(b"<p>x</p>"), page(b"<p>y</p>"))
