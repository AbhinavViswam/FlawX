"""ZAP spider seeding (FX-080): code map, OpenAPI, HAR, hook execution, orchestrator wiring."""

from __future__ import annotations

import json
import types
from pathlib import Path
from typing import Any

import pytest

from flawx.access.idor import HarRequest, load_har_requests
from flawx.access.openapi import OpenApiRequest, openapi_requests
from flawx.config import Config
from flawx.core.orchestrator import default_units, plan
from flawx.core.orchestrator import run as run_plan
from flawx.models import CoverageStatus, Profile
from flawx.runners import zap as runner
from flawx.runners import zap_seed
from flawx.runners.base import ProcessResult, ToolResolver, UnitResult

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "demo" / "vulnerable-express"
BASELINE = REPO / "tests" / "fixtures" / "zap" / "baseline.json"


def docker_resolver() -> ToolResolver:
    return ToolResolver(which=lambda n: "/usr/bin/docker" if n == "docker" else None)


def test_zap_seed_route_seeds_on_demo_safe_vs_unsafe() -> None:
    safe = zap_seed.route_seeds((DEMO,), include_unsafe=False)
    assert [(s.method, s.path) for s in safe] == [
        ("GET", "/me"),
        ("GET", "/tools/ping?host=1"),
        ("GET", "/users?q=1"),
        ("GET", "/users/1"),
    ]

    unsafe = zap_seed.route_seeds((DEMO,), include_unsafe=True)
    by_key = {(s.method, s.path): s for s in unsafe}
    assert ("POST", "/tools/calc") in by_key
    assert by_key[("POST", "/tools/calc")].content_type == "application/json"
    assert json.loads(by_key[("POST", "/tools/calc")].body or "") == {"expr": "1"}
    assert ("POST", "/login") in by_key
    assert by_key[("POST", "/login")].body == "{}"


def test_zap_seed_extracts_destructured_next_and_named_handlers(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        'const express = require("express");\n'
        "const app = express();\n"
        'app.get("/search", (req, res) => {\n'
        "  const { term, page = 1 } = req.query;\n"
        '  res.send(req.query["sort"] + term + page);\n'
        "});\n"
        "function createItem(req, res) {\n"
        "  const { title, qty } = req.body;\n"
        "  res.json({ title, qty });\n"
        "}\n"
        'app.post("/items", createItem);\n',
        encoding="utf-8",
    )
    app_route = tmp_path / "app" / "api" / "orders" / "route.ts"
    app_route.parent.mkdir(parents=True)
    app_route.write_text(
        "export async function GET(req: Request) {\n"
        '  const filter = new URL(req.url).searchParams.get("status");\n'
        "  return Response.json({ filter });\n"
        "}\n",
        encoding="utf-8",
    )
    pages_route = tmp_path / "pages" / "api" / "legacy.js"
    pages_route.parent.mkdir(parents=True)
    pages_route.write_text(
        "export default function h(req, res) { res.json(req.body.action); }\n",
        encoding="utf-8",
    )

    seeds = zap_seed.route_seeds((tmp_path,), include_unsafe=True)
    by_key = {(s.method, s.path): s for s in seeds}
    assert ("GET", "/search?sort=1&term=1&page=1") in by_key
    assert json.loads(by_key[("POST", "/items")].body or "") == {"title": "1", "qty": "1"}
    assert ("GET", "/api/orders?status=1") in by_key
    assert ("GET", "/api/legacy") in by_key
    assert json.loads(by_key[("POST", "/api/legacy")].body or "") == {"action": "1"}


def test_zap_seed_har_requests_safe_and_unsafe(tmp_path: Path) -> None:
    har_path = tmp_path / "traffic.har"
    har_path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "http://127.0.0.1:3000/items?q=shoe",
                                "headers": [{"name": "Authorization", "value": "Bearer secret"}],
                            },
                            "response": {"status": 200},
                        },
                        {
                            "request": {
                                "method": "POST",
                                "url": "http://127.0.0.1:3000/items",
                                "postData": {
                                    "mimeType": "application/json; charset=utf-8",
                                    "text": '{"name":"boot"}',
                                },
                            },
                            "response": {"status": 201},
                        },
                        {
                            "request": {
                                "method": "POST",
                                "url": "http://127.0.0.1:3000/form",
                                "postData": {
                                    "params": [
                                        {"name": "a", "value": "1"},
                                        {"name": "b", "value": "2"},
                                    ]
                                },
                            },
                            "response": {"status": 200},
                        },
                        {
                            "request": {"method": "GET", "url": "https://other.example/x"},
                            "response": {"status": 200},
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    safe, errs = load_har_requests(har_path, "127.0.0.1", include_unsafe=False)
    assert errs == []
    assert safe == [HarRequest("GET", "/items?q=shoe")]

    unsafe, errs = load_har_requests(har_path, "127.0.0.1", include_unsafe=True)
    assert errs == []
    assert unsafe == [
        HarRequest("GET", "/items?q=shoe"),
        HarRequest("POST", "/items", body='{"name":"boot"}', content_type="application/json"),
        HarRequest(
            "POST", "/form", body="a=1&b=2", content_type="application/x-www-form-urlencoded"
        ),
    ]


def test_zap_seed_openapi_requests_v3_and_swagger2() -> None:
    v3 = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.example.test/v1"}],
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "example": "alice"},
                        "next": {"$ref": "#/components/schemas/Node"},
                    },
                }
            }
        },
        "paths": {
            "/search": {
                "get": {
                    "parameters": [
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                    ]
                }
            },
            "/nodes": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Node"}}
                        }
                    }
                }
            },
        },
    }
    assert openapi_requests(v3, include_unsafe=False) == [OpenApiRequest("GET", "/v1/search?q=1")]
    unsafe_v3 = openapi_requests(v3, include_unsafe=True)
    assert unsafe_v3[1].method == "POST" and unsafe_v3[1].path == "/v1/nodes"
    assert json.loads(unsafe_v3[1].body or "") == {"name": "alice", "next": "1"}

    v2 = {
        "swagger": "2.0",
        "basePath": "/api",
        "paths": {
            "/login": {
                "post": {
                    "parameters": [
                        {"name": "user", "in": "formData", "type": "string", "default": "demo"}
                    ]
                }
            }
        },
    }
    assert openapi_requests(v2, include_unsafe=True) == [
        OpenApiRequest(
            "POST", "/api/login", body="user=demo", content_type="application/x-www-form-urlencoded"
        )
    ]


def test_zap_seed_collect_dedupes_caps_and_records_errors(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        'const app = require("express")();\napp.get("/ping", (req, res) => res.send("ok"));\n',
        encoding="utf-8",
    )
    spec = tmp_path / "openapi.json"
    spec.write_text(
        json.dumps({"openapi": "3.0.0", "paths": {"/ping": {"get": {}}, "/extra": {"get": {}}}}),
        encoding="utf-8",
    )
    cfg = Config.model_validate({"url": {"har": "missing.har", "openapi": str(spec.name)}})
    seeds, errors = zap_seed.collect_seeds("http://127.0.0.1:3000", cfg, (tmp_path,))
    assert len(errors) == 1 and "missing.har" in errors[0]
    assert seeds == [
        zap_seed.ZapSeed("GET", "/ping"),
        zap_seed.ZapSeed("GET", "/extra"),
    ]


def test_zap_seed_hook_script_executes_get_and_post_seeds(tmp_path: Path) -> None:
    seeds = [
        zap_seed.ZapSeed("GET", "/tools/ping?host=1"),
        zap_seed.ZapSeed(
            "POST", "/tools/calc", body='{"expr": "1"}', content_type="application/json"
        ),
        zap_seed.ZapSeed("GET", "/boom"),
        zap_seed.ZapSeed("GET", "/after-boom"),
    ]
    container_hook = zap_seed.write_zap_hook(tmp_path, "http://host.docker.internal:18303/", seeds)
    assert container_hook == "/zap/wrk/zap-hooks.py"
    hook_source = (tmp_path / zap_seed.HOOK_FILENAME).read_text(encoding="utf-8")
    hook_source = hook_source.replace(
        'Path("/zap/wrk/zap-seeds.json")', f"Path({str(tmp_path / zap_seed.SEEDS_FILENAME)!r})"
    )
    mod = types.ModuleType("zap_hooks_test")
    exec(compile(hook_source, "zap-hooks.py", "exec"), mod.__dict__)  # noqa: S102

    accessed: list[tuple[str, bool]] = []
    sent: list[tuple[str, bool]] = []

    class FakeCore:
        def access_url(self, *, url: str, followredirects: bool) -> None:
            if url.endswith("/boom"):
                raise RuntimeError("transient error")
            accessed.append((url, followredirects))

        def send_request(self, *, request: str, followredirects: bool) -> None:
            sent.append((request, followredirects))

    fake_zap = types.SimpleNamespace(core=FakeCore())
    mod.zap_started(fake_zap, "http://host.docker.internal:18303/")

    assert accessed == [
        ("http://host.docker.internal:18303/tools/ping?host=1", True),
        ("http://host.docker.internal:18303/after-boom", True),
    ]
    assert len(sent) == 1
    raw, follow = sent[0]
    assert follow is False
    assert raw.startswith("POST http://host.docker.internal:18303/tools/calc HTTP/1.1\r\n")
    assert "\r\nHost: host.docker.internal:18303\r\n" in raw
    assert "\r\nContent-Type: application/json\r\n" in raw
    assert '\r\n\r\n{"expr": "1"}' in raw


def test_runner_zap_passes_hook_and_seeds_when_provided(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []

    def fake_docker(docker: str, image: str, args: list[str], **kw: Any) -> ProcessResult:
        work = kw["mounts"][0].host
        seeds_json = (work / zap_seed.SEEDS_FILENAME).read_text(encoding="utf-8")
        hook_exists = (work / zap_seed.HOOK_FILENAME).is_file()
        captured.append({"args": args, "seeds": json.loads(seeds_json), "hook_exists": hook_exists})
        (work / runner.REPORT_NAME).write_text(
            BASELINE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        return ProcessResult([docker], 2, "", "", 1.0)

    monkeypatch.setattr(runner, "run_docker", fake_docker)
    seeds = [zap_seed.ZapSeed("GET", "/tools/ping?host=1")]
    res = runner.run("http://127.0.0.1:18093/", seeds=seeds, resolver=docker_resolver())
    assert res.status is CoverageStatus.RAN
    assert "1 seeded" in res.coverage_note
    (call,) = captured
    assert call["hook_exists"] is True
    assert call["args"][call["args"].index("--hook") + 1] == "/zap/wrk/zap-hooks.py"
    assert call["seeds"] == [
        {
            "method": "GET",
            "url": "http://host.docker.internal:18093/tools/ping?host=1",
            "body": None,
            "content_type": None,
        }
    ]

    captured.clear()
    active_res = runner.run_active(
        "http://127.0.0.1:18093/",
        seeds=[
            zap_seed.ZapSeed(
                "POST", "/tools/calc", body='{"expr": "1"}', content_type="application/json"
            )
        ],
        resolver=docker_resolver(),
    )
    assert active_res.status is CoverageStatus.RAN
    assert "1 seeded" in active_res.coverage_note
    assert captured[0]["args"][0] == "zap-full-scan.py"
    assert "--hook" in captured[0]["args"]
    assert captured[0]["seeds"][0]["method"] == "POST"


def test_zap_seed_caps_at_max_seeds(tmp_path: Path) -> None:
    lines = ['const app = require("express")();']
    for idx in range(zap_seed.MAX_SEEDS + 15):
        lines.append(f'app.get("/r{idx}", (req, res) => res.send("ok"));')
    (tmp_path / "routes.js").write_text("\n".join(lines) + "\n", encoding="utf-8")
    seeds, errors = zap_seed.collect_seeds("http://127.0.0.1:3000", Config(), (tmp_path,))
    assert errors == []
    assert len(seeds) == zap_seed.MAX_SEEDS


def test_orchestrator_seeds_zap_baseline_and_active(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, list[zap_seed.ZapSeed]]] = []

    def fake_run(target: str, *, seeds: list[zap_seed.ZapSeed] = (), **_: Any) -> UnitResult:
        seen.append(("baseline", list(seeds)))
        return UnitResult(status=CoverageStatus.RAN)

    def fake_active(target: str, *, seeds: list[zap_seed.ZapSeed] = (), **_: Any) -> UnitResult:
        seen.append(("active", list(seeds)))
        return UnitResult(status=CoverageStatus.RAN)

    monkeypatch.setattr(runner, "run", fake_run)
    monkeypatch.setattr(runner, "run_active", fake_active)

    units = [u for u in default_units() if u.id in (runner.UNIT_ID, runner.ACTIVE_UNIT_ID)]
    scan_plan = plan(
        units,
        Config(),
        paths=[DEMO],
        urls=["http://127.0.0.1:3000"],
        profile=Profile.DEEP,
        resolve=lambda _: ["127.0.0.1"],
    )
    out = run_plan(scan_plan)
    assert out.errors == []
    by_mode = dict(seen)
    assert all(s.method == "GET" for s in by_mode["baseline"])
    assert any(s.path == "/tools/ping?host=1" for s in by_mode["baseline"])
    assert any(s.method == "POST" and s.path == "/tools/calc" for s in by_mode["active"])
