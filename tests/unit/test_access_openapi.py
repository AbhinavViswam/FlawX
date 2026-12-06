"""OpenAPI/Swagger as an IDOR request source (FX-079)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import respx
import yaml

from flawx.access import control
from flawx.access.idor import Replay
from flawx.access.openapi import FIXED_UUID, load_spec, openapi_replays, param_value
from flawx.config import Config
from flawx.core.safety import LOCAL_LIMITS, SafetyDecision, TargetClass

SITE = "http://127.0.0.1:4000"
SPEC = {
    "openapi": "3.0.3",
    "servers": [{"url": "https://api.example.test/v1"}],
    "security": [{"bearer": []}],
    "components": {
        "parameters": {"OrderId": {"name": "orderId", "in": "path", "schema": {"type": "integer"}}}
    },
    "paths": {
        "/orders/{orderId}": {
            "parameters": [{"$ref": "#/components/parameters/OrderId"}],
            "get": {},
            "delete": {},
        },
        "/files/{fileId}": {
            "get": {
                "parameters": [
                    {"name": "fileId", "in": "path", "schema": {"type": "string", "format": "uuid"}}
                ]
            }
        },
        "/search": {
            "get": {
                "parameters": [
                    {"name": "q", "in": "query", "required": True, "example": "shoes"},
                    {"name": "page", "in": "query", "schema": {"type": "integer"}},
                ]
            }
        },
        "/slug/{name}": {
            "get": {"parameters": [{"name": "name", "in": "path", "schema": {"type": "string"}}]}
        },
        "/status": {"get": {"security": []}},
        "/orders": {"post": {}},
    },
}


def test_access_openapi_replays_from_v3() -> None:
    replays = openapi_replays(SPEC)
    assert replays == [
        Replay("/v1/orders/1", "openapi", True),
        Replay(f"/v1/files/{FIXED_UUID}", "openapi", True),
        Replay("/v1/search?q=shoes", "openapi", True),
        Replay("/v1/status", "openapi", False),  # security: [] -> public
    ]  # /slug/{name} skipped: a guessed string would only test a 404; POST/DELETE never


def test_access_openapi_swagger2_and_no_security() -> None:
    spec = {
        "swagger": "2.0",
        "basePath": "/api/",
        "paths": {
            "/users/{id}": {
                "get": {
                    "parameters": [{"name": "id", "in": "path", "type": "integer", "default": 7}]
                }
            }
        },
    }
    assert openapi_replays(spec) == [Replay("/api/users/7", "openapi", False)]


def test_access_openapi_param_values() -> None:
    assert param_value({"example": 5}) == "5"
    assert param_value({"examples": {"a": {"value": "x1"}}}) == "x1"
    assert param_value({"schema": {"enum": ["red", "blue"]}}) == "red"
    assert param_value({"schema": {"type": "string"}}) is None
    assert param_value({}) == "1"


def test_access_openapi_load_json_yaml_and_bad(tmp_path: Path) -> None:
    (tmp_path / "a.json").write_text(json.dumps(SPEC), encoding="utf-8")
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(SPEC), encoding="utf-8")
    (tmp_path / "bad.yaml").write_text("paths: [", encoding="utf-8")
    (tmp_path / "nopaths.json").write_text("{}", encoding="utf-8")
    assert load_spec(tmp_path / "a.json")[0] == SPEC
    assert load_spec(tmp_path / "a.yaml")[0] == SPEC
    assert load_spec(tmp_path / "bad.yaml")[1] is not None
    assert "no 'paths'" in (load_spec(tmp_path / "nopaths.json")[1] or "")
    assert load_spec(tmp_path / "missing.json")[1] is not None


@respx.mock
def test_access_openapi_drives_the_idor_replay(tmp_path: Path) -> None:
    (tmp_path / "openapi.json").write_text(json.dumps(SPEC), encoding="utf-8")
    respx.get(f"{SITE}/v1/orders/1").mock(
        side_effect=lambda r: (
            httpx.Response(200, json={"id": 1, "owner": "alice"})
            if r.headers.get("authorization")
            else httpx.Response(401)
        )
    )
    respx.route(host="127.0.0.1").mock(return_value=httpx.Response(404))
    config = Config.model_validate(
        {
            "url": {
                "auth": {"headers": {"Authorization": "Bearer a"}},
                "auth_b": {"headers": {"Authorization": "Bearer b"}},
                "openapi": "openapi.json",
            }
        }
    )
    safety = SafetyDecision(True, TargetClass.LOOPBACK, "127.0.0.1", "loopback", LOCAL_LIMITS)
    result = control.run(SITE, config, safety=safety, code_roots=(tmp_path,), sleep=lambda _s: None)
    idor = [f for f in result.findings if f.rule_id == "FX-AC-001"]
    assert [f.location.url for f in idor] == [f"{SITE}/v1/orders/1"]
    assert "the OpenAPI spec" in (idor[0].evidence or "")
