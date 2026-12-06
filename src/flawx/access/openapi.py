"""OpenAPI/Swagger spec as a request source for the IDOR replay. Task: FX-079.

`url.openapi` (ADR-019) points to an OpenAPI 3.x or Swagger 2.0 file (JSON or YAML). Every
**GET** operation becomes a replay request:

- Path parameters take the first value found in: parameter `example`, the first of `examples`,
  `schema.example`, `schema.default`, `schema.enum[0]`; else `1` for integer/number/unspecified
  types and UUID-format strings get a fixed UUID. A path parameter with none of those and a
  non-numeric string type is skipped (a guessed value would only test a 404).
- Required query parameters need an example/default too; optional ones are left out.
- The base path comes from `servers[0].url` (3.x, path part only) or `basePath` (2.0).
- `needs_auth`: the operation's `security` (or the global one) is non-empty. `security: []` or no
  security information at all means FX-AC-002 won't fire for it (IDOR checks still run).

Never raises: a broken spec gives an error message and no requests.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import yaml

from flawx.access.idor import Replay

FIXED_UUID = "00000000-0000-4000-8000-000000000001"
MAX_OPERATIONS = 200


def load_spec(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return None, f"cannot read OpenAPI spec {path.name}: {exc}"
    if not isinstance(data, dict) or not isinstance(data.get("paths"), dict):
        return None, f"{path.name} is not an OpenAPI/Swagger document (no 'paths')"
    return data, None


def _resolve(spec: dict[str, Any], obj: Any) -> Any:
    """Follow a local `$ref` (one level is enough for parameters)."""
    if isinstance(obj, dict) and isinstance(obj.get("$ref"), str) and obj["$ref"].startswith("#/"):
        node: Any = spec
        for part in obj["$ref"][2:].split("/"):
            node = node.get(part) if isinstance(node, dict) else None
        return node if isinstance(node, dict) else {}
    return obj


def param_value(param: dict[str, Any]) -> str | None:
    if "example" in param:
        return str(param["example"])
    examples = param.get("examples")
    if isinstance(examples, dict) and examples:
        first = next(iter(examples.values()))
        if isinstance(first, dict) and "value" in first:
            return str(first["value"])
    raw_schema = param.get("schema")
    schema: dict[str, Any] = raw_schema if isinstance(raw_schema, dict) else param
    for key in ("example", "default"):
        if key in schema:
            return str(schema[key])
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return str(enum[0])
    kind = schema.get("type")
    if kind in (None, "integer", "number"):
        return "1"
    if kind == "string" and schema.get("format") == "uuid":
        return FIXED_UUID
    return None


def _base_path(spec: dict[str, Any]) -> str:
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        return urlsplit(str(servers[0].get("url", ""))).path.rstrip("/")
    return str(spec.get("basePath", "")).rstrip("/")


def openapi_replays(spec: dict[str, Any]) -> list[Replay]:
    base = _base_path(spec)
    global_security = spec.get("security")
    replays: list[Replay] = []
    for template, item in list(spec["paths"].items())[:MAX_OPERATIONS]:
        if not isinstance(item, dict) or not isinstance(item.get("get"), dict):
            continue
        operation = item["get"]
        params = [
            _resolve(spec, p)
            for p in [*item.get("parameters", []), *operation.get("parameters", [])]
            if isinstance(p, dict)
        ]
        path, query, ok = str(template), {}, True
        for param in params:
            if not isinstance(param, dict):
                continue
            where, name = param.get("in"), str(param.get("name", ""))
            if where == "path":
                value = param_value(param)
                if value is None:
                    ok = False
                    break
                path = path.replace("{" + name + "}", quote(value, safe=""))
            elif where == "query" and param.get("required"):
                value = param_value(param)
                if value is None:
                    ok = False
                    break
                query[name] = value
        if not ok or "{" in path:
            continue
        security = operation.get("security", global_security)
        needs_auth = bool(security)  # no security info at all: unknown, so don't assume login
        full = f"{base}{path}" + (f"?{urlencode(query)}" if query else "")
        replays.append(Replay(full or "/", "openapi", needs_auth))
    return list(dict.fromkeys(replays))
