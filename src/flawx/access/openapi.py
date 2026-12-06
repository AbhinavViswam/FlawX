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
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import yaml

from flawx.access.idor import Replay

FIXED_UUID = "00000000-0000-4000-8000-000000000001"
MAX_OPERATIONS = 200
_SAFE_METHODS = ("get", "head", "options")
_UNSAFE_METHODS = ("post", "put", "patch", "delete")


@dataclass(frozen=True)
class OpenApiRequest:
    """One HTTP request derived from an OpenAPI/Swagger operation (for ZAP seeding, FX-080)."""

    method: str
    path: str
    body: str | None = None
    content_type: str | None = None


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


def _operation_params(
    spec: dict[str, Any], item: dict[str, Any], operation: dict[str, Any]
) -> list[dict[str, Any]]:
    raw = [*item.get("parameters", []), *operation.get("parameters", [])]
    return [
        resolved
        for p in raw
        if isinstance(p, dict) and isinstance(resolved := _resolve(spec, p), dict)
    ]


def _build_path(
    base: str,
    template: str,
    params: list[dict[str, Any]],
    *,
    include_optional_query: bool = False,
) -> str | None:
    path, query = str(template), {}
    for param in params:
        where, name = param.get("in"), str(param.get("name", ""))
        if not name:
            continue
        if where == "path":
            value = param_value(param)
            if value is None:
                return None
            path = path.replace("{" + name + "}", quote(value, safe=""))
        elif where == "query":
            required = bool(param.get("required"))
            if not required and not include_optional_query:
                continue
            value = param_value(param)
            if value is None:
                if required:
                    return None
                value = "1"
            query[name] = value
    if "{" in path:
        return None
    full = f"{base}{path}" + (f"?{urlencode(query)}" if query else "")
    return full or "/"


def _schema_sample(
    spec: dict[str, Any], raw_schema: Any, seen: frozenset[str] = frozenset()
) -> Any:
    if not isinstance(raw_schema, dict):
        return "1"
    ref = raw_schema.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return "1"
        seen = seen | {ref}
        raw_schema = _resolve(spec, raw_schema)
    for key in ("example", "default"):
        if key in raw_schema:
            return raw_schema[key]
    enum = raw_schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    kind = raw_schema.get("type")
    if kind == "object" or isinstance(raw_schema.get("properties"), dict):
        props = raw_schema.get("properties")
        if not isinstance(props, dict):
            return {}
        return {str(k): _schema_sample(spec, v, seen) for k, v in list(props.items())[:20]}
    if kind == "array":
        return [_schema_sample(spec, raw_schema.get("items"), seen)]
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return True
    if kind == "string" and raw_schema.get("format") == "uuid":
        return FIXED_UUID
    return "1"


def _operation_body(
    spec: dict[str, Any], operation: dict[str, Any], params: list[dict[str, Any]]
) -> tuple[str | None, str | None]:
    raw_rb = operation.get("requestBody")
    if isinstance(raw_rb, dict):
        rb = _resolve(spec, raw_rb)
        content = rb.get("content") if isinstance(rb, dict) else None
        if isinstance(content, dict):
            for mime in ("application/json", "application/x-www-form-urlencoded"):
                media = content.get(mime)
                if not isinstance(media, dict):
                    continue
                sample = (
                    media["example"]
                    if "example" in media
                    else _schema_sample(spec, media.get("schema"))
                )
                if mime == "application/x-www-form-urlencoded" and isinstance(sample, dict):
                    return urlencode({k: str(v) for k, v in sample.items()}), mime
                return json.dumps(sample), "application/json"

    for param in params:
        if param.get("in") == "body":
            sample = _schema_sample(spec, param.get("schema"))
            return json.dumps(sample), "application/json"
    form_pairs = [
        (str(p["name"]), param_value(p) or "1")
        for p in params
        if p.get("in") == "formData" and p.get("name")
    ]
    if form_pairs:
        return urlencode(form_pairs), "application/x-www-form-urlencoded"
    return None, None


def openapi_replays(spec: dict[str, Any]) -> list[Replay]:
    base = _base_path(spec)
    global_security = spec.get("security")
    replays: list[Replay] = []
    for template, item in list(spec["paths"].items())[:MAX_OPERATIONS]:
        if not isinstance(item, dict) or not isinstance(item.get("get"), dict):
            continue
        operation = item["get"]
        params = _operation_params(spec, item, operation)
        full = _build_path(base, str(template), params, include_optional_query=False)
        if full is None:
            continue
        security = operation.get("security", global_security)
        needs_auth = bool(security)  # no security info at all: unknown, so don't assume login
        replays.append(Replay(full, "openapi", needs_auth))
    return list(dict.fromkeys(replays))


def openapi_requests(spec: dict[str, Any], *, include_unsafe: bool = False) -> list[OpenApiRequest]:
    """Extract safe (and optionally POST/PUT/PATCH/DELETE) operations for ZAP seeding (FX-080)."""
    base = _base_path(spec)
    methods = _SAFE_METHODS + _UNSAFE_METHODS if include_unsafe else _SAFE_METHODS
    requests: list[OpenApiRequest] = []
    for template, item in list(spec["paths"].items())[:MAX_OPERATIONS]:
        if not isinstance(item, dict):
            continue
        for method_name in methods:
            operation = item.get(method_name)
            if not isinstance(operation, dict):
                continue
            params = _operation_params(spec, item, operation)
            full = _build_path(base, str(template), params, include_optional_query=True)
            if full is None:
                continue
            body, content_type = (
                _operation_body(spec, operation, params)
                if method_name in ("post", "put", "patch")
                else (None, None)
            )
            requests.append(
                OpenApiRequest(
                    method=method_name.upper(),
                    path=full,
                    body=body,
                    content_type=content_type,
                )
            )
    return list(dict.fromkeys(requests))
