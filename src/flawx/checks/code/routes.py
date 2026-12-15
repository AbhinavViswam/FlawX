"""JS/TS + Python route map + unauthenticated route inventory. Task: FX-064 (Express/Next.js).

Flask, FastAPI, Django (FX-100), aiohttp and Tornado (FX-109) routes come from
`routes_python.py` and are merged in `route_map()`; their `framework` is `flask`, `fastapi`,
`django`, `aiohttp` or `tornado`.

A static, regex-based map of the HTTP routes a JS/TS project defines, and whether each one looks
protected by an auth check. It is a heuristic inventory (PLAN.md differentiator 2), shown by
`flawx routes` (ADR-017). Runtime verification of the unauthenticated routes (FX-AC-006) and
seeding the URL scan with them are follow-up tasks.

Express (and Fastify/Koa, FX-108, which register routes the same way):
- `app.<method>(path, ...mw, handler)` and `router.<method>(...)`, including `.route(path).get()`
  chains are not followed (rare in practice; listed as a known gap).
- Mounts: `app.use("/prefix", [mw...,] routerVar)` where `routerVar = require("./file")` (or an
  ES import). The router file's routes get the prefix and the mount's middleware.
- Auth: a middleware argument whose name looks like an auth check (`requireUser`, `isAuthenticated`,
  `passport.authenticate(...)`, `jwt(...)`...), on the route, on its mount, or a bare
  `app.use(authMw)` / `router.use(authMw)` earlier in the same file.

Fastify (`framework="fastify"`, files that mention fastify):
- `fastify.<method>(path, [{ preHandler, onRequest, ... }], handler)` and
  `fastify.route({ method, url, preHandler, ... })`; hook values count as middleware.
- `fastify.register(plugin, { prefix })` with a local plugin file (`require("./x")` or an
  imported name) works like a mount; inline plugins (`register(async (i) => {...}, { prefix })`)
  prefix the routes declared inside them (FX-112). `addHook("onRequest"|"preHandler"|...,
  authFn)` protects the routes of the plugin it is added in, including nested plugins.

Koa (`framework="koa"`, files that import koa, koa-router or @koa/router):
- `router.<method>([name,] path, ...mw, handler)`, `new Router({ prefix })` / `router.prefix()`,
  `parent.use("/sub", child.routes())` mounts, and `app.use(authMw)` before
  `app.use(router.routes())`.

Global middleware such as `app.use(authMw)` before a mount (Express, Koa) protects the mounted
router's routes as well.

NestJS controllers come from `routes_nest.py` (`framework="nestjs"`).

Next.js:
- App router `app/**/route.{js,ts,...}`: exported `GET`/`POST`/... functions or consts.
- Pages router `pages/api/**`: method `ANY`.
- Page path: folders, `(group)` and `@slot` dropped, `[id]` → `:id`, `[...slug]` → `:slug*`.
- Auth: the file calls something auth-like (`auth()`, `getServerSession`, `currentUser`,
  `getToken`, `verify...`), the same vocabulary as rule FX-NX-002.

`auth` is True (auth-like check found), False (none found) or None (couldn't tell).
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SOURCE_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
MAX_FILE_BYTES = 1_000_000
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "all")
NEXT_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

# Not `session`: session() middleware sets a session up but never enforces a login.
AUTH_NAME = re.compile(
    r"(?i)(auth|login|logged|jwt|token|passport|protect|guard|ensure|require(user|admin|role)"
    r"|verify|permission|acl|rbac|admin(only)?|signed|bearer|apikey|api_key)"
)
_NEXT_AUTH_CALL = re.compile(
    r"(?i)(\bauth\s*\(|\.auth\.|getauth\s*\(|getserversession|currentuser|getuser\s*\(|requireauth"
    r"|requireuser|isauthenticated|withauth|checkauth|verifytoken|gettoken\s*\(|jwt\.verify"
    r"|jwtverify|authorization|bearer|api[-_]?key|verifysignature|constructevent|timingsafeequal)"
)
_IMPORT = re.compile(
    r"""(?:(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*(['"])(\.{1,2}/[^'"]+)\2\s*\))"""
    r"""|(?:import\s+(\w+)\s+from\s+(['"])(\.{1,2}/[^'"]+)\5)"""
)
_CALL = re.compile(
    r"\b(\w+)\s*\.\s*(" + "|".join(HTTP_METHODS) + r"|use|route|register|addHook|prefix)\s*\("
)
_SKIP_RECEIVERS = frozenset(
    {
        "res",
        "req",
        "console",
        "Object",
        "JSON",
        "Promise",
        "axios",
        "fetch",
        "ctx",
        "reply",
        "request",
        "http",
        "https",
        "httpService",
        "got",
        "superagent",
        "ky",
        "headers",
        "params",
        "searchParams",
        "cache",
        "redis",
        "map",
        "Reflect",
    }
)
_FASTIFY_FILE = re.compile(r"(?i)\bfastify")
_KOA_FILE = re.compile(r"""['"](?:koa|koa-router|@koa/router)['"]""")
_KOA_ROUTER_PREFIX = re.compile(
    r"""\b(\w+)\s*=\s*new\s+\w*Router\s*\(\s*\{[^}]*?\bprefix\s*:\s*(['"`])([^'"`]*)\2"""
)
_HOOK_KEY = re.compile(r"\b(preHandler|onRequest|preValidation|preParsing|beforeHandler)\s*:\s*")
_AUTH_HOOKS = frozenset({"onRequest", "preHandler", "preValidation", "preParsing"})
_OBJ_STRING = r"""\s*:\s*(['"`])([^'"`]*)\1"""
_NAME = re.compile(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*")
_NOISE_NAMES = frozenset(
    {
        "async",
        "await",
        "function",
        "return",
        "request",
        "reply",
        "req",
        "res",
        "ctx",
        "next",
        "done",
        "const",
        "let",
        "var",
        "if",
        "else",
        "throw",
        "new",
        "true",
        "false",
        "null",
    }
)
_UNLESS = re.compile(r"\.unless\s*\(")
_UNLESS_STRING = re.compile(r"""(['"`])(/[^'"`]*)\1""")
_UNLESS_REGEX = re.compile(r"(?<![\w)\]])/((?:\\/|[^/\n])+)/[gimsuy]*")
_INLINE_PLUGIN = re.compile(r"^\s*(?:async\b|function\b|\()")
_INLINE_REQUIRE = re.compile(r"""^\s*(?:require|import)\(\s*(['"])(\.{1,2}/[^'"]+)\1\s*\)""")
_STRING = re.compile(r"""^\s*(['"`])([^'"`]*)\1\s*$""")
_IDENT = re.compile(r"^[\w$.]+")
_NEXT_EXPORT = re.compile(
    r"export\s+(?:async\s+)?(?:function\s+|const\s+|let\s+)(" + "|".join(NEXT_METHODS) + r")\b"
)


@dataclass(frozen=True)
class Route:
    """One HTTP route found in code."""

    method: str  # GET/POST/... or ANY
    path: str  # URL path, `:param` style
    file: str  # posix path relative to the scanned root
    line: int
    # express | fastify | koa | nestjs | next-app | next-pages
    # flask | fastapi | django | aiohttp | tornado
    framework: str
    auth: bool | None
    middleware: tuple[str, ...] = ()


@dataclass
class _Mount:
    prefix: str
    middleware: list[str] = field(default_factory=list)


def _excluded(name: str, exclude: Sequence[str]) -> bool:
    return name == "node_modules" or any(fnmatch.fnmatch(name, p.strip("/\\")) for p in exclude)


def source_files(root: Path, exclude: Sequence[str] = ()) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if not _excluded(d, exclude))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix.lower() in SOURCE_SUFFIXES and not _excluded(name, exclude):
                try:
                    if path.stat().st_size <= MAX_FILE_BYTES:
                        yield path
                except OSError:
                    continue


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _rel(root: Path, path: Path) -> str:
    return path.resolve().relative_to(root.resolve()).as_posix()


def _call_args(text: str, start: int) -> tuple[list[str], int]:
    """Split the top-level arguments of the call whose `(` is at `start`."""
    depth, args, current, i = 0, [], [], start
    quote: str | None = None
    while i < len(text):
        ch = text[i]
        if quote:
            current.append(ch)
            if ch == "\\":
                current.append(text[i + 1 : i + 2])
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
            current.append(ch)
        elif ch in "([{":
            depth += 1
            if depth > 1:
                current.append(ch)
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(current).strip())
                return [a for a in args if a], i
            current.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    return [], i


def _string(arg: str) -> str | None:
    match = _STRING.match(arg)
    return match.group(2) if match else None


def _ident(arg: str) -> str:
    match = _IDENT.match(arg.strip())
    return match.group(0) if match else ""


def _is_auth(middleware: Sequence[str]) -> bool:
    return any(AUTH_NAME.search(m) for m in middleware if m)


def _top_value(text: str, start: int) -> str:
    """The object-literal value starting at `start`, up to its top-level `,` or closing `}`."""
    depth, i = 0, start
    quote: str | None = None
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        i += 1
    return text[start:i]


def _names(value: str) -> list[str]:
    """Identifiers (dotted) mentioned in a middleware/hook value, minus syntax noise."""
    found = (re.sub(r"\s+", "", n) for n in _NAME.findall(value))
    return [n for n in found if n.split(".")[0] not in _NOISE_NAMES or "." in n]


def _middleware(arg: str) -> list[str]:
    """Middleware names in one route argument: a name, an array, or a Fastify options object."""
    text = arg.strip()
    if text.startswith("{"):
        names: list[str] = []
        for m in _HOOK_KEY.finditer(text):
            names += _names(_top_value(text, m.end()))
        return names
    if text.startswith("["):
        return [n for n in _names(text[1:-1]) if n]
    return [_ident(text)]


def _framework(text: str) -> str:
    if _KOA_FILE.search(text):
        return "koa"
    if _FASTIFY_FILE.search(text):
        return "fastify"
    return "express"


def _join(prefix: str, path: str) -> str:
    joined = "/" + "/".join(p for p in (prefix.strip("/"), path.strip("/")) if p)
    return joined


def _join_all(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p.strip("/"))


def _resolve_module(base: Path, spec: str) -> Path | None:
    target = (base.parent / spec).resolve()
    candidates = [target, *(target.with_name(target.name + s) for s in SOURCE_SUFFIXES)]
    candidates += [target / f"index{s}" for s in SOURCE_SUFFIXES]
    return next((c for c in candidates if c.is_file()), None)


@dataclass
class _ExpressFile:
    path: Path
    imports: dict[str, Path]
    routes: list[tuple[str, str, int, list[str], bool]]  # method, path, line, mw, file-level auth
    mounts: list[tuple[str, str, list[str]]]  # prefix, router var, middleware
    framework: str = "express"


@dataclass
class _Scope:
    """A Fastify encapsulation context: the file, or an inline `register(async (i) => {...})`."""

    start: int
    end: int
    prefix: str = ""
    hooks: list[str] = field(default_factory=list)  # auth hooks added inside this scope


def _unless(text: str) -> list[str | re.Pattern[str]]:
    """Paths excluded by `authMw(...).unless({ path: [...] })` (strings and regex literals)."""
    m = _UNLESS.search(text)
    if m is None:
        return []
    args = " ".join(_call_args(text, m.end() - 1)[0])
    found: list[str | re.Pattern[str]] = [s.group(2) for s in _UNLESS_STRING.finditer(args)]
    for r in _UNLESS_REGEX.finditer(_UNLESS_STRING.sub("", args)):
        try:
            found.append(re.compile(r.group(1).replace("\\/", "/")))
        except re.error:
            continue
    return found


def _excluded_path(path: str, rules: Sequence[str | re.Pattern[str]]) -> bool:
    return any(r == path if isinstance(r, str) else r.search(path) for r in rules)


def _chain(scopes: Sequence[_Scope], pos: int) -> list[_Scope]:
    """Scopes containing `pos`, outermost first."""
    return sorted((s for s in scopes if s.start <= pos < s.end), key=lambda s: s.start)


def _parse_express(path: Path) -> _ExpressFile:
    text = _read(path)
    imports: dict[str, Path] = {}
    for m in _IMPORT.finditer(text):
        name, spec = (m.group(1), m.group(3)) if m.group(1) else (m.group(4), m.group(6))
        resolved = _resolve_module(path, spec)
        if resolved is not None:
            imports[name] = resolved
    framework = _framework(text)
    parsed = _ExpressFile(path, imports, [], [], framework)
    prefixes = {m.group(1): m.group(3) for m in _KOA_ROUTER_PREFIX.finditer(text)}
    file_auth = False
    auth_mw: list[str] = []  # global auth middleware seen so far in this file (Express, Koa)
    scopes = [_Scope(0, len(text))]  # Fastify encapsulation contexts
    positions: list[int] = []  # parallel to parsed.routes
    receivers: list[str] = []  # parallel to parsed.routes
    unless: list[str | re.Pattern[str]] = []  # paths excluded from the global auth middleware
    # Routers declared in this file and mounted here: receiver → (prefix, auth mw, exclusions)
    local_mounts: dict[str, tuple[str, list[str], list[str | re.Pattern[str]]]] = {}
    for m in _CALL.finditer(text):
        receiver, verb = m.group(1), m.group(2)
        if receiver in _SKIP_RECEIVERS:
            continue
        args, _ = _call_args(text, m.end() - 1)
        if not args:
            continue
        first = _string(args[0])
        line = text.count("\n", 0, m.start()) + 1
        if verb == "prefix":
            if first is not None:
                prefixes[receiver] = first
            continue
        if verb == "addHook":
            names = [n for a in args[1:] for n in _middleware(a)]
            if first in _AUTH_HOOKS and _is_auth(names):  # protects its own plugin scope
                _chain(scopes, m.start())[-1].hooks.extend(f"{first}:{n}" for n in names if n)
            continue
        if verb == "register":
            if framework != "fastify":
                continue
            plugin = args[0].strip()
            options = args[1] if len(args) > 1 else ""
            found = re.search(r"\bprefix" + _OBJ_STRING, options)
            if _INLINE_PLUGIN.match(plugin):  # register(async (instance) => {...}, { prefix })
                _, close = _call_args(text, m.end() - 1)
                scopes.append(_Scope(m.end(), close, found.group(2) if found else ""))
                continue
            inline = _INLINE_REQUIRE.match(plugin)
            key = plugin
            if inline is not None:
                resolved = _resolve_module(path, inline.group(2))
                if resolved is None:
                    continue
                key = f"<require:{inline.group(2)}>"
                parsed.imports[key] = resolved
            elif _ident(plugin) not in parsed.imports:
                continue
            else:
                key = _ident(plugin)
            chain = _chain(scopes, m.start())
            prefix = _join_all(*(s.prefix for s in chain), found.group(2) if found else "")
            hooks = [h for s in chain for h in s.hooks]
            parsed.mounts.append((prefix if prefix != "/" else "", key, hooks))
            continue
        if verb == "use":
            if first is None:  # app.use(mw) — global middleware for the rest of the file
                names = [_ident(a) for a in args]
                routers = [n.removesuffix(".routes").removesuffix(".middleware") for n in names]
                mounted = [r for r in routers if r in imports]
                for router in mounted:  # Koa: app.use(router.routes())
                    parsed.mounts.append(("", router, list(auth_mw)))
                for router in routers:  # a router declared in this file
                    if router and router not in imports and router != receiver:
                        local_mounts.setdefault(router, ("", list(auth_mw), list(unless)))
                if not mounted and _is_auth(names):
                    file_auth = True
                    auth_mw += [n for n in names if n]
                    unless += _unless(args[0])
                continue
            names = [_ident(a) for a in args[1:]]
            routers = [n.removesuffix(".routes").removesuffix(".middleware") for n in names]
            for router in routers:  # app.use("/api", [mw,] localRouter)
                if router and router not in imports and router != receiver:
                    mw = [n for n, r in zip(names, routers, strict=True) if n and r != router]
                    local_mounts.setdefault(router, (first, auth_mw + mw, list(unless)))
            for router in (r for r in routers if r in imports):
                mw = [n for n, r in zip(names, routers, strict=True) if n and r != router]
                parsed.mounts.append(
                    (_join(prefixes.get(receiver, ""), first), router, auth_mw + mw)
                )
            continue
        if verb == "route":
            if framework != "fastify" or not args[0].lstrip().startswith("{"):
                continue
            obj = args[0]
            url = re.search(r"\b(?:url|path)" + _OBJ_STRING, obj)
            method = re.search(r"""\bmethod\s*:\s*(\[[^\]]*\]|(['"`])\w+\2)""", obj)
            if url is None or not url.group(2).startswith("/"):
                continue
            verbs = re.findall(r"[A-Za-z]+", method.group(1)) if method else ["GET"]
            for v in verbs:
                parsed.routes.append((v.upper(), url.group(2), line, _middleware(obj), file_auth))
                positions.append(m.start())
                receivers.append(receiver)
            continue
        rest = args[1:-1]
        if first is not None and not first.startswith("/") and first != "*" and len(args) > 2:
            second = _string(args[1])  # Koa named route: router.get("name", "/path", ...)
            if framework == "koa" and second is not None and second.startswith("/"):
                first, rest = second, args[2:-1]
        if first is None or (not first.startswith("/") and first != "*"):
            continue  # not a route (e.g. map.get("key"))
        middleware = [n for a in rest for n in _middleware(a)]
        route_path = _join(prefixes.get(receiver, ""), first) if receiver in prefixes else first
        parsed.routes.append((verb.upper(), route_path, line, middleware, file_auth))
        positions.append(m.start())
        receivers.append(receiver)
    if local_mounts:  # apply same-file mounts: prefix and the auth middleware registered before
        mounted_routes = []
        for route, receiver in zip(parsed.routes, receivers, strict=True):
            http_method, route_path, line, mw, auth = route
            if receiver in local_mounts:
                prefix, mount_mw, excluded = local_mounts[receiver]
                route_path = _join(prefix, route_path) if prefix else route_path
                if mount_mw and not _excluded_path(route_path, excluded):
                    mw, auth = [*mount_mw, *mw], True
            mounted_routes.append((http_method, route_path, line, mw, auth))
        parsed.routes = mounted_routes
    if framework == "fastify":  # apply plugin-scope prefixes and hooks (wherever declared)
        scoped = []
        for (http_method, route_path, line, mw, auth), pos in zip(
            parsed.routes, positions, strict=True
        ):
            chain = _chain(scopes, pos)
            prefix = _join_all(*(s.prefix for s in chain))
            hooks = [h for s in chain for h in s.hooks]
            full = _join(prefix, route_path) if prefix != "/" else route_path
            scoped.append((http_method, full, line, [*hooks, *mw], auth or bool(hooks)))
        parsed.routes = scoped
    return parsed


def express_routes(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    files = {p.resolve(): _parse_express(p) for p in source_files(root, exclude)}
    mounted: dict[Path, list[_Mount]] = {}
    for parsed in files.values():
        for prefix, router, mw in parsed.mounts:
            mounted.setdefault(parsed.imports[router].resolve(), []).append(_Mount(prefix, mw))

    def prefixes(path: Path, seen: frozenset[Path] = frozenset()) -> list[_Mount]:
        own = mounted.get(path)
        if not own:
            return [_Mount("")]
        result: list[_Mount] = []
        for mount in own:
            parents = [
                f
                for f, pf in files.items()
                if any(pf.imports.get(r) == path for _, r, _ in pf.mounts)
            ]
            outer = [
                m
                for parent in parents
                if parent not in seen
                for m in prefixes(parent, seen | {path})
            ] or [_Mount("")]
            for o in outer:
                result.append(
                    _Mount(_join(o.prefix, mount.prefix), o.middleware + mount.middleware)
                )
        return result

    routes: list[Route] = []
    for path, parsed in files.items():
        if not parsed.routes:
            continue
        for mount in prefixes(path):
            for method, route_path, line, mw, file_auth in parsed.routes:
                all_mw = tuple(m for m in (*mount.middleware, *mw) if m)
                routes.append(
                    Route(
                        method="ANY" if method == "ALL" else method,
                        path=_join(mount.prefix, route_path),
                        file=_rel(root, path),
                        line=line,
                        framework=parsed.framework,
                        auth=file_auth or _is_auth(all_mw),
                        middleware=all_mw,
                    )
                )
    return routes


def _next_path(parts: Sequence[str]) -> str:
    segments: list[str] = []
    for part in parts:
        if (part.startswith("(") and part.endswith(")")) or part.startswith("@"):
            continue
        if part.startswith("[[...") and part.endswith("]]"):
            segments.append(f":{part[5:-2]}*")
        elif part.startswith("[...") and part.endswith("]"):
            segments.append(f":{part[4:-1]}*")
        elif part.startswith("[") and part.endswith("]"):
            segments.append(f":{part[1:-1]}")
        else:
            segments.append(part)
    return "/" + "/".join(segments)


def next_routes(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    routes: list[Route] = []
    for path in source_files(root, exclude):
        rel = PurePosixPath(_rel(root, path))
        parts = list(rel.parts)
        text = None
        if path.stem == "route" and "app" in parts[:-1]:
            app_dir = len(parts) - 1 - parts[::-1].index("app")
            base = parts[app_dir + 1 : -1]
            text = _read(path)
            methods = sorted(set(_NEXT_EXPORT.findall(text)), key=NEXT_METHODS.index)
            framework, url = "next-app", _next_path(base)
            lines = {
                m.group(1): text.count("\n", 0, m.start()) + 1 for m in _NEXT_EXPORT.finditer(text)
            }
        elif "pages" in parts[:-1] and "api" in parts:
            pages = len(parts) - 1 - parts[::-1].index("pages")
            sub = parts[pages + 1 :]
            if not sub or sub[0] != "api":
                continue
            text = _read(path)
            stem = PurePosixPath(sub[-1]).stem
            segs = [*sub[:-1], *([] if stem == "index" else [stem])]
            methods, framework, url, lines = ["ANY"], "next-pages", _next_path(segs), {}
        else:
            continue
        auth = bool(_NEXT_AUTH_CALL.search(text))
        for method in methods:
            routes.append(Route(method, url, rel.as_posix(), lines.get(method, 1), framework, auth))
    return routes


def python_routes(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    """Flask, FastAPI, Django, aiohttp and Tornado routes (`routes_python.py`)."""
    from flawx.checks.code.routes_python import python_routes as find

    return [
        Route(r.method, r.path, _rel(root, r.file), r.line, r.framework, r.auth, r.middleware)
        for r in find(root, exclude)
    ]


def nest_routes(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    """NestJS controller routes (FX-108, `routes_nest.py`)."""
    from flawx.checks.code.routes_nest import nest_routes as find

    return find(root, exclude)


def route_map(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    """Every route found under `root`, sorted by path then method."""
    routes = {
        *express_routes(root, exclude),
        *nest_routes(root, exclude),
        *next_routes(root, exclude),
        *python_routes(root, exclude),
    }
    return sorted(routes, key=lambda r: (r.path, r.method, r.file, r.line))


call_args = _call_args  # public alias, used by the safe-fix patches (FX-071)
