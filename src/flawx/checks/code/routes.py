"""Express/Next.js route map + unauthenticated route inventory. Task: FX-064.

A static, regex-based map of the HTTP routes a JS/TS project defines, and whether each one looks
protected by an auth check. It is a heuristic inventory (PLAN.md differentiator 2), shown by
`flawx routes` (ADR-017). Runtime verification of the unauthenticated routes (FX-AC-006) and
seeding the URL scan with them are follow-up tasks.

Express:
- `app.<method>(path, ...mw, handler)` and `router.<method>(...)`, including `.route(path).get()`
  chains are not followed (rare in practice; listed as a known gap).
- Mounts: `app.use("/prefix", [mw...,] routerVar)` where `routerVar = require("./file")` (or an
  ES import). The router file's routes get the prefix and the mount's middleware.
- Auth: a middleware argument whose name looks like an auth check (`requireUser`, `isAuthenticated`,
  `passport.authenticate(...)`, `jwt(...)`...), on the route, on its mount, or a bare
  `app.use(authMw)` / `router.use(authMw)` earlier in the same file.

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
_CALL = re.compile(r"\b(\w+)\s*\.\s*(" + "|".join(HTTP_METHODS) + r"|use)\s*\(")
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
    framework: str  # express | next-app | next-pages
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


def _join(prefix: str, path: str) -> str:
    joined = "/" + "/".join(p for p in (prefix.strip("/"), path.strip("/")) if p)
    return joined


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


def _parse_express(path: Path) -> _ExpressFile:
    text = _read(path)
    imports: dict[str, Path] = {}
    for m in _IMPORT.finditer(text):
        name, spec = (m.group(1), m.group(3)) if m.group(1) else (m.group(4), m.group(6))
        resolved = _resolve_module(path, spec)
        if resolved is not None:
            imports[name] = resolved
    parsed = _ExpressFile(path, imports, [], [])
    file_auth = False
    for m in _CALL.finditer(text):
        receiver, verb = m.group(1), m.group(2)
        if receiver in ("res", "req", "console", "Object", "JSON", "Promise", "axios", "fetch"):
            continue
        args, _ = _call_args(text, m.end() - 1)
        if not args:
            continue
        first = _string(args[0])
        line = text.count("\n", 0, m.start()) + 1
        if verb == "use":
            if first is None:  # app.use(mw) — global middleware for the rest of the file
                if _is_auth([_ident(a) for a in args]):
                    file_auth = True
                continue
            names = [_ident(a) for a in args[1:]]
            routers = [n for n in names if n in imports]
            for router in routers:
                mw = [n for n in names if n and n != router]
                parsed.mounts.append((first, router, mw))
            continue
        if first is None or (not first.startswith("/") and first != "*"):
            continue  # not a route (e.g. map.get("key"))
        middleware = [_ident(a) for a in args[1:-1]]
        parsed.routes.append((verb.upper(), first, line, middleware, file_auth))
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
                        framework="express",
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


def route_map(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    """Every route found under `root`, sorted by path then method."""
    routes = {*express_routes(root, exclude), *next_routes(root, exclude)}
    return sorted(routes, key=lambda r: (r.path, r.method, r.file, r.line))


call_args = _call_args  # public alias, used by the safe-fix patches (FX-071)
