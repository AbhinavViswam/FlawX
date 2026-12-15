"""Flask / FastAPI / Django route map + auth inventory. Task: FX-100.

The Python half of the route map (`routes.py` holds Express/Next.js). Files are read with the
standard `ast` module, never imported or executed. Like the JS map it is a heuristic inventory
(ADR-017): `auth` is True (an auth check was found), False (none found) or None (couldn't tell).

Flask:
- `@app.route("/p", methods=[...])` (default GET), `@app.get/post/...("/p")`, and
  `app.add_url_rule("/p", view_func=fn, methods=[...])`.
- Blueprints: `bp = Blueprint(..., url_prefix="/p")` and `app.register_blueprint(bp,
  url_prefix="/q")` (the register prefix wins, as in Flask). Nested blueprints are followed.
- `<int:id>` becomes `:id`, `<path:p>` becomes `:p*`.
- Auth: an auth-like decorator (`@login_required`, `@jwt_required()`, `@auth.login_required`,
  `@roles_required(...)`...), a `@x.before_request` hook on the app or blueprint that checks auth,
  or an auth check in the handler body (`current_user.is_authenticated`, `verify_jwt_in_request`,
  `abort(401)`, `"user_id" not in session`...).

FastAPI:
- `@app.get/post/...("/p")`, `@app.api_route("/p", methods=[...])` on `FastAPI()` or `APIRouter()`.
- Prefixes: `APIRouter(prefix="/p")` plus `app.include_router(r, prefix="/q")` (both apply).
- `{id}` becomes `:id`, `{p:path}` becomes `:p*`.
- Auth: `Depends(...)`/`Security(...)` of an auth-like dependency (`get_current_user`,
  `oauth2_scheme`, `verify_token`...) in a handler parameter, in the decorator's `dependencies=`,
  or in the router's / `include_router`'s / app's `dependencies=`. `Security(...)` always counts.

Django:
- `urlpatterns` lists with `path()`, `re_path()` and the old `url()`; `include("app.urls")`,
  `include(module)` and Django REST framework routers (`router.register("users", ViewSet)` with
  `include(router.urls)` or `urlpatterns += router.urls`, giving `/users/` and `/users/:pk/`).
- Method is `ANY` (Django dispatches every method to the view).
- Auth: the view (resolved through imports) has an auth decorator (`@login_required`,
  `@permission_required`, `@user_passes_test`, `@method_decorator(login_required, ...)`,
  DRF `@permission_classes([IsAuthenticated])`), an auth mixin base (`LoginRequiredMixin`...),
  a `permission_classes` other than `AllowAny`, a `request.user.is_authenticated` check, or the
  wrapper `login_required(views.x)` in urls.py. Project-wide defaults are honoured:
  `LoginRequiredMiddleware` (Django 5.1+) and REST framework `DEFAULT_PERMISSION_CLASSES` with
  `IsAuthenticated` (DRF views only). A view that can't be resolved gives `auth=None`.

Known gaps: Flask `MethodView` classes, Starlette `Route(...)` lists, Django class views'
per-method permissions, and routes built in loops or from config.
"""

from __future__ import annotations

import ast
import fnmatch
import logging
import os
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 1_000_000
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
SKIP_DIRS = frozenset(
    {
        "node_modules",
        "__pycache__",
        "site-packages",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".flawx",
    }
)
_HINT = re.compile(r"flask|fastapi|django|Blueprint|APIRouter|urlpatterns|rest_framework")

# Names (decorators, dependencies, mixins, wrappers) that look like an auth check.
# Not `require_GET`/`require_http_methods` (Django method filters) or `csrf_*`.
AUTH_NAME = re.compile(
    r"(?i)(login_required|auth|jwt|token|permission|roles?_(required|accepted)|admin_required"
    r"|staff_member|superuser|user_passes_test|is_authenticated|isauthenticated|isadminuser"
    r"|current_(active_)?user|verify|protect|guard|requires?_(auth|login|user|admin|role|scope)"
    r"|oauth2|bearer|api_?key|security)"
)
# Explicitly public: overrides any default auth.
PUBLIC_NAME = re.compile(r"(?i)(allowany|login_not_required|auth_exempt|public_route)")
# An auth check written inside a handler body.
BODY_AUTH = re.compile(
    r"(?m)current_user\.is_authenticated|request\.user\.is_authenticated|verify_jwt_in_request"
    r"|get_jwt_identity|jwt\.decode|\bcurrent_user\(|get_current_user\(|compare_digest\("
    r"|abort\(\s*40[13]\b|status_code\s*=\s*40[13]\b|HTTP_40[13]_|,\s*40[13]\s*$"
    r"|raise\s+PermissionDenied|\.has_perm\(|not\s+in\s+session\b"
    r"|self\.current_user\b|HTTPError\(\s*40[13]\b|HTTPUnauthorized|HTTPForbidden"
    r"|check_authorized\(|check_permission\("
)
_DJANGO_MIXIN = re.compile(r"(LoginRequired|PermissionRequired|UserPassesTest|AccessMixin)")
_DRF_VIEW = re.compile(
    r"(APIView|ViewSet|GenericAPIView|ListAPIView|RetrieveAPIView|CreateAPIView)"
)
_FLASK_PARAM = re.compile(r"<(?:(\w+):)?(\w+)>")
_FASTAPI_PARAM = re.compile(r"\{(\w+)(?::(\w+))?\}")
_REGEX_GROUP = re.compile(r"\(\?P<(\w+)>[^)]*\)")

_OBJECT_KINDS = {
    "Flask": ("flask", "app"),
    "Blueprint": ("flask", "blueprint"),
    "FastAPI": ("fastapi", "app"),
    "APIRouter": ("fastapi", "router"),
}

Key = tuple[Path, str]  # (file, variable name)


@dataclass(frozen=True)
class PyRoute:
    """A route before the shared `Route` type is built (keeps this module import-cycle free)."""

    method: str
    path: str
    file: Path
    line: int
    framework: str
    auth: bool | None
    middleware: tuple[str, ...] = ()


@dataclass
class _Obj:
    framework: str
    kind: str
    prefix: str = ""
    auth: list[str] = field(default_factory=list)


@dataclass
class _Mount:
    parent: Key
    child: Key
    prefix: str | None
    auth: list[str]


@dataclass
class _RawRoute:
    owner: Key
    methods: list[str]
    path: str
    file: Path
    line: int
    framework: str | None
    auth: list[str]
    body_auth: bool
    public: bool


# --- files and modules -------------------------------------------------------------------------


def _excluded(name: str, exclude: Sequence[str]) -> bool:
    return name in SKIP_DIRS or any(fnmatch.fnmatch(name, p.strip("/\\")) for p in exclude)


def python_files(root: Path, exclude: Sequence[str] = ()) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if not _excluded(d, exclude) and not (here / d / "pyvenv.cfg").is_file()
        )
        for name in sorted(filenames):
            if name.endswith(".py") and not _excluded(name, exclude):
                path = here / name
                try:
                    if path.stat().st_size <= MAX_FILE_BYTES:
                        yield path
                except OSError:
                    continue


def _dotted(root: Path, path: Path) -> str:
    """`pkg/mod.py` → `pkg.mod`; `pkg/__init__.py` → `pkg`."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


class _Project:
    def __init__(self, root: Path, files: list[Path]) -> None:
        self.root = root
        self.files = files
        self.modules: dict[str, list[Path]] = {}
        for path in files:
            self.modules.setdefault(_dotted(root, path), []).append(path)
        self._trees: dict[Path, ast.Module | None] = {}
        self._texts: dict[Path, str] = {}

    def text(self, path: Path) -> str:
        if path not in self._texts:
            try:
                self._texts[path] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._texts[path] = ""
        return self._texts[path]

    def tree(self, path: Path) -> ast.Module | None:
        if path not in self._trees:
            try:
                self._trees[path] = ast.parse(self.text(path), filename=str(path))
            except (SyntaxError, ValueError) as exc:  # never crash on odd code
                logger.debug("route map: cannot parse %s: %s", path, exc)
                self._trees[path] = None
        return self._trees[path]

    def module_file(self, module: str) -> Path | None:
        """`pkg.mod` → its file; also matches a suffix (src/ layouts, run-from-subfolder)."""
        if not module:
            return None
        exact = self.modules.get(module)
        if exact:
            return exact[0]
        hits = [p for name, ps in self.modules.items() if name.endswith("." + module) for p in ps]
        return min(hits, key=lambda p: len(p.parts)) if hits else None

    def relative_module(self, origin: Path, module: str | None, level: int) -> Path | None:
        if level == 0:
            return self.module_file(module or "")
        base = origin.parent
        for _ in range(level - 1):
            base = base.parent
        target = base.joinpath(*(module or "").split(".")) if module else base
        for candidate in (target.with_suffix(".py"), target / "__init__.py"):
            if candidate in self._trees or candidate.is_file():
                return candidate
        return None


@dataclass
class _Imports:
    modules: dict[str, Path] = field(default_factory=dict)  # alias → module file
    names: dict[str, Key] = field(default_factory=dict)  # alias → (module file, name)


def _imports(project: _Project, path: Path, tree: ast.Module) -> _Imports:
    found = _Imports()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                target = project.module_file(alias.name)
                if target is not None:
                    found.modules[alias.asname or alias.name.split(".")[0]] = target
        elif isinstance(node, ast.ImportFrom):
            source = project.relative_module(path, node.module, node.level)
            for alias in node.names:
                local = alias.asname or alias.name
                sub = (
                    project.relative_module(
                        path,
                        f"{node.module}.{alias.name}" if node.module else alias.name,
                        node.level,
                    )
                    if node.level
                    else project.module_file(
                        f"{node.module}.{alias.name}" if node.module else alias.name
                    )
                )
                if sub is not None:  # `from pkg import module`
                    found.modules[local] = sub
                elif source is not None:
                    found.names[local] = (source, alias.name)
    return found


def _resolve(path: Path, imports: _Imports, expr: ast.expr) -> Key | None:
    """The (file, name) an expression like `bp`, `users.router` or `views.home` refers to."""
    if isinstance(expr, ast.Name):
        return imports.names.get(expr.id, (path, expr.id))
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        module = imports.modules.get(expr.value.id)
        if module is not None:
            return (module, expr.attr)
        return (path, expr.attr)
    return None


# --- small AST helpers -------------------------------------------------------------------------


def _name(node: ast.AST) -> str:
    """`a.b.c` for a Name/Attribute chain, the callee's name for a Call, else ''."""
    if isinstance(node, ast.Call):
        return _name(node.func)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _last(node: ast.AST) -> str:
    return _name(node).rsplit(".", 1)[-1]


def _kwarg(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _str(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _str_list(node: ast.expr | None) -> list[str]:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [s.upper() for s in (_str(e) for e in node.elts) if s]
    return []


def _dependencies(node: ast.AST | None) -> list[str]:
    """Auth-like `Depends(x)` / every `Security(x)` inside `node`."""
    if node is None:
        return []
    names: list[str] = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Call) or _last(sub.func) not in ("Depends", "Security"):
            continue
        target = _name(sub.args[0]) if sub.args else ""
        if _last(sub.func) == "Security" or AUTH_NAME.search(target):
            names.append(target or _last(sub.func))
    return names


def _join(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p.strip("/"))


def flask_path(path: str) -> str:
    return _FLASK_PARAM.sub(
        lambda m: f":{m.group(2)}" + ("*" if m.group(1) == "path" else ""), path
    )


def fastapi_path(path: str) -> str:
    return _FASTAPI_PARAM.sub(
        lambda m: f":{m.group(1)}" + ("*" if m.group(2) == "path" else ""), path
    )


def django_path(route: str, *, regex: bool) -> str:
    if regex:
        route = _REGEX_GROUP.sub(lambda m: f":{m.group(1)}", route.lstrip("^").rstrip("$"))
        return route.replace("\\.", ".").replace("\\/", "/")
    return flask_path(route)


def _decorator_auth(decorators: Sequence[ast.expr]) -> tuple[list[str], bool]:
    """(auth-like decorator texts, explicitly public?)"""
    names: list[str] = []
    public = False
    for dec in decorators:
        text = ast.unparse(dec)
        if PUBLIC_NAME.search(text):
            public = True
        elif AUTH_NAME.search(text) and not _is_route_decorator(dec):
            names.append(_name(dec) or text)
    return names, public


def _is_route_decorator(dec: ast.expr) -> bool:
    return isinstance(dec, ast.Call) and _last(dec.func) in (*HTTP_METHODS, "route", "api_route")


def _segment(project: _Project, path: Path, node: ast.AST) -> str:
    return ast.get_source_segment(project.text(path), node) or ""


# --- Flask + FastAPI ---------------------------------------------------------------------------


@dataclass
class _AppScan:
    objects: dict[Key, _Obj] = field(default_factory=dict)
    mounts: list[_Mount] = field(default_factory=list)
    routes: list[_RawRoute] = field(default_factory=list)
    hooks: dict[Key, list[str]] = field(default_factory=dict)  # before_request auth


def _file_framework(tree: ast.Module) -> str | None:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module]
            for mod in mods:
                root = (mod or "").split(".")[0]
                if root in ("fastapi", "flask"):
                    return root
    return None


def _scan_app_file(project: _Project, path: Path, tree: ast.Module, scan: _AppScan) -> None:
    imports = _imports(project, path, tree)
    file_fw = _file_framework(tree)
    functions = {
        n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            kind = _OBJECT_KINDS.get(_last(node.value.func))
            if kind:
                call = node.value
                prefix = _str(_kwarg(call, "url_prefix" if kind[0] == "flask" else "prefix"))
                deps = _dependencies(_kwarg(call, "dependencies"))
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        scan.objects[(path, target.id)] = _Obj(kind[0], kind[1], prefix or "", deps)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            verb = node.func.attr
            parent = _resolve(path, imports, node.func.value)
            if verb in ("register_blueprint", "include_router") and node.args and parent:
                child = _resolve(path, imports, node.args[0])
                if child is not None:
                    key = "url_prefix" if verb == "register_blueprint" else "prefix"
                    scan.mounts.append(
                        _Mount(
                            parent,
                            child,
                            _str(_kwarg(node, key)),
                            _dependencies(_kwarg(node, "dependencies")),
                        )
                    )
            elif verb == "add_url_rule" and node.args and parent:
                rule = _str(node.args[0])
                view = _kwarg(node, "view_func") or (node.args[2] if len(node.args) > 2 else None)
                fn = functions.get(_last(view)) if view is not None else None
                auth, public = _decorator_auth(fn.decorator_list) if fn else ([], False)
                body = bool(fn and BODY_AUTH.search(_segment(project, path, fn)))
                if rule is not None:
                    scan.routes.append(
                        _RawRoute(
                            parent,
                            _str_list(_kwarg(node, "methods")) or ["GET"],
                            flask_path(rule),
                            path,
                            node.lineno,
                            "flask",
                            auth,
                            body,
                            public,
                        )
                    )
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _scan_handler(project, path, imports, file_fw, node, scan)


def _scan_handler(
    project: _Project,
    path: Path,
    imports: _Imports,
    file_fw: str | None,
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    scan: _AppScan,
) -> None:
    body = _segment(project, path, fn)
    for dec in fn.decorator_list:
        if (
            isinstance(dec, ast.Attribute)
            and dec.attr == "before_request"
            and (AUTH_NAME.search(fn.name) or BODY_AUTH.search(body))
        ):
            owner = _resolve(path, imports, dec.value)
            if owner is not None:
                scan.hooks.setdefault(owner, []).append(fn.name)
    route_decs = [d for d in fn.decorator_list if _is_route_decorator(d)]
    if not route_decs:
        return
    auth, public = _decorator_auth(fn.decorator_list)
    params = fn.args
    defaults: list[ast.AST] = [*params.defaults, *(d for d in params.kw_defaults if d is not None)]
    annotations = [a.annotation for a in (*params.args, *params.kwonlyargs) if a.annotation]
    deps = [d for node in (*defaults, *annotations) for d in _dependencies(node)]
    body_auth = bool(BODY_AUTH.search(body))
    for dec in route_decs:
        if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
            continue
        owner = _resolve(path, imports, dec.func.value)
        raw = _str(dec.args[0]) if dec.args else _str(_kwarg(dec, "path") or _kwarg(dec, "rule"))
        if owner is None or raw is None:
            continue
        verb = _last(dec.func)
        if verb in ("route", "api_route"):
            methods = _str_list(_kwarg(dec, "methods")) or ["GET"]
        else:
            methods = [verb.upper()]
        framework = "flask" if verb == "route" else ("fastapi" if verb == "api_route" else None)
        scan.routes.append(
            _RawRoute(
                owner,
                methods,
                raw,
                path,
                dec.lineno,
                framework or file_fw,
                [*auth, *deps, *_dependencies(_kwarg(dec, "dependencies"))],
                body_auth,
                public,
            )
        )


def _app_routes(project: _Project, scan: _AppScan) -> list[PyRoute]:
    def chains(key: Key, seen: frozenset[Key]) -> list[tuple[str, list[str]]]:
        obj = scan.objects.get(key)
        own_prefix = obj.prefix if obj else ""
        own_auth = [*(obj.auth if obj else []), *scan.hooks.get(key, [])]
        mounts = [m for m in scan.mounts if m.child == key and m.parent not in seen]
        if not mounts:
            return [(_join(own_prefix), own_auth)]
        result: list[tuple[str, list[str]]] = []
        for mount in mounts:
            fastapi = obj is not None and obj.framework == "fastapi"
            if fastapi:
                here = _join(mount.prefix or "", own_prefix)
            else:
                here = mount.prefix if mount.prefix is not None else own_prefix
            for outer, outer_auth in chains(mount.parent, seen | {key}):
                result.append((_join(outer, here), [*outer_auth, *mount.auth, *own_auth]))
        return result

    routes: list[PyRoute] = []
    for raw in scan.routes:
        obj = scan.objects.get(raw.owner)
        framework = (obj.framework if obj else None) or raw.framework or "flask"
        convert = fastapi_path if framework == "fastapi" else flask_path
        for prefix, chain_auth in chains(raw.owner, frozenset()):
            names = tuple(dict.fromkeys([*chain_auth, *raw.auth]))
            auth = False if raw.public else bool(names) or raw.body_auth
            for method in raw.methods:
                routes.append(
                    PyRoute(
                        method=method,
                        path=_join(prefix, convert(raw.path)),
                        file=raw.file,
                        line=raw.line,
                        framework=framework,
                        auth=auth,
                        middleware=names,
                    )
                )
    return routes


# --- Django ------------------------------------------------------------------------------------


@dataclass
class _UrlEntry:
    route: str
    line: int
    view: ast.expr | None = None  # a view
    include: Path | None = None  # include("app.urls") / include(module)
    router: Key | None = None  # include(router.urls)
    wrapper_auth: list[str] = field(default_factory=list)


@dataclass
class _UrlsFile:
    path: Path
    imports: _Imports
    entries: list[_UrlEntry] = field(default_factory=list)


@dataclass
class _Register:
    prefix: str
    viewset: ast.expr
    line: int
    file: Path
    imports: _Imports


def _registers(project: _Project, path: Path, tree: ast.Module) -> dict[Key, list[_Register]]:
    """DRF `router.register("users", UserViewSet)` calls, keyed by (file, router variable)."""
    found: dict[Key, list[_Register]] = {}
    imports: _Imports | None = None
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "register"
            and isinstance(node.func.value, ast.Name)
            and len(node.args) >= 2
        ):
            prefix = _str(node.args[0])
            if prefix is None:
                continue
            imports = imports or _imports(project, path, tree)
            found.setdefault((path, node.func.value.id), []).append(
                _Register(prefix, node.args[1], node.lineno, path, imports)
            )
    return found


def _pattern_items(value: ast.expr) -> Iterator[ast.expr]:
    """The entries of a `urlpatterns` value: lists, tuples and `a + b` concatenations."""
    if isinstance(value, (ast.List, ast.Tuple)):
        yield from value.elts
    elif isinstance(value, ast.BinOp):
        yield from _pattern_items(value.left)
        yield from _pattern_items(value.right)
    else:
        yield value


def _url_entry(project: _Project, urls: _UrlsFile, call: ast.Call) -> _UrlEntry | None:
    kind = _last(call.func)
    if kind not in ("path", "re_path", "url") or not call.args:
        return None
    route = _str(call.args[0])
    if route is None:
        return None
    entry = _UrlEntry(django_path(route, regex=kind != "path"), call.lineno)
    view = call.args[1] if len(call.args) > 1 else _kwarg(call, "view")
    while (
        isinstance(view, ast.Call) and _last(view.func) not in ("include", "as_view") and view.args
    ):
        if AUTH_NAME.search(_name(view.func)):  # login_required(views.x)
            entry.wrapper_auth.append(_name(view.func))
        view = view.args[0]
    if isinstance(view, ast.Call) and _last(view.func) == "include" and view.args:
        target = view.args[0]
        if isinstance(target, ast.Tuple) and target.elts:
            target = target.elts[0]
        module = _str(target)
        if module is not None:
            entry.include = project.module_file(module)
        elif isinstance(target, ast.Attribute) and target.attr == "urls":
            entry.router = _resolve(urls.path, urls.imports, target.value)
        elif isinstance(target, ast.Name) and target.id in urls.imports.modules:
            entry.include = urls.imports.modules[target.id]
        if entry.include is None and entry.router is None:
            return None
        return entry
    entry.view = view
    return entry


def _scan_urls_file(project: _Project, path: Path, tree: ast.Module) -> _UrlsFile | None:
    urls = _UrlsFile(path, _imports(project, path, tree))
    has_patterns = False
    for node in ast.walk(tree):
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target, value = node.targets[0], node.value
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
            target, value = node.target, node.value
        if not (isinstance(target, ast.Name) and target.id == "urlpatterns" and value is not None):
            continue
        has_patterns = True
        for part in _pattern_items(value):
            if isinstance(part, ast.Call):
                entry = _url_entry(project, urls, part)
                if entry is not None:
                    urls.entries.append(entry)
            elif isinstance(part, ast.Attribute) and part.attr == "urls":
                router = _resolve(path, urls.imports, part.value)
                if router is not None:
                    urls.entries.append(_UrlEntry("", part.lineno, router=router))
    return urls if has_patterns else None


@dataclass
class _DjangoDefaults:
    login_required: bool = False  # LoginRequiredMiddleware
    drf_authenticated: bool = False  # DEFAULT_PERMISSION_CLASSES has IsAuthenticated


def _django_defaults(project: _Project) -> _DjangoDefaults:
    defaults = _DjangoDefaults()
    for path in project.files:
        text = project.text(path)
        if "MIDDLEWARE" in text and "LoginRequiredMiddleware" in text:
            defaults.login_required = True
        match = re.search(r"DEFAULT_PERMISSION_CLASSES[^\]\)]*", text)
        if match and "IsAuthenticated" in match.group(0) and "AllowAny" not in match.group(0):
            defaults.drf_authenticated = True
    return defaults


def _find_def(project: _Project, key: Key) -> tuple[ast.AST, Path] | None:
    tree = project.tree(key[0])
    if tree is None:
        return None
    for node in tree.body:
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == key[1]
        ):
            return node, key[0]
    return None


def _view_auth(
    project: _Project, node: ast.AST, path: Path, defaults: _DjangoDefaults
) -> tuple[bool, list[str], int]:
    """(auth, names, line) for a resolved Django/DRF view function or class."""
    line = getattr(node, "lineno", 1)
    if isinstance(node, ast.ClassDef):
        names, public = _decorator_auth(node.decorator_list)
        bases = [_name(b) for b in node.bases]
        names += [b for b in bases if _DJANGO_MIXIN.search(b)]
        drf = any(_DRF_VIEW.search(b) for b in bases)
        for stmt in node.body:
            if isinstance(stmt, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "permission_classes" for t in stmt.targets
            ):
                text = ast.unparse(stmt.value)
                if PUBLIC_NAME.search(text) or text in ("[]", "()"):
                    public = True
                else:
                    names.append(f"permission_classes={text}")
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                more, more_public = _decorator_auth(stmt.decorator_list)
                names += more
                public = public or more_public
                if BODY_AUTH.search(_segment(project, path, stmt)):
                    names.append(f"{stmt.name}()")
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        names, public = _decorator_auth(node.decorator_list)
        drf = any(_last(d) == "api_view" for d in node.decorator_list)
        if BODY_AUTH.search(_segment(project, path, node)):
            names.append("in-handler check")
    else:
        return False, [], line
    if public:
        return False, names, line
    if names:
        return True, names, line
    if defaults.login_required:
        return True, ["LoginRequiredMiddleware"], line
    if drf and defaults.drf_authenticated:
        return True, ["DEFAULT_PERMISSION_CLASSES"], line
    return False, [], line


def _django_routes(
    project: _Project,
    urls_files: dict[Path, _UrlsFile],
    registers: dict[Key, list[_Register]],
) -> list[PyRoute]:
    defaults = _django_defaults(project)
    included: dict[Path, list[tuple[Path, str]]] = {}
    for urls in urls_files.values():
        for entry in urls.entries:
            if entry.include is not None and entry.include in urls_files:
                included.setdefault(entry.include, []).append((urls.path, entry.route))

    def prefixes(path: Path, seen: frozenset[Path]) -> list[str]:
        parents = [(p, r) for p, r in included.get(path, []) if p not in seen]
        if not parents:
            return [""]
        return [_join(outer, route) for p, route in parents for outer in prefixes(p, seen | {path})]

    routes: list[PyRoute] = []

    def add(
        url: str, view: ast.expr, origin: Path, imports: _Imports, line: int, wrapper: list[str]
    ) -> None:
        base = view
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute):
            base = view.func.value  # `HomeView.as_view()`
        key = _resolve(origin, imports, base)
        found = _find_def(project, key) if key is not None else None
        if found is None:
            fallback = tuple(wrapper) or (
                ("LoginRequiredMiddleware",) if defaults.login_required else ()
            )
            auth = True if fallback else None
            routes.append(PyRoute("ANY", url, origin, line, "django", auth, fallback))
            return
        node, view_file = found
        view_auth, view_names, view_line = _view_auth(project, node, view_file, defaults)
        names = tuple(dict.fromkeys([*wrapper, *view_names]))
        auth = view_auth or bool(wrapper)
        routes.append(PyRoute("ANY", url, view_file, view_line, "django", auth, names))

    def url_of(*parts: str) -> str:
        url = _join(*parts)
        return url + "/" if parts[-1].endswith("/") and url != "/" else url

    for urls in urls_files.values():
        for prefix in prefixes(urls.path, frozenset()):
            for entry in urls.entries:
                if entry.view is not None:
                    url = url_of(prefix, entry.route)
                    add(url, entry.view, urls.path, urls.imports, entry.line, entry.wrapper_auth)
                elif entry.router is not None:
                    for reg in registers.get(entry.router, []):
                        for suffix in ("/", "/:pk/"):
                            url = url_of(prefix, entry.route, reg.prefix + suffix)
                            add(url, reg.viewset, reg.file, reg.imports, reg.line, [])
    return routes


# --- entry point -------------------------------------------------------------------------------


# --- aiohttp + Tornado (FX-109) ----------------------------------------------------------------

_AIO_HINT = re.compile(r"\b(aiohttp|tornado)\b")
_AIO_ADD = {
    "add_get": "GET",
    "add_post": "POST",
    "add_put": "PUT",
    "add_patch": "PATCH",
    "add_delete": "DELETE",
    "add_head": "HEAD",
    "add_view": "ANY",
}
_AIO_DEF = {"get", "post", "put", "patch", "delete", "head", "view"}  # web.get(path, handler)
_TORNADO_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_AIO_PARAM = re.compile(r"\{(\w+)(?::[^}]*)?\}")
_TORNADO_NAMED = re.compile(r"\(\?P<(\w+)>[^)]*\)")
_TORNADO_GROUP = re.compile(r"\((?!\?)[^)]*\)")


def aiohttp_path(path: str) -> str:
    return _AIO_PARAM.sub(lambda m: f":{m.group(1)}", path)


def tornado_path(pattern: str) -> str:
    """`r"/user/(?P<id>\\d+)/?$"` → `/user/:id`; unnamed groups become `:arg1`, `:arg2`..."""
    text = pattern.lstrip("^").rstrip("$")
    text = _TORNADO_NAMED.sub(lambda m: f":{m.group(1)}", text)
    counter = iter(range(1, 100))
    text = _TORNADO_GROUP.sub(lambda m: f":arg{next(counter)}", text)
    text = re.sub(r"/\?$", "", text).replace("\\", "")
    return text or "/"


@dataclass
class _AioScan:
    # owner (app / RouteTableDef / handler list) → routes
    routes: list[tuple[Key, str, str, Path, int, str, bool | None, tuple[str, ...]]] = field(
        default_factory=list
    )
    mounts: list[tuple[Key, Key, str]] = field(default_factory=list)  # parent, child, prefix
    middleware: dict[Key, list[str]] = field(default_factory=dict)  # app → auth middleware


def _fn_auth(project: _Project, path: Path, node: ast.AST) -> tuple[bool, list[str], bool]:
    """(body auth?, auth decorator names, explicitly public?) for a function or method."""
    decorators = getattr(node, "decorator_list", [])
    names, public = _decorator_auth(decorators)
    return bool(BODY_AUTH.search(_segment(project, path, node))), names, public


def _class_prepare_auth(project: _Project, path: Path, cls: ast.ClassDef, depth: int = 0) -> bool:
    """A Tornado handler (or one of its project base classes) checks auth in `prepare()`."""
    for item in cls.body:
        if (
            isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and item.name == "prepare"
            and BODY_AUTH.search(_segment(project, path, item))
        ):
            return True
    if depth > 3:
        return False
    tree = project.tree(path)
    imports = _imports(project, path, tree) if tree is not None else _Imports()
    for base in cls.bases:
        key = _resolve(path, imports, base)
        found = _find_def(project, key) if key is not None else None
        if (
            found is not None
            and isinstance(found[0], ast.ClassDef)
            and found[0] is not cls
            and _class_prepare_auth(project, found[1], found[0], depth + 1)
        ):
            return True
    return False


def _app_ref(project: _Project, path: Path, imports: _Imports, expr: ast.expr) -> Key | None:
    """The app an expression refers to; follows `factory()` calls to the variable they return."""
    if not isinstance(expr, ast.Call):
        return _resolve(path, imports, expr)
    key = _resolve(path, imports, expr.func)
    found = _find_def(project, key) if key is not None else None
    if found is None or not isinstance(found[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    for node in ast.walk(found[0]):
        if isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
            return (found[1], node.value.id)
    return None


def _handler_routes(
    project: _Project, path: Path, imports: _Imports, expr: ast.expr, method: str, line: int
) -> list[tuple[str, Path, int, bool | None, tuple[str, ...], bool]]:
    """(method, file, line, auth, middleware, public) per HTTP method a handler serves."""
    if _last(expr) in ("StaticFileHandler", "RedirectHandler"):  # Tornado built-ins: public
        return [(method, path, line, False, (_last(expr),), False)]
    key = _resolve(path, imports, expr)
    found = _find_def(project, key) if key is not None else None
    if found is None:
        return [(method, path, line, None, (), False)]
    node, file = found
    if isinstance(node, ast.ClassDef):  # aiohttp web.View or Tornado RequestHandler
        class_names, class_public = _decorator_auth(node.decorator_list)
        prepare = _class_prepare_auth(project, file, node)
        result: list[tuple[str, Path, int, bool | None, tuple[str, ...], bool]] = []
        for item in node.body:
            if (
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                and item.name in _TORNADO_METHODS
                and method in ("ANY", item.name.upper())
            ):
                body, names, public = _fn_auth(project, file, item)
                all_names = [*class_names, *names, *(["prepare"] if prepare else [])]
                auth = bool(all_names) or body
                result.append(
                    (
                        item.name.upper(),
                        file,
                        item.lineno,
                        auth,
                        tuple(all_names),
                        public or class_public,
                    )
                )
        return result or [(method, file, node.lineno, prepare or None, (), class_public)]
    body, names, public = _fn_auth(project, file, node)
    return [
        (method, file, getattr(node, "lineno", line), bool(names) or body, tuple(names), public)
    ]


def _scan_aio_file(project: _Project, path: Path, tree: ast.Module, scan: _AioScan) -> None:
    imports = _imports(project, path, tree)
    lists: dict[str, ast.expr] = {}  # module-level `handlers = [...]`
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, (ast.List, ast.Tuple)):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    lists[target.id] = stmt.value

    def owner_of(expr: ast.expr) -> Key | None:
        if isinstance(expr, ast.Attribute) and expr.attr == "router":
            expr = expr.value  # app.router.add_get → app
        return _resolve(path, imports, expr)

    def add(owner: Key, method: str, raw: str, handler: ast.expr, line: int, fw: str) -> None:
        url = aiohttp_path(raw) if fw == "aiohttp" else tornado_path(raw)
        for m, file, ln, auth, names, public in _handler_routes(
            project, path, imports, handler, method, line
        ):
            scan.routes.append((owner, m, url, file, ln, fw, None if public else auth, names))
            if public:
                scan.routes[-1] = (owner, m, url, file, ln, fw, False, ("public",))

    def tornado_specs(owner: Key, value: ast.expr | None) -> None:
        if isinstance(value, ast.Name) and value.id in lists:
            value = lists[value.id]
        if not isinstance(value, (ast.List, ast.Tuple)):
            return
        for spec in value.elts:
            parts: list[ast.expr] = []
            if isinstance(spec, ast.Tuple):
                parts = list(spec.elts)
            elif isinstance(spec, ast.Call) and _last(spec.func) in ("url", "URLSpec"):
                parts = list(spec.args)
            raw = _str(parts[0]) if parts else None
            if raw is not None and len(parts) > 1:
                add(owner, "ANY", raw, parts[1], spec.lineno, "tornado")

    assigned: dict[int, str] = {}  # id(Application call) → variable it is assigned to
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if names:
                assigned[id(node.value)] = names[0]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _last(node.func) == "Application":
            app_key: Key = (path, assigned.get(id(node), f"<app:{node.lineno}>"))
            if "tornado" in _name(node.func) or "tornado" in project.text(path):
                first = node.args[0] if node.args else _kwarg(node, "handlers")
                tornado_specs(app_key, first)
            middlewares = _kwarg(node, "middlewares")
            names = [_name(e) for e in getattr(middlewares, "elts", [])]
            auth = [n for n in names if AUTH_NAME.search(n)]
            if auth:
                scan.middleware.setdefault(app_key, []).extend(auth)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            for dec in node.decorator_list:  # @routes.get("/path") (RouteTableDef)
                if (
                    isinstance(dec, ast.Call)
                    and isinstance(dec.func, ast.Attribute)
                    and dec.func.attr in _AIO_DEF
                    and dec.args
                    and _str(dec.args[0]) is not None
                ):
                    owner = _resolve(path, imports, dec.func.value)
                    method = "ANY" if dec.func.attr == "view" else dec.func.attr.upper()
                    if owner is not None:
                        add(
                            owner,
                            method,
                            _str(dec.args[0]) or "",
                            ast.Name(node.name),
                            dec.lineno,
                            "aiohttp",
                        )
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        attr = node.func.attr
        owner = owner_of(node.func.value)
        if owner is None:
            continue
        if attr in _AIO_ADD and len(node.args) >= 2 and _str(node.args[0]) is not None:
            add(
                owner,
                _AIO_ADD[attr],
                _str(node.args[0]) or "",
                node.args[1],
                node.lineno,
                "aiohttp",
            )
        elif attr == "add_route" and len(node.args) >= 3 and _str(node.args[1]) is not None:
            method = (_str(node.args[0]) or "ANY").upper()
            add(
                owner,
                "ANY" if method == "*" else method,
                _str(node.args[1]) or "",
                node.args[2],
                node.lineno,
                "aiohttp",
            )
        elif attr == "add_routes" and node.args:
            value = node.args[0]
            if isinstance(value, ast.Name) and value.id in lists:
                value = lists[value.id]
            if isinstance(value, (ast.List, ast.Tuple)):
                for item in value.elts:
                    if (
                        isinstance(item, ast.Call)
                        and _last(item.func) in (*_AIO_DEF, "route")
                        and item.args
                    ):
                        verb = _last(item.func)
                        args = item.args[1:] if verb == "route" else item.args
                        method = (
                            (_str(item.args[0]) or "ANY").upper()
                            if verb == "route"
                            else ("ANY" if verb == "view" else verb.upper())
                        )
                        if len(args) >= 2 and _str(args[0]) is not None:
                            add(owner, method, _str(args[0]) or "", args[1], item.lineno, "aiohttp")
            else:  # app.add_routes(routes) with a RouteTableDef
                child = _resolve(path, imports, value)
                if child is not None:
                    scan.mounts.append((owner, child, ""))
        elif attr == "add_subapp" and len(node.args) >= 2:
            child = _app_ref(project, path, imports, node.args[1])
            if child is not None:
                scan.mounts.append((owner, child, _str(node.args[0]) or ""))
        elif attr == "add_handlers" and len(node.args) >= 2:  # Tornado host-pattern handlers
            tornado_specs(owner, node.args[1])
        elif (
            attr == "append"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "middlewares"
            and node.args
            and AUTH_NAME.search(_name(node.args[0]))
        ):
            app = _resolve(path, imports, node.func.value.value)
            if app is not None:
                scan.middleware.setdefault(app, []).append(_name(node.args[0]))


def _aio_routes(project: _Project, scan: _AioScan) -> list[PyRoute]:
    parents: dict[Key, list[tuple[Key, str]]] = {}
    for parent, child, prefix in scan.mounts:
        parents.setdefault(child, []).append((parent, prefix))

    def chain(owner: Key, seen: frozenset[Key] = frozenset()) -> list[tuple[str, list[str]]]:
        own_mw = scan.middleware.get(owner, [])
        ups = [(p, pre) for p, pre in parents.get(owner, []) if p not in seen]
        if not ups:
            return [("", list(own_mw))]
        result = []
        for parent, prefix in ups:
            for outer, mw in chain(parent, seen | {owner}):
                result.append((_join(outer, prefix), [*mw, *own_mw]))
        return result

    routes: list[PyRoute] = []
    for owner, method, url, file, line, fw, auth, names in scan.routes:
        for prefix, mw in chain(owner):
            if names == ("public",):
                routes.append(PyRoute(method, _join(prefix, url), file, line, fw, False, names))
                continue
            middleware = (*mw, *names)
            final = True if mw else auth
            routes.append(PyRoute(method, _join(prefix, url), file, line, fw, final, middleware))
    return routes


def python_routes(root: Path, exclude: Sequence[str] = ()) -> list[PyRoute]:
    """Every Flask, FastAPI, Django, aiohttp and Tornado route found under `root`."""
    files = list(python_files(root, exclude))
    project = _Project(root, files)
    scan = _AppScan()
    urls_files: dict[Path, _UrlsFile] = {}
    registers: dict[Key, list[_Register]] = {}
    aio = _AioScan()
    for path in files:
        if _AIO_HINT.search(project.text(path)):
            aio_tree = project.tree(path)
            if aio_tree is not None:
                try:
                    _scan_aio_file(project, path, aio_tree, aio)
                except (RecursionError, ValueError) as exc:
                    logger.warning("route map: skipped %s: %s", path, exc)
        if not _HINT.search(project.text(path)):
            continue
        tree = project.tree(path)
        if tree is None:
            continue
        try:
            _scan_app_file(project, path, tree, scan)
            if ".register(" in project.text(path):
                registers.update(_registers(project, path, tree))
            if "urlpatterns" in project.text(path):
                urls = _scan_urls_file(project, path, tree)
                if urls is not None:
                    urls_files[path] = urls
        except (RecursionError, ValueError) as exc:  # never crash the route map
            logger.warning("route map: skipped %s: %s", path, exc)
    return [
        *_app_routes(project, scan),
        *_django_routes(project, urls_files, registers),
        *_aio_routes(project, aio),
    ]


# --- handler parameters (ZAP seeding, FX-106) --------------------------------------------------


@dataclass
class HandlerParams:
    """Parameter names a Python handler reads, for seeding ZAP with realistic requests."""

    query: list[str] = field(default_factory=list)
    json_body: list[str] = field(default_factory=list)
    form_body: list[str] = field(default_factory=list)


# `request.<attr>` → which bucket its keys belong to (Flask and Django).
_REQUEST_SOURCES = {
    "args": "query",
    "values": "query",
    "query": "query",  # aiohttp
    "GET": "query",
    "query_params": "query",
    "form": "form_body",
    "POST": "form_body",
    "files": "form_body",
    "FILES": "form_body",
    "json": "json_body",
    "data": "json_body",
}
_JSON_CALLS = {"get_json", "json"}  # request.get_json(), await request.json()
# Tornado `self.get_*argument(...)` → bucket (`get_argument` depends on the HTTP method).
_TORNADO_ARGS = {
    "get_query_argument": "query",
    "get_query_arguments": "query",
    "get_body_argument": "form_body",
    "get_body_arguments": "form_body",
    "get_argument": "",
    "get_arguments": "",
}
_SIMPLE_TYPES = frozenset({"int", "str", "float", "bool", "UUID", "date", "datetime", "Decimal"})
_INJECTED = frozenset({"request", "response", "background_tasks", "websocket", "self", "cls"})


def _handler_node(tree: ast.Module, line: int) -> ast.AST | None:
    """The function (or Django class view) whose decorator or definition starts on `line`."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            lines = {node.lineno, *(d.lineno for d in node.decorator_list)}
            if line in lines:
                return node
    return None


def _request_source(expr: ast.expr, json_vars: dict[str, str]) -> str | None:
    """Bucket for `request.args`, `request.get_json()`, `await request.json()`,
    `await request.post()` (aiohttp) or a variable holding one of them."""
    if isinstance(expr, ast.Await):
        expr = expr.value
    if isinstance(expr, ast.Name) and expr.id in json_vars:
        return json_vars[expr.id]
    if isinstance(expr, ast.Call):
        if _last(expr.func) in _JSON_CALLS and isinstance(expr.func, ast.Attribute):
            return "json_body"
        if (
            _last(expr.func) in ("loads", "json_decode")
            and expr.args
            and _name(expr.args[0]).endswith(".body")
        ):
            return "json_body"  # json.loads(request.body) (Django), json_decode (Tornado)
        if _name(expr.func) == "request.post":  # aiohttp: await request.post()
            return "form_body"
        return None
    if isinstance(expr, ast.Attribute) and _name(expr.value) in ("request", "self.request"):
        return _REQUEST_SOURCES.get(expr.attr)
    return None


def _fastapi_params(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, tree: ast.Module, path: str, found: HandlerParams
) -> None:
    models = {
        n.name: [
            s.target.id
            for s in n.body
            if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)
        ]
        for n in tree.body
        if isinstance(n, ast.ClassDef) and any(_last(b) == "BaseModel" for b in n.bases)
    }
    path_params = set(re.findall(r"[{:](\w+)", path))  # `{id}` or `:id`
    args = fn.args
    positional = [*args.posonlyargs, *args.args]
    defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults))
    defaults += list(args.defaults)
    pairs = [
        *zip(positional, defaults, strict=True),
        *zip(args.kwonlyargs, args.kw_defaults, strict=True),
    ]
    for arg, default in pairs:
        if arg.arg in path_params or arg.arg in _INJECTED:
            continue
        annotation = arg.annotation
        marker = _last(default) if isinstance(default, ast.Call) else ""
        if isinstance(annotation, ast.Subscript) and _last(annotation.value) == "Annotated":
            parts = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else []
            calls = [p for p in parts[1:] if isinstance(p, ast.Call)]
            marker = marker or (_last(calls[0]) if calls else "")
            annotation = parts[0] if parts else None
        if marker in ("Depends", "Security", "Header", "Cookie", "Path"):
            continue
        while isinstance(annotation, ast.BinOp):  # `str | None`
            right_none = isinstance(annotation.right, ast.Constant)
            annotation = annotation.left if right_none else annotation.right
        if isinstance(annotation, ast.Subscript) and not isinstance(annotation.slice, ast.Tuple):
            annotation = annotation.slice  # Optional[int], list[str]
        type_name = _last(annotation) if annotation is not None else ""
        if marker == "Form" or marker == "File":
            found.form_body.append(arg.arg)
        elif marker == "Body":
            found.json_body.append(arg.arg)
        elif type_name in models:
            found.json_body.extend(models[type_name])
        elif marker == "Query" or type_name in _SIMPLE_TYPES or annotation is None:
            found.query.append(arg.arg)


def handler_params(source: str, line: int, framework: str, path: str = "") -> HandlerParams:
    """Query/body parameter names read by the handler at `line` (empty if it can't be found).

    `path` is the route's original path (FastAPI path params are not query params).
    """
    found = HandlerParams()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return found
    node = _handler_node(tree, line)
    if node is None:
        return found
    if framework == "fastapi" and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        _fastapi_params(node, tree, path, found)
    json_vars: dict[str, str] = {}
    for sub in ast.walk(node):  # `data = request.get_json()` / `form = await request.post()`
        if isinstance(sub, ast.Assign):
            bucket = _request_source(sub.value, {})
            if bucket in ("json_body", "form_body"):
                json_vars.update((t.id, bucket) for t in sub.targets if isinstance(t, ast.Name))
    write_method = getattr(node, "name", "") in ("post", "put", "patch")
    for sub in ast.walk(node):
        key: str | None = None
        base: ast.expr | None = None
        if (
            isinstance(sub, ast.Call)
            and _name(sub.func).startswith("self.")
            and _last(sub.func) in _TORNADO_ARGS
            and sub.args
            and (key := _str(sub.args[0]))
        ):
            bucket = _TORNADO_ARGS[_last(sub.func)] or ("form_body" if write_method else "query")
            getattr(found, bucket).append(key)
            continue
        if isinstance(sub, ast.Subscript):
            base, key = sub.value, _str(sub.slice)
        elif (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr in ("get", "getlist")
            and sub.args
        ):
            base, key = sub.func.value, _str(sub.args[0])
        if base is None or not key:
            continue
        bucket = _request_source(base, json_vars)
        if bucket is not None:
            getattr(found, bucket).append(key)
    found.query = list(dict.fromkeys(found.query))
    found.json_body = list(dict.fromkeys(found.json_body))
    found.form_body = list(dict.fromkeys(found.form_body))
    return found
