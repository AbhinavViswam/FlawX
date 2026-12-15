"""NestJS controller routes for the route map. Tasks: FX-108, FX-112.

A static, regex-based reading of NestJS controllers (the code is never run):
- `@Controller("users")` / `@Controller({ path: "users", version: "2" })` classes, with
  `@Get(":id")`, `@Post()`, `@Put`, `@Patch`, `@Delete`, `@All`, `@Head`, `@Options` methods.
  Decorators may span several lines.
- `app.setGlobalPrefix("api")` prefixes every route; `app.enableVersioning({ type:
  VersioningType.URI, defaultVersion })` adds `/v<version>` (controller `version`, method
  `@Version()`, or the default); `RouterModule.register([{ path, module, children }])` prefixes
  the controllers listed in each module's `@Module({ controllers: [...] })`.
- Auth: `@UseGuards(...)` with an auth-like guard on the method or the controller, a custom
  decorator built with `applyDecorators(UseGuards(...))`, or a global guard (`{ provide:
  APP_GUARD, useClass: JwtAuthGuard }` / `app.useGlobalGuards(...)`). `@Public()`-style
  decorators (`Public`, `AllowAnonymous`, `SkipAuth`, `IsPublic`, `NoAuth`, or any custom
  `SetMetadata(<...PUBLIC...>, true)` decorator) mark a route or controller as deliberately public
  (auth False). Rate-limit guards (`ThrottlerGuard`) don't count as auth.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from flawx.checks.code.routes import (
    AUTH_NAME,
    Route,
    _call_args,
    _join,
    _read,
    _rel,
    _string,
    source_files,
)

_CONTROLLER = re.compile(r"@Controller\s*\(")
_VERB = re.compile(r"@(Get|Post|Put|Patch|Delete|All|Head|Options|Search)\s*\(")
_PUBLIC_NAMES = frozenset({"Public", "AllowAnonymous", "SkipAuth", "IsPublic", "NoAuth"})
_DECORATOR = re.compile(r"@([A-Za-z_$][\w$]*)")
_DECORATOR_TAIL = re.compile(r"@[A-Za-z_$][\w$]*$")
_GLOBAL_PREFIX = re.compile(r"""\.setGlobalPrefix\(\s*(['"`])([^'"`]*)\1""")
_APP_GUARD = re.compile(
    r"provide\s*:\s*APP_GUARD\s*,\s*use(?:Class|Existing|Factory|Value)\s*:\s*(?:new\s+)?([\w.]+)"
)
_GLOBAL_GUARDS = re.compile(r"\.useGlobalGuards\s*\(")
_GUARD_NAME = re.compile(r"[A-Za-z_$][\w$]*")
_NOT_AUTH = re.compile(r"(?i)throttl|rate|cache|logging|timeout")
_OBJ_PATH = re.compile(r"""\bpath\s*:\s*(['"`])([^'"`]*)\1""")
_OBJ_VERSION = re.compile(r"""\bversion\s*:\s*\[?\s*(['"`])([^'"`]*)\1""")
_CLASS = re.compile(r"(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")
_VERSIONING = re.compile(r"\.enableVersioning\s*\(")
_APPLY = re.compile(r"applyDecorators\s*\(")
_USE_GUARDS = re.compile(r"\bUseGuards\s*\(")
_OWNER = re.compile(r"(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=)")
_PUBLIC_META = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\([^)]*\)\s*=>\s*SetMetadata\(\s*"""
    r"""[\w'"`]*(?i:public|anonymous|skip_?auth)[\w'"`]*\s*,\s*true"""
)
_PUBLIC_IN_APPLY = re.compile(r"(?i)SetMetadata\(\s*[\w'\"`]*public[\w'\"`]*\s*,\s*true")
_MODULE = re.compile(r"@Module\s*\(")
_ROUTER_MODULE = re.compile(r"RouterModule\.register\s*\(")


@dataclass
class _Project:
    global_prefix: str = ""
    global_guards: list[str] = field(default_factory=list)
    uri_versioning: bool = False
    version_prefix: str = "v"
    default_version: str = ""
    custom_guards: dict[str, list[str]] = field(default_factory=dict)  # decorator → guards
    public_names: set[str] = field(default_factory=lambda: set(_PUBLIC_NAMES))
    controller_prefix: dict[str, str] = field(default_factory=dict)  # class → RouterModule path


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def _args(text: str, open_paren: int) -> list[str]:
    return _call_args(text, open_paren)[0] if open_paren >= 0 else []


def _decorator_at(text: str, at: int) -> tuple[str, int, int] | None:
    """`@Name(...)` or bare `@Name` at `at`: (name, index of `(` or -1, index after it)."""
    m = _DECORATOR.match(text, at)
    if m is None:
        return None
    i = _skip_space(text, m.end())
    if i < len(text) and text[i] == "(":
        _, close = _call_args(text, i)
        return m.group(1), i, close + 1
    return m.group(1), -1, m.end()


def _stack_start(text: str, at: int) -> int:
    """Walk back from the decorator at `at` to the first decorator of its stack."""
    start = at
    while True:
        j = start - 1
        while j >= 0 and text[j].isspace():
            j -= 1
        if j < 0:
            return start
        if text[j] == ")":  # end of an earlier decorator call: find its `(`
            depth, k = 0, j
            while k >= 0:
                if text[k] == ")":
                    depth += 1
                elif text[k] == "(":
                    depth -= 1
                    if depth == 0:
                        break
                k -= 1
            end = k
            while end > 0 and text[end - 1].isspace():
                end -= 1
        else:  # a bare `@Name`
            end = j + 1
        m = _DECORATOR_TAIL.search(text, max(0, end - 80), end)
        if m is None:
            return start
        start = m.start()


def _stack(text: str, at: int) -> tuple[list[tuple[str, int]], int]:
    """Decorators in the stack containing `at` as [(name, `(` index)], and the index right after
    the stack (where the class or method declaration starts)."""
    found: list[tuple[str, int]] = []
    i = _stack_start(text, at)
    while i < len(text) and text[i] == "@":
        dec = _decorator_at(text, i)
        if dec is None:
            break
        found.append((dec[0], dec[1]))
        i = _skip_space(text, dec[2])
    return found, i


def decorators_end(text: str, at: int) -> int:
    """Index just after the decorator stack containing `at` (used by ZAP seeding)."""
    return _stack(text, at)[1]


def _guard_args(args: Sequence[str]) -> list[str]:
    return [n for n in (re.sub(r"^new\s+|\s+", "", a).replace('"', "'") for a in args) if n]


def _auth_guards(names: Sequence[str]) -> list[str]:
    return [n for n in names if AUTH_NAME.search(n) and not _NOT_AUTH.search(n)]


def _path_arg(text: str, open_paren: int) -> tuple[str, str]:
    """(path, version) from `@Controller(...)` / `@Get(...)` arguments."""
    args = _args(text, open_paren)
    if not args:
        return "", ""
    value = _string(args[0])
    if value is not None:
        return value, ""
    if args[0].lstrip().startswith("["):  # several paths: use the first one
        inner = re.search(r"""(['"`])([^'"`]*)\1""", args[0])
        return (inner.group(2) if inner else ""), ""
    path = _OBJ_PATH.search(args[0])
    version = _OBJ_VERSION.search(args[0])
    return (path.group(2) if path else ""), (version.group(2) if version else "")


def _top_items(body: str) -> list[str]:
    """Top-level comma-separated items of an array/object literal body (without brackets)."""
    items: list[str] = []
    current: list[str] = []
    depth = 0
    quote: str | None = None
    for ch in body:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    if "".join(current).strip():
        items.append("".join(current).strip())
    return items


def _top_key(obj: str, key: str) -> str | None:
    """The value of top-level `key` in an object literal `{...}`."""
    text = obj.strip()
    if not text.startswith("{") or not text.endswith("}"):
        return None
    for item in _top_items(text[1:-1]):
        m = re.match(rf"{key}\s*:\s*", item)
        if m is not None:
            return item[m.end() :].strip()
    return None


def _router_tree(items: str, prefix: str, modules: dict[str, str]) -> None:
    """`RouterModule.register([...])` items → {module class: path prefix}."""
    for item in _top_items(items):
        full = _join(prefix, _string(_top_key(item, "path") or "") or "")
        module = _top_key(item, "module")
        if module:
            modules[module] = full
        children = _top_key(item, "children")
        if children and children.startswith("["):
            _router_tree(children[1:-1], full, modules)


def _project_settings(files: Sequence[tuple[Path, str]]) -> _Project:
    project = _Project()
    guards: list[str] = []
    module_paths: dict[str, str] = {}
    module_controllers: dict[str, list[str]] = {}
    for _, text in files:
        if (found := _GLOBAL_PREFIX.search(text)) is not None:
            project.global_prefix = found.group(2)
        guards += _APP_GUARD.findall(text)
        for m in _GLOBAL_GUARDS.finditer(text):
            guards += [
                n for a in _args(text, m.end() - 1) for n in _GUARD_NAME.findall(a) if n != "new"
            ]
        for m in _VERSIONING.finditer(text):
            options = " ".join(_args(text, m.end() - 1))
            if "VersioningType.URI" in options or "type" not in options:
                project.uri_versioning = True
                prefix = re.search(r"""\bprefix\s*:\s*(?:(['"`])([^'"`]*)\1|false)""", options)
                if prefix is not None:
                    project.version_prefix = prefix.group(2) or ""
                default = re.search(r"""\bdefaultVersion\s*:\s*\[?\s*(['"`])([^'"`]*)\1""", options)
                if default is not None:
                    project.default_version = default.group(2)
        for m in _APPLY.finditer(text):  # custom decorators that wrap UseGuards(...)
            owners = list(_OWNER.finditer(text, max(0, m.start() - 300), m.start()))
            if not owners:
                continue
            name = owners[-1].group(1) or owners[-1].group(2)
            inner = " ".join(_args(text, m.end() - 1))
            for g in _USE_GUARDS.finditer(inner):
                project.custom_guards.setdefault(name, []).extend(
                    _guard_args(_args(inner, g.end() - 1))
                )
            if _PUBLIC_IN_APPLY.search(inner):
                project.public_names.add(name)
        project.public_names.update(_PUBLIC_META.findall(text))
        for m in _ROUTER_MODULE.finditer(text):
            args = _args(text, m.end() - 1)
            if args and args[0].startswith("["):
                _router_tree(args[0][1:-1], "", module_paths)
        for m in _MODULE.finditer(text):
            args = _args(text, m.end() - 1)
            controllers = _top_key(args[0], "controllers") if args else None
            _, after = _stack(text, m.start())
            cls = _CLASS.match(text, after)
            if controllers and cls is not None:
                module_controllers[cls.group(1)] = _GUARD_NAME.findall(controllers)
    project.global_guards = _auth_guards(guards)
    for module, path in module_paths.items():
        for controller in module_controllers.get(module, []):
            project.controller_prefix[controller] = path
    return project


def _guards_and_public(
    text: str, decorators: Sequence[tuple[str, int]], project: _Project
) -> tuple[list[str], bool]:
    guards: list[str] = []
    public = False
    for name, paren in decorators:
        if name == "UseGuards":
            guards += _guard_args(_args(text, paren))
        elif name in project.custom_guards:
            guards += project.custom_guards[name]
        if name in project.public_names:
            public = True
    return guards, public


def nest_routes(root: Path, exclude: Sequence[str] = ()) -> list[Route]:
    files = [(p, _read(p)) for p in source_files(root, exclude)]
    nest_files = [(p, t) for p, t in files if "@nestjs/" in t or "NestFactory" in t]
    if not nest_files:
        return []
    project = _project_settings(nest_files)
    routes: list[Route] = []
    for path, text in nest_files:
        controllers = list(_CONTROLLER.finditer(text))
        for i, ctrl in enumerate(controllers):
            region_end = controllers[i + 1].start() if i + 1 < len(controllers) else len(text)
            class_decs, after = _stack(text, ctrl.start())
            cls = _CLASS.match(text, after)
            if cls is None:
                continue
            ctrl_path, ctrl_version = _path_arg(text, ctrl.end() - 1)
            class_guards, class_public = _guards_and_public(text, class_decs, project)
            module_prefix = project.controller_prefix.get(cls.group(1), "")
            for verb in _VERB.finditer(text, cls.end(), region_end):
                decs, _ = _stack(text, verb.start())
                method_guards, method_public = _guards_and_public(text, decs, project)
                version = ctrl_version or project.default_version
                for name, paren in decs:
                    args = _args(text, paren) if name == "Version" else []
                    if args:
                        version = _string(args[0]) or version
                auth_names = _auth_guards([*class_guards, *method_guards])
                middleware: tuple[str, ...]
                if class_public or method_public:
                    auth, middleware = False, ("@Public",)
                elif auth_names:
                    auth, middleware = True, tuple(auth_names)
                elif project.global_guards:
                    auth = True
                    middleware = tuple(f"APP_GUARD:{g}" for g in project.global_guards)
                else:
                    auth, middleware = False, tuple([*class_guards, *method_guards])
                version_seg = (
                    f"{project.version_prefix}{version}"
                    if project.uri_versioning and version
                    else ""
                )
                url = _join(_join(project.global_prefix, version_seg), module_prefix)
                url = _join(_join(url, ctrl_path), _path_arg(text, verb.end() - 1)[0])
                method = verb.group(1).upper()
                routes.append(
                    Route(
                        method="ANY" if method == "ALL" else method,
                        path=url,
                        file=_rel(root, path),
                        line=_line_of(text, verb.start()),
                        framework="nestjs",
                        auth=auth,
                        middleware=middleware,
                    )
                )
    return routes
