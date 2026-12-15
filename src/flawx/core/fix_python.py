"""Safe, mechanical fixes for Python code. Task: FX-107 (extends ADR-021, see ADR-028).

Same rules as `fix.py`: the result is text for a patch file, never written to the user's code.
Every fixer works from the `ast` positions of the original text, so formatting elsewhere is kept.

Fixers:
- `yaml-safe-load`: `yaml.load(x)` / `yaml.load(x, Loader=yaml.Loader)` → `yaml.safe_load(x)`
  (also `load_all`). Calls that already pass `SafeLoader`/`CSafeLoader` are left alone.
- `tls-verify`: drops `verify=False` from `requests`/`httpx` calls and clients, so certificates
  are checked again.
- `debug-off`: `app.run(..., debug=True)` → `debug=os.environ.get("FLASK_DEBUG") == "1"`; a
  module-level `DEBUG = True` in Django settings (`settings*.py` or a module with
  `INSTALLED_APPS`) → `DJANGO_DEBUG`, in a Flask `config*.py` → `FLASK_DEBUG`. `import os` is
  added when missing. Debug stays available locally by setting the variable.
- `cookie-flags`: `resp.set_cookie(name, value)` (Flask/Django) gets the missing `httponly=True`,
  `secure=True` and `samesite="Lax"`. Browsers accept `Secure` cookies on `http://localhost`.
  Calls with `**kwargs` are left alone. In settings/config files, `SESSION_COOKIE_SECURE`,
  `SESSION_COOKIE_HTTPONLY`, `CSRF_COOKIE_SECURE` and `REMEMBER_COOKIE_*` set to `False` become
  `True`.
- `dependency-bump`: PyPI dependency findings with a `fixed_version` for packages pinned in a
  `requirements*.txt` (`==`, `>=`, `~=`) are raised to the needed version. Files using
  `--hash` are skipped (the hashes would no longer match).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

_YAML_SAFE_LOADERS = frozenset({"SafeLoader", "CSafeLoader"})
_HTTP_ROOTS = frozenset({"requests", "httpx", "session", "client", "s"})
_HTTP_CALLS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
    | {"Client", "AsyncClient", "Session"}
)
_COOKIE_FLAGS = (
    ("httponly", "httponly=True"),
    ("secure", "secure=True"),
    ("samesite", 'samesite="Lax"'),
)
_COOKIE_SETTINGS = frozenset(
    {
        "SESSION_COOKIE_SECURE",
        "SESSION_COOKIE_HTTPONLY",
        "CSRF_COOKIE_SECURE",
        "REMEMBER_COOKIE_SECURE",
        "REMEMBER_COOKIE_HTTPONLY",
    }
)
_PIP_ECOSYSTEMS = frozenset({"pip", "pypi", "pipenv", "poetry", "python-pkg", "uv"})


@dataclass(frozen=True)
class PyFix:
    fixer: str
    summary: str


class _Positions:
    """Converts `ast` (line, UTF-8 byte column) positions to `str` offsets."""

    def __init__(self, text: str) -> None:
        self.lines = text.split("\n")
        self.starts: list[int] = []
        pos = 0
        for line in self.lines:
            self.starts.append(pos)
            pos += len(line) + 1

    def offset(self, line: int, col: int) -> int:
        raw = self.lines[line - 1].encode("utf-8")
        return self.starts[line - 1] + len(raw[:col].decode("utf-8", errors="replace"))

    def span(self, node: ast.AST) -> tuple[int, int]:
        start = self.offset(node.lineno, node.col_offset)  # type: ignore[attr-defined]
        end = self.offset(node.end_lineno, node.end_col_offset)  # type: ignore[attr-defined]
        return start, end


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _yaml_aliases(tree: ast.Module) -> set[str]:
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            aliases.update(a.asname or a.name for a in node.names if a.name == "yaml")
    return aliases


def _has_import_os(tree: ast.Module) -> bool:
    return any(
        isinstance(n, ast.Import) and any(a.name == "os" and a.asname is None for a in n.names)
        for n in ast.walk(tree)
    )


def _import_os_offset(tree: ast.Module, pos: _Positions) -> int:
    """After the docstring and `from __future__` imports (start of a line)."""
    line = 1
    for stmt in tree.body:
        docstring = (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        )
        future = isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__"
        if not (docstring or future):
            break
        line = (stmt.end_lineno or stmt.lineno) + 1
    if line > len(pos.lines):
        return len("\n".join(pos.lines))
    return pos.starts[line - 1]


def _remove_keyword(text: str, start: int, end: int) -> tuple[int, int]:
    """Span to delete for a keyword argument, including the comma that separates it."""
    before = start
    while before > 0 and text[before - 1] in " \t\r\n":
        before -= 1
    if before > 0 and text[before - 1] == ",":
        return before - 1, end
    after = end
    while after < len(text) and text[after] in " \t":
        after += 1
    if after < len(text) and text[after] == ",":
        after += 1
        while after < len(text) and text[after] in " \t":
            after += 1
    return start, after


def _debug_variable(filename: str, tree: ast.Module) -> str | None:
    """Env variable for a module-level `DEBUG = True`: Django settings or a Flask config file."""
    name = re.split(r"[/\\]", filename)[-1]
    django = name.startswith("settings") or any(
        isinstance(s, ast.Assign) and any(_name(t) == "INSTALLED_APPS" for t in s.targets)
        for s in tree.body
    )
    if django:
        return "DJANGO_DEBUG"
    if name.startswith("config") and name.endswith(".py"):
        return "FLASK_DEBUG"
    return None


def fix_python_source(text: str, filename: str = "") -> tuple[str, list[PyFix]]:
    """Apply every Python fixer to `text`. Returns the new text and what changed."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return text, []
    pos = _Positions(text)
    edits: list[tuple[int, int, str]] = []
    counts: dict[str, int] = {}
    need_os = False
    debug_vars: set[str] = set()
    yaml_names = _yaml_aliases(tree)

    def add(fixer: str, start: int, end: int, new: str) -> None:
        edits.append((start, end, new))
        counts[fixer] = counts.get(fixer, 0) + 1

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            func, owner = node.func.attr, _name(node.func.value)
            if func in ("load", "load_all") and owner in yaml_names and node.args:
                loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
                if loader is None and len(node.args) > 1:
                    loader = node.args[1]
                loader_name = _name(loader).rsplit(".", 1)[-1] if loader is not None else ""
                if loader_name in _YAML_SAFE_LOADERS or any(k.arg is None for k in node.keywords):
                    continue
                arg = ast.get_source_segment(text, node.args[0])
                if arg is None:
                    continue
                start, end = pos.span(node)
                add("yaml-safe-load", start, end, f"{owner}.safe_{func}({arg})")
                continue
            root = owner.split(".")[0].lower()
            for kw in node.keywords:
                if (
                    kw.arg == "verify"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    and func in _HTTP_CALLS
                    and (root in _HTTP_ROOTS or root.endswith(("session", "client")))
                ):
                    start, end = _remove_keyword(text, *pos.span(kw))
                    add("tls-verify", start, end, "")
                if (
                    kw.arg == "debug"
                    and func == "run"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    add("debug-off", *pos.span(kw.value), 'os.environ.get("FLASK_DEBUG") == "1"')
                    debug_vars.add("FLASK_DEBUG")
                    need_os = True
            if func == "set_cookie" and not any(k.arg is None for k in node.keywords):
                present = {k.arg for k in node.keywords}
                missing = [flag for key, flag in _COOKIE_FLAGS if key not in present]
                has_key = bool(node.args) or "key" in present
                if len(node.args) > 2 or not has_key or not missing:
                    continue  # a positional max_age etc.: leave unusual calls alone
                last = [*node.args, *node.keywords][-1]
                end = pos.span(last.value if isinstance(last, ast.keyword) else last)[1]
                add("cookie-flags", end, end, ", " + ", ".join(missing))
    debug_var = _debug_variable(filename, tree)
    if debug_var is not None:
        for stmt in tree.body:
            if (
                isinstance(stmt, ast.Assign)
                and any(_name(t) in _COOKIE_SETTINGS for t in stmt.targets)
                and isinstance(stmt.value, ast.Constant)
                and stmt.value.value is False
            ):
                add("cookie-flags", *pos.span(stmt.value), "True")
            if (
                isinstance(stmt, ast.Assign)
                and any(_name(t) == "DEBUG" for t in stmt.targets)
                and isinstance(stmt.value, ast.Constant)
                and stmt.value.value is True
            ):
                add("debug-off", *pos.span(stmt.value), f'os.environ.get("{debug_var}") == "1"')
                debug_vars.add(debug_var)
                need_os = True
    if not edits:
        return text, []
    if need_os and not _has_import_os(tree):
        newline = "\r\n" if "\r\n" in text else "\n"
        offset = _import_os_offset(tree, pos)
        edits.append((offset, offset, f"import os{newline}"))
    for start, end, new in sorted(edits, key=lambda e: (e[0], e[1]), reverse=True):
        text = text[:start] + new + text[end:]
    summaries = {
        "yaml-safe-load": "yaml.load → yaml.safe_load",
        "tls-verify": "verify=False removed (certificates are checked again)",
        "debug-off": "debug mode only when " + "/".join(sorted(debug_vars)) + "=1",
        "cookie-flags": "cookie set without secure/httponly: flags added",
    }
    return text, [PyFix(f, f"{n} x {summaries[f]}") for f, n in sorted(counts.items())]


# --- requirements.txt bumps --------------------------------------------------------------------


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_REQ_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*"
    r"(?P<op>==|>=|~=)\s*(?P<version>[0-9][0-9A-Za-z.]*)(?P<rest>.*)$"
)


def _vtuple(version: str) -> tuple[int, ...] | None:
    parts = version.split(".")
    return tuple(int(p) for p in parts) if all(p.isdigit() for p in parts) else None


def is_pip_finding(ecosystem: str | None) -> bool:
    return (ecosystem or "").lower() in _PIP_ECOSYSTEMS


def bump_requirements(text: str, wanted: dict[str, str]) -> tuple[str, list[str]]:
    """Raise pinned versions in a requirements file. `wanted` maps normalized name → version."""
    if "--hash" in text:
        return text, []
    lines = text.split("\n")
    changed: list[str] = []
    for i, line in enumerate(lines):
        body = line.rstrip("\r")
        match = _REQ_LINE.match(body.strip())
        if match is None:
            continue
        target = wanted.get(normalize(match.group("name")))
        current, new = _vtuple(match.group("version")), _vtuple(target or "")
        if target is None or current is None or new is None or new <= current:
            continue
        old_spec = f"{match.group('op')}{match.group('version')}"
        indent = body[: len(body) - len(body.lstrip())]
        lines[i] = (
            f"{indent}{match.group('name')}{match.group('extras') or ''}"
            f"{match.group('op')}{target}{match.group('rest')}"
            + ("\r" if line.endswith("\r") else "")
        )
        warn = " (major upgrade: check the changelog)" if new[0] != current[0] else ""
        changed.append(f"{match.group('name')} {old_spec} -> {match.group('op')}{target}{warn}")
    return "\n".join(lines), changed
