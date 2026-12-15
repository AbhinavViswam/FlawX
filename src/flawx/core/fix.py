"""Safe, mechanical fixes as a patch file, never applied. Task: FX-071 (ADR-021).

PLAN.md feature 11: "only for mechanical cases such as adding helmet, setting cookie flags or
bumping a dependency. Produces a patch file and never edits silently."

Fixers (each works on the in-memory text, so several can touch one file):
- `cookie-flags`: `res.cookie(name, value)` / `res.cookie(name, value, { ... })` get the missing
  `httpOnly: true`, `secure: process.env.NODE_ENV === "production"` (so local HTTP dev keeps
  working) and `sameSite: "lax"`. Options passed as a variable are left alone.
- `helmet`: an Express app (`const app = express()`) in a file that never mentions helmet gets
  `require`/`import` of helmet and `app.use(helmet())` right after it; `helmet` is added to the
  nearest package.json `dependencies`.
- `dependency-bump`: npm dependency findings with a `fixed_version` (from a scan's JSON report)
  for packages declared **directly** in that package.json: the range is raised to the highest
  needed fix (same range prefix `^`/`~`/exact). Major bumps are marked as possibly breaking.

The lockfile is not touched: after applying the patch run `npm install`.

Python fixers (`yaml-safe-load`, `tls-verify`, `debug-off`, `cookie-flags` on `set_cookie()`, and
`dependency-bump` for `requirements*.txt`) live in `fix_python.py` (FX-107, ADR-028).
"""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from flawx.checks.code.routes import call_args, source_files
from flawx.checks.code.routes_python import python_files
from flawx.core import fix_python
from flawx.models import Category, Finding, FindingStatus

HELMET_VERSION = "^8.0.0"
_COOKIE_CALL = re.compile(r"\b(res|response|reply|ctx\.response)\s*\.\s*cookie\s*\(")
_COOKIE_FLAGS = (
    ("httpOnly", "httpOnly: true"),
    ("secure", 'secure: process.env.NODE_ENV === "production"'),
    ("sameSite", 'sameSite: "lax"'),
)
_EXPRESS_APP = re.compile(  # (?=\r?$): CRLF files too
    r"^([ \t]*)(?:const|let|var)\s+(\w+)\s*=\s*express\(\s*\)[ \t]*;?[ \t]*(?=\r?$)", re.M
)
_REQUIRE_EXPRESS = re.compile(r"^[^\r\n]*require\(\s*['\"]express['\"]\s*\)[^\r\n]*", re.M)
_IMPORT_EXPRESS = re.compile(r"^[ \t]*import\s+\w+[^\r\n]*from\s+['\"]express['\"][^\r\n]*", re.M)
_USES_HELMET = re.compile(r"""require\(\s*['"]helmet['"]\s*\)|from\s+['"]helmet['"]""")
_VERSION = re.compile(r"^\d+(?:\.\d+){0,3}$")
_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")


@dataclass
class Change:
    fixer: str
    path: str  # posix, relative to the project root
    summary: str


@dataclass
class FixPlan:
    changes: list[Change] = field(default_factory=list)
    originals: dict[str, str] = field(default_factory=dict)
    updated: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def patch(self) -> str:
        out: list[str] = []
        for rel in sorted(self.updated):
            before, after = self.originals[rel], self.updated[rel]
            if before == after:
                continue
            out += difflib.unified_diff(
                before.splitlines(keepends=True),
                after.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
            if out and not out[-1].endswith("\n"):
                out[-1] += "\n\\ No newline at end of file\n"
        return "".join(out)


class _Files:
    def __init__(self, root: Path, plan: FixPlan) -> None:
        self.root = root
        self.plan = plan

    def get(self, path: Path) -> str:
        rel = path.resolve().relative_to(self.root.resolve()).as_posix()
        if rel not in self.plan.updated:
            text = path.read_bytes().decode("utf-8", errors="replace")
            self.plan.originals[rel] = text
            self.plan.updated[rel] = text
        return self.plan.updated[rel]

    def set(self, path: Path, text: str) -> str:
        rel = path.resolve().relative_to(self.root.resolve()).as_posix()
        self.plan.updated[rel] = text
        return rel


def _newline(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


# ----------------------------------------------------------------------------- cookie flags


def fix_cookie_flags(text: str) -> tuple[str, int]:
    """Returns the new text and the number of `res.cookie()` calls changed."""
    edits: list[tuple[int, int, str]] = []
    for m in _COOKIE_CALL.finditer(text):
        args, end = call_args(text, m.end() - 1)
        if len(args) == 2:
            flags = ", ".join(flag for _, flag in _COOKIE_FLAGS)
            edits.append((end, end, f", {{ {flags} }}"))
        elif len(args) == 3 and args[2].startswith("{") and args[2].endswith("}"):
            missing = [flag for key, flag in _COOKIE_FLAGS if not re.search(rf"\b{key}\b", args[2])]
            if not missing:
                continue
            start = text.rfind(args[2], m.end(), end + 1)
            if start < 0:
                continue
            inner = args[2][1:-1].strip()
            body = ", ".join(missing) + (f", {inner}" if inner else "")
            edits.append((start, start + len(args[2]), f"{{ {body} }}"))
    for start, stop, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[stop:]
    return text, len(edits)


# ----------------------------------------------------------------------------- helmet


def fix_helmet(text: str) -> tuple[str, str | None]:
    """Add helmet to an Express app file. Returns (text, app variable name or None)."""
    if _USES_HELMET.search(text):  # a comment mentioning helmet doesn't count
        return text, None
    app = _EXPRESS_APP.search(text)
    if app is None:
        return text, None
    nl = _newline(text)
    indent, name = app.group(1), app.group(2)
    text = text[: app.end()] + f"{nl}{indent}{name}.use(helmet());" + text[app.end() :]
    esm = _IMPORT_EXPRESS.search(text)
    cjs = _REQUIRE_EXPRESS.search(text)
    if esm is not None:
        text = text[: esm.end()] + f'{nl}import helmet from "helmet";' + text[esm.end() :]
    elif cjs is not None:
        text = text[: cjs.end()] + f'{nl}const helmet = require("helmet");' + text[cjs.end() :]
    else:
        text = f'const helmet = require("helmet");{nl}' + text
    return text, name


def add_dependency(manifest: str, name: str, spec: str) -> str | None:
    """Insert `"name": "spec"` at the top of `dependencies` (text edit keeps formatting)."""
    try:
        data = json.loads(manifest)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if any(isinstance(data.get(f), dict) and name in data[f] for f in _DEP_FIELDS):
        return None
    m = re.search(r'"dependencies"\s*:\s*\{([ \t]*\r?\n)?([ \t]*)', manifest)
    if m is None:
        return None
    nl = _newline(manifest)
    if isinstance(data.get("dependencies"), dict) and data["dependencies"]:
        entry = f'"{name}": "{spec}",{nl}{m.group(2)}' if m.group(1) else f'"{name}": "{spec}", '
    else:
        entry = f'"{name}": "{spec}"'
    return manifest[: m.end()] + entry + manifest[m.end() :]


# ----------------------------------------------------------------------------- dependency bumps


def _vtuple(version: str) -> tuple[int, ...] | None:
    version = version.strip().lstrip("v=>< ")
    return tuple(int(p) for p in version.split(".")) if _VERSION.match(version) else None


def fix_target(current: str, fixed: str) -> str | None:
    """The version one CVE needs: the smallest stable fix in the current major, else the next."""
    cur = _vtuple(current)
    if cur is None:
        return None
    options = sorted(
        {v for v in (_vtuple(x) for x in fixed.split(",")) if v is not None and v > cur}
    )
    if not options:
        return None
    same_major = [v for v in options if v[0] == cur[0]]
    return ".".join(map(str, (same_major or options)[0]))


def bump_spec(spec: str, target: str) -> str | None:
    m = re.match(r"^\s*([\^~]|>=|=)?\s*(v?\d[\w.\-]*)\s*$", spec)
    if m is None:
        return None  # ranges like "1.x || 2.x", tags, git URLs: left alone
    current = _vtuple(m.group(2))
    wanted = _vtuple(target)
    if current is None or wanted is None or wanted <= current:
        return None
    return f"{m.group(1) or ''}{target}"


def set_dependency_spec(manifest: str, name: str, spec: str) -> str:
    pattern = re.compile(rf'("{re.escape(name)}"\s*:\s*")([^"]*)(")')
    return pattern.sub(lambda m: m.group(1) + spec + m.group(3), manifest, count=1)


# ----------------------------------------------------------------------------- plan


def _manifest_for(root: Path, path: Path) -> Path | None:
    folder = path.parent
    root = root.resolve()
    while True:
        candidate = folder / "package.json"
        if candidate.is_file():
            return candidate
        if folder.resolve() == root or folder.parent == folder:
            return None
        folder = folder.parent


def plan_fixes(
    root: Path, findings: Iterable[Finding] = (), exclude: Sequence[str] = ()
) -> FixPlan:
    plan = FixPlan()
    files = _Files(root, plan)
    helmet_manifests: set[Path] = set()
    for path in source_files(root, exclude):
        text = files.get(path)
        new, count = fix_cookie_flags(text)
        if count:
            rel = files.set(path, new)
            plan.changes.append(
                Change(
                    "cookie-flags", rel, f"{count} res.cookie() call(s): httpOnly/secure/sameSite"
                )
            )
        text = files.get(path)
        new, app = fix_helmet(text)
        if app is not None:
            rel = files.set(path, new)
            plan.changes.append(Change("helmet", rel, f"{app}.use(helmet()) added"))
            manifest = _manifest_for(root, path)
            if manifest is not None:
                helmet_manifests.add(manifest)
            else:
                plan.notes.append(f"{rel}: no package.json found; run `npm install helmet`")
    for manifest in sorted(helmet_manifests):
        updated = add_dependency(files.get(manifest), "helmet", HELMET_VERSION)
        if updated is not None:
            rel = files.set(manifest, updated)
            plan.changes.append(Change("helmet", rel, f'"helmet": "{HELMET_VERSION}" added'))
    for path in python_files(root, exclude):
        new, fixes = fix_python.fix_python_source(files.get(path), path.name)
        if fixes:
            rel = files.set(path, new)
            plan.changes += [Change(fx.fixer, rel, fx.summary) for fx in fixes]
    findings = list(findings)
    _plan_bumps(root, findings, files, plan)
    _plan_pip_bumps(root, findings, files, plan)
    if any(c.path.endswith("package.json") for c in plan.changes):
        plan.notes.append("package.json changed: run `npm install` to update the lockfile")
    if any(c.fixer == "dependency-bump" and "requirements" in c.path for c in plan.changes):
        plan.notes.append("requirements changed: run `pip install -r <file>` to upgrade")
    if any(c.fixer == "tls-verify" for c in plan.changes):
        plan.notes.append(
            "verify=False removed: a server with a self-signed certificate now needs "
            '`verify="/path/to/ca.pem"` instead'
        )
    return plan


def _plan_pip_bumps(root: Path, findings: Iterable[Finding], files: _Files, plan: FixPlan) -> None:
    wanted: dict[Path, dict[str, str]] = {}  # requirements file -> normalized name -> version
    for f in findings:
        loc = f.location
        if (
            f.category is not Category.DEPENDENCY
            or f.status not in (FindingStatus.NEW, FindingStatus.EXISTING)
            or not (loc.package and loc.version and loc.fixed_version and loc.path)
            or not fix_python.is_pip_finding(loc.ecosystem)
        ):
            continue
        manifest = root / loc.path
        if not (manifest.is_file() and manifest.name.startswith("requirements")):
            continue  # poetry.lock / Pipfile.lock / uv.lock: upgrade with the tool instead
        target = fix_target(loc.version, loc.fixed_version)
        if target is None:
            continue
        per_file = wanted.setdefault(manifest, {})
        name = fix_python.normalize(loc.package)
        previous = per_file.get(name)
        if previous is None or (_vtuple(target) or ()) > (_vtuple(previous) or ()):
            per_file[name] = target
    for manifest, versions in sorted(wanted.items()):
        new, changed = fix_python.bump_requirements(files.get(manifest), versions)
        if changed:
            rel = files.set(manifest, new)
            plan.changes += [Change("dependency-bump", rel, line) for line in changed]
        elif "--hash" in files.get(manifest):
            rel = manifest.relative_to(root).as_posix()
            plan.notes.append(f"{rel}: uses --hash, so versions were not bumped")


def _plan_bumps(root: Path, findings: Iterable[Finding], files: _Files, plan: FixPlan) -> None:
    wanted: dict[tuple[Path, str], tuple[str, str]] = {}  # (manifest, pkg) -> (current, target)
    for f in findings:
        loc = f.location
        if (
            f.category is not Category.DEPENDENCY
            or f.status not in (FindingStatus.NEW, FindingStatus.EXISTING)
            or not (loc.package and loc.version and loc.fixed_version and loc.path)
            or (loc.ecosystem or "").lower() not in ("npm", "yarn", "pnpm", "node-pkg")
        ):
            continue
        manifest = (root / loc.path).parent / "package.json"
        target = fix_target(loc.version, loc.fixed_version)
        if target is None or not manifest.is_file():
            continue
        key = (manifest, loc.package)
        previous = wanted.get(key)
        if previous is None or (_vtuple(target) or ()) > (_vtuple(previous[1]) or ()):
            wanted[key] = (loc.version, target)
    for (manifest, package), (current, target) in sorted(wanted.items()):
        text = files.get(manifest)
        try:
            data = json.loads(text)
        except ValueError:
            continue
        spec = next(
            (
                data[field_][package]
                for field_ in _DEP_FIELDS
                if isinstance(data.get(field_), dict) and package in data[field_]
            ),
            None,
        )
        if not isinstance(spec, str):
            continue  # transitive: needs a parent upgrade or an npm override, not a mechanical fix
        new_spec = bump_spec(spec, target)
        if new_spec is None:
            continue
        rel = files.set(manifest, set_dependency_spec(text, package, new_spec))
        cur, tgt = _vtuple(current) or (0,), _vtuple(target) or (0,)
        warn = " (major upgrade: check the changelog)" if tgt[0] != cur[0] else ""
        plan.changes.append(Change("dependency-bump", rel, f"{package} {spec} -> {new_spec}{warn}"))
