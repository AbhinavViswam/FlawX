"""Basic dependency reachability: is a vulnerable npm package imported at all? Task: FX-073.

PLAN.md feature 12: "Lower the priority of a CVE when the vulnerable package is never imported."

For each npm dependency finding whose package is a **direct** dependency in the `package.json`
next to the scanned lockfile, FlawX looks for `require("pkg")`, `import ... from "pkg"`,
`import("pkg")` or `export ... from "pkg"` (sub-paths like `pkg/fp` count) in the project's
JS/TS source files (`code.exclude` folders skipped).

- Imported: `extra["reachability"] = "imported"`, nothing else changes.
- Never imported: `extra["reachability"] = "not-imported"` and the confidence drops one step
  (high → medium → low). Severity is untouched; low confidence makes the grade count it one
  step lower (scoring.effective_severity), and the risk score drops too.
- Transitive packages are imported by other packages, never by the app, so a text search can't
  say anything: they are left alone (`extra` unchanged).

This is a heuristic, deliberately conservative: dynamic `require(variable)` or a package only used
through its CLI will look "not imported", so the finding is down-ranked, never removed.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
from collections.abc import Iterable, Sequence
from pathlib import Path

from flawx.models import Category, Confidence, Finding

log = logging.getLogger(__name__)

SOURCE_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"}
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20_000
DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_SPECIFIER = re.compile(
    r"""(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\bfrom\s+|\bimport\s+)(['"`])([^'"`\s]+)\1"""
)
_LOWER = {Confidence.HIGH: Confidence.MEDIUM, Confidence.MEDIUM: Confidence.LOW}
IMPORTED = "imported"
NOT_IMPORTED = "not-imported"


def package_name(specifier: str) -> str | None:
    """`lodash/fp` -> `lodash`, `@scope/pkg/x` -> `@scope/pkg`; relative/builtin-scheme -> None."""
    if specifier.startswith((".", "/")) or re.match(r"^[a-z]+:", specifier):
        return None
    parts = specifier.split("/")
    if specifier.startswith("@"):
        return "/".join(parts[:2]) if len(parts) >= 2 else None
    return parts[0] or None


def _excluded(name: str, exclude: Sequence[str]) -> bool:
    return any(fnmatch.fnmatch(name, pattern.strip("/\\")) for pattern in exclude)


def imported_packages(folder: Path, exclude: Sequence[str] = ()) -> set[str]:
    """Package names imported anywhere in the JS/TS sources under `folder`."""
    found: set[str] = set()
    seen = 0
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = [d for d in dirnames if d != "node_modules" and not _excluded(d, exclude)]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() not in SOURCE_SUFFIXES or _excluded(name, exclude):
                continue
            seen += 1
            if seen > MAX_FILES:
                log.warning("reachability: stopped after %d files in %s", MAX_FILES, folder)
                return found
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for match in _SPECIFIER.finditer(text):
                package = package_name(match.group(2))
                if package:
                    found.add(package)
    return found


def direct_dependencies(folder: Path) -> set[str] | None:
    """Names declared in `folder/package.json`, or None if there is no readable manifest."""
    try:
        manifest = json.loads((folder / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(manifest, dict):
        return None
    names: set[str] = set()
    for field in DEP_FIELDS:
        deps = manifest.get(field)
        if isinstance(deps, dict):
            names.update(str(k) for k in deps)
    return names


def _manifest_folder(finding: Finding, targets: Sequence[Path]) -> Path | None:
    rel = finding.location.path
    if not rel:
        return None
    for target in targets:
        candidate = (target / rel).parent
        if (candidate / "package.json").is_file():
            return candidate
    return None


def apply_reachability(
    findings: Iterable[Finding], targets: Sequence[Path], exclude: Sequence[str] = ()
) -> list[Finding]:
    """Annotate npm dependency findings with `extra["reachability"]` (see module docstring)."""
    cache: dict[Path, tuple[set[str] | None, set[str]]] = {}
    out: list[Finding] = []
    for finding in findings:
        loc = finding.location
        if (
            finding.category is not Category.DEPENDENCY
            or not loc.package
            or (loc.ecosystem or "").lower() not in ("npm", "yarn", "pnpm", "node-pkg")
        ):
            out.append(finding)
            continue
        folder = _manifest_folder(finding, targets)
        if folder is None:
            out.append(finding)
            continue
        if folder not in cache:
            cache[folder] = (direct_dependencies(folder), imported_packages(folder, exclude))
        direct, imported = cache[folder]
        if direct is None or loc.package not in direct:
            out.append(finding)  # transitive (or unknown): a text search can't tell
            continue
        if loc.package in imported:
            extra = {**finding.extra, "reachability": IMPORTED}
            out.append(finding.model_copy(update={"extra": extra}))
            continue
        extra = {**finding.extra, "reachability": NOT_IMPORTED}
        confidence = _LOWER.get(finding.confidence, finding.confidence)
        out.append(finding.model_copy(update={"extra": extra, "confidence": confidence}))
    return out
