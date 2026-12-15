"""Missing lockfile, .env not gitignored, install scripts, NEXT_PUBLIC_ secrets. Task: FX-021.

Python manifests (requirements*.txt, pyproject.toml, Pipfile) are checked by
`checks/code/python_deps.py` (FX-098) as part of this unit.

Native checks that read project files (no external scanner):

- **FX-DEP-004** (medium): a `package.json` with dependencies but no lockfile (`package-lock.json`,
  `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `bun.lockb`) next to it. A
  lockfile in a parent folder only counts if that parent is a workspace root (`workspaces` in
  its package.json, or `pnpm-workspace.yaml`).
- **FX-DEP-005** (low, standard/deep): packages that run install scripts, from
  `package-lock.json` v2/v3 (`hasInstallScript`).
- **FX-SEC-003** (high): `.env` files (not `.env.example`/`.sample`/`.template`/`.dist`) that are
  committed to git, or not ignored by git. When git isn't available, a simple `.gitignore` check
  in the project folder is used instead.
- **FX-NX-003** (high): `NEXT_PUBLIC_*` variables in env files whose name or value looks secret.
  Next.js inlines them into the browser bundle. Publishable/anon keys are allowed. Values are
  masked in the evidence.

The only subprocess is `git` (through runners/base.run_command, short timeouts).
"""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
import shutil
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.redact import mask, secret_digest
from flawx.models import (
    Category,
    Confidence,
    CoverageStatus,
    Finding,
    Location,
    LocationKind,
    Severity,
)
from flawx.runners.base import UnitResult, run_command

log = logging.getLogger(__name__)

UNIT_ID = "project-hygiene"
LOCKFILES = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
)
ALWAYS_SKIP = frozenset({"node_modules", ".git", ".flawx", ".next", "dist", "build", "coverage"})
ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
GIT_TIMEOUT_S = 15.0
MAX_ENV_FILE_BYTES = 256 * 1024

_SECRET_NAME = re.compile(
    r"SECRET|PRIVATE|PASSWORD|PASSWD|PWD|TOKEN|API_?KEY|ACCESS_?KEY|SERVICE_?ROLE|CREDENTIAL|"
    r"AUTH_?KEY|SIGNING|ENCRYPTION",
    re.I,
)
_PUBLIC_NAME = re.compile(r"PUBLISHABLE|ANON_?KEY|PUBLIC_?KEY|SITE_?KEY|MEASUREMENT|_ID$", re.I)
_SECRET_VALUE = re.compile(
    r"^(sk_(live|test)_|rk_(live|test)_|ghp_|github_pat_|gho_|xox[abpr]-|AKIA|ASIA|"
    r"-----BEGIN|eyJ[A-Za-z0-9_-]{10,}\.eyJ)"
)
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?(NEXT_PUBLIC_[A-Za-z0-9_]+)\s*=\s*(.*?)\s*$")
_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_NON_REGISTRY_SPEC = re.compile(
    r"^(?:git\+https?://|git\+ssh://|git://|github:|gitlab:|bitbucket:|https?://|file:)"
    r"|.*\.(?:tgz|tar\.gz)(?:\?.*)?$",
    re.I,
)
# Popular npm packages (>=5 chars checked for 1-edit typosquats; FX-DEP-006).
TOP_NPM_PACKAGES = frozenset(
    {
        "ajv",
        "angular",
        "apollo-server",
        "archiver",
        "async",
        "autoprefixer",
        "axios",
        "babel",
        "bcrypt",
        "bcryptjs",
        "bluebird",
        "body-parser",
        "busboy",
        "chalk",
        "cheerio",
        "commander",
        "concurrently",
        "cookie",
        "cookie-parser",
        "cors",
        "cross-env",
        "crypto-js",
        "csv-parse",
        "cypress",
        "dayjs",
        "debug",
        "dompurify",
        "dotenv",
        "esbuild",
        "eslint",
        "express",
        "express-session",
        "fast-xml-parser",
        "fastify",
        "formidable",
        "fs-extra",
        "glob",
        "graphql",
        "hapi",
        "helmet",
        "husky",
        "inquirer",
        "jest",
        "jimp",
        "jquery",
        "js-yaml",
        "jsonwebtoken",
        "jszip",
        "koa",
        "lint-staged",
        "lodash",
        "lru-cache",
        "marked",
        "minimist",
        "mkdirp",
        "mocha",
        "moment",
        "mongoose",
        "multer",
        "mysql2",
        "nanoid",
        "nestjs",
        "next",
        "nock",
        "node-fetch",
        "nodemailer",
        "nodemon",
        "ora",
        "p-limit",
        "path-to-regexp",
        "pdfkit",
        "playwright",
        "postcss",
        "prettier",
        "prisma",
        "puppeteer",
        "ramda",
        "react",
        "react-dom",
        "redis",
        "redux",
        "rimraf",
        "rollup",
        "rxjs",
        "sanitize-html",
        "semver",
        "sequelize",
        "sharp",
        "sinon",
        "socket.io",
        "sqlite3",
        "superagent",
        "supertest",
        "svelte",
        "tailwindcss",
        "toml",
        "ts-node",
        "typescript",
        "underscore",
        "undici",
        "uuid",
        "validator",
        "vite",
        "vitest",
        "vue",
        "wait-on",
        "webpack",
        "xlsx",
        "yargs",
        "zustand",
    }
)


# ---------------------------------------------------------------- file walking


def _walk(root: Path, exclude: Sequence[str]) -> Iterator[Path]:
    skip = ALWAYS_SKIP | {e.strip("/\\") for e in exclude if e.strip("/\\")}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip and not any(fnmatch.fnmatch(d, s) for s in skip)
        )
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.warning("cannot read %s: %s", path, exc)
        return None
    return data if isinstance(data, dict) else None


def _finding(
    rule_id: str,
    location: Location,
    key: str,
    *,
    title: str,
    description: str,
    severity: Severity,
    category: Category,
    cwe: list[int],
    owasp: list[str],
    remediation: str,
    evidence: str | None = None,
    confidence: Confidence = Confidence.HIGH,
    references: Sequence[str] = (),
) -> Finding:
    return Finding(
        fingerprint=compute_fingerprint(rule_id, location, key),
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        confidence=confidence,
        category=category,
        cwe=cwe,
        owasp=owasp,
        location=location,
        evidence=evidence,
        remediation=remediation,
        references=list(references),
        sources=[UNIT_ID],
    )


# ---------------------------------------------------------------- FX-DEP-004 / 005


def _has_dependencies(manifest: dict[str, Any]) -> bool:
    return any(isinstance(manifest.get(k), dict) and manifest[k] for k in _DEP_SECTIONS)


def _is_workspace_root(folder: Path) -> bool:
    if (folder / "pnpm-workspace.yaml").is_file():
        return True
    manifest = _read_json(folder / "package.json") if (folder / "package.json").is_file() else None
    return bool(manifest and manifest.get("workspaces"))


def _lockfile_covers(folder: Path, root: Path) -> bool:
    if any((folder / name).is_file() for name in LOCKFILES):
        return True
    current = folder
    while current != root and root in current.parents:
        current = current.parent
        if any((current / n).is_file() for n in LOCKFILES) and _is_workspace_root(current):
            return True
    return False


def check_missing_lockfiles(root: Path, manifests: Sequence[Path]) -> list[Finding]:
    findings = []
    for manifest_path in manifests:
        manifest = _read_json(manifest_path)
        if manifest is None or not _has_dependencies(manifest):
            continue
        if _lockfile_covers(manifest_path.parent, root):
            continue
        rel = _rel(root, manifest_path)
        findings.append(
            _finding(
                "FX-DEP-004",
                Location(kind=LocationKind.FILE, path=rel),
                f"missing-lockfile:{rel}",
                title="No lockfile for this package.json",
                description=(
                    "Without a lockfile every install can resolve different dependency versions, "
                    "including a newly published malicious or vulnerable one, and dependency "
                    "scanners can't see the exact versions you ship."
                ),
                severity=Severity.MEDIUM,
                category=Category.SUPPLY_CHAIN,
                cwe=[1357],
                owasp=["A06:2021", "A08:2021"],
                remediation=(
                    "Run `npm install` (or your package manager's install) in this folder, commit "
                    "the generated lockfile, and use `npm ci` in CI and Docker builds."
                ),
                evidence=f"{rel} has dependencies but no lockfile",
                references=["https://docs.npmjs.com/cli/configuring-npm/package-lock-json"],
            )
        )
    return findings


def check_install_scripts(root: Path, lockfiles: Sequence[Path]) -> list[Finding]:
    findings = []
    for lock_path in lockfiles:
        lock = _read_json(lock_path)
        packages = lock.get("packages") if lock else None
        if not isinstance(packages, dict):
            continue
        rel = _rel(root, lock_path)
        for key, info in sorted(packages.items()):
            if not key or not isinstance(info, dict) or not info.get("hasInstallScript"):
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            version = str(info.get("version") or "") or None
            location = Location(
                kind=LocationKind.PACKAGE, path=rel, package=name, version=version, ecosystem="npm"
            )
            findings.append(
                _finding(
                    "FX-DEP-005",
                    location,
                    f"install-script:{name}",
                    title=f"{name} runs a script when it's installed",
                    description=(
                        "This dependency has a preinstall/install/postinstall script. Install "
                        "scripts run with your user's permissions on every install and are a "
                        "common way for malicious packages to attack developers and CI."
                    ),
                    severity=Severity.LOW,
                    category=Category.SUPPLY_CHAIN,
                    cwe=[829],
                    owasp=["A08:2021"],
                    remediation=(
                        "Check that the package really needs its install script. Consider "
                        "`npm ci --ignore-scripts` in CI, allowing scripts only for packages "
                        "you trust."
                    ),
                    evidence=f"{name}@{version or '?'}: hasInstallScript",
                    confidence=Confidence.MEDIUM,
                )
            )
    return findings


def _is_one_edit_or_transposition(a: str, b: str) -> bool:
    """True when `a` and `b` differ by 1 insertion/deletion/substitution or 1 adjacent swap."""
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        diffs = [i for i in range(len(a)) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        if len(diffs) == 2:
            i, j = diffs
            return j == i + 1 and a[i] == b[j] and a[j] == b[i]
        return False
    short, long = (a, b) if len(a) < len(b) else (b, a)
    for i in range(len(short)):
        if short[i] != long[i]:
            return short[i:] == long[i + 1 :]
    return True


def _typosquat_match(name: str) -> str | None:
    lowered = name.lower()
    if "/" in lowered or lowered.startswith("@") or len(lowered) < 5:
        return None
    if lowered in TOP_NPM_PACKAGES:
        return None
    collapsed = lowered.replace("-", "")
    for target in sorted(TOP_NPM_PACKAGES):
        if len(target) < 5:
            continue
        if collapsed == target.replace("-", "") or _is_one_edit_or_transposition(lowered, target):
            return target
    return None


def check_typosquats(root: Path, manifests: Sequence[Path]) -> list[Finding]:
    """FX-DEP-006: detect package names 1 edit away from a popular npm package."""
    findings: list[Finding] = []
    for manifest_path in manifests:
        manifest = _read_json(manifest_path)
        if manifest is None:
            continue
        rel = _rel(root, manifest_path)
        for section in _DEP_SECTIONS:
            deps = manifest.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, spec in sorted(deps.items()):
                match = _typosquat_match(str(pkg_name))
                if match is None:
                    continue
                location = Location(
                    kind=LocationKind.PACKAGE,
                    ecosystem="npm",
                    package=str(pkg_name),
                    version=str(spec) or None,
                    path=rel,
                )
                findings.append(
                    _finding(
                        "FX-DEP-006",
                        location,
                        f"typosquat:{pkg_name}:{match}",
                        title=f"Possible typosquat package `{pkg_name}` (close to `{match}`)",
                        description=(
                            f"Dependency `{pkg_name}` is one edit away from the popular npm "
                            f"package `{match}`. Attackers publish near-identical names to "
                            "compromise developers who mistype a package name."
                        ),
                        severity=Severity.MEDIUM,
                        category=Category.SUPPLY_CHAIN,
                        cwe=[506, 829],
                        owasp=["A08:2021"],
                        remediation=(
                            f"Verify in {rel} that you intended `{pkg_name}` and not `{match}`."
                        ),
                        evidence=f"{pkg_name}@{spec} in {rel} ({section}) resembles {match}",
                        confidence=Confidence.MEDIUM,
                    )
                )
    return findings


def check_deprecated_packages(root: Path, lockfiles: Sequence[Path]) -> list[Finding]:
    """FX-DEP-007: detect packages marked `deprecated` in package-lock.json."""
    findings: list[Finding] = []
    for lock_path in lockfiles:
        lock = _read_json(lock_path)
        packages = lock.get("packages") if lock else None
        if not isinstance(packages, dict):
            continue
        rel = _rel(root, lock_path)
        for key, info in sorted(packages.items()):
            if not key or not isinstance(info, dict):
                continue
            dep_msg = info.get("deprecated")
            if not isinstance(dep_msg, str) or not dep_msg.strip():
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            version = str(info.get("version") or "") or None
            location = Location(
                kind=LocationKind.PACKAGE, path=rel, package=name, version=version, ecosystem="npm"
            )
            findings.append(
                _finding(
                    "FX-DEP-007",
                    location,
                    f"deprecated:{name}",
                    title=f"{name}@{version or '?'} is deprecated",
                    description=(
                        f"Package `{name}` is marked deprecated in {rel} and no longer receives "
                        "maintenance or security fixes."
                    ),
                    severity=Severity.LOW,
                    category=Category.SUPPLY_CHAIN,
                    cwe=[1104],
                    owasp=["A06:2021"],
                    remediation=(f"Upgrade or replace `{name}` following the deprecation notice."),
                    evidence=f"{name}@{version or '?'}: {dep_msg.strip()[:200]}",
                )
            )
    return findings


def check_non_registry_deps(root: Path, manifests: Sequence[Path]) -> list[Finding]:
    """FX-DEP-009: detect dependencies fetched from git URLs, tarballs or local files."""
    findings: list[Finding] = []
    for manifest_path in manifests:
        manifest = _read_json(manifest_path)
        if manifest is None:
            continue
        rel = _rel(root, manifest_path)
        for section in _DEP_SECTIONS:
            deps = manifest.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg_name, raw_spec in sorted(deps.items()):
                spec = str(raw_spec or "").strip()
                if not spec or not _NON_REGISTRY_SPEC.match(spec):
                    continue
                location = Location(
                    kind=LocationKind.PACKAGE,
                    ecosystem="npm",
                    package=str(pkg_name),
                    version=spec,
                    path=rel,
                )
                findings.append(
                    _finding(
                        "FX-DEP-009",
                        location,
                        f"non-registry:{pkg_name}:{spec}",
                        title=f"`{pkg_name}` is installed from a non-registry source",
                        description=(
                            f"Dependency `{pkg_name}` uses `{spec}`, which bypasses the npm "
                            "registry's provenance, immutability and advisory checks."
                        ),
                        severity=Severity.LOW,
                        category=Category.SUPPLY_CHAIN,
                        cwe=[829],
                        owasp=["A08:2021"],
                        remediation=(
                            "Publish or pin the package via a versioned npm registry (or verify "
                            "integrity hashes and immutable commit SHAs)."
                        ),
                        evidence=f"{pkg_name}: {spec} in {rel} ({section})",
                    )
                )
    return findings


# ---------------------------------------------------------------- FX-SEC-003


def is_env_file(name: str) -> bool:
    lowered = name.lower()
    if not (lowered == ".env" or lowered.startswith(".env.")):
        return False
    return not lowered.endswith(ENV_TEMPLATE_SUFFIXES)


def _git(root: Path, *args: str) -> tuple[int | None, str]:
    git = shutil.which("git")
    if git is None:
        return None, ""
    result = run_command([git, "-C", str(root), *args], timeout=GIT_TIMEOUT_S)
    if result.error is not None or result.timed_out:
        return None, ""
    return result.returncode, result.stdout


def _gitignore_matches(root: Path, rel: str) -> bool:
    """Fallback without git: does the project's .gitignore list this file? (approximation)"""
    path = root / ".gitignore"
    if not path.is_file():
        return False
    name = rel.rsplit("/", 1)[-1]
    ignored = False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        pattern = line[1:] if negate else line
        pattern = pattern.lstrip("/")
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern):
            ignored = not negate
    return ignored


def env_file_state(root: Path, rel: str) -> str | None:
    """'committed', 'not-ignored', or None (ignored = fine)."""
    code, _ = _git(root, "rev-parse", "--is-inside-work-tree")
    if code == 0:
        tracked, _ = _git(root, "ls-files", "--error-unmatch", "--", rel)
        if tracked == 0:
            return "committed"
        ignored, _ = _git(root, "check-ignore", "-q", "--", rel)
        return None if ignored == 0 else "not-ignored"
    return None if _gitignore_matches(root, rel) else "not-ignored"


def check_env_files(root: Path, env_files: Sequence[Path]) -> list[Finding]:
    findings = []
    for env_path in env_files:
        rel = _rel(root, env_path)
        state = env_file_state(root, rel)
        if state is None:
            continue
        committed = state == "committed"
        findings.append(
            _finding(
                "FX-SEC-003",
                Location(kind=LocationKind.FILE, path=rel),
                f"env-file:{rel}:{state}",
                title=(
                    f"{rel} is committed to git"
                    if committed
                    else f"{rel} is not listed in .gitignore"
                ),
                description=(
                    "Env files usually hold secrets (API keys, database passwords). "
                    + (
                        "This one is tracked by git, so everyone with the repository, and its "
                        "whole history, has the values."
                        if committed
                        else "Git doesn't ignore this one, so a `git add .` will commit it."
                    )
                ),
                severity=Severity.HIGH,
                category=Category.SECRETS,
                cwe=[538],
                owasp=["A05:2021"],
                remediation=(
                    (
                        "Remove it from git (`git rm --cached " + rel + "`), rotate every secret "
                        "it contained, "
                        if committed
                        else ""
                    )
                    + "add `.env*` (with `!.env.example`) to .gitignore, and keep a "
                    ".env.example with placeholder values instead."
                ),
                evidence=f"{rel}: {'tracked by git' if committed else 'not ignored by git'}",
            )
        )
    return findings


# ---------------------------------------------------------------- FX-NX-003


def looks_secret(name: str, value: str) -> bool:
    suffix = name[len("NEXT_PUBLIC_") :]
    if _SECRET_VALUE.match(value):
        return True
    return bool(_SECRET_NAME.search(suffix)) and not _PUBLIC_NAME.search(suffix)


def check_next_public_secrets(root: Path, env_files: Sequence[Path]) -> list[Finding]:
    findings = []
    for env_path in env_files:
        try:
            if env_path.stat().st_size > MAX_ENV_FILE_BYTES:
                continue
            lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as exc:
            log.warning("cannot read %s: %s", env_path, exc)
            continue
        rel = _rel(root, env_path)
        for number, line in enumerate(lines, start=1):
            match = _ENV_LINE.match(line)
            if not match:
                continue
            name, raw = match.group(1), match.group(2)
            value = raw.strip().strip("\"'")
            if not value or not looks_secret(name, value):
                continue
            location = Location(kind=LocationKind.FILE, path=rel, line_start=number)
            findings.append(
                _finding(
                    "FX-NX-003",
                    location,
                    f"{name}:{secret_digest(value)}",
                    title=f"{name} exposes a secret to the browser",
                    description=(
                        "Next.js copies every NEXT_PUBLIC_* variable into the JavaScript sent to "
                        "browsers. Anyone visiting the site can read this value."
                    ),
                    severity=Severity.HIGH,
                    category=Category.SECRETS,
                    cwe=[200],
                    owasp=["A05:2021"],
                    remediation=(
                        "Rename it without the NEXT_PUBLIC_ prefix and only use it on the server "
                        "(API routes, server components, getServerSideProps). Rotate the value, "
                        "because it has already been exposed."
                    ),
                    evidence=f"{name}={mask(value)}",
                    references=[
                        "https://nextjs.org/docs/app/guides/environment-variables"
                        "#bundling-environment-variables-for-the-browser"
                    ],
                )
            )
    return findings


# ---------------------------------------------------------------- unit


def run(target: Path, *, exclude: Sequence[str] = (), install_scripts: bool = True) -> UnitResult:
    """Run all hygiene checks on `target`. Never raises."""
    started = time.monotonic()
    if not target.is_dir():
        return UnitResult(
            status=CoverageStatus.FAILED, errors=[f"target is not a directory: {target}"]
        )
    root = target.resolve()
    try:
        files = list(_walk(root, exclude))
        manifests = [p for p in files if p.name == "package.json"]
        lockfiles = [p for p in files if p.name == "package-lock.json"]
        env_files = [p for p in files if is_env_file(p.name)]
        findings = check_missing_lockfiles(root, manifests)
        # Imported here: python_deps reuses this module's helpers (avoids a circular import).
        from flawx.checks.code import python_deps

        python = python_deps.run_checks(root, files, typosquats=install_scripts)
        findings += python.findings
        findings += check_env_files(root, env_files)
        findings += check_next_public_secrets(root, env_files)
        if install_scripts:
            findings += check_install_scripts(root, lockfiles)
            findings += check_typosquats(root, manifests)
            findings += check_deprecated_packages(root, lockfiles)
            findings += check_non_registry_deps(root, manifests)
    except OSError as exc:
        return UnitResult(
            status=CoverageStatus.FAILED,
            errors=[f"project hygiene checks failed: {exc}"],
            duration_s=time.monotonic() - started,
        )
    note = (
        f"{len(manifests)} package.json, {python.manifests} Python manifest(s), "
        f"{len(env_files)} env file(s) checked: "
        f"{len(findings)} findings"
    )
    if not install_scripts:
        note += "; install scripts not checked in this profile"
    return UnitResult(
        findings=findings,
        status=CoverageStatus.RAN,
        coverage_note=note,
        duration_s=time.monotonic() - started,
    )
