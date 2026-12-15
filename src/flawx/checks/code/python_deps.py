"""Python dependency hygiene: unpinned requirements, missing lockfiles, PyPI typosquats. FX-098.

Part of the `project-hygiene` unit (called from `project_hygiene.run`), same rule IDs as npm:

- **FX-DEP-004** (medium): a `requirements*.txt` (or `requirements/*.txt`) with packages that
  aren't pinned to one exact version (`==` / `===`, no wildcard); a `pyproject.toml` with
  dependencies, or a `Pipfile`, with no lockfile (`poetry.lock`, `uv.lock`, `pdm.lock`,
  `pylock*.toml`, `Pipfile.lock`) in its folder or a parent folder inside the project.
  A `pyproject.toml` next to a fully pinned `requirements*.txt` (pip-tools style) counts as locked.
- **FX-DEP-006** (medium, standard/deep): dependency names one edit away from a popular PyPI
  package (names compared after PEP 503 normalization).

Pure file reading (stdlib `tomllib`), no subprocess, no network.
"""

from __future__ import annotations

import logging
import re
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from flawx.checks.code.project_hygiene import _finding, _is_one_edit_or_transposition, _rel
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

log = logging.getLogger(__name__)

PY_LOCKFILES = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "pylock.toml")
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_LISTED = 8  # unpinned names quoted in the evidence

_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$")
_EXACT_PIN = re.compile(r"^===?\s*[^\s,*]+$")

# Popular PyPI packages (normalized names). Includes legitimate packages whose names are one edit
# apart from each other (e.g. scipy/scapy/scrapy, psycopg/psycopg2, pymysql/pymssql), so neither
# is reported as a typosquat of the other.
_TOP_PYPI_NAMES = """
    aiofiles aiohttp aiomysql alembic anthropic ansible anyio argon2-cffi arrow asyncpg attrs
    awscli azure-storage-blob bcrypt beautifulsoup4 black bleach boto3 botocore bottle cachetools
    celery certifi cffi chardet cchardet charset-normalizer cherrypy click colorama coverage
    cryptography dash datasets django django-cors-headers django-environ django-filter
    djangorestframework docker elasticsearch eventlet fabric fabric2 falcon fastapi filelock
    flake8 flask flask-cors flask-login flask-sqlalchemy flask-wtf gensim gevent google-auth
    google-cloud-storage gradio greenlet grpcio gunicorn html5lib httplib2 httpx huggingface-hub
    hypothesis idna imageio importlib-metadata iniconfig ipykernel ipython isort itsdangerous
    jinja jinja2 jmespath joblib jsonschema jupyter keras kombu kubernetes langchain lightgbm
    loguru lxml mako markdown markdown2 markupsafe marshmallow matplotlib mistune mongoengine
    motor mypy mysqlclient networkx nltk nose2 notebook numba numpy oauthlib openai openpyxl
    opencv-python orjson packaging paho-mqtt pandas paramiko passlib peewee pexpect pika pillow
    pip pipenv platformdirs plotly pluggy poetry prettytable protobuf psutil psycopg psycopg2
    psycopg2-binary pyaml pyarrow pycparser pycryptodome pycryptodomex pydantic pydantic-settings
    pyinstaller pyjwt pylint pymongo pymssql pymysql pyodbc pyopenssl pyparsing pypdf pyramid
    pyserial pytest pytest-asyncio pytest-cov pytest-xdist python-dateutil python-dotenv
    python-jose python-multipart pywin32 pyyaml redis reportlab requests requests-oauthlib rich
    ruff s3transfer sanic scapy scikit-image scikit-learn scipy scrapy seaborn selenium
    sendgrid sentry-sdk setuptools simplejson spacy sphinx sqlalchemy sqlparse starlette
    streamlit structlog stripe sympy tabulate tenacity tensorflow termcolor tokenizers tomli
    tomlkit torch torchvision tornado tortoise-orm tox tqdm transformers twilio typer
    typing-extensions ujson unicorn urllib3 uvicorn virtualenv websocket-client websockets
    werkzeug wheel wtforms xgboost xlrd xmltodict
"""
TOP_PYPI_PACKAGES = frozenset(_TOP_PYPI_NAMES.split())


def normalize(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(frozen=True)
class Requirement:
    name: str
    spec: str  # version specifier without extras/markers, "" if none
    manifest: Path
    section: str


# ---------------------------------------------------------------- manifest discovery


def is_requirements_file(path: Path) -> bool:
    name = path.name.lower()
    if not name.endswith(".txt"):
        return False
    return name.startswith("requirements") or path.parent.name.lower() == "requirements"


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_MANIFEST_BYTES:
            log.warning("skipping %s: larger than %d bytes", path, MAX_MANIFEST_BYTES)
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.warning("cannot read %s: %s", path, exc)
        return None


def _read_toml(path: Path) -> dict[str, Any] | None:
    text = _read_text(path)
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        log.warning("cannot parse %s: %s", path, exc)
        return None


# ---------------------------------------------------------------- parsing


def _logical_lines(text: str) -> Iterator[str]:
    """requirements.txt lines with `\\` continuations joined and comments removed."""
    pending = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line = pending + line
        pending = ""
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if line:
            yield line
    if pending.strip():
        yield pending.strip()


def parse_requirement(line: str) -> tuple[str, str] | None:
    """`name[extras] spec ; marker` -> (name, spec). None for options, URLs, paths."""
    if line.startswith("-") or "://" in line or line.startswith((".", "/", "~")):
        return None
    if re.search(r"\s@\s", line) or re.match(r"^[^\s;]+@", line):
        return None  # direct reference (PEP 508 `name @ url`)
    requirement = line.split(";", 1)[0].strip()
    requirement = re.split(r"\s--", requirement, maxsplit=1)[0].strip()  # per-line --hash=...
    match = _NAME.match(requirement)
    if match is None:
        return None
    return match.group(1), match.group(3).strip()


def requirements_from_txt(path: Path) -> list[Requirement]:
    text = _read_text(path)
    if text is None:
        return []
    out = []
    for line in _logical_lines(text):
        parsed = parse_requirement(line)
        if parsed is not None:
            out.append(Requirement(parsed[0], parsed[1], path, "requirements"))
    return out


def _pep508_list(values: Any, path: Path, section: str) -> list[Requirement]:
    out: list[Requirement] = []
    if not isinstance(values, list):
        return out
    for value in values:
        if isinstance(value, str):
            parsed = parse_requirement(value.strip())
            if parsed is not None:
                out.append(Requirement(parsed[0], parsed[1], path, section))
    return out


def _poetry_table(values: Any, path: Path, section: str) -> list[Requirement]:
    out: list[Requirement] = []
    if not isinstance(values, dict):
        return out
    for name, spec in values.items():
        if str(name).lower() == "python":
            continue
        version = spec.get("version", "") if isinstance(spec, dict) else str(spec)
        out.append(Requirement(str(name), str(version), path, section))
    return out


def requirements_from_pyproject(path: Path, data: dict[str, Any]) -> list[Requirement]:
    reqs: list[Requirement] = []
    project = data.get("project")
    if isinstance(project, dict):
        reqs += _pep508_list(project.get("dependencies"), path, "project.dependencies")
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group, values in optional.items():
                reqs += _pep508_list(values, path, f"project.optional-dependencies.{group}")
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group, values in groups.items():
            reqs += _pep508_list(values, path, f"dependency-groups.{group}")
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        reqs += _poetry_table(poetry.get("dependencies"), path, "tool.poetry.dependencies")
        reqs += _poetry_table(poetry.get("dev-dependencies"), path, "tool.poetry.dev-dependencies")
        poetry_groups = poetry.get("group")
        if isinstance(poetry_groups, dict):
            for group, table in poetry_groups.items():
                deps = table.get("dependencies") if isinstance(table, dict) else None
                reqs += _poetry_table(deps, path, f"tool.poetry.group.{group}.dependencies")
    return reqs


def requirements_from_pipfile(path: Path, data: dict[str, Any]) -> list[Requirement]:
    reqs: list[Requirement] = []
    for section in ("packages", "dev-packages"):
        table = data.get(section)
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            version = spec.get("version", "") if isinstance(spec, dict) else str(spec)
            reqs.append(Requirement(str(name), "" if version == "*" else version, path, section))
    return reqs


def is_exact_pin(spec: str) -> bool:
    return bool(_EXACT_PIN.match(spec.strip()))


# ---------------------------------------------------------------- FX-DEP-004


def _lock_covers(folder: Path, root: Path) -> bool:
    current = folder
    while True:
        if any((current / name).is_file() for name in PY_LOCKFILES):
            return True
        if any(current.glob("pylock.*.toml")):
            return True
        if current == root or root not in current.parents:
            return False
        current = current.parent


_DEP004_DESCRIPTION = (
    "Without exact pins or a lockfile every install can resolve different dependency versions, "
    "including a newly published malicious or vulnerable one, and dependency scanners can't see "
    "the exact versions you ship."
)
_DEP004_REFERENCES = (
    "https://pip.pypa.io/en/stable/topics/repeatable-installs/",
    "https://packaging.python.org/en/latest/specifications/pylock-toml/",
)


def check_unpinned_requirements(root: Path, txt_files: Sequence[Path]) -> list[Finding]:
    findings = []
    for path in txt_files:
        unpinned = [r for r in requirements_from_txt(path) if not is_exact_pin(r.spec)]
        if not unpinned:
            continue
        rel = _rel(root, path)
        listed = ", ".join(f"{r.name}{r.spec}" for r in unpinned[:MAX_LISTED])
        more = f" and {len(unpinned) - MAX_LISTED} more" if len(unpinned) > MAX_LISTED else ""
        findings.append(
            _finding(
                "FX-DEP-004",
                Location(kind=LocationKind.FILE, path=rel),
                f"unpinned-requirements:{rel}",
                title=f"{len(unpinned)} unpinned package(s) in {path.name}",
                description=_DEP004_DESCRIPTION,
                severity=Severity.MEDIUM,
                category=Category.SUPPLY_CHAIN,
                cwe=[1357],
                owasp=["A06:2021", "A08:2021"],
                remediation=(
                    "Pin every package to one version (`flask==3.1.0`). Keep loose ranges in a "
                    "`requirements.in` and generate the pinned file with `pip-compile "
                    "--generate-hashes` (pip-tools) or `uv pip compile`, or use Poetry/uv/PDM "
                    "lockfiles. Install with `pip install --require-hashes -r requirements.txt`."
                ),
                evidence=f"{rel}: {listed}{more}",
                references=_DEP004_REFERENCES,
            )
        )
    return findings


def _fully_pinned_requirements_next_to(folder: Path, txt_files: Sequence[Path]) -> bool:
    for path in txt_files:
        if path.parent != folder:
            continue
        reqs = requirements_from_txt(path)
        if reqs and all(is_exact_pin(r.spec) for r in reqs):
            return True
    return False


def check_missing_python_lockfiles(
    root: Path, manifests: Sequence[tuple[Path, list[Requirement]]], txt_files: Sequence[Path]
) -> list[Finding]:
    findings = []
    for path, reqs in manifests:
        if not reqs or _lock_covers(path.parent, root):
            continue
        if path.name == "pyproject.toml" and _fully_pinned_requirements_next_to(
            path.parent, txt_files
        ):
            continue
        rel = _rel(root, path)
        tool = "pipenv lock" if path.name == "Pipfile" else "uv lock` / `poetry lock` / `pdm lock"
        findings.append(
            _finding(
                "FX-DEP-004",
                Location(kind=LocationKind.FILE, path=rel),
                f"missing-lockfile:{rel}",
                title=f"No lockfile for this {path.name}",
                description=_DEP004_DESCRIPTION,
                severity=Severity.MEDIUM,
                category=Category.SUPPLY_CHAIN,
                cwe=[1357],
                owasp=["A06:2021", "A08:2021"],
                remediation=(
                    f"Run `{tool}` in this folder, commit the generated lockfile, and install "
                    "from it in CI and Docker builds (`uv sync --locked`, `poetry install "
                    "--sync`, `pipenv install --deploy`)."
                ),
                evidence=f"{rel} declares {len(reqs)} dependencies but has no lockfile",
                references=_DEP004_REFERENCES,
            )
        )
    return findings


# ---------------------------------------------------------------- FX-DEP-006


def typosquat_match(name: str) -> str | None:
    normalized = normalize(name)
    if len(normalized) < 5 or normalized in TOP_PYPI_PACKAGES:
        return None
    collapsed = normalized.replace("-", "")
    for target in sorted(TOP_PYPI_PACKAGES):
        if len(target) < 5:
            continue
        if collapsed == target.replace("-", "") or _is_one_edit_or_transposition(
            normalized, target
        ):
            return target
    return None


def check_pypi_typosquats(root: Path, reqs: Iterable[Requirement]) -> list[Finding]:
    findings = []
    seen: set[tuple[str, str]] = set()
    for req in reqs:
        match = typosquat_match(req.name)
        rel = _rel(root, req.manifest)
        if match is None or (rel, normalize(req.name)) in seen:
            continue
        seen.add((rel, normalize(req.name)))
        location = Location(
            kind=LocationKind.PACKAGE,
            ecosystem="pypi",
            package=req.name,
            version=req.spec or None,
            path=rel,
        )
        findings.append(
            _finding(
                "FX-DEP-006",
                location,
                f"typosquat:{normalize(req.name)}:{match}",
                title=f"Possible typosquat package `{req.name}` (close to `{match}`)",
                description=(
                    f"Dependency `{req.name}` is one edit away from the popular PyPI package "
                    f"`{match}`. Attackers publish near-identical names to compromise developers "
                    "who mistype a package name."
                ),
                severity=Severity.MEDIUM,
                category=Category.SUPPLY_CHAIN,
                cwe=[506, 829],
                owasp=["A08:2021"],
                remediation=(
                    f"Verify in {rel} that you intended `{req.name}` and not `{match}`; check the "
                    "package page on pypi.org (author, history, downloads) before installing."
                ),
                evidence=f"{req.name}{req.spec} in {rel} ({req.section}) resembles {match}",
                confidence=Confidence.MEDIUM,
                references=[f"https://pypi.org/project/{normalize(req.name)}/"],
            )
        )
    return findings


# ---------------------------------------------------------------- entry point


@dataclass
class PythonDepsResult:
    findings: list[Finding]
    manifests: int


def run_checks(root: Path, files: Sequence[Path], *, typosquats: bool) -> PythonDepsResult:
    """All Python dependency checks over the already-walked project `files`."""
    txt_files = [p for p in files if is_requirements_file(p)]
    manifests: list[tuple[Path, list[Requirement]]] = []
    for path in files:
        if path.name == "pyproject.toml":
            data = _read_toml(path)
            if data is not None:
                manifests.append((path, requirements_from_pyproject(path, data)))
        elif path.name == "Pipfile":
            data = _read_toml(path)
            if data is not None:
                manifests.append((path, requirements_from_pipfile(path, data)))

    findings = check_unpinned_requirements(root, txt_files)
    findings += check_missing_python_lockfiles(root, manifests, txt_files)
    if typosquats:
        all_reqs = [r for p in txt_files for r in requirements_from_txt(p)]
        all_reqs += [r for _, reqs in manifests for r in reqs]
        findings += check_pypi_typosquats(root, all_reqs)
    return PythonDepsResult(findings=findings, manifests=len(txt_files) + len(manifests))
