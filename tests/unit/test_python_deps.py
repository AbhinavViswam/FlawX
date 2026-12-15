"""Python dependency hygiene (FX-098): unpinned requirements, missing lockfiles, PyPI typosquats."""

from __future__ import annotations

from pathlib import Path

import pytest

from flawx.checks.code import project_hygiene, python_deps
from flawx.models import CoverageStatus, LocationKind


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file())


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("flask==3.1.0", ("flask", "==3.1.0")),
        ("Django[argon2] >= 4.2 ; python_version >= '3.10'", ("Django", ">= 4.2")),
        ("requests", ("requests", "")),
        ("pkg==1.0 --hash=sha256:abc", ("pkg", "==1.0")),
        ("-r base.txt", None),
        ("--index-url https://example.com/simple", None),
        ("git+https://github.com/x/y.git#egg=y", None),
        ("mylib @ https://example.com/mylib.whl", None),
        ("./local/pkg", None),
    ],
)
def test_python_deps_parse_requirement(line: str, expected: tuple[str, str] | None) -> None:
    assert python_deps.parse_requirement(line) == expected


@pytest.mark.parametrize(
    ("spec", "pinned"),
    [("==1.2.3", True), ("===1.0", True), ("==1.*", False), (">=1.0", False), ("", False)],
)
def test_python_deps_exact_pin(spec: str, pinned: bool) -> None:
    assert python_deps.is_exact_pin(spec) is pinned


def test_python_deps_requirements_continuations_and_comments(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        "requirements.txt",
        "# comment\nflask==3.1.0 \\\n    --hash=sha256:aaa \\\n    --hash=sha256:bbb\n"
        "requests>=2  # loose\n",
    )
    reqs = python_deps.requirements_from_txt(path)
    assert [(r.name, r.spec) for r in reqs] == [("flask", "==3.1.0"), ("requests", ">=2")]


def test_python_deps_unpinned_requirements_reported_once_per_file(tmp_path: Path) -> None:
    write(tmp_path, "requirements.txt", "flask\nrequests>=2.31\ndjango==5.1.4\n")
    write(tmp_path, "requirements-dev.txt", "pytest==8.3.4\n")
    findings = python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "FX-DEP-004"
    assert finding.location.path == "requirements.txt"
    assert finding.evidence == "requirements.txt: flask, requests>=2.31"


def test_python_deps_requirements_folder_counts(tmp_path: Path) -> None:
    write(tmp_path, "requirements/base.txt", "flask\n")
    findings = python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings
    assert [f.location.path for f in findings] == ["requirements/base.txt"]


PYPROJECT = """
[project]
name = "app"
dependencies = ["fastapi>=0.110", "uvicorn[standard]"]
"""


def test_python_deps_pyproject_without_lock(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", PYPROJECT)
    findings = python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings
    assert [(f.rule_id, f.title) for f in findings] == [
        ("FX-DEP-004", "No lockfile for this pyproject.toml")
    ]


@pytest.mark.parametrize("lockfile", ["uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"])
def test_python_deps_pyproject_with_lock_ok(tmp_path: Path, lockfile: str) -> None:
    write(tmp_path, "pyproject.toml", PYPROJECT)
    write(tmp_path, lockfile, "")
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings == []


def test_python_deps_workspace_lock_in_parent_ok(tmp_path: Path) -> None:
    write(tmp_path, "uv.lock", "")
    write(tmp_path, "packages/api/pyproject.toml", PYPROJECT)
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings == []


def test_python_deps_pyproject_with_pinned_requirements_ok(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", PYPROJECT)
    write(tmp_path, "requirements.txt", "fastapi==0.115.6\nuvicorn==0.34.0\n")
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings == []


def test_python_deps_pyproject_without_dependencies_ok(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", '[project]\nname = "lib"\n[tool.ruff]\nline-length = 100\n')
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings == []


def test_python_deps_pipfile_without_lock(tmp_path: Path) -> None:
    write(tmp_path, "Pipfile", '[packages]\nflask = "*"\n[dev-packages]\npytest = "*"\n')
    findings = python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings
    assert [f.title for f in findings] == ["No lockfile for this Pipfile"]
    write(tmp_path, "Pipfile.lock", "{}")
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings == []


def test_python_deps_invalid_toml_is_skipped(tmp_path: Path) -> None:
    write(tmp_path, "pyproject.toml", "[project\nname = ")
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=True).findings == []


@pytest.mark.parametrize(
    ("name", "target"),
    [
        ("reqeusts", "requests"),
        ("djnago", "django"),
        ("python_dateutil", None),
        ("Flask", None),
        ("py-yaml", "pyyaml"),
        ("scapy", None),
        ("psycopg", None),
        ("left-pad", None),
    ],
)
def test_python_deps_typosquat_match(name: str, target: str | None) -> None:
    assert python_deps.typosquat_match(name) == target


def test_python_deps_typosquats_from_all_manifests(tmp_path: Path) -> None:
    write(tmp_path, "requirements.txt", "reqeusts==2.31.0\nflask==3.1.0\n")
    write(
        tmp_path,
        "pyproject.toml",
        '[project]\nname = "a"\ndependencies = ["djnago>=5"]\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nnumpyy = "^2"\n',
    )
    write(tmp_path, "uv.lock", "")
    findings = python_deps.run_checks(tmp_path, files(tmp_path), typosquats=True).findings
    squats = sorted((f.location.package, f.location.path) for f in findings)
    assert squats == [
        ("djnago", "pyproject.toml"),
        ("numpyy", "pyproject.toml"),
        ("reqeusts", "requirements.txt"),
    ]
    assert all(f.rule_id == "FX-DEP-006" for f in findings)
    assert all(f.location.kind is LocationKind.PACKAGE for f in findings)
    assert all(f.location.ecosystem == "pypi" for f in findings)


def test_python_deps_typosquats_off_in_quick_profile(tmp_path: Path) -> None:
    write(tmp_path, "requirements.txt", "reqeusts==2.31.0\n")
    assert python_deps.run_checks(tmp_path, files(tmp_path), typosquats=False).findings == []


def test_python_deps_wired_into_project_hygiene_unit(tmp_path: Path) -> None:
    write(tmp_path, "requirements.txt", "flask\nreqeusts==1.0\n")
    result = project_hygiene.run(tmp_path)
    assert result.status is CoverageStatus.RAN
    assert sorted(f.rule_id for f in result.findings) == ["FX-DEP-004", "FX-DEP-006"]
    assert "1 Python manifest(s)" in result.coverage_note
    quick = project_hygiene.run(tmp_path, install_scripts=False)
    assert [f.rule_id for f in quick.findings] == ["FX-DEP-004"]
