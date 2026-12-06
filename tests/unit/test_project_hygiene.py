"""Native project hygiene checks (FX-021). Temp folders only; git only when installed."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from flawx.checks.code import project_hygiene as hygiene
from flawx.models import CoverageStatus, LocationKind, Severity
from flawx.runners.base import run_command

DEMO = Path(__file__).resolve().parents[2] / "demo" / "vulnerable-express"


def write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def manifest(deps: dict[str, str] | None = None, **extra: object) -> str:
    return json.dumps({"name": "x", "dependencies": deps or {}, **extra})


@pytest.fixture
def no_git(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hygiene.shutil, "which", lambda _name: None)


def rules(root: Path, **kw: object) -> list[tuple[str, str | None]]:
    result = hygiene.run(root, **kw)  # type: ignore[arg-type]
    assert result.status is CoverageStatus.RAN, result.errors
    return sorted((f.rule_id, f.location.path) for f in result.findings)


# ---------------------------------------------------------------- FX-DEP-004


def test_hygiene_missing_lockfile(tmp_path: Path, no_git: None) -> None:
    write(tmp_path, "package.json", manifest({"express": "4.17.1"}))
    write(tmp_path, "empty/package.json", manifest())  # no dependencies: fine
    write(tmp_path, "locked/package.json", manifest({"a": "1"}))
    write(tmp_path, "locked/yarn.lock", "")
    assert rules(tmp_path) == [("FX-DEP-004", "package.json")]


def test_hygiene_workspace_root_lockfile_covers_children(tmp_path: Path, no_git: None) -> None:
    write(tmp_path, "package.json", manifest(workspaces=["apps/*"]))
    write(tmp_path, "package-lock.json", "{}")
    write(tmp_path, "apps/web/package.json", manifest({"next": "14"}))
    assert rules(tmp_path) == []


def test_hygiene_parent_lockfile_without_workspaces_does_not_count(
    tmp_path: Path, no_git: None
) -> None:
    write(tmp_path, "package.json", manifest({"a": "1"}))
    write(tmp_path, "package-lock.json", "{}")
    write(tmp_path, "web/package.json", manifest({"next": "14"}))
    assert rules(tmp_path) == [("FX-DEP-004", "web/package.json")]


def test_hygiene_skips_node_modules_and_excludes(tmp_path: Path, no_git: None) -> None:
    write(tmp_path, "node_modules/x/package.json", manifest({"a": "1"}))
    write(tmp_path, "vendor/package.json", manifest({"a": "1"}))
    assert rules(tmp_path, exclude=["vendor"]) == []


def test_hygiene_broken_package_json_is_skipped(tmp_path: Path, no_git: None) -> None:
    write(tmp_path, "package.json", "{not json")
    assert rules(tmp_path) == []


# ---------------------------------------------------------------- FX-DEP-005


def test_hygiene_install_scripts(tmp_path: Path, no_git: None) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/esbuild": {"version": "0.19.0", "hasInstallScript": True},
            "node_modules/lodash": {"version": "4.17.21"},
        },
    }
    write(tmp_path, "package.json", manifest({"esbuild": "0.19.0"}))
    write(tmp_path, "package-lock.json", json.dumps(lock))
    result = hygiene.run(tmp_path)
    (finding,) = result.findings
    assert finding.rule_id == "FX-DEP-005"
    assert finding.severity is Severity.LOW
    assert finding.location.kind is LocationKind.PACKAGE
    assert (finding.location.package, finding.location.version) == ("esbuild", "0.19.0")
    quick = hygiene.run(tmp_path, install_scripts=False)
    assert quick.findings == [] and "not checked in this profile" in quick.coverage_note


# ---------------------------------------------------------------- FX-SEC-003 (no git)


@pytest.mark.parametrize(
    ("name", "flagged"),
    [
        (".env", True),
        (".env.local", True),
        (".env.production", True),
        (".env.example", False),
        (".env.sample", False),
        ("env", False),
        (".envrc", False),
    ],
)
def test_hygiene_env_file_names(name: str, flagged: bool) -> None:
    assert hygiene.is_env_file(name) is flagged


def test_hygiene_env_not_gitignored_without_git(tmp_path: Path, no_git: None) -> None:
    write(tmp_path, ".env", "DB_PASSWORD=x\n")
    write(tmp_path, "api/.env.local", "X=1\n")
    write(tmp_path, ".env.example", "DB_PASSWORD=\n")
    assert rules(tmp_path) == [("FX-SEC-003", ".env"), ("FX-SEC-003", "api/.env.local")]
    write(tmp_path, ".gitignore", ".env*\n!.env.example\n")
    assert rules(tmp_path) == []


# ---------------------------------------------------------------- FX-SEC-003 (real git)


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_hygiene_env_with_git(tmp_path: Path) -> None:
    executable = shutil.which("git")
    assert executable is not None

    def git(*args: str) -> None:
        result = run_command([executable, "-C", str(tmp_path), *args], timeout=60)
        assert result.returncode == 0, result.stderr

    git("init", "-q")
    write(tmp_path, ".gitignore", ".env.local\n")
    write(tmp_path, ".env", "A=1\n")
    write(tmp_path, ".env.local", "A=1\n")
    write(tmp_path, ".env.production", "A=1\n")
    git("add", ".env")
    result = hygiene.run(tmp_path)
    titles = {f.location.path: f.title for f in result.findings}
    assert titles == {
        ".env": ".env is committed to git",
        ".env.production": ".env.production is not listed in .gitignore",
    }


# ---------------------------------------------------------------- FX-NX-003


ENV = """
NEXT_PUBLIC_STRIPE_SECRET_KEY=flawx-demo-fake-stripe-secret
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_123
NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOi.payload
NEXT_PUBLIC_API_URL=http://127.0.0.1:3000
NEXT_PUBLIC_ANALYTICS=ghp_abcdefghijklmnop
export NEXT_PUBLIC_DB_PASSWORD="hunter2-long-value"
NEXT_PUBLIC_EMPTY_TOKEN=
SERVER_SECRET=not-public
"""


def test_hygiene_next_public_secrets(tmp_path: Path, no_git: None) -> None:
    write(tmp_path, ".gitignore", ".env*\n")
    write(tmp_path, ".env.production", ENV)
    result = hygiene.run(tmp_path)
    found = {f.title.split()[0]: f for f in result.findings if f.rule_id == "FX-NX-003"}
    assert set(found) == {
        "NEXT_PUBLIC_STRIPE_SECRET_KEY",
        "NEXT_PUBLIC_ANALYTICS",  # value looks like a GitHub token
        "NEXT_PUBLIC_DB_PASSWORD",
    }
    stripe = found["NEXT_PUBLIC_STRIPE_SECRET_KEY"]
    assert stripe.evidence == "NEXT_PUBLIC_STRIPE_SECRET_KEY=flaw****"
    assert stripe.location.line_start == 2
    dumped = " ".join(f.model_dump_json() for f in result.findings)
    for secret in ("flawx-demo-fake-stripe-secret", "ghp_abcdefghijklmnop", "hunter2-long-value"):
        assert secret not in dumped


def test_hygiene_target_must_be_directory(tmp_path: Path) -> None:
    assert hygiene.run(tmp_path / "missing").status is CoverageStatus.FAILED


# ---------------------------------------------------------------- demo


def test_hygiene_demo_finds_expected_native_entries() -> None:
    expected = json.loads((DEMO / "expected-findings.json").read_text(encoding="utf-8"))
    wanted = [e for e in expected["expected"] if e["mode"] == "code" and e["tool"] == "native"]
    result = hygiene.run(DEMO, exclude=["node_modules"])
    for entry in wanted:
        assert any(
            f.rule_id == entry["rule_id"]
            and f.location.path == entry["path"]
            and entry.get("snippet", "") in (f.evidence or "")
            for f in result.findings
        ), entry


def test_hygiene_typosquats_deprecated_and_non_registry(tmp_path: Path, no_git: None) -> None:
    write(
        tmp_path,
        "package.json",
        json.dumps(
            {
                "dependencies": {
                    "lodahs": "^4.17.21",
                    "crossenv": "^1.0.0",
                    "express": "^4.19.2",
                    "@myorg/expres": "^1.0.0",
                    "custom-fork": "git+https://github.com/evil/fork.git#main",
                    "tar-dep": "https://example.invalid/pkg.tgz",
                    "local-pkg": "file:../vendor/pkg",
                    "ws-pkg": "workspace:*",
                }
            }
        ),
    )
    write(
        tmp_path,
        "package-lock.json",
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/request": {
                        "version": "2.88.2",
                        "deprecated": "request has been deprecated, see https://github.com/request/request/issues/3142",
                    },
                    "node_modules/express": {"version": "4.19.2"},
                },
            }
        ),
    )

    result = hygiene.run(tmp_path)
    by_rule = {}
    for f in result.findings:
        by_rule.setdefault(f.rule_id, []).append(f)

    typos = {f.location.package for f in by_rule["FX-DEP-006"]}
    assert typos == {"lodahs", "crossenv"}

    deprecated = [f.location.package for f in by_rule["FX-DEP-007"]]
    assert deprecated == ["request"]
    assert "deprecated" in (by_rule["FX-DEP-007"][0].evidence or "")

    non_reg = {f.location.package for f in by_rule["FX-DEP-009"]}
    assert non_reg == {"custom-fork", "tar-dep", "local-pkg"}

    # Quick profile skips S-profile supply-chain checks (install scripts, typosquats, etc.).
    quick = hygiene.run(tmp_path, install_scripts=False)
    assert not any(
        f.rule_id in ("FX-DEP-005", "FX-DEP-006", "FX-DEP-007", "FX-DEP-009")
        for f in quick.findings
    )


def test_hygiene_top_npm_packages_do_not_flag_each_other_or_demo() -> None:
    for pkg in hygiene.TOP_NPM_PACKAGES:
        assert hygiene._typosquat_match(pkg) is None
    demo_findings = hygiene.run(DEMO, exclude=["node_modules"]).findings
    assert not any(f.rule_id == "FX-DEP-006" for f in demo_findings)
