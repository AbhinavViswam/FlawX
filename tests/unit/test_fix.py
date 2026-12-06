"""Safe-fix patches (FX-071). Projects built in tmp_path; the patch is never applied by FlawX."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from flawx.cli import app
from flawx.core.fingerprint import compute_fingerprint
from flawx.core.fix import (
    add_dependency,
    bump_spec,
    fix_cookie_flags,
    fix_helmet,
    fix_target,
    plan_fixes,
)
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity

MANIFEST = (
    '{\n  "name": "x",\n  "dependencies": {\n    "express": "^4.17.1",\n    "qs": "6.7.0"\n  }\n}\n'
)


def dep(package: str, version: str, fixed: str) -> Finding:
    loc = Location(
        kind=LocationKind.PACKAGE,
        path="package-lock.json",
        package=package,
        version=version,
        fixed_version=fixed,
        ecosystem="npm",
    )
    return Finding(
        fingerprint=compute_fingerprint("FX-DEP-001", loc, f"{package}{fixed}"),
        rule_id="FX-DEP-001",
        title="t",
        description="d",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.DEPENDENCY,
        cwe=[],
        owasp=[],
        location=loc,
        remediation="r",
        references=[],
        sources=["trivy"],
    )


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            'res.cookie("t", v);',
            'res.cookie("t", v, { httpOnly: true, secure: process.env.NODE_ENV === "production", '
            'sameSite: "lax" });',
        ),
        (
            'res.cookie("t", v, { maxAge: 1000, httpOnly: true });',
            'res.cookie("t", v, { secure: process.env.NODE_ENV === "production", sameSite: "lax", '
            "maxAge: 1000, httpOnly: true });",
        ),
        ('res.cookie("t", v, opts);', 'res.cookie("t", v, opts);'),  # variable: left alone
        (
            'res.cookie("t", v, { httpOnly: true, secure: true, sameSite: "strict" });',
            'res.cookie("t", v, { httpOnly: true, secure: true, sameSite: "strict" });',
        ),
        ('res.clearCookie("t");', 'res.clearCookie("t");'),
    ],
)
def test_fix_cookie_flags(before: str, after: str) -> None:
    assert fix_cookie_flags(before)[0] == after


def test_fix_helmet_cjs_esm_and_existing() -> None:
    cjs = 'const express = require("express");\n// helmet is missing\nconst app = express();\n'
    new, name = fix_helmet(cjs)
    assert name == "app"
    assert new == (
        'const express = require("express");\nconst helmet = require("helmet");\n'
        "// helmet is missing\nconst app = express();\napp.use(helmet());\n"
    )
    esm = 'import express from "express";\r\nconst server = express();\r\n'
    new, name = fix_helmet(esm)
    assert name == "server" and 'import helmet from "helmet";\r\n' in new
    assert "server.use(helmet());" in new
    used = 'const helmet = require("helmet");\nconst app = express();\n'
    assert fix_helmet(used) == (used, None)
    assert fix_helmet("const x = 1;\n") == ("const x = 1;\n", None)


def test_fix_add_dependency_keeps_formatting() -> None:
    out = add_dependency(MANIFEST, "helmet", "^8.0.0")
    assert out is not None and json.loads(out)["dependencies"]["helmet"] == "^8.0.0"
    assert '    "helmet": "^8.0.0",\n    "express"' in out
    assert add_dependency(out, "helmet", "^8.0.0") is None  # already there
    empty = add_dependency('{"dependencies": {}}', "helmet", "^8.0.0")
    assert empty is not None and json.loads(empty) == {"dependencies": {"helmet": "^8.0.0"}}
    assert add_dependency("{broken", "helmet", "1") is None


@pytest.mark.parametrize(
    ("current", "fixed", "target"),
    [
        ("4.17.15", "4.17.19", "4.17.19"),
        ("4.17.1", "4.19.2, 5.0.0-beta.3", "4.19.2"),
        ("6.7.0", "6.10.3, 6.9.7, 6.7.3", "6.7.3"),
        ("8.5.1", "9.0.0", "9.0.0"),
        ("4.17.15", ">=4.17.19", "4.17.19"),
        ("1.0.0", "0.9.0", None),
        ("1.0.0", "", None),
    ],
)
def test_fix_target(current: str, fixed: str, target: str | None) -> None:
    assert fix_target(current, fixed) == target


@pytest.mark.parametrize(
    ("spec", "target", "new"),
    [
        ("^4.17.1", "4.20.0", "^4.20.0"),
        ("~1.2.3", "1.2.9", "~1.2.9"),
        ("6.7.0", "6.7.3", "6.7.3"),
        ("^5.0.0", "4.20.0", None),  # already newer
        ("1.x || 2.x", "2.1.0", None),
        ("github:user/repo", "1.0.0", None),
    ],
)
def test_fix_bump_spec(spec: str, target: str, new: str | None) -> None:
    assert bump_spec(spec, target) == new


def test_fix_plan_end_to_end(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(MANIFEST, encoding="utf-8")
    (tmp_path / "server.js").write_text(
        'const express = require("express");\nconst app = express();\n'
        'app.get("/", (req, res) => res.cookie("sid", "x"));\n',
        encoding="utf-8",
    )
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "i.js").write_text(
        'res.cookie("a", 1);\nconst app = express();\n', encoding="utf-8"
    )
    findings = [
        dep("express", "4.17.1", "4.19.2, 5.0.0"),
        dep("express", "4.17.1", "4.20.0"),
        dep("qs", "6.7.0", "6.7.3"),
        dep("body-parser", "1.19.0", "1.20.3"),  # transitive: not in package.json
    ]
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    plan = plan_fixes(tmp_path, findings, ["node_modules"])
    assert {(c.fixer, c.path) for c in plan.changes} == {
        ("helmet", "server.js"),
        ("cookie-flags", "server.js"),
        ("helmet", "package.json"),
        ("dependency-bump", "package.json"),
    }
    summaries = {c.summary for c in plan.changes}
    assert "express ^4.17.1 -> ^4.20.0" in summaries and "qs 6.7.0 -> 6.7.3" in summaries
    patch = plan.patch()
    assert patch.startswith("--- a/package.json\n+++ b/package.json\n")
    assert "+++ b/server.js" in patch and "node_modules" not in patch
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before  # dry run


def test_fix_cli_writes_patch_only(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text('res.cookie("a", b);\n', encoding="utf-8")
    result = CliRunner().invoke(app, ["fix", str(tmp_path)], terminal_width=200)
    assert result.exit_code == 0, result.output
    assert "no dependency bumps" in result.output and "Nothing was changed" in result.output
    patch = (tmp_path / ".flawx" / "flawx-fix.patch").read_text(encoding="utf-8")
    assert "httpOnly: true" in patch
    assert (tmp_path / "app.js").read_text(encoding="utf-8") == 'res.cookie("a", b);\n'
    clean = tmp_path / "clean"
    clean.mkdir()
    assert "Nothing to fix" in CliRunner().invoke(app, ["fix", str(clean)]).output
    missing = CliRunner().invoke(app, ["fix", str(clean), "--from", str(clean / "no.json")])
    assert missing.exit_code == 2
