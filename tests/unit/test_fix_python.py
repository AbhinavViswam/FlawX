"""Python safe-fix patches (FX-107). Pure text in, text out; plan tests use tmp_path."""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from flawx.core.fingerprint import compute_fingerprint
from flawx.core.fix import plan_fixes
from flawx.core.fix_python import bump_requirements, fix_python_source
from flawx.models import Category, Confidence, Finding, Location, LocationKind, Severity


def src(text: str) -> str:
    return textwrap.dedent(text).lstrip()


def fixed(text: str, filename: str = "app.py") -> tuple[str, set[str]]:
    new, fixes = fix_python_source(src(text), filename)
    ast.parse(new)  # every patched file must still be valid Python
    return new, {f.fixer for f in fixes}


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("data = yaml.load(fh)\n", "data = yaml.safe_load(fh)\n"),
        ("data = yaml.load(fh, Loader=yaml.Loader)\n", "data = yaml.safe_load(fh)\n"),
        ("data = yaml.load(fh, yaml.FullLoader)\n", "data = yaml.safe_load(fh)\n"),
        ("docs = yaml.load_all(fh, Loader=yaml.UnsafeLoader)\n", "docs = yaml.safe_load_all(fh)\n"),
        ("data = yaml.load(fh, Loader=yaml.SafeLoader)\n", None),  # already safe
        ("data = loader.load(fh)\n", None),  # not yaml
    ],
)
def test_fix_python_yaml_safe_load(before: str, after: str | None) -> None:
    new, fixers = fixed("import yaml\n" + before)
    assert new == "import yaml\n" + (after or before)
    assert fixers == ({"yaml-safe-load"} if after else set())


def test_fix_python_yaml_alias() -> None:
    new, _ = fixed("import yaml as y\nd = y.load(s)\n")
    assert new == "import yaml as y\nd = y.safe_load(s)\n"


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("requests.get(url, verify=False)", "requests.get(url)"),
        ("requests.get(url, verify=False, timeout=5)", "requests.get(url, timeout=5)"),
        ("httpx.Client(verify=False)", "httpx.Client()"),
        ("session.post(url, json=d,\n    verify=False,\n)", "session.post(url, json=d,\n)"),
        ("requests.get(url, verify=True)", None),
        ("thing.check(verify=False)", None),  # not an HTTP client
    ],
)
def test_fix_python_tls_verify(before: str, after: str | None) -> None:
    new, fixers = fixed(f"import requests\nr = {before}\n")
    assert new == f"import requests\nr = {after or before}\n"
    assert fixers == ({"tls-verify"} if after else set())


def test_fix_python_debug_flask_run_adds_import_os() -> None:
    new, fixers = fixed(
        '''
        """App."""
        from __future__ import annotations
        from flask import Flask
        app = Flask(__name__)
        if __name__ == "__main__":
            app.run(debug=True)
        '''
    )
    assert fixers == {"debug-off"}
    assert new.splitlines()[:3] == ['"""App."""', "from __future__ import annotations", "import os"]
    assert 'app.run(debug=os.environ.get("FLASK_DEBUG") == "1")' in new


def test_fix_python_debug_settings_and_cookie_settings() -> None:
    new, fixers = fixed(
        """
        import os
        DEBUG = True
        SESSION_COOKIE_SECURE = False
        CSRF_COOKIE_SECURE = False
        INSTALLED_APPS = ["django.contrib.admin"]
        """,
        "proj/settings/base.py",
    )
    assert fixers == {"debug-off", "cookie-flags"}
    assert new.count("import os") == 1
    assert 'DEBUG = os.environ.get("DJANGO_DEBUG") == "1"' in new
    assert "SESSION_COOKIE_SECURE = True" in new and "CSRF_COOKIE_SECURE = True" in new
    flask_new, _ = fixed("DEBUG = True\n", "config.py")
    assert flask_new == 'import os\nDEBUG = os.environ.get("FLASK_DEBUG") == "1"\n'
    other, fixers = fixed("DEBUG = True\n", "views.py")  # not a settings/config module
    assert other == "DEBUG = True\n" and fixers == set()


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (
            'resp.set_cookie("sid", token)',
            'resp.set_cookie("sid", token, httponly=True, secure=True, samesite="Lax")',
        ),
        (
            'resp.set_cookie("sid", token, httponly=True, max_age=60)',
            'resp.set_cookie("sid", token, httponly=True, max_age=60, secure=True, samesite="Lax")',
        ),
        ('resp.set_cookie(key="sid", value=t)', None),  # handled below: key= keyword
        ('resp.set_cookie("sid", t, httponly=True, secure=True, samesite="Strict")', None),
        ('resp.set_cookie("sid", t, **opts)', None),
        ('resp.set_cookie("sid", t, 3600)', None),  # positional max_age: unusual, left alone
    ],
)
def test_fix_python_set_cookie(before: str, after: str | None) -> None:
    new, fixers = fixed(f"{before}\n")
    if before.startswith('resp.set_cookie(key="sid"'):
        assert new.startswith('resp.set_cookie(key="sid", value=t, httponly=True')
        return
    assert new == f"{after or before}\n"
    assert fixers == ({"cookie-flags"} if after else set())


def test_fix_python_keeps_crlf_unicode_and_skips_bad_code() -> None:
    text = 'import yaml\r\nname = "café ☕"; d = yaml.load(s)\r\n'
    new, _ = fix_python_source(text)
    assert new == 'import yaml\r\nname = "café ☕"; d = yaml.safe_load(s)\r\n'
    assert fix_python_source("def (:\n") == ("def (:\n", [])


def test_bump_requirements() -> None:
    text = (
        "# deps\r\nFlask==2.0.1\r\nrequests[socks] >= 2.20.0 ; python_version > '3.8'\r\n"
        "PyJWT~=1.7.1\r\nnumpy\r\nDjango==4.2.11\r\n"
    )
    wanted = {"flask": "2.3.2", "requests": "2.32.4", "pyjwt": "2.4.0", "django": "4.2.10"}
    new, changed = bump_requirements(text, wanted)
    assert new == (
        "# deps\r\nFlask==2.3.2\r\nrequests[socks]>=2.32.4 ; python_version > '3.8'\r\n"
        "PyJWT~=2.4.0\r\nnumpy\r\nDjango==4.2.11\r\n"  # Django: already newer, untouched
    )
    assert changed == [
        "Flask ==2.0.1 -> ==2.3.2",
        "requests >=2.20.0 -> >=2.32.4",
        "PyJWT ~=1.7.1 -> ~=2.4.0 (major upgrade: check the changelog)",
    ]
    hashed = "flask==2.0.1 --hash=sha256:abc\n"
    assert bump_requirements(hashed, {"flask": "2.3.2"}) == (hashed, [])


def pip_dep(package: str, version: str, fixed: str, path: str = "requirements.txt") -> Finding:
    loc = Location(
        kind=LocationKind.PACKAGE,
        path=path,
        package=package,
        version=version,
        fixed_version=fixed,
        ecosystem="pip",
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


def test_fix_plan_python_end_to_end(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("flask==2.0.1\npyyaml==5.3\n", encoding="utf-8")
    (tmp_path / "poetry.lock").write_text("", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        src(
            """
            import yaml
            from flask import Flask
            app = Flask(__name__)
            cfg = yaml.load(open("c.yml"))
            app.run(debug=True)
            """
        ),
        encoding="utf-8",
    )
    (tmp_path / ".venv" / "lib").mkdir(parents=True)
    (tmp_path / ".venv" / "lib" / "x.py").write_text("yaml.load(s)\n", encoding="utf-8")
    findings = [
        pip_dep("Flask", "2.0.1", "2.2.5, 2.3.2"),
        pip_dep("flask", "2.0.1", "2.3.2"),
        pip_dep("PyYAML", "5.3", "5.4"),
        pip_dep("jinja2", "3.0.0", "3.1.4"),  # transitive: not in requirements.txt
        pip_dep("urllib3", "1.26.0", "1.26.19", path="poetry.lock"),  # lockfile: not bumped
    ]
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    plan = plan_fixes(tmp_path, findings)
    assert {(c.fixer, c.path) for c in plan.changes} == {
        ("yaml-safe-load", "app.py"),
        ("debug-off", "app.py"),
        ("dependency-bump", "requirements.txt"),
    }
    summaries = {c.summary for c in plan.changes}
    assert "flask ==2.0.1 -> ==2.3.2" in summaries  # highest version any of its CVEs needs
    assert "pyyaml ==5.3 -> ==5.4" in summaries
    assert any("pip install -r" in n for n in plan.notes)
    patch = plan.patch()
    assert '+cfg = yaml.safe_load(open("c.yml"))' in patch and ".venv" not in patch
    assert "+import os" in patch
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before  # dry run
