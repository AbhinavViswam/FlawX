"""Dashboard triage: ignore a finding -> .flawxignore (FX-032)."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from flawx.config import Config
from flawx.core.baseline import append_ignore_rule, format_ignore_rule, parse_ignore
from flawx.core.pipeline import run_scan
from flawx.dashboard.app import create_app
from flawx.models import FindingStatus, Grade, Location, LocationKind, Profile, Scan, Severity
from flawx.storage.db import Store

from .scan_fakes import make_finding, unit

TOKEN = "tok"
FORM = {"content-type": "application/x-www-form-urlencoded"}
FUTURE = (datetime.now(UTC).date() + timedelta(days=30)).isoformat()

# ---------------------------------------------------------------- writer


def test_triage_format_rule_round_trips() -> None:
    line = format_ignore_rule(
        "FX-JS-032", path_glob="test/x.js", reason='say "hi" \\ ok', expires=date(2027, 1, 31)
    )
    (rule,) = parse_ignore(line).rules
    assert (rule.selector, rule.path_glob, rule.reason) == (
        "FX-JS-032",
        "test/x.js",
        'say "hi" \\ ok',
    )
    assert rule.expires == date(2027, 1, 31)


def test_triage_format_rule_blocks_injection() -> None:
    line = format_ignore_rule("FX-1", reason="ok\nFX-JS-001\r\n# x")  # newlines can't add rules
    assert "\n" not in line
    assert len(parse_ignore(line).rules) == 1
    for bad_selector in ("", "FX 1", "x\ny", "#comment", "a=b"):
        with pytest.raises(ValueError):
            format_ignore_rule(bad_selector)
    for bad_glob in ("a b", 'a"b', "a#b", "x=y", "a\\b"):
        with pytest.raises(ValueError):
            format_ignore_rule("FX-1", path_glob=bad_glob)
    assert len(format_ignore_rule("FX-1", reason="r" * 1000)) < 340


def test_triage_append_keeps_existing_content(tmp_path: Path) -> None:
    (tmp_path / ".flawxignore").write_text("# mine\nFX-OLD-001", encoding="utf-8")  # no final \n
    number = append_ignore_rule(tmp_path, 'FX-NEW-001  reason="x"', "added by test")
    text = (tmp_path / ".flawxignore").read_text(encoding="utf-8")
    assert text == '# mine\nFX-OLD-001\n# added by test\nFX-NEW-001  reason="x"\n'
    assert number == 4
    assert [r.selector for r in parse_ignore(text).rules] == ["FX-OLD-001", "FX-NEW-001"]
    assert parse_ignore(text).rules[1].line == number


# ---------------------------------------------------------------- dashboard


FILE_FINDING = make_finding("FX-JS-001", Severity.HIGH, path="src/db.js")
DEP_FINDING = make_finding("FX-DEP-001", Severity.HIGH, cwe=1321).model_copy(
    update={
        "tool_rule_id": "CVE-2020-8203",
        "location": Location(
            kind=LocationKind.PACKAGE, package="lodash", version="4.17.15", path="package-lock.json"
        ),
    }
)


@pytest.fixture
def setup(tmp_path: Path) -> tuple[TestClient, Scan, Path]:
    project = tmp_path / "project"
    project.mkdir()
    scan = Scan(
        started_at=datetime(2026, 12, 4, tzinfo=UTC),
        finished_at=datetime(2026, 12, 4, 0, 1, tzinfo=UTC),
        profile=Profile.STANDARD,
        targets=[str(project)],
        findings=[FILE_FINDING, DEP_FINDING],
        coverage=[],
        grade=Grade.D,
        summary={Severity.HIGH: 2},
    )
    db = tmp_path / "flawx.db"
    with Store(db) as store:
        store.save_scan(scan)
    client = TestClient(create_app(db_path=db, token=TOKEN), base_url="http://127.0.0.1:7878")
    return client, scan, project


def ignore(client: TestClient, scan: Scan, fp: str, body: str, token: str = TOKEN) -> object:
    return client.post(
        f"/scans/{scan.id}/findings/{fp}/ignore",
        content=f"csrf_token={token}&{body}",
        headers=FORM,
        follow_redirects=False,
    )


def test_triage_form_shown_with_scopes(setup: tuple[TestClient, Scan, Path]) -> None:
    client, scan, _ = setup
    page = client.get(f"/scans/{scan.id}/findings/{FILE_FINDING.fingerprint}").text
    assert f"/findings/{FILE_FINDING.fingerprint}/ignore" in page
    assert f'name="csrf_token" value="{TOKEN}"' in page
    assert "Rule FX-JS-001 in src/db.js" in page
    dep_page = client.get(f"/scans/{scan.id}/findings/{DEP_FINDING.fingerprint}").text
    assert "Advisory CVE-2020-8203 everywhere" in dep_page


def test_triage_ignore_writes_rule_and_next_scan_ignores(
    setup: tuple[TestClient, Scan, Path],
) -> None:
    client, scan, project = setup
    response = ignore(
        client,
        scan,
        FILE_FINDING.fingerprint,
        f"scope=rule-file&kind=false-positive&reason=only+test+data&expires={FUTURE}",
    )
    assert response.status_code == 303  # type: ignore[attr-defined]
    location = response.headers["location"]  # type: ignore[attr-defined]
    text = (project / ".flawxignore").read_text(encoding="utf-8")
    assert "# added by the FlawX dashboard" in text
    (rule,) = parse_ignore(text).rules
    assert (rule.selector, rule.path_glob) == ("FX-JS-001", "src/db.js")
    assert rule.reason == "False positive: only test data"
    page = client.get(location).text
    assert "Added to .flawxignore (line 2)" in page
    assert "This finding is ignored by" in page and "False positive: only test data" in page

    rescan = run_scan(project, Config(), units=[unit("fake", [FILE_FINDING, DEP_FINDING])])
    status = {f.rule_id: f.status for f in rescan.scan.findings}
    assert status == {"FX-JS-001": FindingStatus.IGNORED, "FX-DEP-001": FindingStatus.NEW}


def test_triage_ignore_advisory_scope(setup: tuple[TestClient, Scan, Path]) -> None:
    client, scan, project = setup
    ignore(client, scan, DEP_FINDING.fingerprint, "scope=advisory&reason=not+reachable")
    (rule,) = parse_ignore((project / ".flawxignore").read_text(encoding="utf-8")).rules
    assert (rule.selector, rule.path_glob, rule.reason) == ("CVE-2020-8203", None, "not reachable")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("scope=finding&reason=", "Give a reason"),
        ("scope=finding&reason=x&expires=2000-01-01", "must be in the future"),
        ("scope=finding&reason=x&expires=31-12-2027", "must look like 2027-01-31"),
        ("scope=advisory&reason=x", "Choose what to ignore"),  # not offered for a file finding
    ],
)
def test_triage_ignore_validation(
    setup: tuple[TestClient, Scan, Path], body: str, message: str
) -> None:
    client, scan, project = setup
    response = ignore(client, scan, FILE_FINDING.fingerprint, body)
    assert response.status_code == 400  # type: ignore[attr-defined]
    assert message in response.text  # type: ignore[attr-defined]
    assert not (project / ".flawxignore").exists()


def test_triage_ignore_requires_csrf(setup: tuple[TestClient, Scan, Path]) -> None:
    client, scan, project = setup
    response = ignore(client, scan, FILE_FINDING.fingerprint, "scope=finding&reason=x", token="bad")
    assert response.status_code == 403  # type: ignore[attr-defined]
    assert not (project / ".flawxignore").exists()


def test_triage_missing_project_folder(setup: tuple[TestClient, Scan, Path]) -> None:
    client, scan, project = setup
    project.rmdir()
    page = client.get(f"/scans/{scan.id}/findings/{FILE_FINDING.fingerprint}").text
    assert "can't be ignored from here" in page
    response = ignore(client, scan, FILE_FINDING.fingerprint, "scope=finding&reason=x")
    assert response.status_code == 400  # type: ignore[attr-defined]


def test_triage_unknown_finding_404(setup: tuple[TestClient, Scan, Path]) -> None:
    client, scan, _ = setup
    assert ignore(client, scan, "0" * 64, "scope=finding&reason=x").status_code == 404  # type: ignore[attr-defined]
