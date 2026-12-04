"""Fingerprint stability tests (FX-002)."""

from __future__ import annotations

from flawx.core.fingerprint import compute_fingerprint, normalize_url
from flawx.models import Location, LocationKind

SNIPPET = 'db.query("SELECT * FROM users WHERE id = " + req.params.id)'


def file_loc(path: str = "src/app.js", line: int = 10) -> Location:
    return Location(kind=LocationKind.FILE, path=path, line_start=line, line_end=line)


def test_fingerprint_is_sha256_hex() -> None:
    fp = compute_fingerprint("FX-JS-001", file_loc(), SNIPPET)
    assert len(fp) == 64
    int(fp, 16)


def test_fingerprint_stable_when_only_line_changes() -> None:
    a = compute_fingerprint("FX-JS-001", file_loc(line=10), SNIPPET)
    b = compute_fingerprint("FX-JS-001", file_loc(line=42), SNIPPET)
    assert a == b


def test_fingerprint_stable_when_whitespace_changes() -> None:
    a = compute_fingerprint("FX-JS-001", file_loc(), SNIPPET)
    b = compute_fingerprint("FX-JS-001", file_loc(), "  " + SNIPPET.replace(" ", "\n  "))
    assert a == b


def test_fingerprint_stable_across_path_separators() -> None:
    a = compute_fingerprint("FX-JS-001", file_loc("src/app.js"), SNIPPET)
    b = compute_fingerprint("FX-JS-001", file_loc("src\\app.js"), SNIPPET)
    assert a == b


def test_fingerprint_differs_by_rule_path_and_evidence() -> None:
    base = compute_fingerprint("FX-JS-001", file_loc(), SNIPPET)
    assert compute_fingerprint("FX-JS-003", file_loc(), SNIPPET) != base
    assert compute_fingerprint("FX-JS-001", file_loc("src/other.js"), SNIPPET) != base
    assert compute_fingerprint("FX-JS-001", file_loc(), SNIPPET + ";") != base


def test_fingerprint_without_evidence_uses_line_fallback() -> None:
    a = compute_fingerprint("FX-SEC-003", file_loc(line=1))
    b = compute_fingerprint("FX-SEC-003", file_loc(line=2))
    assert a != b


def test_fingerprint_url_ignores_query_values_fragment_and_host_case() -> None:
    def url_loc(url: str) -> Location:
        return Location(kind=LocationKind.URL, url=url, method="GET", parameter="q")

    a = compute_fingerprint("FX-WEB-001", url_loc("http://LocalHost:80/search?q=1&b=2#top"))
    b = compute_fingerprint("FX-WEB-001", url_loc("http://localhost/search?b=9&q=abc"))
    assert a == b


def test_fingerprint_package_location() -> None:
    def pkg(version: str) -> Location:
        return Location(
            kind=LocationKind.PACKAGE, package="lodash", version=version, ecosystem="npm"
        )

    assert compute_fingerprint(
        "FX-DEP-001", pkg("4.17.15"), "CVE-2020-8203"
    ) != compute_fingerprint("FX-DEP-001", pkg("4.17.21"), "CVE-2020-8203")


def test_normalize_url_keeps_non_default_port() -> None:
    assert normalize_url("HTTPS://Example.com:8443") == "https://example.com:8443/"
    assert normalize_url("https://example.com:443/a") == "https://example.com/a"
