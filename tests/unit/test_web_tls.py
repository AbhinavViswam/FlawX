"""FX-042: HTTPS redirect (FX-WEB-006) and TLS (FX-WEB-007). No sockets: respx + fake handshake."""

from __future__ import annotations

import ssl
import time
from collections.abc import Iterator

import httpx
import pytest
import respx

from flawx.checks.web import tls
from flawx.checks.web.base import WEB_CHECKS, Page, WebClient, WebContext
from flawx.config import Config
from flawx.core.safety import RequestBudget, RequestCapExceeded, RequestLimits
from flawx.models import Category, Finding, Profile, Severity

SECURE = "https://app.example.test/"
PLAIN = "http://app.example.test/"


def make_ctx(
    url: str,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    local: bool = False,
    profile: Profile = Profile.QUICK,
    max_requests: int = 100,
) -> WebContext:
    budget = RequestBudget(RequestLimits(max_requests=max_requests, min_interval_s=0))
    client = WebClient(url, budget=budget)
    home = Page(url, status, httpx.Headers(headers or {}), b"")
    return WebContext(
        target=url, client=client, config=Config(), home=home, profile=profile, local=local
    )


def by_key(findings: list[Finding]) -> dict[str, Finding]:
    return {f.title: f for f in findings}


def verify_error(code: int, message: str) -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(1, f"certificate verify failed: {message}")
    exc.verify_code = code
    exc.verify_message = message
    return exc


def not_after(days: float) -> str:
    return time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() + days * 86400))


class FakeTLS:
    """Stands in for `tls_handshake`: one outcome per kind of context."""

    def __init__(
        self,
        *,
        verified: tls.Handshake | Exception | None = None,
        no_hostname: tls.Handshake | Exception | None = None,
        legacy: tls.Handshake | Exception | None = None,
    ) -> None:
        self.outcomes = {
            "verified": verified or tls.Handshake("TLSv1.3", {"notAfter": not_after(365)}),
            "no-hostname": no_hostname or tls.Handshake("TLSv1.3", {"notAfter": not_after(365)}),
            "legacy": legacy or ssl.SSLError(1, "[SSL: TLSV1_ALERT_PROTOCOL_VERSION] alert"),
        }
        self.calls: list[tuple[str, int, str, float]] = []

    def __call__(
        self, host: str, port: int, context: ssl.SSLContext, timeout: float
    ) -> tls.Handshake:
        if context.maximum_version == ssl.TLSVersion.TLSv1_1:
            kind = "legacy"
        elif context.check_hostname:
            kind = "verified"
        else:
            kind = "no-hostname"
        self.calls.append((host, port, kind, timeout))
        outcome = self.outcomes[kind]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeTLS]:
    handshake = FakeTLS()
    monkeypatch.setattr(tls, "HANDSHAKE", handshake)
    yield handshake


def test_web_tls_checks_are_registered() -> None:
    assert WEB_CHECKS["https-redirect"] is tls.check_https_redirect
    assert WEB_CHECKS["tls"] is tls.check_tls


# ---------------------------------------------------------------- FX-WEB-006


@respx.mock
def test_web_tls_https_target_with_http_redirect_is_fine() -> None:
    respx.get(PLAIN).mock(return_value=httpx.Response(301, headers={"location": SECURE}))
    respx.get(SECURE).mock(return_value=httpx.Response(200))
    assert tls.check_https_redirect(make_ctx(SECURE)) == []


@respx.mock
def test_web_tls_redirect_to_other_https_host_is_fine() -> None:
    route = respx.get(PLAIN).mock(
        return_value=httpx.Response(308, headers={"location": "https://www.example.test/"})
    )
    assert tls.check_https_redirect(make_ctx(SECURE)) == []
    assert route.called


@respx.mock
def test_web_tls_http_served_without_redirect() -> None:
    respx.get(PLAIN).mock(return_value=httpx.Response(200, text="hello"))
    [finding] = tls.check_https_redirect(make_ctx(SECURE))
    assert finding.rule_id == "FX-WEB-006"
    assert finding.title == "HTTP does not redirect to HTTPS"
    assert finding.severity is Severity.MEDIUM and finding.category is Category.TLS
    assert finding.cwe == [319]
    assert finding.location.url == PLAIN
    assert "HTTP 200" in (finding.evidence or "")
    assert all(r.startswith("https://") for r in finding.references)


@respx.mock
def test_web_tls_http_redirect_to_http_is_reported() -> None:
    respx.get(PLAIN).mock(
        return_value=httpx.Response(302, headers={"location": "http://other.example.test/"})
    )
    [finding] = tls.check_https_redirect(make_ctx(SECURE))
    assert "Location: http://other.example.test/" in (finding.evidence or "")


@respx.mock
def test_web_tls_http_port_closed_is_no_finding() -> None:
    respx.get(PLAIN).mock(side_effect=httpx.ConnectError("refused"))
    assert tls.check_https_redirect(make_ctx(SECURE)) == []


def test_web_tls_plain_http_public_target() -> None:
    [finding] = tls.check_https_redirect(make_ctx(PLAIN))
    assert finding.title == "Site is served over plain HTTP"
    assert finding.location.url == PLAIN
    # an http target that redirects (cross-host) to https is fine
    redirected = make_ctx(PLAIN, status=301, headers={"location": "https://www.example.test/"})
    assert tls.check_https_redirect(redirected) == []


def test_web_tls_redirect_skips_local_and_custom_ports() -> None:
    assert tls.check_https_redirect(make_ctx("http://127.0.0.1:3000/", local=True)) == []
    assert tls.check_https_redirect(make_ctx("https://192.168.1.5/", local=True)) == []
    # https on a non-default port: no obvious http equivalent, no request sent
    assert tls.check_https_redirect(make_ctx("https://app.example.test:8443/")) == []


def test_web_tls_http_equivalent() -> None:
    assert tls.http_equivalent("https://a.test/x?y=1#f") == "http://a.test/x?y=1"
    assert tls.http_equivalent("https://a.test:443") == "http://a.test/"
    assert tls.http_equivalent("https://[::1]/") == "http://[::1]/"
    assert tls.http_equivalent("https://a.test:8443/") is None
    assert tls.http_equivalent("http://a.test/") is None


# ---------------------------------------------------------------- FX-WEB-007


def test_web_tls_good_certificate_and_modern_protocols(fake: FakeTLS) -> None:
    ctx = make_ctx(SECURE)
    assert tls.check_tls(ctx) == []
    assert [c[2] for c in fake.calls] == ["verified", "legacy"]
    assert all(c[0] == "app.example.test" and c[1] == 443 for c in fake.calls)
    assert all(c[3] <= 10 for c in fake.calls)
    assert ctx.client.budget.used == 2


def test_web_tls_expired_certificate(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = verify_error(10, "certificate has expired")
    [finding] = tls.check_tls(make_ctx(SECURE))
    assert finding.rule_id == "FX-WEB-007"
    assert finding.title == "TLS certificate has expired"
    assert finding.severity is Severity.HIGH
    assert 295 in finding.cwe
    assert "certificate has expired" in (finding.evidence or "")
    assert finding.location.url == SECURE


def test_web_tls_expiring_soon_is_medium(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = tls.Handshake("TLSv1.3", {"notAfter": not_after(10.5)})
    [finding] = tls.check_tls(make_ctx(SECURE))
    assert finding.title == "TLS certificate expires in 10 day(s)"
    assert finding.severity is Severity.MEDIUM
    fake.outcomes["verified"] = tls.Handshake("TLSv1.3", {"notAfter": "garbage"})
    assert tls.check_tls(make_ctx(SECURE)) == []  # unparseable date: no crash, no finding


@pytest.mark.parametrize(
    ("code", "title"),
    [
        (18, "TLS certificate is self-signed"),
        (19, "TLS certificate is self-signed"),
        (20, "TLS certificate chain is not trusted"),
        (99, "TLS certificate could not be verified"),
    ],
)
def test_web_tls_untrusted_chain(fake: FakeTLS, code: int, title: str) -> None:
    fake.outcomes["verified"] = verify_error(code, "nope")
    [finding] = tls.check_tls(make_ctx(SECURE))
    assert finding.title == title and finding.severity is Severity.HIGH


def test_web_tls_hostname_mismatch_also_checks_the_chain(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = verify_error(62, "Hostname mismatch")
    fake.outcomes["no-hostname"] = verify_error(18, "self-signed certificate")
    found = by_key(tls.check_tls(make_ctx(SECURE)))
    assert set(found) == {
        "TLS certificate does not match the host name",
        "TLS certificate is self-signed",
    }
    assert [c[2] for c in fake.calls] == ["verified", "no-hostname", "legacy"]


def test_web_tls_hostname_mismatch_with_expiring_cert(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = verify_error(62, "Hostname mismatch")
    fake.outcomes["no-hostname"] = tls.Handshake("TLSv1.2", {"notAfter": not_after(3)})
    titles = set(by_key(tls.check_tls(make_ctx(SECURE))))
    assert "TLS certificate does not match the host name" in titles
    assert any(t.startswith("TLS certificate expires in") for t in titles)


def test_web_tls_legacy_protocol_accepted(fake: FakeTLS) -> None:
    fake.outcomes["legacy"] = tls.Handshake("TLSv1", {})
    [finding] = tls.check_tls(make_ctx(SECURE))
    assert finding.title == "Server accepts the deprecated protocol TLSv1"
    assert finding.cwe == [326, 327]
    assert "TLSv1" in (finding.evidence or "")


def test_web_tls_legacy_not_testable_is_no_finding(
    fake: FakeTLS, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.outcomes["legacy"] = ssl.SSLError(1, "[SSL: NO_PROTOCOLS_AVAILABLE] no protocols")
    assert tls.check_tls(make_ctx(SECURE)) == []
    monkeypatch.setattr(tls, "legacy_context", lambda: None)
    fake.calls.clear()
    assert tls.check_tls(make_ctx(SECURE)) == []
    assert [c[2] for c in fake.calls] == ["verified"]  # no legacy handshake attempted


def test_web_tls_legacy_context_is_capped_or_none() -> None:
    context = tls.legacy_context()
    if context is not None:
        assert context.maximum_version == ssl.TLSVersion.TLSv1_1
        assert context.verify_mode == ssl.CERT_NONE


def test_web_tls_connection_failures_do_not_crash(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = TimeoutError("timed out")
    fake.outcomes["legacy"] = ConnectionResetError("reset")
    assert tls.check_tls(make_ctx(SECURE)) == []
    fake.outcomes["verified"] = ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER]")
    assert tls.check_tls(make_ctx(SECURE)) == []


def test_web_tls_local_target_only_checks_protocols(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = verify_error(18, "self-signed certificate")
    ctx = make_ctx("https://127.0.0.1:8443/", local=True)
    assert tls.check_tls(ctx) == []  # self-signed dev certs are expected locally
    assert [c[2] for c in fake.calls] == ["legacy"]
    assert fake.calls[0][:2] == ("127.0.0.1", 8443)


def test_web_tls_skips_plain_http(fake: FakeTLS) -> None:
    assert tls.check_tls(make_ctx(PLAIN)) == []
    assert fake.calls == []


def test_web_tls_spends_the_request_budget(fake: FakeTLS) -> None:
    with pytest.raises(RequestCapExceeded):
        tls.check_tls(make_ctx(SECURE, max_requests=1))
    assert len(fake.calls) == 1


def test_web_tls_findings_have_stable_fingerprints(fake: FakeTLS) -> None:
    fake.outcomes["verified"] = verify_error(10, "certificate has expired")
    first = tls.check_tls(make_ctx(SECURE))
    second = tls.check_tls(make_ctx(SECURE))
    assert [f.fingerprint for f in first] == [f.fingerprint for f in second]
