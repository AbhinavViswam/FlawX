"""FX-045: SPF/DMARC (FX-WEB-021), CAA (FX-WEB-022), security.txt (FX-WEB-024).

No real DNS: `dns_email.LOOKUP` is replaced by a fake. HTTP goes through respx.
"""

from __future__ import annotations

from collections.abc import Iterator

import dns.exception
import dns.resolver
import httpx
import pytest
import respx

from flawx.checks.web import dns_email
from flawx.checks.web.base import WEB_CHECKS, Page, WebClient, WebContext
from flawx.checks.web.dns_email import DnsLookupError, registrable_domain
from flawx.config import Config
from flawx.core.safety import RequestBudget, RequestCapExceeded, RequestLimits
from flawx.models import Category, Finding, Profile, Severity

SITE = "https://www.example.test/"
SECTXT = "https://www.example.test/.well-known/security.txt"

GOOD_ZONE: dict[tuple[str, str], list[str]] = {
    ("example.test", "TXT"): ["google-site-verification=abc", "v=spf1 include:_spf.mail.test -all"],
    ("_dmarc.example.test", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.test"],
    ("example.test", "CAA"): ['0 issue "letsencrypt.org"'],
}


class FakeDns:
    def __init__(self, zone: dict[tuple[str, str], list[str]]) -> None:
        self.zone = dict(zone)
        self.failing: set[tuple[str, str]] = set()
        self.calls: list[tuple[str, str]] = []

    def __call__(self, name: str, rdtype: str) -> list[str]:
        self.calls.append((name, rdtype))
        if (name, rdtype) in self.failing:
            raise DnsLookupError(f"{rdtype} {name}: timed out")
        return self.zone.get((name, rdtype), [])


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeDns]:
    resolver = FakeDns(GOOD_ZONE)
    monkeypatch.setattr(dns_email, "LOOKUP", resolver)
    yield resolver


def make_ctx(
    url: str = SITE,
    *,
    local: bool = False,
    profile: Profile = Profile.STANDARD,
    max_requests: int = 100,
) -> WebContext:
    budget = RequestBudget(RequestLimits(max_requests=max_requests, min_interval_s=0))
    client = WebClient(url, budget=budget)
    home = Page(url, 200, httpx.Headers({"content-type": "text/html"}), b"")
    return WebContext(
        target=url, client=client, config=Config(), home=home, profile=profile, local=local
    )


def titles(findings: list[Finding]) -> list[str]:
    return sorted(f.title for f in findings)


def test_web_dns_checks_are_registered() -> None:
    assert WEB_CHECKS["email-auth"] is dns_email.check_email_auth
    assert WEB_CHECKS["caa"] is dns_email.check_caa
    assert WEB_CHECKS["security-txt"] is dns_email.check_security_txt


@pytest.mark.parametrize(
    ("host", "domain"),
    [
        ("www.example.com", "example.com"),
        ("app.example.com", "example.com"),
        ("example.com.", "example.com"),
        ("WWW.Shop.Example.co.uk", "example.co.uk"),
        ("example.co.uk", "example.co.uk"),
        ("a.b.example.com.au", "example.com.au"),
        ("www.example.io", "example.io"),
        ("localhost", None),
        ("93.184.216.34", None),
        ("[2001:db8::1]", None),
        ("", None),
    ],
)
def test_web_dns_registrable_domain(host: str, domain: str | None) -> None:
    assert registrable_domain(host) == domain


# ---------------------------------------------------------------- FX-WEB-021


def test_web_dns_good_email_auth_has_no_findings(fake: FakeDns) -> None:
    ctx = make_ctx()
    assert dns_email.check_email_auth(ctx) == []
    assert fake.calls == [("example.test", "TXT"), ("_dmarc.example.test", "TXT")]
    assert ctx.client.budget.used == 2


def test_web_dns_missing_spf_and_dmarc(fake: FakeDns) -> None:
    fake.zone = {}
    findings = dns_email.check_email_auth(make_ctx())
    assert titles(findings) == ["No DMARC record (example.test)", "No SPF record (example.test)"]
    for finding in findings:
        assert finding.rule_id == "FX-WEB-021"
        assert finding.severity is Severity.LOW
        assert finding.category is Category.CONFIG
        assert finding.cwe == [290]
        assert finding.location.url == SITE
        assert all(r.startswith("https://") for r in finding.references)
    assert len({f.fingerprint for f in findings}) == 2


@pytest.mark.parametrize("ending", ["+all", "?all", "all"])
def test_web_dns_weak_spf(fake: FakeDns, ending: str) -> None:
    fake.zone[("example.test", "TXT")] = [f"v=spf1 include:x.test {ending}"]
    [finding] = dns_email.check_email_auth(make_ctx())
    assert f"`{ending}`" in finding.title
    assert ending in (finding.evidence or "")


def test_web_dns_softfail_spf_is_fine_and_multiple_spf_is_not(fake: FakeDns) -> None:
    fake.zone[("example.test", "TXT")] = ["v=spf1 mx ~all"]
    assert dns_email.check_email_auth(make_ctx()) == []
    fake.zone[("example.test", "TXT")] = ["v=spf1 mx -all", "v=spf1 a -all"]
    [finding] = dns_email.check_email_auth(make_ctx())
    assert "Several SPF records" in finding.title


@pytest.mark.parametrize(
    ("record", "reported"),
    [
        ("v=DMARC1; p=none; rua=mailto:x@example.test", True),
        ("v=DMARC1; rua=mailto:x@example.test", True),
        ("v=DMARC1;p=quarantine", False),
        ("V=DMARC1; P=Reject", False),
    ],
)
def test_web_dns_dmarc_policy(fake: FakeDns, record: str, reported: bool) -> None:
    fake.zone[("_dmarc.example.test", "TXT")] = [record]
    findings = dns_email.check_email_auth(make_ctx())
    assert bool(findings) is reported
    if reported:
        assert findings[0].title == "DMARC policy is p=none (monitoring only) (example.test)"


def test_web_dns_lookup_failure_is_no_finding(fake: FakeDns) -> None:
    fake.zone = {}
    fake.failing = {("example.test", "TXT")}
    findings = dns_email.check_email_auth(make_ctx())
    assert titles(findings) == ["No DMARC record (example.test)"]  # SPF unknown, not missing
    fake.failing.add(("example.test", "CAA"))
    assert dns_email.check_caa(make_ctx()) == []


# ---------------------------------------------------------------- FX-WEB-022


def test_web_dns_caa(fake: FakeDns) -> None:
    assert dns_email.check_caa(make_ctx()) == []
    del fake.zone[("example.test", "CAA")]
    [finding] = dns_email.check_caa(make_ctx())
    assert finding.rule_id == "FX-WEB-022"
    assert finding.title == "No CAA record (example.test)"
    assert finding.severity is Severity.INFO
    assert finding.evidence == "CAA example.test: no records"


# ---------------------------------------------------------------- gating


def test_web_dns_skips_local_ip_and_quick_profile(fake: FakeDns) -> None:
    for ctx in (
        make_ctx("http://127.0.0.1:3000/", local=True),
        make_ctx("http://dev.internal.test/", local=True),
        make_ctx("https://93.184.216.34/"),
        make_ctx(profile=Profile.QUICK),
    ):
        assert dns_email.check_email_auth(ctx) == []
        assert dns_email.check_caa(ctx) == []
    assert fake.calls == []


def test_web_dns_runs_in_deep_profile(fake: FakeDns) -> None:
    fake.zone = {}
    assert len(dns_email.check_email_auth(make_ctx(profile=Profile.DEEP))) == 2


def test_web_dns_spends_the_request_budget(fake: FakeDns) -> None:
    with pytest.raises(RequestCapExceeded):
        dns_email.check_email_auth(make_ctx(max_requests=1))
    assert len(fake.calls) == 1


# ---------------------------------------------------------------- default resolver


def test_web_dns_default_lookup_maps_resolver_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_(exc: Exception) -> object:
        def resolve(self: object, name: str, rdtype: str) -> object:
            raise exc

        return resolve

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raise_(dns.resolver.NXDOMAIN()))
    assert dns_email.dns_lookup("example.test", "TXT") == []
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raise_(dns.resolver.NoAnswer()))
    assert dns_email.dns_lookup("example.test", "CAA") == []
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raise_(dns.exception.Timeout()))
    with pytest.raises(DnsLookupError):
        dns_email.dns_lookup("example.test", "TXT")
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raise_(dns.resolver.NoNameservers()))
    with pytest.raises(DnsLookupError):
        dns_email.dns_lookup("example.test", "TXT")


def test_web_dns_default_lookup_joins_txt_strings(monkeypatch: pytest.MonkeyPatch) -> None:
    import dns.message
    import dns.name
    import dns.rdataclass
    import dns.rdatatype
    import dns.rrset

    def resolve(self: object, name: str, rdtype: str) -> list[object]:
        if rdtype == "TXT":
            rrset = dns.rrset.from_text(name, 300, "IN", "TXT", '"v=spf1 " "-all"')
        else:
            rrset = dns.rrset.from_text(name, 300, "IN", "CAA", '0 issue "letsencrypt.org"')
        return list(rrset)

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", resolve)
    assert dns_email.dns_lookup("example.test", "TXT") == ["v=spf1 -all"]
    assert dns_email.dns_lookup("example.test", "CAA") == ['0 issue "letsencrypt.org"']


# ---------------------------------------------------------------- FX-WEB-024


@respx.mock
def test_web_dns_security_txt_present() -> None:
    route = respx.get(SECTXT).mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "text/plain; charset=utf-8"},
            text="Contact: mailto:security@example.test\nExpires: 2030-01-01T00:00:00Z\n",
        )
    )
    assert dns_email.check_security_txt(make_ctx()) == []
    assert route.called


@pytest.mark.parametrize(
    ("response", "evidence"),
    [
        (httpx.Response(404), "HTTP 404"),
        (
            httpx.Response(200, headers={"content-type": "text/html"}, text="Contact: <a>x</a>"),
            "without Contact:",
        ),
        (
            httpx.Response(200, headers={"content-type": "text/plain"}, text="hello"),
            "without Contact:",
        ),
    ],
)
@respx.mock
def test_web_dns_security_txt_missing(response: httpx.Response, evidence: str) -> None:
    respx.get(SECTXT).mock(return_value=response)
    [finding] = dns_email.check_security_txt(make_ctx())
    assert finding.rule_id == "FX-WEB-024"
    assert finding.title == "No security.txt"
    assert finding.severity is Severity.INFO
    assert finding.location.url == SECTXT
    assert evidence in (finding.evidence or "")


@respx.mock
def test_web_dns_security_txt_gating_and_errors() -> None:
    route = respx.get(SECTXT).mock(side_effect=httpx.ConnectTimeout("slow"))
    assert dns_email.check_security_txt(make_ctx()) == []  # error: no crash, no finding
    assert route.called
    route.reset()
    assert dns_email.check_security_txt(make_ctx(profile=Profile.QUICK)) == []
    assert dns_email.check_security_txt(make_ctx("http://127.0.0.1:3000/", local=True)) == []
    assert not route.called
